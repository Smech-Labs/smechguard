//! Atomic file writes: stage into a same-directory temp, fsync it, rename over
//! the target, then fsync the parent. A crash leaves either the old file or the
//! whole new one, never a torn one -- which is what the state cache
//! (`/var/cache/flagger/state.toml`) needs, since it is written on a timer and
//! a power cut during a write must not cost the file that was already there.
//! `tempfile` gives none of these guarantees for free (`persist` does not
//! fsync), so this uses rustix directly.
//!
//! Taken from boot-manager's src/atomic.rs, as docs/DESIGN.md section 3 said it
//! should be if a state file ever landed. Keep the two in sync by hand.
//!
//! Transient names are process-unique (pid + nanos + counter), no RNG: the
//! target path -- not the temp name -- is the system of record, so the temp only
//! has to avoid colliding with concurrent runs and crash leftovers.

use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{Mode, OFlags};

/// Write `contents` to `path` atomically. `path`'s parent directory must already
/// exist (callers `mkdir -p` it first, as they did for the plain write).
pub fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;

    let tmp = parent.join(format!(".{}.tmp-{}", name.to_string_lossy(), uniq()));

    // Clear any stale temp a crashed prior run may have left under this name.
    let _ = std::fs::remove_file(&tmp);

    let staged = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?; // durable bytes before the rename publishes them
        Ok(())
    })();

    let result = staged.and_then(|()| {
        std::fs::rename(&tmp, path)?;
        fsync_dir(parent) // persist the rename itself
    });

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// fsync a directory so a rename into it survives a crash. std has no portable
/// dir-fsync, so open the dir read-only and fsync the fd via rustix.
fn fsync_dir(dir: &Path) -> io::Result<()> {
    let fd = rustix::fs::open(dir, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    rustix::fs::fsync(&fd)?;
    Ok(())
}

/// Process-unique suffix for the staging name. No RNG (that is what pulled in
/// fastrand/getrandom via tempfile); the target path is content-keyed, so this
/// only guards against concurrent runs and crash leftovers.
fn uniq() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, n)
}
