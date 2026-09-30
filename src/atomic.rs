//! Atomic file writes: stage into a same-directory temp, fsync it, rename over
//! the target, then fsync the parent. A crash leaves either the old file or the
//! whole new one, never a torn one -- which is what the state file
//! (`/var/lib/flagger/state.toml`) needs, since it is written on a timer and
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("flagger-atomic-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn writes_then_replaces_and_leaves_no_temp() {
        let d = scratch("replace");
        let p = d.join("state.toml");
        write(&p, b"one").unwrap();
        write(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(entries(&d), vec!["state.toml"]);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_missing_parent_is_an_error() {
        let d = scratch("noparent");
        let e = write(&d.join("absent/state.toml"), b"x").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(entries(&d).is_empty());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_failed_rename_cleans_up_its_temp_and_keeps_the_target() {
        let d = scratch("rename");
        let target = d.join("state.toml");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep"), b"old").unwrap();
        assert!(write(&target, b"new").is_err());
        assert_eq!(entries(&d), vec!["state.toml"], "no temp left behind");
        assert_eq!(std::fs::read(target.join("keep")).unwrap(), b"old");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_path_without_a_file_name_is_refused() {
        let e = write(Path::new("/"), b"x").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }
}
