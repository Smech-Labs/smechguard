//! A safe wrapper over sd-journal.
//!
//! Owns the `sd_journal*`, closes it on drop, and hands out entries one at a
//! time. The unsafety is confined to this file and `sys.rs`.

mod sys;

use std::error::Error as StdError;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::io;
use std::ptr;
use std::slice;
use std::time::Duration;

#[derive(Debug)]
pub struct Error {
    what: &'static str,
    errno: i32,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.what, io::Error::from_raw_os_error(self.errno))
    }
}

impl StdError for Error {}

type Result<T> = std::result::Result<T, Error>;

fn check(ret: c_int, what: &'static str) -> Result<c_int> {
    if ret < 0 {
        Err(Error { what, errno: -ret })
    } else {
        Ok(ret)
    }
}

/// What `wait` observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// Nothing happened before the timeout.
    Timeout,
    /// New entries are available.
    Append,
    /// The journal was rotated; the cursor is meaningless and must be reset.
    Invalidate,
}

pub struct Journal {
    ptr: *mut sys::sd_journal,
}

impl Journal {
    /// Open the local journal.
    pub fn open() -> Result<Journal> {
        let mut ptr: *mut sys::sd_journal = ptr::null_mut();
        // SAFETY: `ptr` is a valid out-parameter; on success sd-journal writes an
        // owned handle into it, which Drop closes exactly once.
        check(
            unsafe { sys::sd_journal_open(&mut ptr, sys::SD_JOURNAL_LOCAL_ONLY) },
            "sd_journal_open",
        )?;
        Ok(Journal { ptr })
    }

    #[cfg(test)]
    fn open_directory(dir: &std::path::Path) -> Result<Journal> {
        use std::os::unix::ffi::OsStrExt;
        let c = CString::new(dir.as_os_str().as_bytes()).expect("no NUL in a temp path");
        let mut ptr: *mut sys::sd_journal = ptr::null_mut();
        // SAFETY: as in `open`; `c` is NUL-terminated and outlives the call.
        check(
            unsafe { sys::sd_journal_open_directory(&mut ptr, c.as_ptr(), 0) },
            "sd_journal_open_directory",
        )?;
        Ok(Journal { ptr })
    }

    /// Install the filters, one disjunction-separated block per rule group.
    ///
    /// sd-journal ORs matches on the same field and ANDs across different
    /// fields. That is right *within* a group -- `identifier` plus `_UID` should
    /// both hold -- but wrong *between* groups, where an sshd file and a file
    /// using `unit` would AND into a filter that matches nothing at all. tallow
    /// added every filter flat and would have hit exactly that, latently: all
    /// three of its shipped files happen to use SYSLOG_IDENTIFIER, so the bug
    /// never showed. `sd_journal_add_disjunction` between groups is the fix.
    ///
    /// An empty `groups` installs no filter, which would match the entire
    /// journal; callers must not do that, and the daemon refuses to start with
    /// no rules.
    pub fn add_matches(&mut self, groups: &[Vec<String>]) -> Result<()> {
        for (i, group) in groups.iter().enumerate() {
            if i > 0 {
                // SAFETY: self.ptr is a live handle for the lifetime of &mut self.
                check(
                    unsafe { sys::sd_journal_add_disjunction(self.ptr) },
                    "sd_journal_add_disjunction",
                )?;
            }
            for m in group {
                // SAFETY: the pointer and length describe `m`'s bytes, which
                // outlive the call; sd-journal copies what it needs.
                check(
                    unsafe {
                        sys::sd_journal_add_match(
                            self.ptr,
                            m.as_ptr() as *const c_void,
                            m.len(),
                        )
                    },
                    "sd_journal_add_match",
                )?;
            }
        }
        Ok(())
    }

    /// Move to the end, discarding the backlog.
    ///
    /// flagger acts on what happens from now on; replaying a week of history at
    /// startup would ban half the internet on a host that has been up a while.
    pub fn seek_tail(&mut self) -> Result<()> {
        // SAFETY: live handle.
        check(unsafe { sys::sd_journal_seek_tail(self.ptr) }, "sd_journal_seek_tail")?;
        // seek_tail lands *past* the last entry; previous() steps onto it so the
        // following next() reports no more, rather than replaying the last one.
        // SAFETY: live handle.
        unsafe { sys::sd_journal_previous(self.ptr) };
        while self.advance()? {}
        Ok(())
    }

    /// Rewind to the oldest entry. Test-only: the daemon never replays history.
    #[cfg(test)]
    pub fn seek_head(&mut self) -> Result<()> {
        // SAFETY: live handle.
        check(unsafe { sys::sd_journal_seek_head(self.ptr) }, "sd_journal_seek_head")?;
        Ok(())
    }

    /// Step to the next entry. False when the current batch is exhausted.
    pub fn advance(&mut self) -> Result<bool> {
        // SAFETY: live handle.
        let r = check(unsafe { sys::sd_journal_next(self.ptr) }, "sd_journal_next")?;
        Ok(r > 0)
    }

    pub fn wait(&mut self, timeout: Duration) -> Result<Wait> {
        let usec = timeout.as_micros().min(u64::MAX as u128) as u64;
        // SAFETY: live handle. Blocks up to `usec`.
        let r = check(unsafe { sys::sd_journal_wait(self.ptr, usec) }, "sd_journal_wait")?;
        Ok(match r {
            sys::SD_JOURNAL_APPEND => Wait::Append,
            sys::SD_JOURNAL_INVALIDATE => Wait::Invalidate,
            sys::SD_JOURNAL_NOP => Wait::Timeout,
            // sd-journal documents only these three; treat anything else as a
            // reason to look again rather than as a fatal error.
            _ => Wait::Append,
        })
    }

    /// Read one field off the current entry, with its `FIELD=` prefix stripped.
    ///
    /// Returns None when the entry does not carry the field, which is ordinary:
    /// not every message has `_SYSTEMD_UNIT`. Journal values are arbitrary
    /// bytes, so this is lossy rather than assuming UTF-8.
    pub fn field(&self, name: &str) -> Option<String> {
        let cname = CString::new(name).ok()?;
        let mut data: *const c_void = ptr::null();
        let mut len: usize = 0;

        // SAFETY: live handle; `cname` is NUL-terminated and outlives the call;
        // `data`/`len` are valid out-parameters.
        let r = unsafe {
            sys::sd_journal_get_data(self.ptr, cname.as_ptr(), &mut data, &mut len)
        };
        if r < 0 || data.is_null() {
            return None;
        }

        // SAFETY: on success sd-journal guarantees `data`/`len` describe a
        // readable buffer it owns, valid until the cursor next moves. The copy
        // below ends the borrow before this function returns.
        let bytes = unsafe { slice::from_raw_parts(data as *const u8, len) };

        let prefix = name.len() + 1; // "FIELD="
        if bytes.len() < prefix {
            return None;
        }
        Some(String::from_utf8_lossy(&bytes[prefix..]).into_owned())
    }

    /// The current entry's cursor; None before the first entry.
    pub fn cursor(&self) -> Option<String> {
        let mut raw: *mut c_char = ptr::null_mut();
        // SAFETY: live handle; `raw` is a valid out-parameter.
        let r = unsafe { sys::sd_journal_get_cursor(self.ptr, &mut raw) };
        if r < 0 || raw.is_null() {
            return None;
        }
        // SAFETY: on success `raw` is a NUL-terminated string sd-journal
        // allocated for us; it is copied, then freed exactly once.
        let cursor = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
        // SAFETY: `raw` was malloc'd by sd-journal and is not used after this.
        unsafe { libc::free(raw.cast()) };
        Some(cursor)
    }

    /// Stand on the entry `cursor` names, so the next `advance` yields the one
    /// after it. False when that entry is gone, as after a vacuum.
    pub fn resume_after(&mut self, cursor: &str) -> Result<bool> {
        let Ok(c) = CString::new(cursor) else {
            return Ok(false);
        };
        // SAFETY: live handle; `c` is NUL-terminated and outlives the calls.
        check(unsafe { sys::sd_journal_seek_cursor(self.ptr, c.as_ptr()) }, "sd_journal_seek_cursor")?;
        if !self.advance()? {
            return Ok(false);
        }
        // SAFETY: as above.
        let r = check(unsafe { sys::sd_journal_test_cursor(self.ptr, c.as_ptr()) }, "sd_journal_test_cursor")?;
        Ok(r > 0)
    }
}

/// What the daemon loop reads: the journal in production, a script in tests.
pub trait Source {
    type Error: StdError + 'static;
    fn wait(&mut self, timeout: Duration) -> std::result::Result<Wait, Self::Error>;
    fn advance(&mut self) -> std::result::Result<bool, Self::Error>;
    fn field(&self, name: &str) -> Option<String>;
    fn seek_tail(&mut self) -> std::result::Result<(), Self::Error>;
    fn cursor(&self) -> Option<String>;
    fn resume_after(&mut self, cursor: &str) -> std::result::Result<bool, Self::Error>;
}

impl Source for Journal {
    type Error = Error;
    fn wait(&mut self, timeout: Duration) -> Result<Wait> {
        Journal::wait(self, timeout)
    }
    fn advance(&mut self) -> Result<bool> {
        Journal::advance(self)
    }
    fn field(&self, name: &str) -> Option<String> {
        Journal::field(self, name)
    }
    fn seek_tail(&mut self) -> Result<()> {
        Journal::seek_tail(self)
    }
    fn cursor(&self) -> Option<String> {
        Journal::cursor(self)
    }
    fn resume_after(&mut self, cursor: &str) -> Result<bool> {
        Journal::resume_after(self, cursor)
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: the handle came from sd_journal_open, has not been closed,
            // and is unreachable after this.
            unsafe { sys::sd_journal_close(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opening the journal needs no privileges; reading it may yield nothing for
    /// an unprivileged user, which is fine -- this only proves the linkage and
    /// the handle lifecycle, including Drop.
    #[test]
    fn open_and_close() {
        match Journal::open() {
            Ok(j) => drop(j),
            // A container without /var/log/journal is a legitimate outcome.
            Err(e) => eprintln!("skipping: journal unavailable: {e}"),
        }
    }

    #[test]
    fn a_cursor_resumes_onto_its_own_entry() {
        let Ok(mut j) = Journal::open() else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        j.seek_tail().expect("seek_tail");
        let Some(c) = j.cursor() else {
            eprintln!("skipping: no readable entries");
            return;
        };
        assert!(j.resume_after(&c).expect("resume"));
        assert_eq!(j.cursor().as_deref(), Some(c.as_str()));
        assert!(!j.resume_after("with\0nul").unwrap());
    }

    #[test]
    fn matches_and_seek_do_not_error() {
        let Ok(mut j) = Journal::open() else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        j.add_matches(&[
            vec!["SYSLOG_IDENTIFIER=sshd".to_string()],
            vec!["_SYSTEMD_UNIT=dovecot.service".to_string()],
        ])
        .expect("disjoint groups must install cleanly");
        j.seek_tail().expect("seek_tail");
        // At the tail there is nothing left to read.
        assert!(!j.advance().expect("advance"));
    }

    #[test]
    fn a_negative_return_is_an_errno() {
        assert_eq!(check(3, "x").unwrap(), 3);
        let e = check(-libc::EINVAL, "sd_journal_next").unwrap_err();
        assert_eq!(e.errno, libc::EINVAL);
        let shown = e.to_string();
        assert!(shown.starts_with("sd_journal_next: Invalid argument"), "{shown}");
    }

    #[test]
    fn a_malformed_match_is_an_error() {
        let Ok(mut j) = Journal::open() else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        let e = j.add_matches(&[vec!["NO_EQUALS_SIGN".to_string()]]).unwrap_err();
        assert!(e.to_string().starts_with("sd_journal_add_match: "), "{e}");
    }

    /// Count entries the given groups select, up to `cap`.
    #[cfg(test)]
    fn count_matching(groups: &[Vec<String>], cap: u32) -> Option<u32> {
        let mut j = Journal::open().ok()?;
        j.add_matches(groups).ok()?;
        j.seek_head().ok()?;
        let mut n = 0;
        while n < cap {
            match j.advance() {
                Ok(true) => n += 1,
                _ => break,
            }
        }
        Some(n)
    }

    /// Groups on different fields must OR, and this has to be able to fail.
    ///
    /// The two fields are chosen so nothing can satisfy both: a kernel message
    /// carries no `_UID`, and a message from an ordinary user is not
    /// `_TRANSPORT=kernel`. Flattening them into one match list -- which is what
    /// tallow does -- ANDs them into a filter selecting nothing at all.
    ///
    /// So the assertion is comparative, not absolute: if either group matches
    /// anything on its own, the combination must match something too. Asserting
    /// only "the combination found entries" would pass vacuously on a host where
    /// neither field is readable, which is exactly the case a regression would
    /// look like.
    #[test]
    fn groups_on_different_fields_or_rather_than_and() {
        const CAP: u32 = 2_000;
        let kernel = vec!["_TRANSPORT=kernel".to_string()];
        let user = vec!["_UID=1000".to_string()];

        let Some(unfiltered) = count_matching(&[], 1) else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        if unfiltered == 0 {
            eprintln!("skipping: this journal has no readable entries");
            return;
        }

        let a = count_matching(std::slice::from_ref(&kernel), CAP).expect("count kernel");
        let b = count_matching(std::slice::from_ref(&user), CAP).expect("count user");
        let both = count_matching(&[kernel, user], CAP).expect("count combined");

        eprintln!("kernel={a} user={b} combined={both}");

        if a == 0 && b == 0 {
            eprintln!("skipping: neither field is readable by this user");
            return;
        }
        assert!(
            both >= a.max(b),
            "combined selected {both} but the groups select {a} and {b} alone; \
             an OR can only widen, so this is the AND that flattening produces"
        );
    }

    /// `wait` must return within its timeout and never error.
    ///
    /// Deliberately not asserting `Timeout`, even with a filter nothing can
    /// match: sd_journal_wait reports on the journal *files*, not on our
    /// matches, so any service rotating or creating a journal file yields
    /// `Invalidate` regardless of what we filtered for. On a live host that is
    /// routine rather than exceptional -- which is why the daemon treats
    /// Invalidate as a reseek, not as an incident.
    #[test]
    fn wait_returns_within_its_timeout() {
        let Ok(mut j) = Journal::open() else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        j.add_matches(&[vec!["SYSLOG_IDENTIFIER=flagger-test-nonexistent".to_string()]])
            .expect("add_matches");
        j.seek_tail().expect("seek_tail");

        let started = std::time::Instant::now();
        j.wait(Duration::from_millis(50)).expect("wait must not error");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "wait overran its timeout badly"
        );
    }

    #[test]
    fn a_missing_field_is_none_not_an_error() {
        let Ok(mut j) = Journal::open() else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        j.seek_tail().expect("seek_tail");
        // No entry is selected, so every field read must decline rather than
        // panic or return garbage.
        assert!(j.field("NO_SUCH_FIELD_AT_ALL").is_none());
    }

    /// Through the trait the daemon uses, on an empty journal any host can open.
    fn drive_empty<S: Source>(s: &mut S) {
        s.seek_tail().expect("seek_tail");
        assert!(!s.advance().expect("advance"));
        assert_eq!(s.cursor(), None);
        assert_eq!(s.field("MESSAGE"), None);
        s.wait(Duration::ZERO).expect("wait");
        let absent = "s=0123456789abcdef0123456789abcdef;i=1;b=0123456789abcdef0123456789abcdef;\
                      m=1;t=1;x=1";
        assert!(!s.resume_after(absent).expect("resume_after"));
    }

    #[test]
    fn an_empty_journal_reads_nothing_through_the_source_trait() {
        let dir = std::env::temp_dir().join(format!("flagger-journal-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut j = Journal::open_directory(&dir).expect("open an empty directory");
        drive_empty(&mut j);
        drop(j);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_real_entry_yields_its_fields() {
        let Ok(mut j) = Journal::open() else {
            eprintln!("skipping: journal unavailable");
            return;
        };
        j.seek_tail().expect("seek_tail");
        if j.cursor().is_none() {
            eprintln!("skipping: no readable entries");
            return;
        }
        // journald stamps _BOOT_ID on every entry it writes.
        let boot = j.field("_BOOT_ID").expect("_BOOT_ID");
        assert_eq!(boot.len(), 32, "{boot}");
        assert!(boot.bytes().all(|b| b.is_ascii_hexdigit()), "{boot}");
    }
}
