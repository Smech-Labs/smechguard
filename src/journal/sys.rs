//! Raw sd-journal bindings.
//!
//! The whole binding, hand-written rather than pulled in as a crate: fourteen
//! functions against a library flagger already has to link. This file and
//! `mod.rs` contain all the `unsafe` in the tree.
//!
//! See sd-journal(3). Every function returns a negative errno on failure.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_void};

/// Opaque `sd_journal*`.
pub type sd_journal = c_void;

/// Only this machine's journal, as tallow opens it.
pub const SD_JOURNAL_LOCAL_ONLY: c_int = 1 << 0;

/// `sd_journal_wait` outcomes.
pub const SD_JOURNAL_NOP: c_int = 0;
pub const SD_JOURNAL_APPEND: c_int = 1;
pub const SD_JOURNAL_INVALIDATE: c_int = 2;

#[link(name = "systemd")]
unsafe extern "C" {
    pub fn sd_journal_open(ret: *mut *mut sd_journal, flags: c_int) -> c_int;
    pub fn sd_journal_close(j: *mut sd_journal);
    /// Tests open a scratch directory, so they need no readable system journal.
    #[cfg(test)]
    pub fn sd_journal_open_directory(
        ret: *mut *mut sd_journal,
        path: *const c_char,
        flags: c_int,
    ) -> c_int;

    pub fn sd_journal_add_match(
        j: *mut sd_journal,
        data: *const c_void,
        size: usize,
    ) -> c_int;
    /// Inserts an OR between the matches on either side of it.
    pub fn sd_journal_add_disjunction(j: *mut sd_journal) -> c_int;

    pub fn sd_journal_seek_tail(j: *mut sd_journal) -> c_int;
    /// Only the disjunction regression test needs to read from the start.
    #[cfg(test)]
    pub fn sd_journal_seek_head(j: *mut sd_journal) -> c_int;
    pub fn sd_journal_next(j: *mut sd_journal) -> c_int;
    pub fn sd_journal_previous(j: *mut sd_journal) -> c_int;

    /// Allocates a NUL-terminated string the caller releases with `free`.
    pub fn sd_journal_get_cursor(j: *mut sd_journal, cursor: *mut *mut c_char) -> c_int;
    pub fn sd_journal_seek_cursor(j: *mut sd_journal, cursor: *const c_char) -> c_int;
    /// Positive when the current entry is the one `cursor` names.
    pub fn sd_journal_test_cursor(j: *mut sd_journal, cursor: *const c_char) -> c_int;

    /// `timeout_usec` of `u64::MAX` blocks indefinitely.
    pub fn sd_journal_wait(j: *mut sd_journal, timeout_usec: u64) -> c_int;

    /// Yields `FIELD=value` bytes owned by the journal, valid until the cursor
    /// moves.
    pub fn sd_journal_get_data(
        j: *mut sd_journal,
        field: *const c_char,
        data: *mut *const c_void,
        length: *mut usize,
    ) -> c_int;
}
