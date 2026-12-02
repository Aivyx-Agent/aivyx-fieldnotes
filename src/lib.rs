//! Field notes: operator-approved keyed facts about named targets.
//!
//! The model reads facts with a read tool and can only *propose* new ones,
//! citing a tool output; the operator approves. See README.md.

pub mod citation;
pub mod exchange;
pub mod model;
pub mod notebook;
pub mod render;
pub mod store;
pub mod tool;
pub mod validate;

pub use citation::CitationLog;
pub use exchange::{ImportDiff, NewTarget, export, parse_import};
pub use model::*;
pub use notebook::{ImportSummary, Op, OpResult, ProposalRequest, SUSPICIOUS_CITATION};
pub use render::{prompt_index, render_target};
pub use store::{MemoryStore, NotesStore, StoreError, decode, encode, scrubber_from};
pub use tool::Visibility;
pub use validate::Refusal;

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYY-MM-DD` (UTC) for a Unix time.
pub fn ymd(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn ymd_known_dates() {
        assert_eq!(super::ymd(0), "1970-01-01");
        assert_eq!(super::ymd(951_782_400), "2000-02-29");
        assert_eq!(super::ymd(951_782_400 + 86_399), "2000-02-29");
    }
}
