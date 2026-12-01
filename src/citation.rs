//! Recent tool outputs per session, so a proposal can be checked against
//! what a tool actually returned. Products record every call's output
//! *after* secret scrubbing.

use crate::model::Citation;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

pub const LOG_ENTRIES: usize = 50;
pub const LOG_TEXT_BYTES: usize = 65_536;
pub const LOG_SESSIONS: usize = 32;

#[derive(Default)]
struct Session {
    last_write: u64,
    entries: VecDeque<(String, u64, String)>,
}

#[derive(Default)]
struct Inner {
    seq: u64,
    sessions: HashMap<String, Session>,
}

#[derive(Default)]
pub struct CitationLog(Mutex<Inner>);

impl std::fmt::Debug for CitationLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CitationLog")
    }
}

fn cap(text: &str) -> &str {
    if text.len() <= LOG_TEXT_BYTES {
        return text;
    }
    let mut end = LOG_TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The parts of `value` outside `{{secret:…}}` handles, trimmed, non-empty.
fn literal_parts(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find("{{secret:") {
        parts.push(&rest[..start]);
        match rest[start..].find("}}") {
            Some(end) => rest = &rest[start + end + 2..],
            None => {
                rest = "";
                break;
            }
        }
    }
    parts.push(rest);
    parts.into_iter().map(str::trim).filter(|p| !p.is_empty()).collect()
}

impl CitationLog {
    pub fn record(&self, session: &str, tool: &str, text: &str, now: u64) {
        let mut inner = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.seq += 1;
        let seq = inner.seq;
        if !inner.sessions.contains_key(session) && inner.sessions.len() >= LOG_SESSIONS {
            let oldest = inner.sessions.iter().min_by_key(|(_, s)| s.last_write).map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                inner.sessions.remove(&k);
            }
        }
        let s = inner.sessions.entry(session.to_string()).or_default();
        s.last_write = seq;
        if s.entries.len() >= LOG_ENTRIES {
            s.entries.pop_front();
        }
        s.entries.push_back((tool.to_string(), now, cap(text).to_string()));
    }

    pub fn cite(&self, session: &str, value: &str) -> Option<Citation> {
        let parts = literal_parts(value);
        if parts.is_empty() {
            return None;
        }
        let inner = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = inner.sessions.get(session)?;
        s.entries
            .iter()
            .rev()
            .find(|(_, _, text)| parts.iter().all(|p| text.contains(p)))
            .map(|(tool, at, _)| Citation { tool: tool.clone(), at: *at })
    }

    pub fn forget(&self, session: &str) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).sessions.remove(session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cites_newest_matching_output_in_the_same_session() {
        let log = CitationLog::default();
        log.record("s1", "fs.read", "address=10.0.0.5", 1);
        log.record("s1", "shell.exec", "10.0.0.5 172.28.0.1", 2);
        log.record("s2", "web.fetch", "10.0.0.9", 3);
        assert_eq!(log.cite("s1", "10.0.0.5"), Some(Citation { tool: "shell.exec".into(), at: 2 }));
        assert_eq!(log.cite("s1", "10.0.0.9"), None, "other sessions don't count");
        assert_eq!(log.cite("nope", "10.0.0.5"), None);
    }

    #[test]
    fn handle_values_match_on_their_literal_parts() {
        let log = CitationLog::default();
        log.record("s", "shell.exec", "user=admin host=kvm.lan", 1);
        assert!(log.cite("s", "admin@kvm.lan {{secret:kvm}}").is_none(), "parts must appear verbatim");
        assert!(log.cite("s", "{{secret:kvm}}").is_none(), "a bare handle is never cited");
        log.record("s", "shell.exec", "ssh admin@kvm.lan ok", 2);
        assert!(log.cite("s", "admin@kvm.lan {{secret:kvm}}").is_some());
    }

    #[test]
    fn caps_entries_text_and_sessions() {
        let log = CitationLog::default();
        log.record("s", "t", "first-value", 0);
        for i in 0..LOG_ENTRIES {
            log.record("s", "t", &format!("filler {i}"), i as u64 + 1);
        }
        assert!(log.cite("s", "first-value").is_none(), "oldest entry dropped");

        let mut big = "x".repeat(LOG_TEXT_BYTES);
        big.push_str("tail-value");
        log.record("s", "t", &big, 100);
        assert!(log.cite("s", "tail-value").is_none(), "text past the cap is not kept");

        for i in 0..=LOG_SESSIONS {
            log.record(&format!("sess{i}"), "t", "v-123", 200 + i as u64);
        }
        assert!(log.cite("s", "filler 49").is_none(), "least recently written session evicted");
        assert!(log.cite(&format!("sess{LOG_SESSIONS}"), "v-123").is_some());
    }

    #[test]
    fn cap_respects_char_boundaries() {
        let log = CitationLog::default();
        log.record("s", "t", &"é".repeat(LOG_TEXT_BYTES), 0); // must not panic
        log.forget("s");
        assert!(log.cite("s", "é").is_none());
    }
}
