//! The field-notes document: targets, their facts, and the proposal queue.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_TTL_DAYS: u32 = 90;
/// The longest per-target TTL (about ten years). A TTL must be at least 1 day.
pub const MAX_TTL_DAYS: u32 = 3650;
pub const MAX_NAME: usize = 64;
pub const MAX_VALUE: usize = 512;
pub const MAX_REASON: usize = 200;
pub const MAX_DESCRIPTION: usize = 200;
pub const MAX_FILE_LABEL: usize = 200;
pub const MAX_QUEUE: usize = 50;
pub const DAY_SECS: u64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Host,
    Service,
    Repo,
    Api,
    Device,
    #[default]
    Other,
}

impl TargetKind {
    pub const ALL: [TargetKind; 6] = [
        TargetKind::Host,
        TargetKind::Service,
        TargetKind::Repo,
        TargetKind::Api,
        TargetKind::Device,
        TargetKind::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Host => "host",
            TargetKind::Service => "service",
            TargetKind::Repo => "repo",
            TargetKind::Api => "api",
            TargetKind::Device => "device",
            TargetKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<TargetKind> {
        TargetKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// Where a fact came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Source {
    Operator,
    /// An approved proposal. `tool` is the tool whose output the citation
    /// check matched (`None`: approved uncited).
    Agent {
        tool: Option<String>,
        session: String,
    },
    Import {
        file: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub value: String,
    pub source: Source,
    pub approved_at: u64,
    pub checked_at: u64,
    /// `None`: never goes stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl Fact {
    pub fn is_stale(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Target {
    pub kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ttl_days: Option<u32>,
    #[serde(default)]
    pub facts: BTreeMap<String, Fact>,
}

impl Target {
    /// The target's TTL, clamped to 1..=`MAX_TTL_DAYS` (ops and import
    /// refuse values outside that range; a stored one is clamped).
    pub fn ttl_days(&self) -> u32 {
        self.default_ttl_days
            .unwrap_or(DEFAULT_TTL_DAYS)
            .clamp(1, MAX_TTL_DAYS)
    }

    pub fn expiry_from(&self, now: u64) -> Option<u64> {
        Some(now.saturating_add(u64::from(self.ttl_days()).saturating_mul(DAY_SECS)))
    }
}

/// Which recent tool output contained the proposed value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Citation {
    pub tool: String,
    pub at: u64,
    /// The cited output tripped the injection scan: the value may have been
    /// planted for the agent to pick up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspicious: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: u64,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<TargetKind>,
    pub key: String,
    pub value: String,
    pub reason: String,
    /// The tool the model named as its source (unchecked; shown in the queue).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub session: String,
    pub proposed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub citation: Option<Citation>,
    /// Injection-guard hits on the value or reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    /// The fact's value when the proposal was queued (`None`: no such fact).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notebook {
    pub version: u32,
    #[serde(default)]
    pub targets: BTreeMap<String, Target>,
    #[serde(default)]
    pub queue: Vec<Proposal>,
    #[serde(default)]
    pub next_id: u64,
}

impl Default for Notebook {
    fn default() -> Self {
        Notebook {
            version: SCHEMA_VERSION,
            targets: BTreeMap::new(),
            queue: Vec::new(),
            next_id: 1,
        }
    }
}
