//! TOML export and import (with a diff shown before anything is saved).

use crate::model::*;
use crate::notebook::ImportSummary;
use crate::tool::Visibility;
use crate::validate::{Refusal, check_line, check_name, check_value};
use aivyx_secrets::Scrubber;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportDoc {
    pub version: u32,
    #[serde(default)]
    pub targets: BTreeMap<String, Target>,
}

pub fn export(nb: &Notebook, visible: &Visibility) -> String {
    let doc = ExportDoc {
        version: SCHEMA_VERSION,
        targets: nb.targets.iter().filter(|(n, _)| visible.allows(n)).map(|(n, t)| (n.clone(), t.clone())).collect(),
    };
    toml::to_string(&doc).unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDiff {
    pub added: Vec<(String, String, String)>,
    pub changed: Vec<(String, String, String, String)>,
    pub unchanged: usize,
    pub new_targets: Vec<String>,
    doc: ExportDoc,
}

pub fn parse_import(text: &str, nb: &Notebook, scrubber: &Scrubber) -> Result<ImportDiff, Refusal> {
    let doc: ExportDoc = toml::from_str(text).map_err(|e| Refusal::BadInput(format!("not a field-notes export: {}", e.message())))?;
    if doc.version != SCHEMA_VERSION {
        return Err(Refusal::BadInput(format!("export version {} is not supported", doc.version)));
    }
    let mut diff = ImportDiff { added: vec![], changed: vec![], unchanged: 0, new_targets: vec![], doc: doc.clone() };
    for (name, t) in &doc.targets {
        check_name("target", name)?;
        if let Some(d) = &t.description {
            check_line("description", d, MAX_DESCRIPTION, true)?;
        }
        let existing = nb.targets.get(name);
        if existing.is_none() {
            diff.new_targets.push(name.clone());
        }
        for (key, f) in &t.facts {
            check_name("key", key)?;
            check_value(&f.value, scrubber)?;
            match existing.and_then(|e| e.facts.get(key)) {
                None => diff.added.push((name.clone(), key.clone(), f.value.clone())),
                Some(old) if old.value == f.value => diff.unchanged += 1,
                Some(old) => diff.changed.push((name.clone(), key.clone(), old.value.clone(), f.value.clone())),
            }
        }
    }
    Ok(diff)
}

impl ImportDiff {
    /// Write the diff's added and changed facts (and new targets). Facts keep
    /// the export's check and expiry dates; their source becomes the file.
    pub fn apply(self, nb: &mut Notebook, file: &str, now: u64) -> ImportSummary {
        let summary = ImportSummary {
            added: self.added.len(),
            changed: self.changed.len(),
            unchanged: self.unchanged,
            new_targets: self.new_targets.len(),
        };
        for (name, t) in self.doc.targets {
            let entry = nb.targets.entry(name).or_insert_with(|| Target {
                kind: t.kind,
                description: t.description.clone(),
                default_ttl_days: t.default_ttl_days,
                facts: BTreeMap::new(),
            });
            for (key, f) in t.facts {
                if entry.facts.get(&key).is_some_and(|old| old.value == f.value) {
                    continue;
                }
                entry.facts.insert(
                    key,
                    Fact {
                        value: f.value,
                        source: Source::Import { file: file.to_string() },
                        approved_at: now,
                        checked_at: f.checked_at.min(now),
                        expires_at: f.expires_at,
                    },
                );
            }
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notebook::Op;
    use crate::tool::Visibility;
    use aivyx_secrets::Scrubber;

    fn sample() -> Notebook {
        let mut nb = Notebook::default();
        let s = Scrubber::default();
        nb.apply(Op::UpsertTarget { name: "vm".into(), kind: TargetKind::Host, description: Some("d".into()), default_ttl_days: Some(30) }, &s, 10).unwrap();
        nb.apply(Op::SetFact { target: "vm".into(), key: "address".into(), value: "10.0.0.5".into() }, &s, 10).unwrap();
        nb.apply(Op::SetFact { target: "vm".into(), key: "user".into(), value: "ubuntu".into() }, &s, 10).unwrap();
        nb.apply(Op::UpsertTarget { name: "secret-lab".into(), kind: TargetKind::Other, description: None, default_ttl_days: None }, &s, 10).unwrap();
        nb
    }

    #[test]
    fn round_trip_into_an_empty_notebook() {
        let text = export(&sample(), &Visibility::All);
        let mut fresh = Notebook::default();
        let diff = parse_import(&text, &fresh, &Scrubber::default()).unwrap();
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.new_targets, vec!["secret-lab".to_string(), "vm".to_string()]);
        let sum = diff.apply(&mut fresh, "notes.toml", 99);
        assert_eq!(sum.added, 2);
        let f = &fresh.targets["vm"].facts["address"];
        assert_eq!(f.value, "10.0.0.5");
        assert_eq!(f.source, Source::Import { file: "notes.toml".into() });
        assert_eq!(f.checked_at, 10, "keeps the original check date");
        assert_eq!(fresh.targets["vm"].default_ttl_days, Some(30));
        assert!(fresh.queue.is_empty());
    }

    #[test]
    fn export_respects_visibility_and_never_includes_the_queue() {
        let text = export(&sample(), &Visibility::Only(vec!["vm".into()]));
        assert!(!text.contains("secret-lab"));
        assert!(!text.contains("queue"));
    }

    #[test]
    fn diff_against_existing() {
        let text = export(&sample(), &Visibility::All);
        let mut nb = sample();
        nb.apply(Op::SetFact { target: "vm".into(), key: "user".into(), value: "root".into() }, &Scrubber::default(), 20).unwrap();
        let diff = parse_import(&text, &nb, &Scrubber::default()).unwrap();
        assert_eq!(diff.changed, vec![("vm".into(), "user".into(), "root".into(), "ubuntu".into())]);
        assert_eq!(diff.unchanged, 1);
        assert!(diff.new_targets.is_empty());
    }

    #[test]
    fn import_validates_everything() {
        let s = Scrubber::new(&[("pw", "hunter2-secret")]);
        let bad = "version = 1\n[targets.vm]\nkind = \"host\"\n[targets.vm.facts.pw]\nvalue = \"hunter2-secret\"\napproved_at = 1\nchecked_at = 1\n[targets.vm.facts.pw.source]\ntype = \"operator\"\n";
        assert_eq!(parse_import(bad, &Notebook::default(), &s).unwrap_err(), Refusal::SecretValue);
        let bad_name = bad.replace("targets.vm", "targets.VM");
        assert!(matches!(parse_import(&bad_name, &Notebook::default(), &Scrubber::default()), Err(Refusal::BadName { .. })));
        assert!(matches!(parse_import("not toml [", &Notebook::default(), &Scrubber::default()), Err(Refusal::BadInput(_))));
        assert!(matches!(parse_import("version = 9", &Notebook::default(), &Scrubber::default()), Err(Refusal::BadInput(_))));
    }

    #[test]
    fn import_op_applies() {
        let text = export(&sample(), &Visibility::All);
        let mut nb = Notebook::default();
        let r = nb.apply(Op::Import { toml: text, file: "x.toml".into() }, &Scrubber::default(), 5).unwrap();
        assert!(matches!(r, crate::notebook::OpResult::Imported { summary } if summary.added == 2 && summary.new_targets == 2));
    }
}
