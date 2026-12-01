//! Tool-facing types (the rest of this module arrives with Task A5).

/// Which targets a session may see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Visibility {
    All,
    Only(Vec<String>),
    None,
}

impl Visibility {
    pub fn allows(&self, target: &str) -> bool {
        match self {
            Visibility::All => true,
            Visibility::Only(v) => v.iter().any(|t| t == target),
            Visibility::None => false,
        }
    }
}
