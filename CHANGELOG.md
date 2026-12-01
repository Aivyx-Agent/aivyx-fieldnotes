# Changelog

## 0.1.2

- Approve: a conflict no longer changes the notebook (stores discard refused
  ops, so the old base update was lost and the proposal could never be
  approved); `Op::Approve` gains `force` to approve over a changed fact.

## 0.1.1

- Target names, keys and evidence tool names are refused (`SecretValue`) when
  they contain a secret value, like fact values and descriptions.

## 0.1.0

- Data model and validation: targets, keyed facts, per-target TTL (default 90
  days), names, values and descriptions checked against the secret scrubber.
- `Notebook::apply` over `Op`: propose, approve, reject, set, remove, expiry,
  targets, import. Bounded approval queue (50).
- `CitationLog`: recent tool outputs per session; token-boundary matching,
  ordered literal parts around secret handles, unterminated handle as text.
- Rendering: prompt index and per-target read output.
- TOML export and import; the import diff lists new targets with kind,
  description and TTL, and never changes an existing target's metadata.
- `NotesStore` trait, `MemoryStore`, `encode`/`decode`, `scrubber_from`.
- Tool logic: `run_read`, `run_propose`, schemas, descriptions, `Visibility`.
