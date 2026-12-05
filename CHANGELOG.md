# Changelog

## 0.1.4

- Approval binds to what the operator saw: a new proposal for a target and
  key with one already pending replaces it with a new proposal and a new id
  (`Queued { id }` returns the new id). The old id is gone, so approve or
  reject of it is refused with `UnknownProposal`. Replacing still works when
  the queue is full.
- `CitationLog::cite`: `suspicious` is set when any matching output in the
  session's window tripped the injection scan, not only the newest one
  (`tool` and `at` still name the newest match).
- A suspicious citation no longer refreshes an existing fact with the same
  value; the proposal queues with the `SUSPICIOUS_CITATION` flag instead.
- Target TTL bounds: `default_ttl_days` must be 1 to `MAX_TTL_DAYS` (3650)
  on `Op::UpsertTarget` and import; otherwise the new `Refusal::BadTtl { max }`.
  Import checks the TTL only of targets it creates (an existing target's
  metadata is never changed).
  A stored TTL outside the range is clamped, and expiry math saturates.
- Proposal ids never reuse a live id, even when a hand-edited store sets
  `next_id` too low; exhausted ids refuse with `BadInput` instead of wrapping.
- README: a refresh is best-effort evidence (a model can echo a value through
  a tool it controls); products should keep model-authored outputs out of
  the citation log and audit refreshes.

## 0.1.3

- The citation log scans each recorded output for prompt-injection markers;
  a proposal cited from one carries `Citation::suspicious` and the flag
  `SUSPICIOUS_CITATION`, so the operator sees that the value may have been
  planted.
- `run_propose` drops an `evidence` that isn't a valid tool name (or holds a
  secret) instead of refusing the proposal: evidence is a hint.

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
