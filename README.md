# aivyx-fieldnotes

Part of the [Aivyx Ecosystem](https://aivyx-ecosystem.com/building-blocks/): a shared building block of [Aivyx PA](https://aivyx-ecosystem.com/pa/) and [aivyx-coder](https://aivyx-ecosystem.com/coder/).

Field notes: operator-approved keyed facts about named targets (a host's
address, a service's user, a repo's compose root). The model can read facts
and *propose* new ones; only the operator approves. Licence: source-available,
BUSL-1.1.

This crate is the logic only: the data model, validation, the approval
queue, the citation check, rendering, TOML export and import, and the
product-independent tool logic. Storage, approval UI and audit stay in each
product, which implements `NotesStore` over its own storage.

## Trust model

- The model has two tools: read a target's facts, and propose a fact. No
  tool builds any `Op` except `Op::Propose`. Approve, reject, set, remove,
  expiry, targets and import are operator-only.
- Pending proposals are never shown to the model. A propose reply says only
  queued, refreshed or refused.
- **Citation check.** When the model proposes a value, the crate looks for it
  in the session's recent tool outputs (`CitationLog`). A hit attaches the
  citation (tool name and a snippet) to the proposal; no hit makes it
  "uncited", which the operator sees. Matching uses token boundaries: a value
  must stand alone, not inside a longer word or number. A value holding
  `{{secret:NAME}}` handles must find the literal parts around each handle in
  order; an unterminated handle counts as literal text.
- The product must record only successful, scrubbed tool outputs (the crate
  does not enforce this). An error that
  echoes the model's own input would otherwise let the model cite itself.
- Injection flags on a proposal are hints for the operator, not a filter.
  Recorded outputs are scanned too: a proposal cited from output that looked
  like a prompt injection is flagged (`SUSPICIOUS_CITATION`), since a cited
  value can have been planted. The product should also never record its own
  field-notes tools' output (a fact read back is not evidence for it).
- If several matching outputs exist, the citation names the newest, but it
  is suspicious when *any* of them tripped the injection scan: a clean later
  echo does not clear the flag.
- **Refresh.** A cited proposal of the value a fact already holds refreshes
  the fact (check date, and expiry if it has one) without queueing; the reply says
  "refreshed". A suspicious citation never refreshes: the proposal queues,
  flagged, for the operator. A refresh is best-effort evidence, not proof: a
  model can echo a value through a tool it controls (a shell `echo`, a file
  it wrote). Products should keep model-authored outputs out of the citation
  log where they can, and audit every refresh (target and key, never the
  value).
- **Approval binds to what the operator saw.** A new proposal for a target
  and key that already has one pending replaces it with a new proposal and a
  new id. The old id no longer exists: approving or rejecting it is refused
  (`Refusal::UnknownProposal`), so the operator can never approve a value
  they did not review. Replacing never counts against the queue limit.
- An `evidence` that isn't a valid tool name is dropped by `run_propose`, not
  refused.
- Values and descriptions are checked against the secret scrubber: text the
  scrubber would change is refused (`Refusal::SecretValue`) and never echoed.
  Target names, keys and evidence tool names are checked the same way.
  Use the `{{secret:NAME}}` handle instead.
- Audit records and logs carry target and key, never values.
- A corrupt store is an error (`StoreError::Corrupt`); it is never replaced
  by an empty one.

## Example

```rust
use aivyx_fieldnotes::*;
use aivyx_fieldnotes::store::MemoryStore;
use aivyx_fieldnotes::tool::{run_propose, run_read};
use aivyx_secrets::Scrubber;
use serde_json::json;

# async fn demo() -> Result<(), Refusal> {
let store = MemoryStore::default();
let scrubber = Scrubber::default();
let log = CitationLog::default();
let now = now_secs();

// Operator creates a target.
store.apply(Op::UpsertTarget { name: "vm".into(), kind: TargetKind::Host,
    description: None, default_ttl_days: None }, &scrubber, now).await.unwrap()?;

// A tool ran earlier in the session; the model proposes what it showed.
log.record("s1", "shell.exec", "eth0 10.0.0.7", now);
// The proposal id comes from the `Queued { id }` result of `apply`
// (for the model, from the reply text); the operator sees it in the queue view.
let _reply = run_propose(&store, &log, &Visibility::All, &scrubber,
    &json!({"target": "vm", "key": "address", "value": "10.0.0.7", "evidence": "shell.exec"}),
    "s1", now).await?;

// Operator approves proposal 1 (id from the operator's queue view).
store.apply(Op::Approve { id: 1, value: None, force: false }, &scrubber, now).await.unwrap()?;
let _facts = run_read(&store, &Visibility::All, &json!({"target": "vm"}), now).await?;
# Ok(()) }
```

If the fact changed after the proposal was queued, approve is refused with
`Refusal::Conflict { current }` and nothing is changed (the proposal stays
queued). The operator reviews the current value and, to overwrite it anyway,
approves again with `force: true`.

`import`/`export` move notes as TOML. The import diff lists new targets with
their kind, description and TTL. `apply` of an import never changes an
existing target's metadata.

## Limits

| What | Limit |
|------|-------|
| Names (targets, keys, `evidence` tool names) | `[a-z0-9][a-z0-9._-]{0,63}` |
| Value | one line, 512 characters, no control characters |
| Reason, description | one line, 200 characters |
| Default expiry | 90 days (`DEFAULT_TTL_DAYS`); a target may set its own, 1 to 3650 days (`MAX_TTL_DAYS`; else `Refusal::BadTtl`, on upsert and import) |
| Pending proposals | 50 (`MAX_QUEUE`) |
| Citation log | 50 entries per session, 64 KiB per entry, 32 sessions |

## Known limitations

- The citation check is token-boundary matching over the last 50 outputs of a session. A
  value seen earlier, or past 64 KiB of one output, is uncited.
- Matching uses non-overlapping `match_indices`, which can give a rare false
  negative.
- A cited value can still be wrong if the tool output itself was
  attacker-controlled (a web page, say). The operator decides.
- An imported fact keeps its exported expiry, including "never".
- Values are not encrypted by this crate; products choose the storage.

## Build

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo deny check
```

## License

BUSL-1.1 (source-available). See `LICENSE`.
