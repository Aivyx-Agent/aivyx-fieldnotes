# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working
with code in this repository.

## What this is

`aivyx-fieldnotes` is the shared logic for field notes: operator-approved
keyed facts about named targets. The model reads and proposes; the operator
approves. Used by `aivyx-pa` and `aivyx-coder` (pinned by `rev`). No storage,
UI or audit of its own: products implement `NotesStore`. See `README.md`.

## Build, test, lint

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo deny check
cargo fmt
```

Single crate, no workspace. Single test: `cargo test <test_name>`.

## Modules

| module     | role |
|------------|------|
| `model`    | `Notebook`, `Target`, `Fact`, constants (limits, `SCHEMA_VERSION`) |
| `validate` | name/value/description/reason checks, `Refusal`, injection flags |
| `notebook` | `Op`, `OpResult`, `Notebook::apply` (all state changes) |
| `citation` | `CitationLog`: recent tool outputs, `cite` on token boundaries |
| `render`   | `prompt_index`, `render_target` |
| `exchange` | TOML `export`, `parse_import`, `ImportDiff` |
| `store`    | `NotesStore`, `MemoryStore`, `encode`/`decode`, `scrubber_from` |
| `tool`     | `Visibility`, schemas, `run_read`, `run_propose` |

## Never weaken

- Operator-only ops: no tool builds any `Op` except `Op::Propose`.
- No value echo: refused values and secrets never appear in replies, errors,
  logs or audit records.
- Corrupt is not empty: a corrupt store is an error, never replaced.
- Pending proposals are never shown to the model.
- The product calling `CitationLog::record` must record only successful, scrubbed outputs; the crate does not enforce this.
