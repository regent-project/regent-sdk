# Release v0.30.0

## What's Changed

### Fixes

- Raw commands (`ManagedHost::run_raw`) over SSH no longer ignore a refused
  pseudo-terminal (e.g. an SSH key with `no-pty`): the command still runs,
  without a terminal, as `ssh -t` does, and the result says so
  (`RawResult::terminal_refused`). Without a terminal, stdout and stderr
  arrive as two streams (both given to the output) and programs print as
  when piped. SSHOQ servers do not answer the terminal request, so a
  refusal is not detected over SSHOQ.

### Breaking changes

- `RawResult` gains the public field `terminal_refused` (protobuf field 8,
  additive on the wire).
- `Transport::run_raw` returns a `RawEnd { exit, terminal_refused }` instead
  of a `RawExit`.
