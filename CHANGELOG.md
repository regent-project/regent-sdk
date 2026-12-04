# Release v0.29.0

## What's Changed

### Features

- **Raw commands** (`hosts::raw`): `ManagedHost::run_raw` runs a command
  line on a host exactly as typed in an SSH session, outside any automation
  engine: in a pseudo-terminal (`TERM=xterm-256color`, size given by
  `RawOptions::pty`), through the login user's shell, with no host lock, no
  facts and no privilege escalation added. Its output bytes go to a callback
  as they come, untouched (stdout and stderr interleaved by the terminal, ANSI
  sequences and invalid UTF-8 kept, no redaction). Cancellation or
  `RawOptions::timeout` writes Ctrl+C to the terminal, then closes the
  session after `RawOptions::interrupt_grace`. The `RawResult` (exit status
  or signal, why it was stopped, output size) has a protobuf mirror
  (`to_proto` / `from_proto` / `_bytes`). Implemented for SSH, SSHOQ and
  localhost (`openpty`, Unix); new `Transport::run_raw`, with a default
  implementation returning an error for other transports.
- **Ansible module calls**: `EngineState::AnsibleModule(AnsibleModuleCall)`
  (YAML `!AnsibleModule { Module, Args, Become }`) runs one Ansible module,
  as `ansible -m` or an ansible-console line, without a repository: a
  one-task play with the same facts, callback, strategy, host lock and
  cancellation as roles. Assess = check mode, Apply = normal run.
  `AnsibleModuleCall::from_line("apt name=htop state=present", become)`
  parses ansible-console's syntax (bare module names get
  `ansible.builtin.`).

### Breaking changes

- `EngineState` has a new variant, `AnsibleModule`: exhaustive `match`es on
  it must handle it (its `kind()` is `EngineKind::Ansible`; `as_ansible()`
  returns `None` for it).

### Other

- `libc` is now a regular dependency (it was optional, for the `ansible`
  feature); tokio's `net` feature is enabled.
