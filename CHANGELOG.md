# Release v0.31.0

## What's Changed

### Actions next to attributes

A desired state now holds **attributes** and **actions**, like Puppet's
`exec` with `refreshonly`, Ansible's handlers or Salt's `onchanges`. An
attribute has a check: it is assessed, idempotent, and its outcome makes the
compliance. An action has no check: it reacts to changes (reload, restart,
cache flush), and its outcome never changes the compliance.

```yaml
Attributes:
  - Name: nginx config
    Become: !Sudo
    Detail: !LineInFile
      FilePath: /etc/nginx/nginx.conf
      Line: !Raw "worker_processes 4;"
      State: !Present
        Position: !InsertAfter EOF
  - Name: reload nginx
    Become: !Sudo
    Action: !Service
      Name: nginx
      Do: Reload
    OnChange: [nginx config]
```

- Both sit in the one ordered list under `Attributes:`: an entry with
  `Detail:` is an attribute, an entry with `Action:` an action. Action kinds:
  `!Command` (`Cmd`) and `!Service` (`Do: Reload | Restart`).
- Triggers: `OnChange: [names]` (the default; omitted = any earlier
  attribute) runs the action during an Apply when one of those earlier
  attributes was remediated in this run, so a repeated or redelivered Apply
  does not run it again. `Always: true` runs it at every Apply.
- An Assess runs no action: the report says it would run (`WouldRun`, with
  the non-compliant attributes behind it) or is not triggered.
  `RunOnAssess: true` makes an `Always` action run in an Assess too
  (`DesiredState::runs_commands_on_assess`).
- A failing action never stops the run and never changes the host's state;
  it is listed by `ManagedHostStatus::failed_actions()` unless
  `IgnoreErrors: true`.
- After a failed attribute, the actions already triggered further down the
  list still run (like Ansible's `--force-handlers`); the others are
  reported `NotReached`. A cancelled run runs none (`Cancelled`).
- New attribute **`Exec`** for guarded commands: `Cmd` plus exactly one of
  `Unless` (a command; done when it exits 0) or `Creates` (a path; done
  when it exists). Assess runs the guard, Apply runs `Cmd` when needed.
- Report: `ManagedHostStatus::actions()` (`ActionReport { index, name,
  operation, ignore_errors, outcome }`, `ActionOutcome::{Ran, WouldRun,
  NotTriggered, NotReached, Cancelled}`).
- Live view: `LiveEvent::ActionStarted { index, name, operation }` and
  `ActionFinished { index, outcome }` (also sent for actions that do not
  run); tracing events `action_started` / `action_finished`.
- Protobuf (additive): `ManagedHostStatus.actions` (field 4), messages
  `ActionReport`, `ActionOutcome`, `LiveEvent.action_started` (12) /
  `action_finished` (13).
- The `schema` feature describes both kinds of entries (`oneOf`).
- Examples `actions_rust_api` / `actions_yaml_api`.

### Ansible: existing repositories run as they are

- **Playbooks:** `AnsibleState` is a role `Stack` or a `Playbook` of the
  repository (with optional `Vars`, passed as extra vars), run limited to
  the task's host. Its plays keep their own `hosts:`, `gather_facts` and
  `strategy`; the default strategy is the SDK's (cancellation between
  tasks). `AnsibleState::check` refuses both or neither, and paths outside
  the repository.
- **Inventory and groups:** `AnsibleSource::inventory` names the
  repository's Ansible inventory. It is given first (`-i`), then the
  generated one-host inventory (the task's connection settings win), with
  `--limit` on the task's host: its groups, `group_vars` and `host_vars`
  apply with Ansible's own precedence, below the stack's vars and a
  playbook's `Vars`. Host ids with `--limit` pattern characters
  (`*?[]!&:,~@`, spaces) are refused with such an inventory
  (`EngineUnsupported`).
- The inventory hostname is now the host's id (it was always `target`), so
  `host_vars/<host id>` apply; for a role stack, the `group_vars` and
  `host_vars` of the content folder apply as next to a playbook.
- **Vault:** `AnsibleSettings::vault_password` (a secret reference), given
  to `ansible-playbook` through its environment and a
  `--vault-password-file` script: never written to a file or the command
  line, redacted from output and reports.
- The repository's `ansible.cfg` is still not read.

### Reporting: desired state pull and agent channel

For agents that take their state and work from a collector over the mTLS
connection they open (regops with regency's agent gateway), additive:

- `Reporting.WatchDesiredState` (server streaming): the host's desired
  state per assignment (`AssignmentState { assignment, revision,
  engine_state_json }`), a pause, the run log limit; sent at once, then on
  every change; nothing while the request's `effective_revision` matches.
- `Reporting.Channel` (bidirectional, opened by the agent): `Hello`
  (capabilities, keys in flight / recently done), `RunTask`, `RunRaw`,
  `Cancel` from the collector; `Accepted`, `Refused` (not allowed, busy,
  not understood, invalid), `Done`, `RawOutput` from the agent.
- `ReporterInfo.assignment` / `assignment_revision` (fields 10, 11).
- `RegentError::StateNotUnderstood` (a state the agent's SDK cannot
  decode) and `RegentError::HostUnreachable` (no way to reach the host now),
  mirrored in the protobuf (fields 31, 32).

### Fixes

- SSH: a command whose connection ends before it exits (network cut, host
  rebooting) is an error (`ProblemWithHostConnection`), and a command killed
  by a signal is a `FailureToRunCommand` naming the signal. Both used to be
  reported as the command returning 1.

### Breaking changes

- Servers of `Reporting` must implement `watch_desired_state` and
  `channel` (an `Unimplemented` status is enough for collectors without
  them).

- `AnsibleState` gains `playbook` and `vars`, `AnsibleSource` gains
  `inventory`, `AnsibleSettings` gains `vault_password` (struct literals
  must set them; serde forms are unchanged for existing states).

- **`Command` is no longer an attribute** (it had no check, so it was never
  compliant): use `Action: !Command` with `OnChange` or `Always`, or the
  `Exec` attribute. A state still using `Detail: !Command` is refused with
  a message saying so. `Attribute::command` is replaced by
  `Attribute::exec`; `AttributeDetail::Command` by `AttributeDetail::Exec`.
- `DesiredState.attributes: Vec<Attribute>` becomes `DesiredState.steps:
  Vec<Step>` (`Step::{Attribute, Action}`); `DesiredState::attributes()`
  and `actions()` iterate over each kind, `with_action()` adds one.
  `DesiredState::from_raw_yaml` checks that every `OnChange` names an
  earlier attribute.
- After a failed attribute, an Apply still skips the later attributes but
  goes on to run the actions already triggered. An attribute remediated after a fatal non-compliance no longer
  turns a `Failed` host back into `Remediated`.
