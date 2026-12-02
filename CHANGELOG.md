# Release v0.28.0

## What's Changed

### Automation engines

A `RegentTask` now runs the desired state of one **automation engine**
(new module `regent_sdk::engine`):

- **embedded**: regent-sdk's own attributes (displayed as "Regent"), as
  before;
- **Ansible**: roles and vars from a Git repository, run by
  `ansible-playbook` from the machine running the task.

Every engine reports through the same `RegentTaskReport`, `ManagedHostStatus`,
`Change` and live events, and their protobuf mirror.

Each engine is a Cargo feature that lets the SDK **run** it: `embedded`
(default) and `ansible` (Unix; needs ansible-core ≥ 2.15 on the machine running
the task). Every engine's **types** are always compiled, so any program can
build, send and decode the tasks and reports of every engine. A task whose
engine is not compiled in reports `RegentError::EngineUnavailable`.

New types: `EngineKind`, `EngineState` (`Embedded(DesiredState)` /
`Ansible(AnsibleState)`), `EngineInfo`, `EngineSettings`, `StepStatus`, the
`AutomationEngine` trait, and in `engine::ansible`: `AnsibleState`,
`AnsibleSource`, `AnsibleLayer` (`AnsibleState::merged()`: roles in stack
order, vars merged shallow, last wins), `AnsibleTaskOperation`,
`AnsibleSettings`, `GalaxyServer`, `GalaxyPolicy`.

The Ansible engine:

- Assess = check mode (`--check --diff`), Apply = a normal run; facts always
  gathered;
- content cache: the repository is mirrored and each revision (a full commit
  id) checked out once, its `requirements.yml` installed with `ansible-galaxy`
  into that revision's own folders; a vendored `collections/` is used as is;
  optional rules (`GalaxyPolicy`): https only, pinned versions, signature
  verification;
- the host lock is taken over the SDK's own connection for the whole run;
  `ansible-playbook` runs in its own process group, killed if the lock is lost;
- cancellation between tasks, as the embedded engine (an SDK strategy plugin:
  the running task ends, notified handlers still run); `SIGINT` then `SIGKILL`
  only if the run has not stopped after a grace period;
- SSH key or password authentication, host key verification (`known_hosts` or
  fingerprints), `ansible_connection: local` for localhost; SSHOQ hosts are
  refused (`RegentError::EngineUnsupported`);
- secrets redacted from arguments, diffs, messages and output; `no_log` tasks
  are reported without them.

### Breaking changes

- `RegentTask` holds an `EngineState`: its serde field `desired_state` became
  `state` (externally tagged: `{"Embedded": {...}}` / `{"Ansible": {...}}`).
  Tasks serialized by 0.27.0 cannot be read by 0.28.0, and the other way round.
  A plain desired state (`Attributes: [...]`, no tag) still reads as
  `EngineState::Embedded`.
- `RegentTask::desired_state()` is replaced by `RegentTask::state()` and
  `RegentTask::engine()`. `RegentTask::from` takes `impl Into<EngineState>`, so
  existing calls with a `DesiredState` still compile.
- New enum variants (exhaustive `match`es need an arm): `HostStatus::PartiallyAssessed`,
  `Remediation::Ansible`, `RegentError::{EngineUnavailable, EngineUnsupported,
  ContentUnavailable}`, `LiveEvent::{StepStarted, StepFinished}`.
- The host lock of a task is now taken by `RegentTask::run` around the whole
  run, for every engine. `ManagedHost::assess_compliance` /
  `apply_desired_state` still take it themselves.

### Reports

- `RegentTaskReport::engine()`: the engine and version that ran the task
  (`None` in reports of earlier versions); `RegentTaskReport::with_engine`.
- `HostStatus::PartiallyAssessed` and `ManagedHostStatus::unchecked()`: an
  assessment that found nothing to change but could not check every step
  (Ansible's check mode skips `command` / `shell` tasks) is never compliant.
  Also `ManagedHostStatus::{partially_assessed, with_unchecked,
  is_partially_assessed}`.
- `Change::{remediation, result}` getters.

### Live view

- `LiveEvent::StepStarted` / `StepFinished` (with `StepStatus`): one per
  Ansible task; logged with `event = step_started` / `step_finished` and the
  fields `step_index`, `step`, `status`.

### Protobuf

All additions are mirrored in `proto/regent/v1/model.proto` with new field
numbers only: readers of earlier versions keep the new parts as unknown data.
