# Release v0.33.0

## What's Changed

Desired states and runbooks are now separate: a desired state holds
attributes only and stays assessable; side effects move to **runbooks**.
This is a **clean break** with 0.31's actions (see *Removed*).

### Re-check, `Retries` / `Delay`

- After remediating an attribute, an Apply **re-checks** it: the attribute
  counts as remediated only when it is compliant again, otherwise failed.
  On by default; `Recheck: false` turns it off for one attribute.
- `Retries` / `Delay` on every attribute: extra assessments before
  deciding, on the first assessment and on the re-check. `Delay` defaults
  to the attribute's own value (5 s; 10 s for `Apt`, `YumDnf`, `Pacman`).
- `ManagedHostStatus::attributes()`: per attribute, its re-check verdict,
  check output, runbook report, remediation limit, refusal. Live event
  `AttributeRechecked`.

### Declarative restarts and reloads

- `Service { …, RestartOn: [..], ReloadOn: [..] }`: restart / reload the
  service when one of those earlier attributes (by `Name`) was remediated
  in this Apply, like Puppet's `subscribe`.
- `IisAppPool { …, RestartOn: [..], RecycleOn: [..] }`.

### Probes, checks, liveness

- Probes `!Http`, `!Tcp`, `!Command`, run on the host in parallel (curl /
  `/dev/tcp` on POSIX, PowerShell on Windows).
- Check attributes `HttpCheck`, `TcpCheck`, `CommandCheck`, and
  `ProbeCheck` (a group: `AnyOf`, `AllOf`, `MinSuccess` + `Of`). With no
  runbook, a failing check leaves an Apply non-compliant, not failed.
- `Liveness` on `Service` and `IisAppPool`: probes the running resource;
  `OnFailure: Restart | Recycle | !Runbook { Name, Inputs }`.

### Runbooks

- `regent_sdk::runbook`: `Name`, `From: Host | Runner` (mandatory),
  typed `Inputs` (`String`, `Number`, `Bool`, `List`, `Secret`), `Timeout`,
  `Actions`. Actions: `!Script` (`Sh`, `Bash`, `Pwsh`, `PowerShell`,
  `Python`, `Cmd`), `!Command`, `!Service`, `!IisAppPool`, `!Http`;
  `ContinueOnError`, `Become`, `Timeout` per action. Stops at the first
  failing action, and inside a script at the first failing line where the
  interpreter allows it; success = exit code.
- Inputs, host variables and the triggering attribute reach scripts as
  environment variables (`REGENT_*`) and as a JSON context file.
- `Remediate: !Runbook { Name, Inputs }` on any attribute: the runbook
  replaces the built-in remediation; the attribute's check still decides.
  Assess only reports "run runbook …".
- `ManagedHost::set_runbooks`, `run_runbook` (direct run, exclusive host
  lock), `refuse_runner_runbooks`; `RegentTask::with_runbooks`;
  `DesiredState::needing_a_runner`. `RunbookReport` in reports, live
  events `RunbookStarted`, `RunbookActionStarted`, `RunbookActionFinished`,
  `RunbookFinished`.

### Remediation limit

- `RemediationLimit` per attribute (default 3, `0` = no limit): after that
  many failed remediations in a row, later Applies assess the attribute
  but do not remediate it (`RemediationLimitReached`). Compliance resets
  the count. The counts go in with `set_remediation_history` /
  `RegentTask::with_remediation_history` and come back in
  `ManagedHostStatus::remediation_history()`.

### Windows: IIS and features (feature `windows`)

- `IisAppPool`: state, auto start, start mode, runtime, pipeline mode,
  built-in identity, idle timeout, recycling, `Liveness`,
  `RestartOn` / `RecycleOn`.
- `IisSite`: state, physical path, application pool, bindings (http,
  https with SNI and certificate).
- `WindowsFeature`: `Install-WindowsFeature` on Windows Server,
  `Enable-WindowsOptionalFeature` on client editions.
- IIS is driven through the `WebAdministration` module, else `appcmd.exe`.
- **Not yet run on a Windows host**: the IIS and feature attributes, the
  Windows probe script and the Windows runbook wrapper are untested on
  Windows.

### Removed (clean break)

- Actions in desired states (`Step`, `Action`, `OnChange`, `Always`,
  `RunOnAssess`, `IgnoreErrors`, `ManagedHostStatus::actions()`, live
  events `ActionStarted` / `ActionFinished`): use runbooks, and
  `RestartOn` / `ReloadOn` for restarts after a change.
- `Exec`: use `CommandCheck` + `Remediate: !Runbook`.
- `Service`'s `Action: Restarted | Reloaded`: use `RestartOn` / `ReloadOn`
  or a runbook `!Service` action.
- `Service` and `Attribute` now refuse unknown keys.

### Protobuf

Regenerated: new report fields and messages (attribute reports, runbook
reports, remediation history, new live events, the IIS and feature
operations). The removed action fields are reserved.

### Examples

`hung_app_*` (a check remediated by a runbook, with a limit),
`run_runbook_*` (a direct run from the runner, with a secret input),
`iis_app_*` (IIS feature, pool with liveness and a runbook, site; needs
`windows`).
