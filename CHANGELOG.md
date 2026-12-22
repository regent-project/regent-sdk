# Release v0.35.0

## What's Changed

Runbooks across the agent channel and on inventories (D65). Additive:
0.34.0 tasks, reports and channel messages read unchanged.

### `From: Runner` runbooks of agent-based hosts (split execution)

An agent running a task for a runner can now hand a `From: Runner` runbook
back to that runner instead of refusing it.

- `runbook::RunnerDelegate` (trait) and `RunnerRunbookRequest` /
  `AttributeRef` (serde): `ManagedHost::delegate_runner_runbooks` and
  `RegentTask::delegate_runner_runbooks` (not serialized) send `From:
  Runner` runbooks, as remediations or as a runbook task, to the delegate.
  It wins over `refuse_runner_runbooks`; the re-check and the remediation
  counts stay on the host's side.
- `RegentTask::run_runner_runbook(&request, secrets, live sink, cancel)`:
  the runner's side. The runbook, its inputs and the host's vars come from
  the task itself; the request only names which call (an attribute by
  position, or the task's own runbook) and carries the check's output. A
  request the task does not allow gives a refused report, never a run.
- `RunbookReport::refused(runbook, from, trigger, why)`.
- Channel (`grpc`): `AgentMessage.runner_runbook` (7, `RunnerRunbook {
  key, request_id, request_json }`) and `GatewayMessage.runner_runbook_done`
  (4, `RunnerRunbookDone { key, request_id, report_json }`).

### Remediation counts on channel tasks

- `RunTask.remediation_history_json` (13): the collector's counts for the
  host and assignment, used by the agent for that task.

### Runbooks on an inventory

- `ConnectedInventory::set_runbooks`, `refuse_runner_runbooks` and
  `run_runbook(&RunbookCall, &CancellationToken)` (every host in parallel,
  each under its exclusive lock; a report or an error per host).
