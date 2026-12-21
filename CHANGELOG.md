# Release v0.34.0

## What's Changed

Runbooks for regency (D64): runbook runs as tasks, and the agent channel
carries runbooks. Additive: 0.33.0 tasks and reports read unchanged.

### Runbook tasks

- `RegentTask::runbook(builder, RunbookCall, runbooks)`: a task that runs
  one runbook on its own, as an Apply under the exclusive host lock, so ad
  hoc runbook runs go through the same pipeline as every task (queues,
  live view, cancellation, reports). Getter `runbook_run()`.
- Its status is `Remediated` when the runbook succeeded, `Failed`
  otherwise, `Cancelled` when cancelled, and carries the runbook's report:
  `ManagedHostStatus::runbook()` / `with_runbook()` (proto
  `ManagedHostStatus.runbook`, field 7). A missing runbook, refused inputs
  or a refused `From: Runner` runbook give an error report.
- `DesiredState::runbook_names()`: the runbooks a state's attributes call
  (`Remediate: !Runbook`, `OnFailure: !Runbook`), what its task needs in
  `with_runbooks`.

### Agent channel (`grpc`)

- `AssignmentState.runbooks_json` (4): the runbooks an assignment's state
  calls, on the desired state stream.
- `RunTask.runbooks_json` (11) and `RunTask.runbook_json` (12, the
  `RunbookCall` of a runbook task): channel tasks carry their runbooks.
