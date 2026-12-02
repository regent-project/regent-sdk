# Release v0.27.0

## What's Changed

### Breaking: standard terminology

Names now follow the vocabulary sysadmins know from Kubernetes, PowerShell
DSC, Ansible, Puppet and Salt. This is a clean break: old names, YAML keys and
tags are **not** accepted any more. Update your code and YAML as below.

| Before | Now |
|---|---|
| `ExpectedState`, "expected state", `expected_state()` | `DesiredState`, "desired state", `desired_state()` |
| Per-attribute `XxxExpectedState` (e.g. `AptExpectedState`, `ServiceExpectedState`) | `XxxDesiredState` |
| `PackageExpectedState`, `LineExpectedState`, `RuleExpectedState`, `RepoExpectedStatus`, `ServiceExpectedStatus`, `UserExpectedStatus`, `GroupExpectedStatus`, `CronExpectedStatus` | `PackageState`, `LineState`, `RuleState`, `RepoState`, `ServiceState`, `UserState`, `GroupState`, `CronState` |
| `task::Job` (`Assess` / `Reach`), `job()` | `task::Mode` (`Assess` / `Apply`), `mode()` |
| `reach_compliance`, `reach_compliance_cancellable`, trait `ReachCompliance` | `apply_desired_state`, `apply_desired_state_cancellable`, trait `ApplyDesiredState` |
| `HostStatus::{AlreadyCompliant, NotCompliant, ReachComplianceSuccess, ReachComplianceFailed, Aborted}` | `HostStatus::{Compliant, NonCompliant, Remediated, Failed, Cancelled}` |
| `ManagedHostStatus::{already_compliant, not_compliant, reach_compliance_success, reach_compliance_failed, aborted}` and `is_*` | `compliant`, `non_compliant`, `remediated`, `failed`, `cancelled` and `is_*` |
| `AttributeComplianceStatus::{AlreadyCompliant, ReachedCompliance, FailedReachedCompliance}` | `Compliant`, `Remediated`, `Failed` |
| `LiveEvent::Aborted` | `LiveEvent::Cancelled` |
| `RegentTaskResult` | `RegentTaskReport` |
| `Action`, `actions_taken()` | `Change`, `changes()` |
| `HostProperties`, `collect_properties`, `get_host_properties`, `hosts::properties` | `HostFacts`, `gather_facts`, `get_host_facts`, `hosts::facts` |
| `ConnectionMethod`, `set_connection_method` | `Connection`, `set_connection` |
| `HostHandler`, `LocalHostHandler`, `Ssh2HostHandler`, `SshoqHostHandler`, `hosts::handlers` | `Transport`, `LocalTransport`, `Ssh2Transport`, `SshoqTransport`, `hosts::transports` |
| `Privilege::{None, WithSudo, WithSudoRs}`, field `privilege` | `Become::{None, Sudo, SudoRs}`, field `become` |
| `XxxApiCall`, `XxxInternalApiCall` / `XxxModuleInternalApiCall`, `InternalApiCallOutcome` | `XxxOperation`, `XxxInternalOperation`, `InternalOperationOutcome` |
| `LivingInventory` | `ConnectedInventory` |
| `RegentError::{FailedToApplyExpectedState, IncoherentExpectedState}` | `FailedToApplyDesiredState`, `IncoherentDesiredState` |
| `schema::expected_state` | `schema::desired_state` |

YAML (serde form):

| Before | Now |
|---|---|
| `Privilege: !WithSudo` | `Become: !Sudo` |
| `HostConnectionMethod:` (host) | `Connection:` |
| `DefaultConnectionMethod:` (inventory) | `DefaultConnection:` |
| `HostProperties:` | `HostFacts:` |
| `Job: Reach` / `"reach"` | `Mode: Apply` / `"apply"` |

Live view and logs: `LiveUpdate.job` is now `mode`, and the `run` span and
JSON log lines carry `mode` (`assess` / `apply`).

Protobuf (`proto` / `grpc` features): messages and fields are renamed the same
way. **Field numbers are unchanged**, so the binary encoding stays compatible
with 0.26 (`RegentTaskReport`, `LiveUpdate`, `RunLog`). The `Reporting` service
changes: `ReportOutcome(ReportOutcomeRequest)` is now
`ReportRun(ReportRunRequest)` (its `result` field is now `report`), and
`ReporterInfo.expected_state_json` is now `desired_state_json`. An agent and a
collector must both use 0.27 for `ReportRun`.
