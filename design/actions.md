# regent-sdk: actions next to attributes (D46)

2026-12-12 · **proposal, for the user's approval** · SDK change (clean
break, proposed **0.31.0**); regency, regops, reg and regshell follow

User's decisions (2026-12-10, D46, in regency's `CLAUDE.md`):

- A desired state holds **attributes** and **actions**, like Puppet's
  `exec` / `refreshonly`, Ansible's handlers and Salt's `onchanges`.
- **An attribute has a check:** it is assessed and idempotent, and its
  outcome makes the compliance state. **An action has no check:** it is a
  side effect, and its outcome never affects anything but its own report.
  Rule of thumb: what later steps depend on is state (an attribute); what
  reacts to a change (reload, restart, cache flush) is an action.
- **The `Command` attribute becomes an action** (clean break).
- **New attribute `Exec { Cmd, Unless | Creates }`** for guarded commands.
- **Triggers:** `OnChange` is the default; `Always` must be written out.
  Actions have no guards (that is `Exec`'s job).
- **Assess:** actions do not run ("would run") unless `RunOnAssess: true`.
  `OnChange` never fires in Assess.
- **Outcome:** an action never changes the compliance state and the run
  always continues after it, but it is never hidden: its result is in the
  report and the live view, the job is marked "completed with failed
  actions", and the notifier sends an event. `IgnoreErrors: true` silences
  the mark and the event.
- Actions take no part in D27/D29 overrides, deduplication and conflicts,
  nor in D28 drift. They keep their place in the list.

Each choice to approve is marked **Proposed**; section 9 lists them all.

## 1. Why

Today `Command` is an attribute whose assessment always answers
`NonCompliant` with one `Remediation::Command`. As a result, a desired
state holding a `Command` is never compliant, every Assess reports drift,
and every Apply runs the command. The usual workaround is to leave reloads
out of regent and run them by hand, which is what actions replace.

## 2. YAML

**Proposed:** one ordered list, still under the key `Attributes:`, so that
no existing file needs a new top-level key. An entry with `Detail:` is an
attribute; an entry with `Action:` is an action.

```yaml
Attributes:
  - Name: nginx config
    Become: !Sudo
    Detail: !LineInFile
      Path: /etc/nginx/nginx.conf
      Line: "worker_processes 4;"

  - Name: nginx site
    Become: !Sudo
    Detail: !Template
      ...

  - Name: reload nginx
    Become: !Sudo
    Action: !Service
      Name: nginx
      Do: Reload
    OnChange: [nginx config, nginx site]   # omitted: any earlier attribute

  - Name: schema migrated
    Become: !None
    Detail: !Exec
      Cmd: /opt/app/bin/migrate
      Unless: /opt/app/bin/migrate --status | grep -q up-to-date
      # or: Creates: /var/lib/app/.migrated

  - Name: warm cache
    Action: !Command
      Cmd: curl -fsS http://localhost/warm
    Always: true            # every Apply, warned in the UI
    RunOnAssess: false      # default
    IgnoreErrors: true      # result kept, no "failed actions" mark
```

- **Triggers (Proposed):**
  - `OnChange` **omitted** means "after any change of an earlier attribute
    of this state". This is the literal default, and suits the common case
    of a state ending with a reload.
  - `OnChange: [names]` narrows the trigger to those attributes. Each name
    must be an **attribute** placed **before** the action; anything else
    is a `check()` error (`UnknownTrigger`).
  - `Always: true` runs the action at every Apply. It is refused together
    with `OnChange`.
- **"Changed" = at least one remediation of the attribute ended in
  `Success`** in this run. `AllowedFailure` and `Failure` do not count. A
  redelivered or repeated Apply finds the attribute compliant, so the
  action does not run again (D4).
- **Action kinds (Proposed for 0.31.0):** `Command { Cmd }` (moved from
  attributes; `Cmd` can still be a secret reference) and `Service { Name,
  Do: Reload | Restart }` (systemd / OpenRC / launchd, as the `Service`
  attribute does). More kinds can come later without a break.
- `Become`, `Timeout` and `Name` work as on attributes. An action's `Name`
  is only for reports and is never used for overrides.
- **`Exec`** needs exactly one of `Unless` (compliant when this command
  exits 0) and `Creates` (compliant when this path exists). Assess runs
  the guard; Apply runs `Cmd` when the guard says the work is not done,
  and a non-zero exit counts as a remediation `Failure`. Like Puppet,
  there is **no re-check after running** (**Proposed**). `OnlyIf` (Puppet's
  inverse guard) is not included; it can be added later.
- **Clean break:** `Detail: !Command` is refused with "`Command` is now an
  action: use `Action: !Command` (with `OnChange` or `Always`), or the
  `Exec` attribute". There is no alias, as with the D33 terminology
  change.

## 3. Rust API

```rust
pub struct DesiredState {
    /// serde: "Attributes" (attributes and actions, in order)
    pub steps: Vec<Step>,
}

pub enum Step {
    Attribute(Attribute),     // has `Detail`
    Action(Action),           // has `Action`
}

impl DesiredState {
    pub fn attributes(&self) -> impl Iterator<Item = &Attribute>;
    pub fn actions(&self) -> impl Iterator<Item = &Action>;
    /// UI mark: some action runs during an Assess.
    pub fn runs_commands_on_assess(&self) -> bool;
    pub fn with_action(self, action: Action) -> Self;   // builder, next to with_attribute
}

pub struct Action {
    pub name: Option<String>,
    pub r#become: Become,
    detail: ActionDetail,
    trigger: Trigger,
    run_on_assess: bool,
    ignore_errors: bool,
    timeout: Option<Duration>,
}

pub enum ActionDetail {
    Command(CommandAction),
    Service(ServiceAction),
}

pub enum Trigger {
    /// Empty: any earlier attribute.
    OnChange(Vec<String>),
    Always,
}
```

- `Step` has a hand-written `Deserialize` that dispatches on `Detail` /
  `Action`, keeping `deny_unknown_fields` for both forms. Its JSON Schema
  (feature `schema`, D23's builder) is a `oneOf` of the two.
- `pub attributes` becomes `steps`. This breaks consumers that read the
  field, and is accepted with the clean break; `attributes()` covers most
  uses.
- An action runs through the existing operation machinery: `CommandAction`
  produces the existing `Remediation::Command(CommandOperation)`, and
  `ServiceAction` a `Remediation::Service(…)` operation. The transport,
  `Become`, redaction, live output and timeout code is shared.

## 4. Running

### Apply (embedded engine, `apply_desired_state_locked`)

Steps run in list order:

- **An attribute** runs as today, and records whether it changed.
- **An action** whose trigger holds runs once, at its place. Its outcome
  goes to the report and **never** changes `final_host_status`. A failing
  action does not stop the run.
- **A failed attribute stops the run** (as today). **Proposed:** the
  actions **after** the stop whose trigger already holds still run,
  in list order, before the run ends (Ansible's `--force-handlers`).
  Without this, a config changed before the failure would never get its
  reload: the next Apply finds the config compliant and does not trigger
  it again. The other actions after the stop are reported `NotReached`.
- **Cancelled (D7):** no further action runs, not even triggered ones.
  Those are reported `Cancelled`, so the UI shows the pending reload.

### Assess

- Attributes are assessed as today.
- An action is not run. It is reported `WouldRun { because }`:
  - `Always` actions would run;
  - an `OnChange` action would run when one of its attributes is
    non-compliant (`because` names them);
  - otherwise it is `NotTriggered`.
- `RunOnAssess: true` runs an `Always` action during Assess. It runs under
  Assess's shared lock, so it may run in parallel with other Assesses (D4).
  `OnChange` never fires in Assess, even with `RunOnAssess`.

### Ansible engine

Actions belong to the embedded engine. Ansible states keep Ansible's own
handlers; `AnsibleState` is unchanged.

## 5. Report

```rust
pub struct ManagedHostStatus {
    pub state: HostStatus,
    changes: Option<Vec<Change>>,
    unchecked: Vec<String>,
    /// serde default, skipped when empty
    actions: Vec<ActionReport>,
}

pub struct ActionReport {
    pub index: usize,                 // place in the state
    pub name: String,
    pub operation: Remediation,       // what it runs (redacted)
    pub ignore_errors: bool,
    pub outcome: ActionOutcome,
}

pub enum ActionOutcome {
    Ran { triggered_by: Vec<String>, outcome: InternalOperationOutcome },
    WouldRun { because: Vec<String> },  // Assess
    NotTriggered,
    NotReached,                         // after a stop, not triggered
    Cancelled,
}

impl ManagedHostStatus {
    pub fn actions(&self) -> &[ActionReport];
    /// Ran with a Failure, and not IgnoreErrors.
    pub fn failed_actions(&self) -> Vec<&ActionReport>;
}
```

- **The `HostStatus` values are unchanged** (D46: an action never changes
  compliance). A compliant host whose `Always` action failed is
  `Compliant` with one entry in `failed_actions()`.
- **Proto (D6), additive:** `ManagedHostStatus.actions` (new field number),
  messages `ActionReport` and `ActionOutcome` (oneof). There is one
  round-trip test per variant, as the D6 rule requires.
- **Live view (D24), additive:** `LiveEvent::ActionStarted { index, name }`,
  `ActionFinished { index, outcome }` and `ActionSkipped { index, reason }`.
  Command output inside an action uses the existing `CommandStarted` /
  `Output` events.

## 6. Consumers

- **regency:**
  - `assignment` composition: only attributes take part in overrides,
    deduplication, conflicts and blame. Actions keep their place in the
    final state, and every assignment's actions run (identical ones too).
    After composition, `OnChange` names resolve to the attribute that
    carries that `Name`.
  - D28 drift ignores actions.
  - Job docs: `HostState.failed_actions` (a count), so the UI can show
    "completed with failed actions".
  - New notifier event `actions_failed`.
  - Frontend: actions in the state explorer, blame and run logs; a mark
    on states whose Assess runs commands; a warning on `Always`.
  - The ad hoc builder gets the `oneOf` schema.
  - D59's wave failures do not count failed actions (**Proposed**: actions
    never change compliance, D46).
- **regops:** nothing to change beyond the SDK bump. Its logs print the
  failed actions.
- **regshell:** its `command` module becomes an action (always run, as
  today), and a new `exec` module maps to `Exec`.
- **reg:** prints the actions in its report output.
- **Examples:** the `command_*` pair becomes an actions pair (`*_rust_api`
  / `*_yaml_api`), plus an `exec` pair.

## 7. Order of work (once approved)

1. SDK: `Step`, `Action`, `Trigger` and their serde form; `check()`
   (trigger names); `Exec` attribute; `CommandAction` and
   `ServiceAction`; the run loop (Apply, Assess, stop, cancel);
   `ActionReport`; live events; proto + protogen; schema; examples;
   README / CHANGELOG. Unit tests per trigger case, plus a localhost
   integration test (config change → reload runs once; second Apply runs
   nothing).
2. The user reviews and publishes 0.31.0.
3. regency (pin bump, composition, UI, notifier), regops, regshell, reg.

## 8. Not included

- Guards on actions (that is `Exec`).
- `OnlyIf` on `Exec`.
- Ordering actions at the end of the run (Ansible handlers run at the end
  of a play; here they run at their place, which the user decided).
- Triggers across desired states or assignments.

## 9. To approve

1. One list under `Attributes:`; `Detail:` = attribute, `Action:` = action.
2. `OnChange` omitted = any earlier attribute; names must be earlier
   attributes; `Always: true` is exclusive with `OnChange`.
3. "Changed" = at least one remediation of the attribute ended in `Success`.
4. Action kinds in 0.31.0: `Command` and `Service` (`Reload` / `Restart`).
5. `Exec`: exactly one of `Unless` / `Creates`, no re-check after running.
6. A failed attribute still lets the already-triggered actions after it
   run (`--force-handlers`); a cancel runs none.
7. Rust API: `DesiredState.steps: Vec<Step>` (clean break of
   `attributes`), and `ActionReport` on `ManagedHostStatus` with
   `HostStatus` unchanged.
8. D59 waves do not count failed actions as failures.

## Implementation notes (2026-12-13)

Section 9 was taken as written ("implement all"), for the user's review.
Where the code differs from the text above:

- **Live events:** no `ActionSkipped`. `ActionFinished { index, outcome }`
  is sent for every action, including those that do not run (its
  `ActionOutcome` says `NotTriggered`, `WouldRun`, `NotReached` or
  `Cancelled`). `ActionStarted` also carries the `operation` (redacted
  like remediations), and it sets the live context's current step, so
  command output inside an action carries the action's index and name in
  the tracing form.
- **Assess and cancellation:** an Assess is still cancelled at once, even
  in the middle of an attribute; a `RunOnAssess` action is not
  interrupted, but no action starts after the cancellation. The remaining
  actions are reported `Cancelled`.
- **Apply after a fatal non-compliance:** a later remediated attribute no
  longer turns a `Failed` host back into `Remediated` (it did before;
  found while rewriting the loop).
- **Errors of an action** (context rendering, transport error) become
  `Ran { outcome: Failure }`; they never end the run with an error.
- **Examples:** there was no `command_*` pair. Added `actions_rust_api` /
  `actions_yaml_api` (a config line, an `Exec`, an `OnChange` command on
  localhost under `/tmp`); no separate `exec` pair.
- **Tests:** unit tests in `state::action` and `shell::exec`,
  `tests/actions.rs` (localhost: runs once per change, a second Apply runs
  nothing, failed / ignored actions, `NotReached` after a failed
  attribute), and `proto::tests::action_reports_and_events_roundtrip_through_bytes`.
  `tests/live_view.rs` uses `Exec` (with `Unless: "false"`) where it used
  the `Command` attribute.
