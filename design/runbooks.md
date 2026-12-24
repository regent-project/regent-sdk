# regent-sdk and regency: desired states and runbooks (D63)

2026-12-20 · **proposal, for the user's approval** · SDK change (clean
break, proposed **0.33.0**); regency, regops, reg and regshell follow.
Supersedes parts of `actions.md` (D46).

Origin: a C# application on IIS (Windows) hangs silently; regops, driven by
regency, must find it unresponsive and recycle its pool. The app queries
several databases, so it is dead only when **none** of its per-database
queries answers. Expressing this with today's SDK needs a whole PowerShell
script inside an `Exec`: attributes were missing (probes, IIS), and the
line between "what must be true" and "what to do" was blurred.

## 1. User's decisions (2026-12-20, D63 in regency's `CLAUDE.md`)

- **Two separate kinds of objects.** A **desired state** holds
  **attributes only**. A **runbook** holds **actions only**. Attributes and
  actions side by side in one desired state (D46) were a prelude to this
  split.
- **Desired state:** idempotent (best effort, as always). **Assess** =
  every attribute is assessed. **Apply** = every drifted attribute is
  remediated, then **re-checked**. The re-check is the norm: on by default
  for every attribute, off only when an attribute says so explicitly.
- **Remediation** of an attribute is either its **built-in logic** (the
  SDK's own) or a **runbook** it names. The re-check follows in both cases:
  however messy the runbook, the attribute's check decides.
- **Remediation limit:** per attribute, **default 3**. After 3 failed
  remediations (re-check still failing) over 3 assessments, the next
  assessment does not remediate: the attribute stays non-compliant, with the
  information that the limit was reached and no remediation was run. The
  limit is set per attribute; `0` = no limit.
- **Config change → reload is declarative** (Puppet's `subscribe`): e.g.
  `Service { Name: nginx, State: Started, RestartOn: [nginx-config] }`. No
  action inside a desired state.
- **Runbook:** actions only, **no idempotency** (beyond the architecture's:
  a runner runs a runbook once per trigger, by job key). The home of raw
  scripts (embedded editor, copy/paste, upload). **Success = exit code.**
  **The first failing line stops the runbook** (expected behaviour); a user
  who wants otherwise writes `|| true` where needed.
- **Where a runbook runs is mandatory, no default:** `From: Host` (on the
  target host) or `From: Runner` (on the runner, controller side). The user
  chooses it when creating the runbook.
- **Governance:** a runbook takes the **exclusive host lock** (D4); Cedar
  actions `runbook.run` and `runbook.edit`; D47 approvals; D44 audit.
  **Secrets stay references** (D9), and regency **does not scan scripts for
  credentials** (false positives, example passwords in comments): the user
  bears full responsibility for what a runbook contains.
- **Inputs** reach the runbook: host id, host vars, the triggering
  attribute and its check output, user-declared inputs, **as environment
  variables plus the same values serialized as JSON** (user, 2026-12-20;
  §5.4), **documented with examples** (book, rustdoc, example pairs).
- **Triggers** other than an attribute's remediation are an **open
  decision** (`regency/design/open-decisions.md`, TODO-34).
- **Ansible stays as it is** (user, 2026-12-20, replacing the earlier
  "playbooks become runbooks"): the split is a **Regent-engine feature**
  ("you want a clear split? Regent"); Ansible users keep D33 / D48 (role
  stacks and playbooks as desired states) without learning a mapping of
  concepts (§5.6).
- **Runbooks are a new category of catalog objects**, like desired states
  and assignments.

Also agreed (2026-12-20, `TODO.md`): probes, `HttpCheck` / `TcpCheck`,
`Liveness`, `Retries` / `Delay`, IIS attributes, `WindowsFeature` (§3).

Items once marked *Proposed* were all approved with §11 (user, 2026-12-20).

## 2. Model

```
DesiredState  = [Attribute]                     assessable, idempotent
Attribute     = check + remediation (built-in | runbook) + re-check
Runbook       = From + Inputs + [Action]        not assessable, run once per trigger
Action        = Script | Command | Service | IisAppPool | Http | …
```

Guiding rule: **a desired state stays assessable**. Anything Assess can
evaluate without changing the host belongs in it (conditions on facts,
loops over variables, read-only queries, probes, retries, re-check).
Anything that depends on what an Apply did (a step's output feeding a
later step, rescue / rollback) belongs in a runbook. Nothing passes data or
decisions between the attributes of a desired state.

### 2.1 Apply, step by step

Today's Apply already runs step by step (`ManagedHost::apply_desired_state`:
assess an attribute, remediate it, go to the next; a failed attribute skips
the later ones). With D63, for each attribute:

1. **Assess** (with `Retries` / `Delay`, §3.4). Compliant → next attribute.
2. **Limit** (§4): reached → `NonCompliant` + `remediation_limit_reached`,
   no remediation, next attribute. A limited attribute **does not count as
   failed**: later attributes still run (user, 2026-12-20).
3. **Remediate**: built-in remediations, or the named runbook.
4. **Restarts it subscribes to** are not here: see §2.2.
5. **Re-check** (unless `Recheck: false`): assess again, with the same
   `Retries` / `Delay`. Compliant → `Remediated`. Otherwise → `Failed`
   (remediation ran but did not fix), later attributes skipped as today.

Assess never runs a remediation or a runbook. An attribute remediated by a
runbook reports "would run runbook `<name>`" in Assess.

### 2.2 `RestartOn` / `ReloadOn` (declarative subscribe)

```yaml
- Name: nginx-config
  Detail: !Template { Template: !File templates/nginx.conf, Destination: /etc/nginx/nginx.conf }
- Name: nginx
  Detail: !Service
    Name: nginx
    State: Started
    Enabled: true
    ReloadOn: [nginx-config]       # or RestartOn
```

- The service attribute is **non-compliant in Apply** when one of the named
  earlier attributes was remediated **in this run**; its remediation is the
  reload / restart, then the re-check (state `Started`, plus `Liveness` if
  any). Assess: never non-compliant because of `ReloadOn` (nothing changed
  in an Assess); the report says "would reload if `nginx-config` changes".
- Names must refer to **earlier** attributes of the same desired state
  (`check()` error otherwise). Across assignments (D29 add-up), a name
  refers to the composed effective state.
- Offered by restartable attributes: `Service`, `IisAppPool` (`RecycleOn`
  / `RestartOn`), containers (Docker, Podman) later.
- A redelivered or repeated Apply does not reload again: the earlier
  attribute is compliant, so nothing triggers (same property as D46's
  `OnChange`).

## 3. New attributes and parameters (agreed 2026-12-20)

### 3.1 `Probe`

```yaml
!Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200], Body: 'ok', Timeout: 10s }
!Tcp  { Host: localhost, Port: 5432, Timeout: 3s }
!Command { Cmd: 'test -s /var/run/app.pid', Timeout: 5s }
```

Groups: `AnyOf: [..]`, `AllOf: [..]`, `MinSuccess: n` + list; the probes of
a group run in parallel. Probes run **on the host** through the transport
(PowerShell on Windows, `curl` / `bash /dev/tcp` or similar on POSIX:
to check per OS family), so a runner and regops probe the same
`localhost`. TLS options for `Http` (CA, insecure for lab use, SNI). The
probe's output (which probe answered, status, time) goes into the report and
the live view.

### 3.2 `HttpCheck` / `TcpCheck` / `CommandCheck`

A probe as an attribute with **no built-in remediation**. Non-compliant in
Assess when the probe fails; in Apply, it is remediated only if it names a
runbook (`Remediate: !Runbook <name>`); otherwise it stays non-compliant
(reported as `NonCompliant`, not `Failed`, since nothing
could be done). `CommandCheck` + a runbook replaces `Exec` (§7).

### 3.3 `Liveness` on restartable attributes

```yaml
- Name: myapp-pool
  Detail: !IisAppPool
    Name: MyAppPool
    State: Started
    AutoStart: true
    Liveness:
      AnyOf:
        - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
        - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
      Timeout: 10s
      OnFailure: Recycle          # Restart | Recycle | !Runbook dump-then-recycle
  Retries: 1
  Delay: 5s
```

The attribute is non-compliant when the resource is in its desired state
but its liveness probe fails; the remediation is `OnFailure`, then the
re-check (state and probe). Like Kubernetes' `livenessProbe` and monit's
`if failed … then restart`. Offered by `Service`, `IisAppPool`, then
containers.

### 3.4 `Retries` / `Delay` / `Recheck` / `RemediationLimit`

Generic attribute parameters, next to `Name`, `Become`, `Timeout`:

| Key | Default | Meaning |
|---|---|---|
| `Retries` | 0 | extra assessments when non-compliant, before deciding (Ansible `retries`) |
| `Delay` | 5s | wait between them (Ansible `delay`) |
| `Recheck` | `true` | re-assess after remediating (D63: the norm) |
| `RemediationLimit` | 3 | §4; `0` = no limit |
| `Remediate` | built-in | `!Runbook <name>` (+ `Inputs`) replaces the built-in remediation |

`Retries` applies to the first assessment and to the re-check.

### 3.5 Windows

- **`IisAppPool`** (feature `windows`): `State` Started / Stopped,
  `AutoStart`, identity, .NET CLR version, managed pipeline mode, recycling
  settings, `Liveness`, `RecycleOn` / `RestartOn`. Like DSC `WebAppPool`,
  Ansible `win_iis_webapppool`.
- **`IisSite`**: state, bindings, physical path, app pool. Like DSC
  `Website`, Ansible `win_iis_website`.
- **`WindowsFeature`**: Present / Absent (`Install-WindowsFeature`), e.g.
  `Web-Server`. Like DSC `WindowsFeature`, Ansible `win_feature`.

Through the `WebAdministration` / `IISAdministration` PowerShell modules
(`appcmd` as fallback).

## 4. Remediation limit

- **Counter per (host, attribute)**: consecutive failed remediations
  (remediation ran, re-check still non-compliant, or the remediation
  itself failed). **Reset** when the attribute is assessed compliant
  (first assessment or re-check).
- When the counter reaches the limit, later Applies assess the attribute
  but do not remediate it: `NonCompliant`, with
  `remediation_limit_reached { limit, failures, since }` on the attribute's
  result (report, proto, live view, UI). Notifier event (
  `remediation_limit_reached`, plus `host_remediated` already agreed).
- **Resuming**: the counter resets by itself once the
  attribute is compliant (fixed by hand); a user can also reset it from
  regency (host page, `regencyctl`), audited.
- **Where the counter lives**: the SDK keeps no state
  between runs; it takes the current counts as an input of the run
  (`RemediationHistory`) and returns the updated ones in the report.
  - regops: a local file next to `state.json` (`/var/lib/regops/remediations.json`,
    `%ProgramData%\regops\…`), so the limit holds while regency is
    unreachable.
  - regency (agentless hosts): recorder keeps the counts on the host doc
    from the reports (per assignment, D30); the scheduler puts them in the
    task header; the runner passes them to the SDK. Regency's reports of an
    agent-based host carry regops' counts (shown, never overwritten).
  - reg / regshell: no history (each run starts at 0), documented.
- Ad hoc runs (D23) and REPL (D34) do not count and are not limited
 .

## 5. Runbooks

### 5.1 Shape

```yaml
# runbooks/dump-then-recycle.yaml (Git) or catalog item from the editor
Name: dump-then-recycle
From: Host                      # Host | Runner, mandatory, no default
Inputs:
  pool: { Type: String }
  dump_dir: { Type: String, Default: 'D:\dumps' }
Timeout: 10m
Actions:
  - Name: dump
    ContinueOnError: true       # a hung app may make the dump fail
    Script:
      Interpreter: Pwsh         # Sh | Bash | Pwsh | PowerShell | Python | Cmd
      Entrypoint: scripts/dump.ps1   # or Inline: | (section 15)
  - Name: recycle
    IisAppPool: { Name: '{{ inputs.pool }}', Do: Recycle }
```

- **Actions** : `Script` (inline, uploaded or a file of
  the source), `Command` (one line), `Service { Name, Do: Restart | Reload |
  Start | Stop }`, `IisAppPool { Name, Do: Recycle | Restart }`, `Http`
  (a request, useful `From: Runner`: load balancer, chat). No Ansible
  playbook or module call (§5.6).
- **Stops at the first failing action**; inside a script, **the first
  failing line stops it** (§5.3). The runbook's exit code is that of the
  failing action, else 0.
- **`ContinueOnError: true`** per action (user, 2026-12-20; GitHub
  Actions' `continue-on-error`): for best-effort steps that are not scripts
  (`Service`, `IisAppPool`, `Http`), where `|| true` is not possible, e.g.
  a memory dump that fails because the app is hung, before the recycle
  that must still happen. The failure stays in the report and live view
  (marked "continued"); the runbook goes on and its exit code ignores it.
  Unlike D46's `IgnoreErrors`, nothing is silenced.
- Output: stdout / stderr per action, captured like REPL raw output (bytes,
  limit `run_log_max_bytes`), live view events per action.

### 5.2 Where it runs (`From`, mandatory)

- **`Host`:** through the transport, like attributes: SSH / SSHOQ by a
  runner, locally by regops (agent-based hosts; also through the D51
  channel when triggered by regency). Takes the exclusive host lock.
- **`Runner`:** on the runner (controller side), with the runner's tools
  and network: load balancers, chat, monitoring APIs, `kubectl drain`,
  `scontrol`. Takes the exclusive host lock of the host it is about
  (so it never races an Apply on that host). For an
  agent-based host, a regency runner of the host's pool runs it.
  Standalone tools (reg, regops alone) run it locally, as the
  "controller".

### 5.3 "First failing line stops it" per interpreter

**Decided (user, 2026-12-20):** the runbook chooses its interpreter;
interpreters that cannot honour "first failing line stops it" are
**allowed, never forbidden**, but the UI warns about it and recommends
PowerShell 7 (`Pwsh`). The settings per interpreter stay as written.

| Interpreter | How | Guarantee |
|---|---|---|
| `Sh` | `sh -e` | yes |
| `Bash` | `bash -e -o pipefail` (a failing command inside a pipe fails too) | yes |
| `Pwsh` (PowerShell 7.3+, `pwsh`) | `$ErrorActionPreference = 'Stop'` + `$PSNativeCommandUseErrorActionPreference = $true` (a failing native command such as `appcmd` / `sc.exe` stops it too) | yes; recommended on Windows |
| `PowerShell` (Windows PowerShell 5.1, `powershell.exe`) | `$ErrorActionPreference = 'Stop'`: cmdlet errors stop it, **a failing native command does not** (the script must check `$LASTEXITCODE` itself) | partial: warned |
| `Python` | an uncaught exception ends it (exit 1) | yes |
| `Cmd` (`cmd.exe`) | none: the script runs as written, only its final exit code counts (no rewriting of the user's lines) | no: warned |

- **Warnings** (editor, runbook page, run log): `Cmd` and `PowerShell`
  scripts get a warning saying which failures do not stop the script, and
  recommending `Pwsh`. Saving and running are never refused for it.
- `Pwsh` on a host without `pwsh` (7.3+) fails the action with a clear
  error (no fallback to 5.1: the guarantee would silently change).

### 5.4 Inputs and host variables

User's question: the simplest way to reach them from a script; Tera?
**Decided (user, 2026-12-20): environment variables and serialized JSON,
documented and exemplified** (one example per interpreter: sh, bash,
PowerShell, Python; reading a flat value, a list from JSON, the check
output of a remediation). Variable names, the context file and `Render`
below stay as written.

- Every runbook run gets, as environment variables:
  - `REGENT_HOST_ID`, `REGENT_RUNBOOK`, `REGENT_RUN_ID` (job key),
    `REGENT_MODE` (`Remediation` / ad hoc / …);
  - `REGENT_INPUT_<NAME>` per input (name upper-cased);
  - `REGENT_VAR_<NAME>` per host var (flat values; lists and maps as JSON);
  - for a remediation: `REGENT_ATTRIBUTE` (name) and
    `REGENT_CHECK_OUTPUT` (the failed check's output, e.g. which probes
    failed);
  - `REGENT_CONTEXT_FILE`: a JSON file with all of the above (nested
    values, for Python / `jq` / `ConvertFrom-Json`), deleted after the run.
- Read the usual way: `"$REGENT_VAR_DATACENTER"` (sh), `$env:REGENT_INPUT_POOL`
  (PowerShell), `os.environ["REGENT_HOST_ID"]` (Python). Like Rundeck
  (`$RD_OPTION_*`), GitHub Actions and SSM.
- Why not Tera by default:
  - **quoting / injection**: a value with a quote or `$(…)` rendered into a
    shell script becomes code; environment variables are data, quoted once
    and correctly by the SDK;
  - **clashes with script syntax**: bash's `${#array}` holds `{#` (a Tera
    comment), Go / Helm / Jinja snippets hold `{{`;
  - **secrets**: a secret rendered into the script text lands wherever the
    script is shown or logged; as an environment variable it never enters
    the script text (redacted from outputs as today).
- Over SSH, `SendEnv` / `AcceptEnv` is rarely allowed: the SDK prefixes the
  command with the assignments (`export X='…';` for POSIX shells,
  `$env:X = '…';` for PowerShell), quoting them itself. Visible to root and
  the same user in the process environment while it runs: documented.
- **Tera on request:** `Render: true` on a `Script` renders it with Tera
  first (context `host_vars`, `inputs`, `host_id`), for those who prefer
  templates; the action keys (`Name`, `Cmd`, `Service.Name`…) are always
  rendered, like attributes' parameters today (no shell involved).
- **Typed inputs (decided, user, 2026-12-20):** each declared input has a
  `Type`: `String`, `Number`, `Bool`, `List` (of strings) or `Secret`;
  plus `Default`, `Description`; without a `Default` an input is
  required (since 0.36.0; `Required` is gone). Values are checked before the
  run (a wrong value refuses the run, nothing is started), and the UI builds
  the run form from the declarations (like Rundeck options and GitHub's
  `workflow_dispatch` inputs). In the environment: numbers and bools as
  text (`true` / `false`), lists as JSON; typed values in
  `REGENT_CONTEXT_FILE`.
- Secret inputs (`Type: Secret`): the value is a `SecretReference` (D9),
  resolved by the runner's / regops' pool at run time into its variable,
  never stored in the runbook, redacted from outputs.

### 5.5 Attribute → runbook

```yaml
- Name: myapp-answers
  Detail: !HttpCheck { Url: 'http://localhost/myapp/health', Status: [200] }
  Remediate: !Runbook
    Name: dump-then-recycle        # {source_id}/{name} in regency, local file for regops-on-Git
    Inputs: { pool: MyAppPool }
  RemediationLimit: 3
```

- The runbook runs **inside the Apply** (same lock, same run log), then the
  attribute is re-checked.
- Its `From` decides where; through regency (D51 channel) the runner runs
  a `From: Runner` runbook and regops continues.
- **`From: Runner` in an Apply regops runs alone** (Git state source, no
  regency: no runner exists) is a misconfiguration (user, 2026-12-20):
  **that attribute is refused**, the rest of the Apply runs. It is assessed
  as usual but never remediated: non-compliant with the reason *runbook
  needs a runner* (report, live view; not counted by the remediation
  limit). regops logs it; when it reports to regency, the host gets a
  **visible warning** (map mark, host page, *Needs attention*) and a
  notifier event (`misconfigured_remediation`). `reg -m validate` and the
  SDK's `check()` flag it before any run.
- In regency, the job of the Apply holds the runbook's output; the runbook
  also appears in the runbook's own history (by origin).
- Composition (D27/D29): `Remediate` and `RemediationLimit` are part of the
  attribute's content (an override replaces them; two assignments with the
  same attribute and different runbooks = conflict, as for any content).

### 5.6 Ansible: unchanged (user, 2026-12-20)

The desired state / runbook split is a **Regent-engine feature**; Ansible
is left as it is. Mapping roles to desired states and playbooks to runbooks
would force Ansible users to learn regency's translation of their own
concepts ("you want a clear split? Regent").

- Ansible-bound hosts keep D33 / D48: role stacks **and** playbooks are
  desired states; Assess = check mode, Apply = normal run; handlers,
  `ignore_errors`, `retries` as Ansible defines them.
- None of D63's mechanisms apply to Ansible runs: no re-check by default,
  no remediation limit, no `Remediate: !Runbook`, probes or `Liveness`;
  `PartiallyAssessed` unchanged (D33).
- No Ansible runbooks (`Engine: Ansible`) and no Ansible module call as a
  runbook action; D34's REPL module call is unchanged.
- **Runbooks are not bound to an engine:** D33's binding concerns desired
  states only, so a Regent runbook (a script, a service restart…) runs on
  any host, Ansible-bound included.

## 6. Regency side

- **Catalog item `runbook:{source_id}:{name}`** (D11), owned by its source:
  Git (`<path>/runbooks/*.yaml` + script files) or API / frontend. A new
  sidebar entry *Runbooks* next to Desired states and Assignments: list,
  editor (code editor with syntax highlighting per interpreter, paste,
  upload of a script file), inputs form, history of runs.
- **Jobs**: a runbook run is a job (D7 lifecycle), key
  `rb:{trigger}:{runbook}:{host}` ( once per trigger by key,
  D4/D8 dedup), stored in the monthly jobs / reports databases with a
  `runbook` marker; **never a host's colour**. Remediation runbooks are
  part of their Apply's job instead.
- **Cedar**: `runbook.edit` (catalog writes of runbooks: running code on
  hosts), `runbook.run` (a direct run on a host selection). Shipped
  templates: admin both; enforcer `runbook.run`; operator
  neither. An Apply whose attribute names a runbook needs the Apply's right
  only (the runbook was accepted when the desired state was).
- **Approvals** (D47): a direct run needs `runbook.run` +
  `apply.unattended`, or becomes an approval request with
  `apply.request`; change freeze applies (D38/D47).
- **Audit** (D44) with before/after of runbook edits; **ticket** required
  under `require_ticket` (D44).
- **Pause** (D45): a paused host runs no runbook (like Apply).
- **Decided with D64 (2026-12-21):** runbook names unique fleet-wide (a
  name defined by two sources is flagged, no task for attributes naming
  it); ad hoc runs in step 6 (other triggers: TODO-34); agent-based hosts
  get runbooks through regent-sdk 0.34.0 (state stream and channel tasks);
  CodeMirror 6 editor.
- **Waves** (D59): the undecided per-host drain hooks become runbooks
  (pre / post per host) once triggers are decided (TODO-34).
- **Ansible** (D48): unchanged (§5.6); runbooks run on Ansible-bound hosts
  too.

## 7. What goes away (clean break)

- **Actions in desired states** (`Step::Action`, `OnChange`, `Always`,
  `RunOnAssess`, `IgnoreErrors`, `failed_actions`, "completed with failed
  actions"). `OnChange` reloads → `RestartOn` / `ReloadOn`; `Always`
  actions → runbooks (on a schedule, once triggers are decided).
- **`Exec`** → `CommandCheck` + `Remediate: !Runbook` (**removed**, no
  shorthand; user, 2026-12-20).
- regency: notifier `action_failed` → runbook / remediation events;
  `RunOnAssess` marks in the UI.

## 8. Reports and proto (D6)

- `AttributeResult` gains `rechecked` (outcome of the re-check),
  `remediation_limit_reached`, `runbook` (name, exit code, output ref),
  `probe` results; `ManagedHostStatus` loses `actions()`.
- New `RunbookReport` (host, runbook, revision, trigger, per action:
  exit code, output, timings; overall exit code), mirrored in proto, with
  its round-trip tests. Live events `RunbookStarted` / `ActionStarted` /
  `ActionFinished` / `RunbookFinished` (the D46 action events move here).
- Proto evolution rules: removed fields reserved, never reused.

## 9. Order of work

1. SDK: re-check by default, `Retries` / `Delay` / `Recheck`, actions out
   of desired states, `RestartOn` / `ReloadOn` on `Service` (clean break,
   0.33.0).
2. SDK: probes, `HttpCheck` / `TcpCheck` / `CommandCheck`, `Liveness`.
3. SDK: runbooks (model, interpreters, inputs, `From`, reports, proto),
   `Remediate: !Runbook`, remediation limit with `RemediationHistory`.
4. SDK: `IisAppPool`, `IisSite`, `WindowsFeature` (Windows CI runner).
5. regops: runbooks from its repository (`runbooks/`) and from regency,
   remediation counts file.
6. regency: catalog item, Cedar, jobs, runner (`From: Runner` / `Host`),
   recorder counts, scheduler header, api RPCs, frontend *Runbooks* page and
   editor, notifier events, book.
7. reg, regshell.

## 10. Open questions

- Triggers other than remediation (ad hoc, schedules, waves hooks,
  webhooks from monitoring): TODO-34.
- ~~Runbook inputs typed or strings only~~: typed from the start (§5.4,
  user, 2026-12-20).
- ~~`Cmd` interpreter~~: allowed without the guarantee, warned, `Pwsh`
  recommended (§5.3, user, 2026-12-20).
- ~~Windows PowerShell 5.1 vs PowerShell 7~~: the runbook chooses
  (`PowerShell` / `Pwsh`), 5.1 warned, `Pwsh` recommended (§5.3, user,
  2026-12-20).

## 11. Choices (settled)

**All settled (user, 2026-12-20):** 1–7, 9, 10, 11 ("for now, let's see
how it goes"), 13, 15 approved; 8 = `ContinueOnError` per action (§5.1);
12 = the attribute is refused, warned in the UI (§5.5); 14 = `Exec`
**removed**; 16 = Ansible unchanged (§5.6).


1. A limited attribute does not count as failed; later attributes run (§2.1).
2. `ReloadOn` names across assignments refer to the composed state (§2.2).
3. Probes on POSIX through `curl` / similar, per OS family (§3.1).
4. A check attribute without runbook stays `NonCompliant` in Apply, not
   `Failed` (§3.2).
5. Parameter names: `Retries`, `Delay` (5 s), `Recheck`,
   `RemediationLimit`, `Remediate` (§3.4).
6. IIS through PowerShell modules, `appcmd` fallback (§3.5).
7. Remediation counter: consecutive failures, reset on compliance, manual
   reset in regency, counts as run input / report output, stored by regops
   locally and by recorder for agentless hosts; ad hoc and REPL not counted
   (§4).
8. Runbook action list, no `IgnoreErrors` (§5.1).
9. `From: Runner` takes the host's exclusive lock (§5.2).
10. Interpreters' "first failing line" settings (§5.3; which interpreters
    exist and the warnings are decided).
11. Inputs (environment + JSON decided): variable names,
    `REGENT_CONTEXT_FILE`, Tera only with `Render: true` (§5.4).
12. `From: Runner` refused in a regops-alone Apply (§5.5).
13. Job keys `rb:{trigger}:{runbook}:{host}`, Cedar templates, approvals
    and freeze for direct runs, no runbook on a paused host (§6).
14. `Exec` removed, or kept as a shorthand (§7).
15. Order of work (§9).
16. Ansible: re-check = second check-mode run, limit per assignment run,
    "Remediated, partially verified", playbook runbooks (exit code, extra
    vars, `From`), module-call action (§5.6).

## 12. Implementation notes (regent-sdk 0.33.0)

Where the code chose something the design left open.

**Step 1** (re-check, `Retries` / `Delay`, actions out, `RestartOn` /
`ReloadOn`): see `TODO.md`. `Service`'s `Action: Restarted | Reloaded`
variant is removed (always non-compliant, so its re-check failed it).

**Step 2** (probes, checks, `Liveness`), `src/state/attribute/probe/`:
- **Probe forms:** `!Http { Url, Status, Body, Timeout, CaFile,
  ServerName, Insecure }`, `!Tcp { Host, Port, Timeout }` (`Host`
  defaults to `localhost`), `!Command { Cmd, Timeout }`. `Url` and `Cmd`
  may be secret references. `Status` defaults to 200–399 (Kubernetes'
  `httpGet`); redirects are not followed; `Body` is one line of text the
  body must contain. `ServerName` sets SNI and `Host` while connecting to
  the URL's host (curl `--connect-to`). A probe's `Timeout` defaults to
  10 s and is rounded up to whole seconds.
- **On the host, in parallel, in one command:** POSIX = one `sh` script,
  one background job per probe (`curl` for `Http`; `bash` `/dev/tcp` under
  `timeout`, else `nc -z`, for `Tcp`; `sh -c` under `timeout` for
  `Command`, which runs as the attribute's `Become`); each probe prints
  `regent-probe <index> <exit code> <ms> <detail>`. Windows (feature
  `windows`) = a PowerShell runspace pool (`HttpWebRequest`, `TcpClient`,
  a PowerShell script block for `Command`), the same lines; `CaFile` and
  `ServerName` are refused on Windows hosts (trust the CA in the machine
  store). **The Windows script has not run anywhere yet** (no PowerShell
  here): to try on the Windows runner of step 4.
- **Checks** (`HttpCheck`, `TcpCheck`, `CommandCheck`: the probe's own
  keys under the tag): a failing probe is `NonCompliantFatal` with its
  result (`http … failed in 12 ms: status 503`). In an Apply it leaves the
  host **`NonCompliant`** (`ManagedHostStatus::left_non_compliant`), later
  attributes still run; the host status ranks Failed > NonCompliant >
  Remediated > Compliant. `Attribute::is_check`.
- **`ProbeCheck`** (user, 2026-12-20): a group of probes as a check, the
  same keys as `Liveness` without `OnFailure` (`AnyOf` / `AllOf` /
  `MinSuccess` + `Of`, `Timeout`); non-compliant with the group's summary
  (`0 of 2 probes succeeded (any of needed): …`). `probe::group::ProbeGroup`
  holds the rule and is shared with `Liveness`.
- **`Liveness`** (on `Service` now; `IisAppPool` in step 4): the group's
  keys inline (`AnyOf: [..]`, `AllOf: [..]`, or `MinSuccess: n` with
  `Of: [..]`), `Timeout` = default of its probes, `OnFailure: Restart`
  (default) | `Recycle` (refused on `Service`); `!Runbook` comes with
  step 3. Probed only when the service is otherwise compliant (a stopped
  one is started, the re-check probes it); a failure adds the restart,
  then the usual re-check (use `Retries` / `Delay` for warm-up). Needs
  `State: Started`. The service's default timeout grows by the longest
  probe wait.
- **Where probe results show:** a check's result is the details of its
  verdict (live view, logs); a liveness summary is a `run` log line; the
  probe script and its output lines are a command of the live view. No
  structured probe results in `ManagedHostStatus` / proto yet: with §8's
  report work in step 3.
- `ServiceDesiredState` is now read through a plain field struct
  (`#[serde(from)]`): serde's untagged buffering refused the YAML tags of
  `Liveness` probes. It now refuses unknown keys, like `Attribute`.

**Step 3** (runbooks, `Remediate: !Runbook`, remediation limit, `Exec`
removed), `src/runbook/`:

- **Runbook YAML:** `Name`, `From` (mandatory), `Inputs`, `Timeout`
  (default 10 min, whole runbook), `Actions`. An action is `Name`,
  `Become` (default `!None`), `ContinueOnError`, `Timeout` and **`Detail:
  !Script | !Command | !Service | !Http`**: the tag form of attributes'
  `Detail`, not §5.1's `Script:` key (same conventions as attributes, no
  "exactly one key" rule). `Script { Interpreter, Inline | File, Render }`;
  `Runbook::from_file` reads `File` (relative to the runbook) into
  `Inline`. `Service { Name, Do: Start | Stop | Restart | Reload }`.
  `Http { Url, Method (GET), Headers, Body, Status (200–399), Insecure }`
  (curl / `Invoke-WebRequest`). `IisAppPool` comes with step 4.
- **Running:** each script action is one command: a private temporary
  directory (`mktemp -d`, umask 077; `%TEMP%` on Windows) with the context
  file and the script, the `export`s, the interpreter, cleanup on exit.
  `Command` = an `Sh` script (POSIX) or `PowerShell` (Windows). Interpreters
  of the other OS fail the action with a clear error, as does a missing
  `bash` / `python3` / `pwsh` (exit 127). Each stream keeps its last
  64 KiB in the report. `From: Runner` runs through a local transport on
  the machine running the SDK (POSIX unless built for Windows).
- **Inputs:** `InputValue` (untagged: bool, number, text, list, secret
  reference) coerced to the declared type (`"3"` → `3` for a `Number`, `3`
  → `"3"` for a `String`); unknown, missing required or wrong values refuse
  the run before anything starts. Integers are written `3`, not `3.0`.
  Tera context: host variables, `host_id`, `inputs`; keys are rendered
  only when they contain `{{` / `{%`.
- **Remediation:** an attribute's assessment that is not compliant
  becomes `NonCompliant([Remediation::Runbook(RunbookOperation)])` (the
  check's output, or "would <built-in remediations>", as
  `check_output`), so Assess reports "run runbook X" and runs nothing. An
  Apply first refuses (error) a state naming a missing runbook or giving
  wrong inputs. Runbook exit 0 = remediation succeeded; the re-check
  decides as always. `ManagedHost::set_runbooks`, `run_runbook` (direct
  run, exclusive lock), `refuse_runner_runbooks`; `RegentTask::with_runbooks`,
  `refuse_runner_runbooks` (not serialized); `DesiredState::needing_a_runner`
  for validation.
- **Remediation limit:** `RemediationHistory` keyed by the attribute's
  `Name`, else `#<position>`. Apply only: Assess neither reads nor changes
  it. A failed remediation (remediation failed, or re-check not compliant)
  adds one; compliant (first assessment or re-check) clears it; a limited
  attribute, a refused runner runbook, a check without runbook leave it
  unchanged.
- **Reports:** `AttributeReport` now lists every attribute an Apply
  remediated **or left non-compliant**, with `check_output`, `runbook`
  (`RunbookReport`), `remediation_limit_reached`, `refused`;
  `ManagedHostStatus::remediation_history`. Live events
  `RemediationLimitReached`, `RunbookStarted`, `RunbookActionStarted`,
  `RunbookActionFinished`, `RunbookFinished` (new names: D46's
  `ActionStarted` / `ActionFinished` stay reserved in the proto). All
  mirrored in the proto (regenerated; removed D46 fields reserved).
- **Not structured yet:** per-probe results (a check's output is its
  text). Runbook runs as `RegentTask`s came in 0.34.0 (§13).
- `Exec` removed; `tests/recheck.rs` and `tests/live_view.rs` use
  `CommandCheck` + runbooks; `tests/runbooks.rs`. The Windows wrapper has
  never run (like the probe script).

**Step 4** (Windows attributes, `src/state/attribute/windows/`; nothing
here has run on Windows yet: no Windows host, user's decision 2026-12-20,
to be tried later):

- **Types always compiled, execution behind `windows`** (as for engines,
  D33): any consumer reads, validates and reports them; a host that is not
  Windows (or a build without the feature) refuses them as
  `IncompatibleHost`. Everything runs as PowerShell scripts through
  `hosts::windows::run_powershell`.
- **IIS: `WebAdministration` when present, else `appcmd.exe`** (§3.5):
  one prelude (`$useModule`, `Invoke-Appcmd`, `Read-Appcmd`); reads go
  through `IIS:\` or `appcmd list … /config:* /xml` into one JSON shape,
  compared in Rust (`plan()`, pure, unit-tested); writes use the same
  configuration paths (`processModel.identityType`, …) for both.
- **`IisAppPool`:** `State: Present | Started | Stopped | Absent` (one key,
  like Ansible's `win_iis_webapppool`, instead of DSC's `Ensure` + `State`),
  `AutoStart`, `StartMode`, `ManagedRuntimeVersion` (`v4.0`, `v2.0`, `''`),
  `ManagedPipelineMode`, `Identity` (built-in identities only: a specific
  account would put its password on the host's command line), `IdleTimeout`,
  `Recycling { PeriodicRestart, Schedule, PrivateMemoryKb, Requests }`,
  `RestartOn` / `RecycleOn`, `Liveness`. Only the keys given are managed.
  `Restart` = stop (waiting up to 30 s), then start; `Recycle` = IIS's
  graceful recycle.
- **`IisSite`:** `State` as above, `PhysicalPath`, `ApplicationPool`,
  `Bindings` (http / https, `IpAddress` `*`, `Port`, `HostName`, `Sni`,
  `CertificateThumbprint` + `CertificateStore` (default `My`); the whole
  list). Creating a site needs `PhysicalPath` and `Bindings`. Certificates
  are bound through the module only (appcmd cannot): with appcmd, a missing
  certificate binding is `NonCompliantFatal`.
- **`WindowsFeature`:** `State: Present | Absent`,
  `IncludeManagementTools`, `IncludeAllSubFeatures`;
  `Install-WindowsFeature` on Windows Server, `Enable-WindowsOptionalFeature`
  on client editions (other names). A pending restart is reported in the
  remediation's output, never done. Default timeout 30 min.
- **`OnFailure: !Runbook { Name, Inputs }`** (§3.3; planned for step 3,
  done here) on `Liveness`, for `Service` and `IisAppPool`: a failed probing
  becomes a runbook remediation (probe summary as `check_output`); the
  attribute's other remediations stay built-in (unlike `Remediate`, which
  takes them all and wins over it). `Attribute::runbook_calls` lists both
  for the Apply's checks and `needing_a_runner`. `Recycle` is refused on
  `Service`.
- **Runbook action `!IisAppPool { Name, Do: Start | Stop | Recycle |
  Restart }`.**
- Proto regenerated (additive). Examples `iis_app_{rust,yaml}_api`
  (`required-features = ["windows"]`); `tests/windows_attributes.rs` (YAML
  forms, refusal on Linux).

## 13. Implementation notes (regent-sdk 0.34.0)

What regency's step 6 needs from the SDK (D64):

- **Runbook tasks:** `RegentTask::runbook(builder, RunbookCall, runbooks)`
  (serialized field `runbook_run`, getter `runbook_run()`): an Apply that
  runs the runbook on its own under the exclusive host lock
  (`ManagedHost::run_runbook_locked`, trigger `Direct`, live events with the
  task's key as run id). Status `Remediated` when the runbook succeeded,
  `Failed` otherwise, `Cancelled` when cancelled, carrying the
  `RunbookReport` (`ManagedHostStatus::runbook()`, proto field 7). A
  missing runbook, a refused input or a refused `From: Runner` gives an
  error report, like `run_runbook`.
- `DesiredState::runbook_names()`: the runbooks a state calls, for the
  builder of its task.
- **Agent channel (D51):** `AssignmentState.runbooks_json` (4) on the
  state stream, `RunTask.runbooks_json` (11) and `RunTask.runbook_json`
  (12, a `RunbookCall` for a runbook task, `engine_state_json` then
  empty). serde JSON, like the states: the gateway and the agent share
  regency's SDK version window (D20).

## 14. regent-sdk 0.35.0 (D65, user 2026-12-21: "all three")

Three gaps left by regency's step 6.

### 14.1 `From: Runner` runbooks of agent-based hosts (split execution)

Today an agent (regops) refuses a `From: Runner` runbook: nothing plays the
runner's part on the host. When the work comes from regency over the D51
channel, a runner *is* waiting for it, so the agent can hand that runbook
back to it.

- **Delegate on the host side:** `runbook::RunnerDelegate` (trait, `Send +
  Sync`, one async method `run(RunnerRunbookRequest) -> RunbookReport`);
  `ManagedHost::delegate_runner_runbooks(Arc<dyn RunnerDelegate>)` and
  `RegentTask::delegate_runner_runbooks(..)` (not serialized). With a
  delegate, a `From: Runner` runbook (as a remediation or a runbook task)
  goes to it instead of running here; the delegate wins over
  `refuse_runner_runbooks`. The re-check and the remediation counts stay
  on the host side, as for any remediation.
- **The request carries no authority:** `RunnerRunbookRequest { run_id,
  attribute: Option<{ index, name }>, check_output: Option<String> }`
  (serde). The runbook, its inputs and the host vars are **not** in it: the
  runner takes them from the task it sent (below), so a host can only ask
  for what its task already allows. `check_output` is the host's text,
  passed as `REGENT_CHECK_OUTPUT` like today (untrusted, as before).
- **Runner side:** `RegentTask::run_runner_runbook(&self, &request,
  Option<SecretProvidersPool>, Option<LiveSink>, CancellationToken) ->
  RunbookReport`: finds the call in the task itself (the attribute at
  `index` must have that `name` and call a `From: Runner` runbook;
  without an attribute, the task must be a runbook task whose runbook is
  `From: Runner`), resolves inputs (secrets with the runner's pool), runs
  the runbook on this machine (as `From: Runner` runs today: local
  transport, live view under the task's run id). Anything that does not
  match gives a report refused with the reason, never a run.
- **Channel (proto, additive):** `AgentMessage.runner_runbook = 7`
  (`RunnerRunbook { key, request_id, request_json }`) and
  `GatewayMessage.runner_runbook_done = 4` (`RunnerRunbookDone { key,
  request_id, report_json }`), `RunbookReport` as serde JSON like the
  states. An agent whose channel drops while it waits gets a refused report
  ("the runner is gone") and the attribute stays non-compliant.
- Passes the agent runs by itself (Git state, or regency's state stream
  without a task) have no runner: refused as today.

### 14.2 Remediation counts sent with channel tasks

`RunTask.remediation_history_json = 13` (`RemediationHistory`, serde JSON;
empty = none): regency's counts for the host and assignment, as runners get
them in `RegentTask::with_remediation_history`. The agent uses them instead
of its local counts for that task (its own passes keep the local ones), so
a reset in regency reaches agent-based hosts too.

### 14.3 Runbooks on an inventory

`ConnectedInventory::{set_runbooks, refuse_runner_runbooks, run_runbook}`
(every host; `run_runbook(&RunbookCall, &CancellationToken) ->
HashMap<host_id, Result<RunbookReport, RegentError>>`, in parallel, each
under its host's exclusive lock), so reg drops its own connection code.

### 14.4 Implementation notes (regent-sdk 0.35.0)

- The request names the runbook too (`RunnerRunbookRequest.runbook`): an
  attribute may call two runbooks (`Remediate` and `Liveness`'s
  `OnFailure`). The runner matches the attribute **by position** only and
  takes its name from its own copy of the state (the name in the request
  is informative).
- On the runner, the run uses a stand-in `ManagedHost` (the task's host id
  and vars, local handler, never connected); live events carry the task's
  key as run id, like the host's own.
- A cancellation while the runner runs it gives a cancelled report on the
  host's side at once (the runner's own run follows the task's cancel).
- `tests/runner_delegate.rs`: remediation and runbook task through a
  delegate (a runner copy of the task that went through serde), forged
  requests refused, inventory runs.

## 15. Scripts with their files (regent-sdk 0.37.0, D66)

Design: `regency/design/git-scripts.md`. `Script { Interpreter, Inline |
Entrypoint, Source, Ref, Include, Exclude, Args, StopOnError,
WorkingDirectory, Render }`; `File` is gone. What the code chose:

- `runbook::files`: patterns (`select`, also for regency's sourcesync) and
  `ScriptFile` (text, or base64; executable bit kept). In `Include`, hidden
  files are only taken when the pattern writes the dot, as in a shell.
  `ScriptAction::files` holds the content once read; `Runbook::is_resolved`.
  `Source` is refused by `load_files`: only a control plane resolves it.
- **Running (replaces section 12's single command):** a private directory
  per user the run acts as (login user, root), created on first use and
  deleted at the end; files are written there in commands below Linux's 128
  KiB per argument, then `sh <dir>/<n>/run` sets the environment and starts
  the interpreter. Root's scripts are in root's directory, so the login user
  cannot change them. Cost: about three more round trips per runbook, one
  per action.
- The environment is no longer in the command line. Scripts run with the
  user's own umask (it was 077).
- **Live view:** the preparation is not shown; the command shown is the
  script's text, or `bash tools/purge.sh --days 7`
  (`Transport::{show_commands, describe_next_command}`).
- **PowerShell:** the lines making a script stop come after its `param(...)`
  block (they came first, which broke such scripts). A script made of
  `begin` / `process` / `end` blocks needs `StopOnError: false`.
- **Keys** are rendered one by one (the action was rendered as one JSON
  text): a value holding `"` or `\` no longer breaks the action or adds keys
  to it.
- `Cmd`: arguments `cmd.exe` would interpret (`&`, `|`, `%`…) are refused.
- Windows: files go in 2 KB chunks (`cmd` takes 8,191 characters), one
  PowerShell start each: slow above some tens of KB. **Never run on
  Windows**, as the rest of its runbook support.

### 15.1 Documentation (user, 2026-12-24)

For SREs a runbook is first a procedure for people. `Runbook` gains
`Description`, `RunbookUrl` (http / https) and `Guide` (Markdown),
`RunbookAction` gains `Guide`: teams with a wiki give the link, the others
write the text next to the commands. The text belongs to an action (no
separate entry), never runs, is not rendered with Tera, and `RegentTask`
drops it. At least one action stays required, and nothing waits for a
person between actions.
