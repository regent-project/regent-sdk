# regent-sdk: AutomationEngine API sketch (D33)

2026-12-02 · approved by the user · published in regent-sdk 0.28.0 (2026-12-02; see "Implementation notes" at the end)

## Scope

regent-sdk becomes the home of every automation engine: its own attributes
become the **embedded** engine, Ansible is the second, and each engine is a
Cargo feature. `RegentTask` and `RegentTaskReport` stay the one contract every
consumer uses. This sketch proposes the API for review; no code exists yet.

Already decided (D33 in `CLAUDE.md`):

- One engine per host: a host-definition field, exposed as a built-in label
  `engine`. Assignments are bound to an engine too.
- One task per (host, assignment), as D30 already does.
- Ansible desired state = role + vars. Within one assignment, roles run in
  stack order and vars merge last-wins.
- Ansible runs on the runner (controller side). Runners clone the content
  themselves.
- regops can run Ansible.
- Ad hoc runs with another engine than the host's are allowed, with a warning
  in the UI.

Out of scope here: regency's catalog, scheduler and UI changes. They follow
once this API is agreed.

## Feature layout

An engine feature gates **running** that engine, not its **types**. Every
consumer can build, read and decode tasks and reports of every engine. Regency
needs this: its scheduler builds Ansible tasks and its recorder decodes Ansible
reports, yet neither runs Ansible.

| Feature | Default | Enables | Extra dependencies |
| --- | --- | --- | --- |
| `embedded` | yes | running regent attributes on a host (today's `assess_in_run` / `apply_in_run`) | none new |
| `ansible` | no | running `ansible-playbook` from the controller | `gix` (content checkout); `ansible-core` installed on the machine at run time |
| `proto`, `grpc`, `schema`, `logging`, `windows`, secret providers | no (unchanged) | as today; `proto` covers every engine's types | unchanged |

Always compiled, whatever the features:

- `EngineKind`, `EngineState` and each engine's state type (`DesiredState`,
  `AnsibleState`).
- `RegentTask`, `RegentTaskReport` and every `Remediation` variant, including
  Ansible's.
- The host lock and the transports, because every engine takes the D4 lock
  through them.

Running a task whose engine is not compiled in doesn't panic. It returns a
report with `RegentError::EngineUnavailable("ansible")`.

## Core types

Engines form a closed enum in the SDK, not a plugin registry. The SDK is their
home (D33), and an enum keeps serde, the protobuf mirror and JSON Schema
exhaustive.

```rust
// regent_sdk::engine
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EngineKind { Embedded, Ansible }

impl EngineKind {
    pub fn as_str(&self) -> &'static str;   // "embedded" | "ansible": regency's `engine` label value
}

/// What a task checks or applies on a host, per engine.
#[derive(Serialize, Deserialize, Clone)]
pub enum EngineState {
    Embedded(DesiredState),
    Ansible(AnsibleState),
}

impl EngineState {
    pub fn kind(&self) -> EngineKind;
}
impl From<DesiredState> for EngineState { /* Embedded */ }

// regent_sdk::engine::ansible (types always compiled)
pub struct AnsibleState {
    pub source: AnsibleSource,          // where the roles come from
    pub stack: Vec<AnsibleLayer>,       // base first; roles run in this order
}
pub struct AnsibleSource {
    pub repo: String,                   // Git URL
    pub revision: String,               // commit sha: the run is reproducible
    pub path: Option<String>,           // folder holding roles/ and requirements.yml
    pub credentials: Option<SecretReference>,   // D9: references only
}
pub struct AnsibleLayer {
    pub role: String,                   // name in roles/, or a collection FQCN
    pub vars: serde_json::Map<String, Value>,
}
impl AnsibleState {
    /// The finite desired state of the run: roles in order, vars merged last-wins.
    pub fn merged(&self) -> (Vec<&str>, serde_json::Map<String, Value>);
}
```

The YAML form follows the SDK's conventions (externally tagged enums,
PascalCase keys):

```yaml
!Ansible
Source:
  Repo: https://git.example.com/ops/ansible.git
  Revision: 3f2a9c1e5b7d4e8a9c217d4e5f6a8b90c1d2e3f4
  Path: ansible
  Credentials: { SecRef: /etc/regency/secrets/git-token, Provider: files }
Stack:
  - Role: baseline
    Vars: { ntp_servers: [ntp1.example.com] }
  - Role: nginx
    Vars: { nginx_port: 8080 }
```

The embedded engine's YAML stays exactly today's `DesiredState` files, so
`reg`, regshell and existing Git sources keep working. An untagged
`DesiredState` reads as `Embedded`.

Var merge is **shallow** (a top-level key replaces the earlier one whole), as
Ansible's own default `hash_behaviour = replace` does. Sysadmins already expect
that.

## The AutomationEngine trait

Each engine implements one trait. `RegentTask` dispatches on `EngineState` with
a `match`, so the trait needs no `dyn` and can use native `async fn`. The common
part of a run is done once, before the engine is called: build the host,
connect through the SDK's transport, take the D4 host lock. So every engine
gets the same fencing, cancellation and live plumbing.

```rust
// regent_sdk::engine
pub trait AutomationEngine {
    const KIND: EngineKind;
    type State;

    /// Checks the engine can run here (binary present, supported version).
    /// Errors become `RegentError::EngineUnavailable`.
    async fn check_available() -> Result<EngineInfo, RegentError>;

    /// Assess (read-only) or Apply `state` on the connected, locked host.
    async fn run(
        ctx: &mut RunContext<'_>,
        state: &Self::State,
        mode: Mode,
    ) -> Result<ManagedHostStatus, RegentError>;
}

pub struct RunContext<'a> {
    pub host: &'a mut ManagedHost,              // connected; the host lock is held
    pub secrets: Option<&'a SecretProvidersPool>,
    pub cancel: &'a CancellationToken,
    pub live: Option<&'a LiveEmitter>,          // seq, run_id, redaction done here
    pub run_id: &'a str,                        // = idempotency key
}

pub struct EngineInfo {
    pub kind: EngineKind,
    pub version: String,                        // e.g. ansible-core 2.19.2
}
```

What each engine gets from `RunContext`:

| Concern | Embedded | Ansible |
| --- | --- | --- |
| Connection | runs every command through `host` | uses `host` only for the lock; `ansible-playbook` makes its own SSH connections |
| Host lock (D4) | held by the task for the whole run | same; the run's process group is killed if the lock connection drops |
| Cancellation (D7) | checked between attributes and actions | checked between tasks (strategy plugin); SIGINT, then SIGKILL, after a grace period |
| Live view (D24) | today's events | callback plugin events mapped to `LiveEvent` (see Ansible engine) |
| Secrets (D9) | resolved by the pool | resolved by the pool, written to 0600 files in the run's temporary directory |

Host-lock change: the lock is currently taken inside
`ManagedHost::assess_in_run` and `apply_in_run`. It moves up into
`RegentTask::run`, so it surrounds any engine.
`ManagedHost::assess_compliance` and `apply_desired_state` keep taking it
themselves for direct callers (regshell, `reg`).

## RegentTask and ManagedHostBuilder

`RegentTask` carries an `EngineState` instead of a `DesiredState`. This is a
clean break of its serde layout, in a new minor version (D20's task header
already guards a mixed fleet). `ManagedHostBuilder` does not change: the engine
binding is regency's concept, and an ad hoc run may use another engine than the
host's.

```rust
pub struct RegentTask {
    managed_host_builder: ManagedHostBuilder,
    state: EngineState,                 // was: desired_state: DesiredState
    mode: Mode,
    idempotency_key: String,
    #[serde(skip)] live: Option<LiveMode>,
}

impl RegentTask {
    pub fn from(builder: ManagedHostBuilder, state: impl Into<EngineState>, mode: Mode) -> Self;
    pub fn state(&self) -> &EngineState;            // replaces desired_state()
    pub fn engine(&self) -> EngineKind;
    // unchanged: run, run_with_cancellation, enable_live, idempotency key getters
}
```

Existing calls such as `RegentTask::from(builder, desired_state, Mode::Assess)`
still compile, through `From<DesiredState>`. Only `desired_state()` callers
change.

How the host builder's settings reach Ansible's inventory:

| `ManagedHostBuilder` | Ansible inventory host |
| --- | --- |
| `id` | inventory host name |
| endpoint `addr:port` | `ansible_host`, `ansible_port` |
| `Connection::Ssh2` user + key reference | `ansible_user`, `ansible_ssh_private_key_file` (0600 temp file) |
| `Ssh2Auth::host_key` (D19) | a generated `known_hosts` file + `StrictHostKeyChecking=yes`; none = `no` (refused at security level 2+ as today) |
| password authentication | `ansible_password` in a 0600 vars file (needs `sshpass`; refused at level 3 as today) |
| `Become::Sudo` / `SudoRs` | `ansible_become: true`, `become_method: sudo` (`become_exe: sudo-rs` for `SudoRs`) |
| `Connection::Localhost` (regops) | `ansible_connection: local` |
| `Connection::Sshoq` | unsupported: `RegentError::EngineUnsupported` |
| `host_vars` | inventory host vars (below the assignment's vars in precedence) |

## Reports

Every engine reports through the existing `RegentTaskReport`,
`ManagedHostStatus`, `HostStatus` and `Change`. Each new item is an additive
protobuf field or variant (D6), so older readers keep the unknown parts.

How an Ansible run maps onto `HostStatus`:

| Ansible run | `HostStatus` | `changes` |
| --- | --- | --- |
| check mode, 0 changed, 0 failed, nothing skipped by check mode | `Compliant` | none |
| check mode, 0 changed, 0 failed, some tasks skipped by check mode | `PartiallyAssessed` | none; `unchecked` lists the skipped tasks |
| check mode, some changed | `NonCompliant` | one per task that would change |
| apply, 0 changed, 0 failed | `Compliant` | none |
| apply, some changed, 0 failed | `Remediated` | one per changed task, with its result |
| any failed task | `Failed` | changed and failed tasks so far |
| host unreachable | `Err(FailureToEstablishConnection)` | — |
| cancelled | `Cancelled` | tasks done so far |

Additions:

- `RegentTaskReport.engine: EngineInfo`: which engine and version ran (proto: a
  new message field).
- `Remediation::Ansible(AnsibleTaskOperation)`: role, task name, module,
  redacted arguments, Ansible status (`ok`, `changed`, `failed`, `skipped`,
  `unreachable`), redacted `--diff` output cropped to a size limit. Its result
  is the existing `InternalOperationOutcome`.
- `HostStatus::PartiallyAssessed` + `ManagedHostStatus.unchecked: Vec<String>`:
  check mode skips `command` / `shell` tasks and tasks that rely on registered
  results. A check-mode run that found nothing to change but skipped tasks is
  never `Compliant`: it gets this distinct state (own colour in regency, ranked
  between `Compliant` and `NonCompliant` for D30's "worst link"). The embedded
  engine never reports it.
- `RegentError::EngineUnavailable(String)`: engine not compiled in, binary
  missing, or unsupported version.
- `RegentError::EngineUnsupported(String)`: the engine cannot handle this host
  (e.g. Ansible over SSHOQ).
- `RegentError::ContentUnavailable(String)`: clone, checkout or collection
  install failed.

Each addition gets its proto message, conversions and round-trip test through
`tools/protogen` in the same change, as D6 requires.

## Ansible engine

One Ansible run is one `ansible-playbook` process against a generated one-host
inventory and playbook, inside a temporary directory deleted afterwards. After
the common part (host built, connected, locked), the steps are:

1. **Content.** Get the repository at `revision` from a local cache (`gix`,
   credentials resolved by the pool). Then run
   `ansible-galaxy collection install -r requirements.yml` once per revision.
   The cache key is (repo, revision), entries are evicted least-recently-used,
   and one revision is prepared once even under concurrent tasks.
2. **Files** (0600, in the run's temporary directory): `inventory.json` (the
   mapping in the previous section), the SSH key, `known_hosts`, a vars file
   holding the merged vars and any password, and the SDK's callback plugin.
3. **Playbook**: one play, `hosts: <id>`, `gather_facts: true` (always), `roles:` in
   stack order, `vars_files:` = the merged vars.
4. **Run**: `ansible-playbook -i inventory.json play.yml`, plus
   `--check --diff` for Assess, in its own process group, with
   `ANSIBLE_CALLBACKS_ENABLED=regent` and the plugin's JSON lines on a
   dedicated pipe.
5. **Result**: each callback event becomes a `LiveEvent` and, for changed or
   failed tasks, a `Change`. The recap gives the `HostStatus` (table in
   Reports).

Live events (D24) gain two engine-neutral variants, since an Ansible task
has no separate assess / apply phases. The embedded engine keeps its attribute
events; the frontend and `RunLog` display both.

```rust
LiveEvent::StepStarted  { index: usize, name: String }          // "role : task"
LiveEvent::StepFinished { index: usize, status: StepStatus,
                          change: Option<Remediation>,          // Remediation::Ansible when changed/failed
                          outcome: Option<InternalOperationOutcome> }

pub enum StepStatus { Ok, Changed, WouldChange, Failed, Skipped, SkippedInCheck, Unreachable }
```

| Callback event | `LiveEvent` |
| --- | --- |
| task start | `StepStarted` |
| task result | `StepFinished` (`WouldChange` in check mode, `Changed` in apply) |
| ansible-playbook's stdout / stderr (warnings, deprecations) | `Output` lines |
| cancellation requested | `Cancelled` |

Each new variant is mirrored in the protobuf schema (D6); an older reader
decodes it as unknown data.

Cancellation stops the run between tasks, like the embedded engine's (see
"Implementation notes"). Only a run still going after the grace period
(default 30 s) is interrupted (SIGINT, then SIGKILL), which may cut a task.

The callback plugin is a small Python file embedded in the SDK
(`include_str!`) and written into each run's directory, so nothing has to be
installed beside ansible-core. Supported ansible-core versions are checked by
`check_available()`.

Secrets output: every event, output line and diff goes through the SDK's
existing redaction before it leaves the engine. `no_log: true` tasks are
reported without arguments or diff.

## Collections (user, 2026-12-02)

Collections come from three places, searched in this order (a repository can
pin a newer version than the image has):

1. **The repository** (the main way, standard Ansible): `requirements.yml` at
   the content path lists collections and Galaxy roles. A runner installs it
   once per (repo, revision) into that revision's cache, then every run of that
   revision reuses it. A vendored `collections/ansible_collections/...` in the
   repository is used as is (offline option). Each revision has its own
   collections directory, so repositories pinning different versions never
   clash.
2. **The Ansible runner image**: ansible-core plus `ansible.posix` and
   `community.general`. Users needing more collections, and above all their
   **Python dependencies on the controller** (e.g. `boto3` for `amazon.aws`),
   build their own image `FROM` regency's, like an execution environment. No
   pip at run time.
3. **Galaxy servers, configured per runner**: `[ansible] galaxy_servers`
   (Galaxy, Automation Hub, a Pulp mirror), tokens as `SecretReference`s
   (D9), so a pool (e.g. `dmz`) can use an internal mirror. The keyring for
   signature checks is configured there too.

The SDK passes these to `ansible-galaxy` and `ansible-playbook` through a
generated `ansible.cfg` (`collections_path`, `[galaxy] server_list`) in the
run's directory.

Security levels (D19) on runners:

| Level | Galaxy rule |
| --- | --- |
| 0, 1 | none (Ansible's defaults) |
| 2 | Galaxy servers over `https` only; every collection in `requirements.yml` pinned to an exact version |
| 3 | + collection signatures verified (`ansible-galaxy` GPG signatures, keyring from the runner config) |

A refused `requirements.yml` gives a report with
`RegentError::ContentUnavailable` naming the rule.

Proposed (not asked yet): `EngineInfo` also lists the collections and versions
the run used, to explain differences between runners.

regops installs its repository's `requirements.yml` the same way, into its
state directory. It enforces no Galaxy rules (no security levels): pinning and
signatures are left to whoever writes the host's repository (user, 2026-12-02;
"for now").

## Impact on consumers

The SDK change ships as regent-sdk 0.28.0 (0.27.0 is published). Each
consumer adopts it when the user bumps its pin.

| Consumer | Change needed |
| --- | --- |
| regency: scheduler | builds `EngineState::Ansible` from the assignment's states and the source's synced commit; checks the host's engine against the assignment's (greyed hosts get no task) |
| regency: runner | `features = ["ansible"]`, a content cache directory in `[runner]`; ansible-core only in a **dedicated Ansible runner image**; hosts bound to Ansible use a pool of those runners, other runners record `EngineUnavailable` |
| regency: recorder, api, frontend | read `engine` and the `PartiallyAssessed` state (own colour) from reports; show `Remediation::Ansible` and the step events; the `engine` field and built-in label; greyed hosts; the ad hoc warning |
| regency: sourcesync | Ansible desired states in Git (layout to be decided with the regency design) |
| regency: agent gateway | none: reports stay opaque protobuf bytes |
| regops | an `[Engine]` setting (Embedded / Ansible, with role stack and vars), `ansible_connection: local`, reports its engine with the pass; feature `ansible` in its packages |
| `reg` | builds with the default features; `desired_state()` callers move to `state()` |
| regshell | same as `reg`; stays embedded-only |

Licensing: ansible-core is GPLv3. The SDK only runs it as a separate process
and never links it; images or packages that ship it must offer its source.

## Decisions on the open questions (user, 2026-12-02)

| Question | Decision |
| --- | --- |
| Version | regent-sdk 0.28.0 (0.27.0 is published) |
| Feature gates | execution only; every engine's types always compiled |
| Var merge | shallow, last wins, as Ansible does |
| Partial assessment | a distinct state and colour (`PartiallyAssessed`), never `Compliant` |
| Live events | new engine-neutral `StepStarted` / `StepFinished` |
| Facts | always gathered |
| Runner images | a dedicated Ansible runner image |
| Collections | `requirements.yml` in the repository, installed per revision |
| Python dependencies of collections | users extend the runner image |
| Galaxy at security levels | `https` + pinned versions at 2, signatures at 3 |
| Collections in the base image | ansible-core + `ansible.posix`, `community.general` |

Still open: the names `PartiallyAssessed` and `StepStatus`'s variants are
proposals.

## Implementation notes (2026-12-02)

Where the code differs from, or adds to, the sketch above:

- `RegentTaskReport` gets `engine: Option<EngineInfo>` (`None` in reports of
  earlier SDKs), set through `with_engine`; `RegentTaskReport::from` keeps its
  signature.
- The machine's engine settings (`EngineSettings { ansible: AnsibleSettings }`:
  program folder, content cache and its size, Galaxy servers, `GalaxyPolicy`,
  cancel grace, diff size limit) are given with
  `RegentTask::set_engine_settings` (not serialized, like the live mode).
  `GalaxyPolicy` holds the rules as flags (`require_https`,
  `require_pinned_versions`, `verify_signatures` + `keyring`); regency maps its
  security levels onto them.
- `RunContext` fields are crate-private (engines are a closed set); its live
  emitter is the SDK's internal `LiveContext`.
- `StepStatus` has one more variant, `FailedIgnored` (`ignore_errors`); it is not
  a change and does not fail the run.
- `AnsibleTaskOperation` has a `message` field (error or module message).
- `Become`: a `ManagedHostBuilder` has none (it is per attribute), so Ansible
  roles declare their own `become:`. With password authentication the password
  is also `ansible_become_password`, as the embedded engine does with sudo.
- Host key by fingerprints: a generated `KnownHostsCommand` printing the
  offered key only when its SHA-256 fingerprint is accepted (0.28.2; 0.28.0
  used `ssh-keyscan`, whose unauthenticated connections get the controller
  penalized by OpenSSH 9.8+).
- Events come from a **stdout** callback plugin (prefixed JSON lines), not a
  dedicated pipe; other stdout/stderr lines become `Output` lines of one
  `CommandStarted` (`ansible-playbook …`).
- A role listed twice in a stack runs once, at its first place (as Ansible
  does within a play); vars are still merged from every layer.
- `Revision` must be a full commit id, reachable from a branch of the
  repository (the mirror fetches branches).
- Ansible processes run with `LC_ALL=C.UTF-8` (Ansible needs a UTF-8 locale;
  the check-mode detection reads its English messages).
- ansible-core ≥ 2.15; the `ansible` feature runs on Unix only.
- The `embedded` feature gates the embedded engine in `RegentTask`;
  `ManagedHost::assess_compliance` / `apply_desired_state` stay available (they
  are the SDK's base API).
- Cancellation is cooperative, not SIGINT first (user's decision, 2026-12-02):
  the play runs with the SDK's strategy plugin (`linear` + a check of a cancel
  file before each task, also embedded and written into the run's directory).
  On cancellation the running task ends, no other task starts, notified
  handlers still run, and the report is `Cancelled` with the changes so far.
  A run that ended before seeing the request reports normally. `SIGINT`, then
  `SIGKILL` 10 s later, only after `cancel_grace` (default 30 s). Checked
  against ansible-core 2.22 (test) and the 2.15 source (`(host, None)` end
  pairs handled).
- The content mirror fetches later commits with an explicit refspec
  (`+refs/heads/*:refs/heads/*`): 0.28.0 failed every revision after the
  first of a repository (fixed in 0.28.1, found by regops' end-to-end run).
- SSH hosts: run by regency's runner on its test bench (0.28.1, 70 hosts,
  ansible-core 2.20, OpenSSH 10.2 on the hosts' side), which found the
  `ssh-keyscan` penalty (fixed in 0.28.2). ansible-core 2.20 prints a
  deprecation warning for third-party strategy plugins (the cancel-aware
  strategy) in every run's output.
- Not yet tested against a real run: the forced stop (`SIGINT` / `SIGKILL`
  after the grace), the kill on lock loss.
