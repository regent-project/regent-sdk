<div align="center">
  <img src="regent-logo.png" alt="Regent" width="200" />
  <h1>Regent</h1>
  <p><em>Where configuration management meets Rust's type system</em></p>

  [![Crates.io](https://img.shields.io/crates/v/regent-sdk.svg)](https://crates.io/crates/regent-sdk)
  [![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
  [![Rust](https://img.shields.io/badge/rust-2024%20Edition-green.svg)](https://www.rust-lang.org/)
  [![Discord](https://img.shields.io/badge/Discord-Join%20our%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/2gxAW7uzsx)

</div>


## Table of Contents

- [What is Regent?](#what-is-regent)
- [Core principles](#core-principles)
- [Automation engines](#automation-engines)
- [Available crate features](#available-crate-features)
- [Usage](#usage)
  - [YAML API](#yaml-api)
  - [Rust API](#rust-api)
  - [Live view and logs](#live-view-and-logs)
- [Attribute Categories](#attribute-categories)
- [Distant hosts](#distant-hosts)
- [Checks and runbooks](#checks-and-runbooks)
- [Use Cases](#use-cases)
- [Task Distribution](#task-distribution)
- [Contributing](#contributing)
- [License](#license)


## What is Regent?

A **multi-paradigm configuration management system as a library**.

Regent SDK provides an engine for declarative configuration management, allowing you to define expected system states and automatically assess or remedy compliance. Because it's an engine, you embed it in your own solution — an all-in-one CLI tool, a distributed system with control nodes and workers, a monitoring system feeding a web interface, or an agent fetching remote configuration — whatever suits you !


## Core principles

Regent is built around three key concepts:

- **Desired state**: The desired configuration of your system, defined via [`DesiredState`](https://docs.rs/regent-sdk/latest/regent_sdk/struct.DesiredState.html)
- **Attributes**: Building blocks that describe that state (see [`attribute`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/index.html) module)
- **Compliance**: Whether a host matches its desired state, with methods to **assess** or **apply** it

On top of these concepts, Regent is developped with the following goals in mind :
- **Declarative State Management**: Describe the desired state of a host using [`DesiredState`](https://docs.rs/regent-sdk/latest/regent_sdk/struct.DesiredState.html) and [`Attribute`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/index.html). Regent is not a scripting tool.
- **Idempotency when possible**: All operations are designed to be idempotent, meaning a strong focus on the initial assessment of the host's state. However some operations can't be idempotent by nature (a shell command).
- **Multi-Protocol Host Connection**: Regent can connect to hosts using SSH2 or direct access (localhost) so nothing new for now but we abstracted away the connection protocol and we intend to add more protocols and ways to connect to hosts (like this [cool project](https://github.com/h4sh5/sshoq))
- **Secret Management**: For secrets, we rely on modern specialized platforms instead. Regent has the [`SecretProvider`](https://docs.rs/regent-sdk/latest/regent_sdk/secrets/enum.SecretProvider.html) abstraction for this.
- **Several automation engines**: A task runs the desired state of one [automation engine](#automation-engines): Regent's own attributes, or Ansible roles. Every engine reports the same way.
- **Task Distribution**: Workload can be sent through the wire (serialized/deserialized) using the [`RegentTask`](https://docs.rs/regent-sdk/latest/regent_sdk/task/struct.RegentTask.html) type. Build a RegentTask, send it to someone else to be executed then get back its report. Lots of possibilities here !
- **Templating Support**: Variable substitution using [Tera](https://docs.rs/tera/latest/tera/) templates


## Automation engines

A [`RegentTask`](https://docs.rs/regent-sdk/latest/regent_sdk/task/struct.RegentTask.html) assesses or applies the desired state of one **automation engine** (module [`engine`](https://docs.rs/regent-sdk/latest/regent_sdk/engine/index.html)):

| Engine | Desired state | Cargo feature |
|---|---|---|
| **Regent** (embedded): the SDK's own attributes | [`DesiredState`](https://docs.rs/regent-sdk/latest/regent_sdk/struct.DesiredState.html) | `embedded` (default) |
| **Ansible**: roles from a Git repository, run by `ansible-playbook` from the machine running the task | [`AnsibleState`](https://docs.rs/regent-sdk/latest/regent_sdk/engine/ansible/struct.AnsibleState.html) | `ansible` |

Whatever the engine, the task does the common part the same way: it connects to the host, takes the host lock for the whole run, honours cancellation and redacts secrets. Its report is a [`RegentTaskReport`](https://docs.rs/regent-sdk/latest/regent_sdk/task/struct.RegentTaskReport.html), with the engine and version that ran it, the same compliance states and changes, and the same live events. A program that only builds, sends or reads tasks and reports (a scheduler, a dashboard) needs no engine feature: every engine's types are always compiled.

An Ansible desired state is a stack of roles with their vars. Roles run in stack order and vars merge shallow, the last one winning (Ansible's default behaviour):

```yaml
!Ansible
Source:
  Repo: https://git.example.com/ops/ansible.git
  Revision: 3f2a9c1e5b7d4e8a9c217d4e5f6a8b90c1d2e3f4   # a full commit id
  Path: ansible                                        # holds roles/ and requirements.yml
Stack:
  - Role: baseline
    Vars: { ntp_servers: [ntp1.example.com] }
  - Role: nginx
    Vars: { nginx_port: 8080 }
```

- **Assess** runs Ansible's check mode (`--check --diff`). Check mode skips `command` / `shell` tasks, so an assessment that finds nothing to change but skipped some tasks is `PartiallyAssessed`, never compliant. The report lists the unchecked tasks.
- **Apply** is a normal run. Facts are always gathered.
- Each revision is checked out once into a local cache, and its `requirements.yml` is installed with `ansible-galaxy`. Optional rules can require https servers, pinned versions and signed collections.
- Cancellation stops the run between tasks: the running task ends and notified handlers still run.
- Needs ansible-core ≥ 2.15 on the machine running the task (Unix). Hosts are reached over SSH, or locally for localhost.

```rust
let mut task = RegentTask::from(host_builder, ansible_state, Mode::Assess);
task.set_engine_settings(EngineSettings::default()); // cache folder, Galaxy servers...
let report = task.run(secret_providers_pool).await;
```

A plain desired-state file (no `!Ansible` tag) still reads as an embedded engine state, so existing files keep working.


## Available crate features
Enable the following Cargo features for additional capabilities: `cargo add regent-sdk -F <feature>`

- `embedded` (default): runs the embedded engine, Regent's own attributes
- `ansible`: runs the [Ansible engine](#automation-engines) (Unix; needs ansible-core ≥ 2.15 where tasks run)
- `aws-secretsmanager`: dynamically retrieve secrets from AWS Secrets Manager
- `gcp-secretmanager`: dynamically retrieve secrets from Google Cloud Secret Manager
- `windows`: Enable Windows support (not every attribute will be compatible, see [Usage](#usage))
- `proto`: protobuf form of `RegentTaskReport` (`regent_sdk::proto`), to exchange run reports between different regent-sdk versions. Building it requires `protoc` **36.1** exactly (on `PATH`, or set `PROTOC`). See [proto/README.md](proto/README.md).
- `grpc` (implies `proto`): client and server stubs of the report `Reporting` service (tonic)
- `schema`: JSON Schema of desired states and attributes (`regent_sdk::schema`, via schemars), e.g. to build attribute forms in a UI that follow the SDK's types
- `logging`: flat JSON log lines (`regent_sdk::logging::JsonLayer`, for Grafana Loki, Elasticsearch...) and a non-blocking log writer (`non_blocking_stdout`), see [Live view and logs](#live-view-and-logs)


## Usage

### YAML API

Define your infrastructure declaratively with YAML:

```rust
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    // Define inventory
    let yaml_inventory = r#"---
DefaultConnection: !Localhost
    UserKind: !CurrentUser
Hosts:
  - Id: my_managed_host
    Endpoint: localhost
"#;

    let mut inventory = Inventory::from_raw_yaml(yaml_inventory).unwrap();

    // Define desired state
    let desired_state = r#"---
Attributes:
  - Name: token value set in conf file
    Become: !None
    Detail: !LineInFile
      FilePath: ~/my_token
      Line: !Raw !Secret arn:aws:secretsmanager:eu-central-1:658712556498:secret:MY_TOKEN_CONTENT-xyz
      State: !Present
        Position: !InsertBefore BOF
"#;

    let desired_state = DesiredState::from_raw_yaml(desired_state).unwrap();

    // Build secret providers pool
    let config_aws = aws_config::load_from_env().await;
    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&SecretProvider::aws_secretsmanager("aws", config_aws))
        .build()
        .unwrap();

    // Initialize and apply the desired state
    let mut connected_inventory = inventory.init(Some(secrets_providers_pool)).await.unwrap();
    connected_inventory.apply_desired_state(&desired_state).await.unwrap();
}
```

### Rust API

Build your infrastructure programmatically:

```rust
#[tokio::main]
async fn main() {
    // Build managed host
    let mut managed_host = ManagedHostBuilder::new(
        "<host-id>",
        "<host-endpoint>:<port>",
        Some(Connection::Localhost(TargetUser::current_user())),
    )
    .build(None)
    .await
    .unwrap();

    managed_host.connect().await.unwrap();

    // Define desired state programmatically
    let apache_desired_state = AptBlockDesiredState::package_state(
        "apache2", 
        PackageState::Present
    );

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::apt(
            apache_desired_state,
            Become::Sudo,
            None,
        ))
        .build();

    // Assess and apply the desired state
    if let Ok(compliance_status) = managed_host.assess_compliance(&desired_state).await {
        if !compliance_status.is_compliant() {
            managed_host.apply_desired_state(&desired_state).await.unwrap();
        }
    }
}
```

### Live view and logs

By default, a run gives its outcome once it is over. Turn the **live mode** on to see
what a host is doing while it runs: attributes being assessed, remediations being
applied, and the commands they run with their output, line by line, as it comes.
With the Ansible engine, each Ansible task is a step (`StepStarted` / `StepFinished`).

```rust
use regent_sdk::LiveSink;

let (sink, mut updates) = LiveSink::channel(1024);
managed_host.enable_live(Some(sink)); // or `None`: tracing events only

tokio::spawn(async move {
    while let Some(update) = updates.recv().await {
        println!("[{}] #{} {:?}", update.host_id, update.seq, update.event);
    }
});
let status = managed_host.apply_desired_state(&desired_state).await;
managed_host.disable_live();
```

- Every live event is also a flat `tracing` event (targets `regent_sdk::live` and
  `regent_sdk::live::output`) carrying `run_id`, `host_id`, `mode`, `seq` and its
  content, and every run runs in a `run{run_id, host_id, mode}` span: one run of one host
  can be rebuilt from a log database by filtering on `run_id` and sorting on `seq`.
- A run never waits for the live view: the sink is a bounded channel (updates beyond
  it are dropped and counted); for logs, use a non-blocking writer (feature `logging`).
- Secrets resolved during a run are replaced by `********` in the live view, in the
  SDK's logs and in the details of the report's changes.
- A `RegentTask` has the same switch (`task.enable_live(Some(sink))`); its updates
  carry the task's idempotency key as `run_id`. Keep a bounded copy of a run's
  updates with `RunLog::new(limit_bytes)` (protobuf form with feature `proto`; the
  `Reporting` service streams them with `ReportLive`).

See the [`hosts::live`](https://docs.rs/regent-sdk/latest/regent_sdk/hosts/live/index.html)
documentation for the fields and an example Loki query.

## Attribute Categories

Available attribute modules for defining desired state:

- **[`system`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/system/index.html)**: System resources (services, users, groups, cron, hostname)
- **[`package`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/package/index.html)**: Package management (apt, yum/dnf, pacman, repositories)
- **[`network`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/network/index.html)**: Network configuration (iptables)
- **[`probe`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/probe/index.html)**: Checks (`HttpCheck`, `TcpCheck`, `CommandCheck`, `ProbeCheck`) and the `Liveness` of services and IIS application pools
- **[`utilities`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/utilities/index.html)**: Utilities (line in file, debug, ping)
- **[`ai`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/ai/index.html)**: AI integration (Ollama)
- **[`observability`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/observability/index.html)**: Telemetry agents (Fluent Bit, Prometheus Node Exporter, OpenTelemetry Collector, Grafana Alloy)
- **[`windows`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/windows/index.html)**: IIS application pools (`IisAppPool`) and sites (`IisSite`), Windows features (`WindowsFeature`); feature `windows`


## Distant hosts

The read-only commands of the most common attributes are sent to a host
together, so an assessment depends little on the network's latency. Nothing to
set up; to change its limits or turn it off, per host (inventory):

```yaml
- Id: web-01
  Endpoint: web-01:22
  AnswerPool: { CommandsPerScript: 200, SilenceTimeout: 30s }   # defaults; `null`: off
```

See [`hosts::pool`](https://docs.rs/regent-sdk/latest/regent_sdk/hosts/pool/index.html).


## Checks and runbooks

A desired state holds attributes only, and stays assessable. An Apply
remediates each drifted attribute, then **re-checks** it (`Recheck: false`
to skip); `Retries` / `Delay` give a slow application time to answer.
Restarts after a change are declarative: `Service { …, ReloadOn: [nginx config] }`,
`IisAppPool { …, RecycleOn: [myapp config] }`. A running service or IIS
pool that does not answer is restarted or recycled through its `Liveness`
(probes, then `OnFailure: Restart | Recycle | !Runbook {..}`).

Side effects belong to
[runbooks](https://docs.rs/regent-sdk/latest/regent_sdk/runbook/index.html):
actions only (scripts in `Sh`, `Bash`, `Pwsh`, `PowerShell`, `Python`,
`Cmd`; commands; service restarts; IIS pool recycles; HTTP requests), stopped at the first
failure, success = exit code, run `From: Host` or `From: Runner`, with typed
inputs reaching scripts as environment variables and a JSON file. An
attribute names a runbook as its remediation; its own check still decides:

```yaml
# desired state
Attributes:
  - Name: myapp answers
    Become: !None
    Detail: !ProbeCheck
      AnyOf:
        - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
        - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
    Remediate: !Runbook { Name: restart-myapp, Inputs: { service: myapp } }
    RemediationLimit: 3          # then stop remediating (0 = no limit)
    Retries: 2
    Delay: 10s

# runbook
Name: restart-myapp
From: Host
Inputs:
  service: { Type: String }
Actions:
  - Name: keep a trace
    ContinueOnError: true
    Detail: !Script
      Interpreter: Bash
      Inline: journalctl -u "$REGENT_INPUT_SERVICE" -n 200 > /var/tmp/myapp-hang.log
  - Detail: !Service { Name: '{{ inputs.service }}', Do: Restart }
```

An existing script runs as it is, with the files it needs:

```yaml
Name: purge-logs
Description: Delete old application logs
RunbookUrl: https://wiki.example.com/purge-logs
Guide: |                               # for people, in Markdown; never run
  **If it fails:** check the free space with `df -h /var`.
From: Host
Inputs:
  days: { Type: Number, Default: 7 }
Actions:
  - Detail: !Script
      Interpreter: Bash                # or Python, Pwsh, !Other { Program: perl }...
      Entrypoint: tools/purge.sh       # relative to the runbook's file
      Include: ['tools/lib/**']
      Args: ['--days', '{{ inputs.days }}']
      StopOnError: false               # its exit code decides
```

Give runbooks to the host (`ManagedHost::set_runbooks`) or the task
(`RegentTask::with_runbooks`); the remediation failure counts go in with
`set_remediation_history` / `with_remediation_history` and come back in the
Apply's status.

A runbook also runs on its own: `ManagedHost::run_runbook`, or as a task
(`RegentTask::runbook(builder, call, runbooks)`, an Apply under the
exclusive host lock whose status carries the `RunbookReport`).

See the `hung_app_*`, `iis_app_*` (Windows, IIS) and `run_runbook_*` examples.

## Use Cases

Regent integrates seamlessly with the Rust ecosystem:

- **CLI Tools** - Wrap with [clap](https://docs.rs/clap) for configuration management commands
- **Massive Scale** - Use tokio to handle thousands of hosts concurrently
- **Distributed Systems** - Serialize tasks, send via HTTP/gRPC/RabbitMQ, execute on worker nodes
- **Observability** - Run compliance checks in [axum](https://docs.rs/axum) health endpoints
- **Monitoring Integration** - Plug into Centreon, Nagios, Zabbix for regular health checks


## Contributing

We welcome contributions! The project needs help with:

- **New Secret Providers**: Hashicorp Vault, Delinea SecretServer, Azure Key Vault, or any other secure backend
- **New Attributes**: Expand coverage for network management (nftables, firewalld), additional package managers, container orchestration, or cloud resource management
- **Documentation**: Tutorials, real-world examples, and deeper API documentation
- **Testing**: More comprehensive test coverage, especially for edge cases and multi-host scenarios
- **Performance**: Benchmarks, optimizations for large-scale deployments

**Join the conversation** [Regent Discord](https://discord.gg/2gxAW7uzsx)


## License

Regent is licensed under the [Apache License, Version 2.0](LICENSE).
