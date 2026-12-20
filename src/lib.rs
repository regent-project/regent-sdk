//! # Regent SDK
//!
//! A **multi-paradigm configuration management system as a library**.
//!
//! Regent SDK provides an engine for declarative configuration management, allowing you to define expected system states and automatically assess or remedy compliance. Because it's an engine, you embed it in your own solution — an all-in-one CLI tool, a distributed system with control nodes and workers, a monitoring system feeding a web interface, or an agent fetching remote configuration — whatever suits you !
//!
//! ## Core principles
//!
//! Regent is built around three key concepts:
//!
//! - **Desired state**: The desired configuration of your system, defined via [`DesiredState`](https://docs.rs/regent-sdk/latest/regent_sdk/struct.DesiredState.html)
//! - **Attributes**: Building blocks that describe that state (see [`attribute`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/index.html) module)
//! - **Compliance**: Whether a host matches its desired state, with methods to **assess** or **apply** it
//!
//! On top of these concepts, Regent is developped with the following goals in mind :
//! - **Declarative State Management**: Describe the desired state of a host using [`DesiredState`](https://docs.rs/regent-sdk/latest/regent_sdk/struct.DesiredState.html) and [`Attribute`](https://docs.rs/regent-sdk/latest/regent_sdk/state/attribute/index.html). Regent is not a scripting tool.
//! - **Idempotency when possible**: All operations are designed to be idempotent, meaning a strong focus on the initial assessment of the host's state. However some operations can't be idempotent by nature (a shell command).
//! - **Multi-Protocol Host Connection**: Regent can connect to hosts using SSH2 or direct access (localhost) so nothing new for now but we abstracted away the connection protocol and we intend to add more protocols and ways to connect to hosts (like this [cool project](https://github.com/h4sh5/sshoq))
//! - **Secret Management**: For secrets, we rely on modern specialized platforms instead. Regent has the [`SecretProvider`](https://docs.rs/regent-sdk/latest/regent_sdk/secrets/enum.SecretProvider.html) abstraction for this.
//! - **Task Distribution**: Workload can be sent through the wire (serialized/deserialized) using the [`RegentTask`](https://docs.rs/regent-sdk/latest/regent_sdk/task/struct.RegentTask.html) type. Build a RegentTask, send it to someone else to be executed then get back the outcome. Lots of possibilities here !
//! - **Templating Support**: Variable substitution using [Tera](https://docs.rs/tera/latest/tera/) templates
//!
//! ## Automation engines
//!
//! A [`RegentTask`] runs one engine's desired state (module
//! [`engine`]): regent-sdk's own attributes (the **embedded** engine, displayed as
//! "Regent") or **Ansible** roles and vars. Every engine reports through the same
//! [`RegentTaskReport`](task::RegentTaskReport).
//!
//! ## Available crate features
//!
//! - `embedded` (default): run regent-sdk's attributes in tasks (the embedded engine)
//! - `ansible`: run Ansible tasks (`ansible-playbook` from the machine running the
//!   task; ansible-core installed there). Every engine's types are compiled whatever
//!   the features, only running needs them
//! - `aws-secretsmanager`: dynamically retrieve secrets from AWS Secrets Manager
//! - `gcp-secretmanager`: dynamically retrieve secrets from Google Cloud Secret Manager
//! - `windows`: Enable Windows support (not every attribute will be compatible, see [Usage](#usage))
//! - `proto`: protobuf mirror of [`RegentTaskReport`](task::RegentTaskReport) (module `proto`,
//!   schema in `proto/regent/v1/model.proto`), for exchanging outcomes between different
//!   regent-sdk versions. Building it needs `protoc` **36.1** (exact version, on `PATH` or
//!   through `PROTOC`).
//! - `grpc` (implies `proto`): client and server stubs of the outcome `Reporting` service
//!   (`proto/regent/v1/reporting.proto`), on tonic
//! - `schema`: JSON Schema of desired states and attributes (module `schema`, through
//!   schemars), e.g. to build attribute forms in a UI that follow the SDK's types
//!
//!
//! ## Usage
//!
//! The primary workflow with Regent's Rust API:
//!
//! ```no_run
//! use regent_sdk::{Attribute, Connection, DesiredState, ManagedHostBuilder, Become};
//! use regent_sdk::{SecretProvider, SecretProvidersPoolBuilder, TargetUser};
//! use regent_sdk::attribute::system::service::{ServiceDesiredState, ServiceDesiredState};
//!
//! #[tokio::main]
//! async fn main() {
//!     // 1. Create a secret providers pool
//!     let secrets_pool = SecretProvidersPoolBuilder::new()
//!         .with_default_provider(&SecretProvider::files("files"))
//!         .build()
//!         .unwrap();
//!
//!     // 2. Define and connect to the target host
//!     let mut managed_host = ManagedHostBuilder::new(
//!         "web-server-01",
//!         "192.168.1.100:22",
//!         Some(Connection::Localhost(TargetUser::current_user())),
//!     )
//!     .build(Some(secrets_pool))
//!     .await
//!     .unwrap();
//!
//!     managed_host.connect().unwrap();
//!
//!     // 3. Define the desired state using attributes
//!     let nginx_service = ServiceDesiredState::started_and_enabled("nginx");
//!
//!     let desired_state = DesiredState::new()
//!         .with_attribute(Attribute::service(
//!             nginx_service,
//!             Become::Sudo,
//!             Some("Ensure nginx is running".to_string()),
//!         ))
//!         .build();
//!
//!     // 4. Assess compliance
//!     let status = managed_host
//!         .assess_compliance(&desired_state)
//!         .await
//!         .unwrap();
//!
//!     if !status.is_compliant() {
//!         // 5. Or apply it directly
//!         managed_host.apply_desired_state(&desired_state).await.unwrap();
//!     }
//! }
//! ```
//!
//! ## Attribute Categories
//!
//! Available attribute modules for defining desired state:
//!
//! - **[`attribute::system`]**: System resources (services, users, groups, cron, hostname)
//! - **[`attribute::package`]**: Package management (apt, yum/dnf, pacman, repositories)
//! - **[`attribute::network`]**: Network configuration (iptables)
//! - **[`attribute::shell`]**: Shell commands
//! - **[`attribute::utilities`]**: Utilities (line in file, debug, ping)
//! - **[`attribute::ai`]**: AI integration (Ollama)
//! - **[`attribute::observability`]**: Telemetry agents (Fluent Bit, Prometheus Node Exporter, OpenTelemetry Collector, Grafana Alloy)
//! - **[`attribute::probe`]**: Checks (HTTP, TCP, command, groups of probes) and liveness
//! - **[`attribute::windows`]**: IIS application pools and sites, Windows features (feature `windows`)
//!

pub mod engine;
pub mod error;
pub mod hosts;
#[cfg(feature = "logging")]
pub mod logging;
#[cfg(feature = "proto")]
pub mod proto;
pub mod runbook;
#[cfg(feature = "schema")]
pub mod schema;
pub mod secrets;
pub mod state;
pub mod task;

/// Version of this regent-sdk crate (e.g. for agents reporting which SDK produced an outcome).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use engine::{EngineInfo, EngineKind, EngineSettings, EngineState};
pub use error::RegentError;
pub use hosts::inventory::Inventory;
pub use hosts::live::{LiveEvent, LiveSink, LiveUpdate, RunLog};
pub use hosts::lock::{HostLock, HostLockMode, HostLockSettings};
pub use hosts::managed_host::{ManagedHost, ManagedHostBuilder};
pub use hosts::privilege::Become;
pub use hosts::raw::{PtySize, RawEnd, RawExit, RawOptions, RawResult, RawStop};
pub use hosts::transports::localhost::{LocalTransport, WhichUser};
pub use hosts::transports::ssh2::{Ssh2AuthMethod, Ssh2Transport};
pub use hosts::transports::sshoq::{SshoqAuthMethod, SshoqTlsConfig, SshoqTransport};
pub use hosts::transports::{Connection, TargetUser};
pub use runbook::{Runbook, RunbookCall, RunbookReport};
pub use secrets::{SecretProvider, SecretProvidersPoolBuilder};
pub use state::DesiredState;
pub use state::attribute;
pub use state::attribute::Attribute;
pub use task::{CancellationToken, Mode, RegentTask};
