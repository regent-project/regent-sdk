//! Managed host and builder
//!
//! This module provides the [`ManagedHost`] and [`ManagedHostBuilder`] types for
//! managing connections to target hosts and executing compliance operations.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use tracing::Level;
use tracing::span;
#[allow(unused)]
use tracing::{debug, error, info, trace, warn};

use crate::LocalTransport;
use crate::Ssh2AuthMethod;
use crate::Ssh2Transport;
use crate::SshoqTransport;
use crate::WhichUser;
use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::live::{
    AttributeVerdict, LiveContext, LiveEvent, LiveHandler, LiveMode, LiveSink,
};
use crate::hosts::lock::{HostLock, HostLockMode, HostLockSettings};
use crate::hosts::pool::{
    AnswerPool, AnswerPoolSettings, ApplyPool, PooledAttribute, PooledTransport,
};
use crate::hosts::privilege::Become;
use crate::hosts::privilege::Credentials;
use crate::hosts::privilege::LoginKey;
use crate::hosts::raw::{RawOptions, RawResult, RawStop};
use crate::hosts::transports::Connection;
use crate::hosts::transports::Handler;
use crate::hosts::transports::TargetUserKind;
use crate::hosts::transports::Transport;
use crate::hosts::transports::ssh2::Ssh2AuthReference;
use crate::hosts::transports::sshoq::{SshoqAuthReference, SshoqConnectionParams, SshoqTlsConfig};
use crate::runbook::{
    self, AttributeRef, InputValue, RemediationHistory, RunFrom, Runbook, RunbookCall,
    RunbookReport, RunbookTrigger, RunnerDelegate, RunnerRunbookRequest,
};
use crate::secrets::SecretProvidersPool;
use crate::secrets::redact::Redactor;
use crate::state::DesiredState;
use crate::state::attribute::system::service::ServiceInternalOperation;
use crate::state::attribute::{Attribute, Remediation, RemediationsList};
use crate::state::compliance::AttributeComplianceAssessment;
use crate::state::compliance::AttributeReport;
use crate::state::compliance::Change;
use crate::state::compliance::HostStatus;
use crate::state::compliance::ManagedHostStatus;
use crate::task::{Mode, random_key};

/// Represents the connection state of a managed host.
///
/// This enum tracks whether a host is currently connected, disconnected, or in an error state,
/// enabling proper state management and preventing issues like double-connection or
/// reconnection failures due to stale state.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub enum ConnectionState {
    /// The host is currently disconnected.
    Disconnected,
    /// The host is currently connected and ready for operations.
    Connected,
    /// The host connection state is unknown (e.g., after a failed connection attempt).
    Unknown,
}

impl Default for ConnectionState {
    fn default() -> Self {
        ConnectionState::Disconnected
    }
}

/// Builder for creating [`ManagedHost`] instances.
///
/// This struct is used to configure a managed host before it's built and connected.
/// It holds all the configuration needed to establish a connection and manage the host.
///
/// # Serialization
///
/// `ManagedHostBuilder` can be serialized and deserialized as JSON or YAML:
///
/// ```no_run
/// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
/// use regent_sdk::hosts::transports::{Connection, TargetUser};
///
/// let builder = ManagedHostBuilder::new(
///     "web-server-01",
///     "192.168.1.100:22",
///     Some(Connection::Localhost(TargetUser::current_user())),
/// );
///
/// let yaml = serde_yaml::to_string(&builder).unwrap();
/// let json = serde_json::to_string(&builder).unwrap();
/// ```
///
/// # Example
///
/// ```no_run
/// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
/// use regent_sdk::hosts::transports::{Connection, TargetUser};
/// use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder};
///
/// let builder = ManagedHostBuilder::new(
///     "web-server-01",
///     "192.168.1.100:22",
///     Some(Connection::Localhost(TargetUser::current_user())),
/// );
///
/// let secrets_pool = SecretProvidersPoolBuilder::new()
///     .with_default_provider(&SecretProvider::files("files"))
///     .build()
///     .unwrap();
///
/// let managed_host = builder.build(Some(secrets_pool)).await.unwrap();
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct ManagedHostBuilder {
    /// Unique identifier for this managed host.
    ///
    /// Used for tracking and logging purposes.
    pub id: String,
    /// The network endpoint for the host (e.g., "192.168.1.100:22" or "localhost").
    endpoint: String,
    /// The connection to use for connecting to the host.
    pub connection: Option<Connection>,
    /// Optional host facts that have been collected.
    host_facts: Option<HostFacts>,
    /// Optional host-specific variables for templating.
    ///
    /// These variables are available during template rendering and can be used
    /// to customize attribute behavior per host.
    pub host_vars: Option<HashMap<String, String>>,
    /// Host lock settings (see [`crate::hosts::lock`]). Enabled with default
    /// settings when absent; `null` disables locking.
    #[serde(default = "default_host_lock")]
    host_lock: Option<HostLockSettings>,
    /// Answer pool settings (see [`crate::hosts::pool`]): read-only commands
    /// run together instead of one by one. Enabled with default settings when
    /// absent; `null` disables it.
    #[serde(
        default = "default_answer_pool",
        skip_serializing_if = "is_default_answer_pool"
    )]
    answer_pool: Option<AnswerPoolSettings>,
}

fn default_answer_pool() -> Option<AnswerPoolSettings> {
    Some(AnswerPoolSettings::default())
}

fn is_default_answer_pool(answer_pool: &Option<AnswerPoolSettings>) -> bool {
    *answer_pool == default_answer_pool()
}

fn default_host_lock() -> Option<HostLockSettings> {
    Some(HostLockSettings::default())
}

impl ManagedHostBuilder {
    /// Create a new managed host builder.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    /// use regent_sdk::hosts::transports::{Connection, TargetUser};
    ///
    /// let builder = ManagedHostBuilder::new(
    ///     "web-server-01",
    ///     "192.168.1.100:22",
    ///     Some(Connection::Localhost(TargetUser::current_user())),
    /// );
    /// ```
    pub fn new(id: &str, endpoint: &str, connection: Option<Connection>) -> Self {
        Self {
            id: id.to_string(),
            endpoint: endpoint.to_string(),
            connection: connection,
            host_facts: None,
            host_vars: None,
            host_lock: default_host_lock(),
            answer_pool: default_answer_pool(),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Set the host lock settings; `None` disables locking.
    ///
    /// Every process working on a host must use the same lock path.
    pub fn set_host_lock(&mut self, host_lock: Option<HostLockSettings>) {
        self.host_lock = host_lock;
    }

    /// The host lock settings (`None`: locking disabled).
    pub fn host_lock(&self) -> Option<&HostLockSettings> {
        self.host_lock.as_ref()
    }

    /// Set the answer pool settings; `None` turns it off.
    pub fn set_answer_pool(&mut self, answer_pool: Option<AnswerPoolSettings>) {
        self.answer_pool = answer_pool;
    }

    /// The answer pool settings (`None`: off).
    pub fn answer_pool(&self) -> Option<&AnswerPoolSettings> {
        self.answer_pool.as_ref()
    }

    /// Set the connection for this host.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    /// use regent_sdk::hosts::transports::{Connection, TargetUser};
    ///
    /// let mut builder = ManagedHostBuilder::new("host-01", "localhost", None);
    /// builder.set_connection(Connection::Localhost(TargetUser::current_user()));
    /// ```
    pub fn set_connection(&mut self, connection: Connection) {
        self.connection = Some(connection);
    }

    /// Set the host variables for templating.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    /// use std::collections::HashMap;
    ///
    /// let mut builder = ManagedHostBuilder::new("host-01", "localhost", None);
    ///
    /// let mut vars = HashMap::new();
    /// vars.insert("env".to_string(), "production".to_string());
    /// vars.insert("region".to_string(), "us-east-1".to_string());
    ///
    /// builder.set_host_vars(Some(vars));
    /// ```
    pub fn set_host_vars(&mut self, host_vars: Option<HashMap<String, String>>) {
        self.host_vars = host_vars;
    }

    /// Parse a managed host builder from raw YAML content.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    ///
    /// let yaml = r#"
    /// Id: web-server-01
    /// Endpoint: 192.168.1.100:22
    /// Connection:
    ///   Localhost:
    ///     UserKind: CurrentUser
    /// "#;
    ///
    /// let builder = ManagedHostBuilder::from_raw_yaml(yaml).unwrap();
    /// ```
    pub fn from_raw_yaml(raw_yaml: &str) -> Result<Self, RegentError> {
        match yaml_serde::from_str::<Self>(raw_yaml) {
            Ok(managed_host_builder) => Ok(managed_host_builder),
            Err(details) => Err(RegentError::FailureToParseContent(format!("{:?}", details))),
        }
    }

    /// Parse a managed host builder from raw JSON content.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    ///
    /// let json = r#"{"Id":"web-server-01","Endpoint":"192.168.1.100:22"}"#;
    /// let builder = ManagedHostBuilder::from_raw_json(json).unwrap();
    /// ```
    pub fn from_raw_json(raw_json: &str) -> Result<Self, RegentError> {
        match serde_json::from_str::<Self>(raw_json) {
            Ok(managed_host_builder) => Ok(managed_host_builder),
            Err(details) => Err(RegentError::FailureToParseContent(format!("{:?}", details))),
        }
    }

    pub async fn build(
        self,
        optional_secret_provider: Option<SecretProvidersPool>,
    ) -> Result<ManagedHost, RegentError> {
        let host_lock = self.host_lock.clone();
        let answer_pool = self.answer_pool.clone();
        let mut managed_host = self.build_without_lock(optional_secret_provider).await?;
        managed_host.set_host_lock(host_lock);
        managed_host.set_answer_pool(answer_pool);
        Ok(managed_host)
    }

    async fn build_without_lock(
        self,
        optional_secret_provider: Option<SecretProvidersPool>,
    ) -> Result<ManagedHost, RegentError> {
        // Check that each required field is set
        if let None = self.connection {
            return Err(RegentError::WrongInitialization(format!(
                "connection unset"
            )));
        }

        // Retrieve connection secrets when needed
        match self.connection {
            Some(connection) => {
                match connection {
                    Connection::Localhost(target_user) => {
                        match target_user.user_kind {
                            TargetUserKind::CurrentUser => {
                                // No secret required
                                Ok(ManagedHost::new(
                                    self.id,
                                    &self.endpoint,
                                    Handler::localhost(LocalTransport::from(
                                        WhichUser::CurrentUser,
                                    )),
                                    self.host_vars,
                                    self.host_facts,
                                    optional_secret_provider,
                                ))
                            }
                            TargetUserKind::User(secret_reference) => {
                                match &optional_secret_provider {
                                    Some(secret_provider) => {
                                        match secret_provider
                                            .get_secret_typed::<Credentials>(&secret_reference)
                                            .await
                                        {
                                            Ok(secret) => Ok(ManagedHost::new(
                                                self.id,
                                                &self.endpoint,
                                                Handler::localhost(LocalTransport::from(
                                                    WhichUser::UsernamePassword(secret.inner()),
                                                )),
                                                self.host_vars,
                                                self.host_facts,
                                                optional_secret_provider,
                                            )),
                                            Err(details) => Err(details),
                                        }
                                    }
                                    None => Err(RegentError::WrongInitialization(format!(
                                        "secret required to connect to host but secret_provider unset"
                                    ))),
                                }
                            }
                            TargetUserKind::RawUser(credentials) => {
                                // No secret required
                                Ok(ManagedHost::new(
                                    self.id,
                                    &self.endpoint,
                                    Handler::localhost(LocalTransport::from(
                                        WhichUser::UsernamePassword(credentials),
                                    )),
                                    self.host_vars,
                                    self.host_facts,
                                    optional_secret_provider,
                                ))
                            }
                        }
                    }
                    Connection::Ssh2(ssh2_auth_reference) => {
                        let host_key = ssh2_auth_reference.host_key.clone();
                        match ssh2_auth_reference.auth_method {
                            Ssh2AuthReference::UsernamePassword(secret_reference) => {
                                match &optional_secret_provider {
                                    Some(secret_provider) => {
                                        match secret_provider
                                            .get_secret_typed::<Credentials>(&secret_reference)
                                            .await
                                        {
                                            Ok(secret) => Ok(ManagedHost::new(
                                                self.id,
                                                &self.endpoint,
                                                Handler::ss2(Ssh2Transport::NotConnected(
                                                    Ssh2AuthMethod::UsernamePassword(
                                                        secret.inner(),
                                                    ),
                                                    host_key,
                                                )),
                                                self.host_vars,
                                                self.host_facts,
                                                optional_secret_provider,
                                            )),
                                            Err(details) => Err(details),
                                        }
                                    }
                                    None => Err(RegentError::WrongInitialization(format!(
                                        "secret required to connect to host but secret_provider unset"
                                    ))),
                                }
                            }
                            Ssh2AuthReference::Key(login_key_ref) => {
                                match &optional_secret_provider {
                                    Some(secret_provider) => {
                                        match secret_provider
                                            .get_secret_raw(login_key_ref.key_ref())
                                            .await
                                        {
                                            Ok(secret) => Ok(ManagedHost::new(
                                                self.id,
                                                &self.endpoint,
                                                Handler::ss2(Ssh2Transport::NotConnected(
                                                    Ssh2AuthMethod::Key(LoginKey::from(
                                                        login_key_ref.username().to_string(),
                                                        secret.inner(),
                                                    )),
                                                    host_key,
                                                )),
                                                self.host_vars,
                                                self.host_facts,
                                                optional_secret_provider,
                                            )),
                                            Err(details) => Err(details),
                                        }
                                    }
                                    None => Err(RegentError::WrongInitialization(format!(
                                        "secret required to connect to host but secret_provider unset"
                                    ))),
                                }
                            }
                        }
                    }
                    Connection::Sshoq(sshoq_auth_reference) => {
                        let sshoq_tls = sshoq_auth_reference
                            .tls_config
                            .clone()
                            .unwrap_or_default()
                            .to_client_tls_config()?;
                        match sshoq_auth_reference.auth_method {
                            SshoqAuthReference::UsernamePassword(secret_reference) => {
                                match &optional_secret_provider {
                                    Some(secret_provider) => {
                                        match secret_provider
                                            .get_secret_typed::<Credentials>(&secret_reference)
                                            .await
                                        {
                                            Ok(secret) => {
                                                let mut params =
                                                    SshoqConnectionParams::username_password(
                                                        secret.inner(),
                                                        sshoq_tls,
                                                    );
                                                if let Some(p) = sshoq_auth_reference.path.clone() {
                                                    params = params.with_path(&p);
                                                }
                                                Ok(ManagedHost::new(
                                                    self.id,
                                                    &self.endpoint,
                                                    Handler::sshoq(SshoqTransport::NotConnected(
                                                        params,
                                                    )),
                                                    self.host_vars,
                                                    self.host_facts,
                                                    optional_secret_provider,
                                                ))
                                            }
                                            Err(details) => Err(details),
                                        }
                                    }
                                    None => Err(RegentError::WrongInitialization(format!(
                                        "secret required to connect to host but secret_provider unset"
                                    ))),
                                }
                            }
                            SshoqAuthReference::Key(login_key_ref) => {
                                match &optional_secret_provider {
                                    Some(secret_provider) => {
                                        match secret_provider
                                            .get_secret_raw(login_key_ref.key_ref())
                                            .await
                                        {
                                            Ok(secret) => {
                                                let mut params = SshoqConnectionParams::key(
                                                    LoginKey::from(
                                                        login_key_ref.username().to_string(),
                                                        secret.inner(),
                                                    ),
                                                    sshoq_tls,
                                                );
                                                if let Some(p) = sshoq_auth_reference.path.clone() {
                                                    params = params.with_path(&p);
                                                }
                                                Ok(ManagedHost::new(
                                                    self.id,
                                                    &self.endpoint,
                                                    Handler::sshoq(SshoqTransport::NotConnected(
                                                        params,
                                                    )),
                                                    self.host_vars,
                                                    self.host_facts,
                                                    optional_secret_provider,
                                                ))
                                            }
                                            Err(details) => Err(details),
                                        }
                                    }
                                    None => Err(RegentError::WrongInitialization(format!(
                                        "secret required to connect to host but secret_provider unset"
                                    ))),
                                }
                            }
                            SshoqAuthReference::BearerToken(secret_reference) => {
                                match &optional_secret_provider {
                                    Some(secret_provider) => {
                                        match secret_provider
                                            .get_secret_raw(&secret_reference)
                                            .await
                                        {
                                            Ok(secret) => {
                                                let mut params =
                                                    SshoqConnectionParams::bearer_token(
                                                        secret.inner(),
                                                        sshoq_tls,
                                                    );
                                                if let Some(p) = sshoq_auth_reference.path.clone() {
                                                    params = params.with_path(&p);
                                                }
                                                Ok(ManagedHost::new(
                                                    self.id,
                                                    &self.endpoint,
                                                    Handler::sshoq(SshoqTransport::NotConnected(
                                                        params,
                                                    )),
                                                    self.host_vars,
                                                    self.host_facts,
                                                    optional_secret_provider,
                                                ))
                                            }
                                            Err(details) => Err(details),
                                        }
                                    }
                                    None => Err(RegentError::WrongInitialization(format!(
                                        "secret required to connect to host but secret_provider unset"
                                    ))),
                                }
                            }
                        }
                    }
                }
            }
            None => Err(RegentError::WrongInitialization(format!(
                "connection unset"
            ))),
        }
    }
}

/// A managed host that can execute compliance operations.
///
/// `ManagedHost` represents a target system that can be connected to and managed.
/// It provides methods for assessing and applying the desired state with desired states.
///
/// # Lifecycle
///
/// 1. Create using [`ManagedHostBuilder::build()`]
/// 2. Connect using [`ManagedHost::connect()`]
/// 3. Execute operations (assess/apply)
/// 4. Disconnect using [`ManagedHost::disconnect()`]
///
/// # Example
///
/// ```no_run
/// use regent_sdk::hosts::managed_host::{ManagedHost, ManagedHostBuilder};
/// use regent_sdk::hosts::transports::{Connection, TargetUser};
/// use regent_sdk::state::DesiredState;
///
/// let builder = ManagedHostBuilder::new(
///     "web-server-01",
///     "192.168.1.100:22",
///     Some(Connection::Localhost(TargetUser::current_user())),
/// );
///
/// let mut host = builder.build(None).await.unwrap();
/// host.connect().unwrap();
///
/// let desired_state = DesiredState::new();
/// let status = host.assess_compliance(&desired_state).await.unwrap();
///
/// host.disconnect().unwrap();
/// ```
/// The span of one run of one host: its fields are on every log line of the run.
pub(crate) fn run_span(run_id: &str, host_id: &str, mode: Mode) -> tracing::Span {
    span!(Level::INFO, "run", run_id, host_id, mode = mode.as_str())
}

// #[derive(Clone)]
pub struct ManagedHost {
    /// Unique identifier for this managed host.
    id: String,
    /// The network endpoint for the host.
    endpoint: String,
    /// The handler used for connecting and executing commands on the host.
    pub handler: Handler,
    /// Tera context for template rendering with host variables.
    context: tera::Context,
    /// Cached host facts (OS, architecture, etc.).
    host_facts: Option<HostFacts>,
    /// Secret providers pool for retrieving secrets.
    // TODO : how to avoid cloning the whole Pool for each Host ? Is it worth introducting Arc<Mutex<T>> ?
    secret_providers: Option<SecretProvidersPool>,
    /// The current connection state of this host.
    ///
    /// This tracks whether the host is connected, disconnected, or in an unknown state,
    /// enabling proper idempotency for connection/disconnection operations.
    connection_state: ConnectionState,
    /// Host lock settings; `None` disables locking.
    host_lock: Option<HostLockSettings>,
    /// Answer pool settings; `None`: every command runs on its own.
    answer_pool: Option<AnswerPoolSettings>,
    /// Live mode (see [`crate::hosts::live`]); `None` (default): off.
    live: Option<LiveMode>,
    /// Host variables (also in `context`), for runbooks' environment.
    vars: BTreeMap<String, String>,
    /// The runbooks attributes may name (`Remediate: !Runbook`).
    runbooks: Vec<Runbook>,
    /// Remediation failure counts given to the next Apply.
    remediation_history: RemediationHistory,
    /// Whether `From: Runner` runbooks may run (false: regops alone).
    runner_runbooks: bool,
    /// Where `From: Runner` runbooks run instead of here (D65).
    runner_delegate: Option<std::sync::Arc<dyn RunnerDelegate>>,
}

impl Clone for ManagedHost {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            endpoint: self.endpoint.clone(),
            handler: self.handler.clone(),
            context: self.context.clone(),
            host_facts: self.host_facts.clone(),
            secret_providers: self.secret_providers.clone(),
            connection_state: self.connection_state.clone(),
            host_lock: self.host_lock.clone(),
            answer_pool: self.answer_pool.clone(),
            live: self.live.clone(),
            vars: self.vars.clone(),
            runbooks: self.runbooks.clone(),
            remediation_history: self.remediation_history.clone(),
            runner_runbooks: self.runner_runbooks,
            runner_delegate: self.runner_delegate.clone(),
        }
    }
}

impl ManagedHost {
    /// Create a new managed host.
    pub fn new(
        id: String,
        endpoint: &str,
        handler: Handler,
        host_vars: Option<HashMap<String, String>>,
        host_facts: Option<HostFacts>,
        secret_providers: Option<SecretProvidersPool>,
    ) -> ManagedHost {
        let vars: BTreeMap<String, String> =
            host_vars.clone().unwrap_or_default().into_iter().collect();
        let context = match host_vars {
            Some(content) => match tera::Context::from_serialize(&content) {
                Ok(context) => context,
                Err(details) => {
                    error!("Failed to create Tera context : {:?}", details);
                    // TODO : turn this into an Err -> return type of this function -> Result
                    tera::Context::new()
                }
            },
            None => tera::Context::new(),
        };
        ManagedHost {
            id,
            endpoint: endpoint.to_string(),
            handler,
            context,
            host_facts,
            secret_providers: secret_providers.clone(),
            connection_state: ConnectionState::Disconnected,
            host_lock: default_host_lock(),
            answer_pool: default_answer_pool(),
            live: None,
            vars,
            runbooks: Vec::new(),
            remediation_history: RemediationHistory::new(),
            runner_runbooks: true,
            runner_delegate: None,
        }
    }

    /// Create a new managed host from an iterator of variables.
    ///
    /// This is a convenience constructor that accepts variables as an iterator.
    ///
    pub fn from(
        id: String,
        endpoint: &str,
        handler: Handler,
        vars: Option<impl IntoIterator<Item = (String, String)>>,
        host_facts: Option<HostFacts>,
        secret_providers: Option<SecretProvidersPool>,
    ) -> ManagedHost {
        let final_vars = match vars {
            Some(vars_list) => {
                let mut final_vars: HashMap<String, String> = HashMap::new();

                for (key, value) in vars_list.into_iter() {
                    final_vars.insert(key, value);
                }

                Some(final_vars)
            }
            None => None,
        };

        ManagedHost {
            id,
            endpoint: endpoint.to_string(),
            handler,
            context: tera::Context::from_serialize(&final_vars).unwrap(),
            host_facts,
            secret_providers: secret_providers.clone(),
            connection_state: ConnectionState::Disconnected,
            host_lock: default_host_lock(),
            answer_pool: default_answer_pool(),
            live: None,
            vars: final_vars.unwrap_or_default().into_iter().collect(),
            runbooks: Vec::new(),
            remediation_history: RemediationHistory::new(),
            runner_runbooks: true,
            runner_delegate: None,
        }
    }

    /// Set the host lock settings; `None` disables locking.
    ///
    /// Every process working on a host must use the same lock path.
    pub fn set_host_lock(&mut self, host_lock: Option<HostLockSettings>) {
        self.host_lock = host_lock;
    }

    /// The host lock settings (`None`: locking disabled).
    pub fn host_lock(&self) -> Option<&HostLockSettings> {
        self.host_lock.as_ref()
    }

    /// Set the answer pool settings; `None` turns it off.
    pub fn set_answer_pool(&mut self, answer_pool: Option<AnswerPoolSettings>) {
        self.answer_pool = answer_pool;
    }

    /// The answer pool settings (`None`: off).
    pub fn answer_pool(&self) -> Option<&AnswerPoolSettings> {
        self.answer_pool.as_ref()
    }

    /// Turn the live mode on (see [`crate::hosts::live`]): runs report what they do
    /// as tracing events (targets `regent_sdk::live*`) and, if `sink` is given, as
    /// [`LiveUpdate`](crate::hosts::live::LiveUpdate)s sent to it. The outcome of
    /// runs is the same either way.
    pub fn enable_live(&mut self, sink: Option<LiveSink>) {
        self.live = Some(LiveMode { sink });
    }

    /// Turn the live mode off (the default); drops the sink, if any.
    pub fn disable_live(&mut self) {
        self.live = None;
    }

    /// Whether the live mode is on.
    pub fn is_live(&self) -> bool {
        self.live.is_some()
    }

    // Redacts the secrets of the current run (call once secret caching is enabled)
    pub(crate) fn redactor(&self) -> Redactor {
        Redactor::new(
            self.secret_providers
                .as_ref()
                .and_then(|pool| pool.secret_cache()),
        )
    }

    // The live view of one run, if the live mode is on
    pub(crate) fn live_context(
        &self,
        run_id: &str,
        mode: Mode,
        redactor: &Redactor,
    ) -> Option<LiveContext> {
        self.live
            .as_ref()
            .map(|live| LiveContext::new(live, run_id, &self.id, mode, redactor.clone()))
    }

    // Acquire the host lock in the given mode, or a no-op lock when locking is
    // disabled. Kept private: a caller holding it and then calling
    // assess_compliance/apply_desired_state would wait on its own lock.
    async fn acquire_host_lock(&mut self, mode: HostLockMode) -> Result<HostLock, RegentError> {
        match &self.host_lock {
            Some(settings) => self.handler.acquire_host_lock(settings, mode).await,
            None => Ok(HostLock::disabled()),
        }
    }

    /// The host lock of a whole task run (any engine): shared for an assessment,
    /// exclusive for an apply. `Ok(None)` if `cancel` fired while waiting.
    pub(crate) async fn lock_for_run(
        &mut self,
        mode: Mode,
        cancel: &CancellationToken,
    ) -> Result<Option<HostLock>, RegentError> {
        if !self.is_connected().await {
            return Err(RegentError::NotConnectedToHost);
        }
        let lock_mode = match mode {
            Mode::Assess => HostLockMode::Shared,
            Mode::Apply => HostLockMode::Exclusive,
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Ok(None),
            lock = self.acquire_host_lock(lock_mode) => lock.map(Some),
        }
    }

    /// The network endpoint (`address[:port]`).
    #[allow(dead_code)]
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The secret providers of the host's runs.
    #[allow(dead_code)]
    pub(crate) fn secret_providers(&self) -> Option<&SecretProvidersPool> {
        self.secret_providers.as_ref()
    }

    /// Get the unique identifier for this managed host.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Add a variable to the host's template context.
    ///
    /// This variable will be available during template rendering for attributes.
    pub fn add_var(&mut self, key: String, value: String) {
        if self.context.contains_key(&key) {
            warn!(
                key,
                "Writing an already-existing variable to context. Is this expected ?"
            );
        }
        self.context.insert(key.clone(), &value);
        self.vars.insert(key, value);
    }

    /// The runbooks this host's attributes may name (`Remediate: !Runbook`).
    pub fn set_runbooks(&mut self, runbooks: Vec<Runbook>) {
        self.runbooks = runbooks;
    }

    pub fn runbooks(&self) -> &[Runbook] {
        &self.runbooks
    }

    /// The remediation failure counts of earlier Applies (see
    /// [`crate::runbook::history`]); the Apply's status gives the new ones.
    pub fn set_remediation_history(&mut self, history: RemediationHistory) {
        self.remediation_history = history;
    }

    /// Refuse `From: Runner` runbooks: where nothing plays the runner's part
    /// (regops on its own). Their attributes are assessed, never
    /// remediated.
    pub fn refuse_runner_runbooks(&mut self) {
        self.runner_runbooks = false;
    }

    /// Hand `From: Runner` runbooks to `delegate` (an agent asking the runner
    /// that sent its task, D65); wins over
    /// [`ManagedHost::refuse_runner_runbooks`].
    pub fn delegate_runner_runbooks(&mut self, delegate: std::sync::Arc<dyn RunnerDelegate>) {
        self.runner_delegate = Some(delegate);
    }

    fn may_run_runner_runbooks(&self) -> bool {
        self.runner_runbooks || self.runner_delegate.is_some()
    }

    /// Run a runbook on its own (trigger `Direct`), under the exclusive host
    /// lock.
    pub async fn run_runbook(
        &mut self,
        call: &RunbookCall,
        cancel: &CancellationToken,
    ) -> Result<RunbookReport, RegentError> {
        let run_id = random_key();
        let span = run_span(&run_id, &self.id, Mode::Apply);
        async {
            self.check_runbook_call(call)?;
            if !self.is_connected().await {
                return Err(RegentError::NotConnectedToHost);
            }
            let host_lock = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RegentError::AnyOtherError("cancelled".to_string())),
                lock = self.acquire_host_lock(HostLockMode::Exclusive) => lock?,
            };
            let report = self.run_runbook_locked(call, &run_id, cancel).await;
            host_lock.release().await;
            report
        }
        .instrument(span)
        .await
    }

    /// A `From: Runner` runbook of a host reached through an agent, run on
    /// this machine for that host (D65): this `ManagedHost` stands for the
    /// host (its id and vars) and is never connected.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_runner_runbook_here(
        &mut self,
        runbook: &Runbook,
        inputs: &BTreeMap<String, InputValue>,
        trigger: RunbookTrigger,
        check_output: Option<String>,
        attribute_index: Option<usize>,
        run_id: &str,
        cancel: &CancellationToken,
    ) -> RunbookReport {
        self.enable_secret_caching();
        let redactor = self.redactor();
        let live = self.live_context(run_id, Mode::Apply, &redactor);
        let mut handler = LiveHandler::new(&mut self.handler, live.as_ref());
        runbook_in_run(
            &mut handler,
            &RunbookSite {
                host_id: &self.id,
                vars: &self.vars,
                template: &self.context,
                host_facts: &None,
                secrets: &self.secret_providers,
                run_id,
                live: live.as_ref(),
                redactor: &redactor,
                cancel,
                delegate: None,
            },
            runbook,
            inputs,
            trigger,
            check_output,
            attribute_index,
        )
        .await
    }

    /// The runbook `call` names, if this host may run it with those inputs.
    fn check_runbook_call(&self, call: &RunbookCall) -> Result<Runbook, RegentError> {
        let Some(runbook) = runbook::find(&self.runbooks, &call.name).cloned() else {
            return Err(RegentError::IncoherentDesiredState(format!(
                "no runbook named {}",
                call.name
            )));
        };
        runbook.check()?;
        runbook.resolve_inputs(&call.inputs)?;
        if runbook.from == RunFrom::Runner && !self.may_run_runner_runbooks() {
            return Err(RegentError::IncoherentDesiredState(format!(
                "runbook {} runs From: Runner, refused here",
                runbook.name
            )));
        }
        Ok(runbook)
    }

    /// Run a runbook directly, the exclusive host lock already held.
    pub(crate) async fn run_runbook_locked(
        &mut self,
        call: &RunbookCall,
        run_id: &str,
        cancel: &CancellationToken,
    ) -> Result<RunbookReport, RegentError> {
        let runbook = self.check_runbook_call(call)?;
        self.enable_secret_caching();
        let redactor = self.redactor();
        let live = self.live_context(run_id, Mode::Apply, &redactor);
        let mut handler = LiveHandler::new(&mut self.handler, live.as_ref());
        Ok(runbook_in_run(
            &mut handler,
            &RunbookSite {
                host_id: &self.id,
                vars: &self.vars,
                template: &self.context,
                host_facts: &self.host_facts,
                secrets: &self.secret_providers,
                run_id,
                live: live.as_ref(),
                redactor: &redactor,
                cancel,
                delegate: self.runner_delegate.as_deref(),
            },
            &runbook,
            &call.inputs,
            RunbookTrigger::Direct,
            None,
            None,
        )
        .await)
    }

    /// Refuse an Apply naming runbooks this host does not have, or giving
    /// them wrong inputs.
    fn check_runbooks(&self, desired_state: &DesiredState) -> Result<(), RegentError> {
        for attribute in desired_state.attributes.iter() {
            for call in attribute.runbook_calls() {
                let Some(runbook) = runbook::find(&self.runbooks, &call.name) else {
                    return Err(RegentError::IncoherentDesiredState(format!(
                        "attribute {}: no runbook named {}",
                        attribute.name(),
                        call.name
                    )));
                };
                runbook.check()?;
                runbook.resolve_inputs(&call.inputs)?;
            }
        }
        Ok(())
    }

    /// Set the host facts.
    ///
    /// This replaces any existing host facts with the provided value.
    pub fn set_host_facts(&mut self, host_facts: Option<HostFacts>) {
        self.host_facts = host_facts;
    }

    /// Enable secret caching for this managed host.
    ///
    /// This ensures that secrets retrieved during assess and apply runs
    /// phases are the same, even if the underlying secrets are rotated.
    /// This is crucial for idempotency in compliance operations.
    pub fn enable_secret_caching(&mut self) {
        if let Some(secret_providers) = &mut self.secret_providers {
            secret_providers.enable_caching();
        }
    }

    /// Disable secret caching for this managed host.
    pub fn disable_secret_caching(&mut self) {
        if let Some(secret_providers) = &mut self.secret_providers {
            secret_providers.disable_caching();
        }
    }

    /// Collect host facts dynamically from the host.
    ///
    /// This method connects to the host and collects information about its
    /// operating system, architecture, and other properties.
    ///
    pub async fn gather_facts(&mut self) -> Result<(), RegentError> {
        if matches!(self.host_facts, None) {
            match HostFacts::collect_dynamically(&mut self.handler).await {
                Ok(host_facts) => {
                    self.host_facts = Some(host_facts);
                }
                Err(details) => {
                    return Err(details);
                }
            }
        } else {
            warn!("HostFacts already collected. Logic error ?");
        }
        Ok(())
    }

    /// Get the host facts.
    pub fn get_host_facts(&self) -> &Option<HostFacts> {
        &self.host_facts
    }

    /// Connect to the host.
    ///
    /// This method establishes a connection to the host using the configured handler.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHost;
    ///
    /// let mut host = /* create host */;
    /// host.connect().unwrap();
    /// assert!(host.is_connected());
    /// ```
    pub async fn connect(&mut self) -> Result<(), RegentError> {
        let result = self.handler.connect(&self.endpoint).await;
        if result.is_ok() {
            self.connection_state = ConnectionState::Connected;
        } else {
            self.connection_state = ConnectionState::Unknown;
        }
        result
    }

    /// Check if the host is currently connected.
    pub async fn is_connected(&mut self) -> bool {
        self.handler.is_connected().await
    }

    /// Check the tracked connection state of this host.
    ///
    /// Unlike `is_connected()`, which queries the underlying handler,
    /// this returns the tracked state that was last set by `connect()` or `disconnect()`.
    ///
    pub fn connection_state(&self) -> &ConnectionState {
        &self.connection_state
    }

    /// Check if the host is in a tracked connected state.
    ///
    /// This returns `true` if the tracked state is `Connected`, regardless of
    /// the actual underlying handler state. Use `is_connected()` to check
    /// the actual connection status.
    ///
    pub fn is_tracked_connected(&self) -> bool {
        matches!(self.connection_state, ConnectionState::Connected)
    }

    /// Check if the host is in a tracked disconnected state.
    ///
    /// This returns `true` if the tracked state is `Disconnected`.
    ///
    pub fn is_tracked_disconnected(&self) -> bool {
        matches!(self.connection_state, ConnectionState::Disconnected)
    }

    /// Disconnect from the host.
    ///
    pub async fn disconnect(&mut self) -> Result<(), RegentError> {
        let result = self.handler.disconnect().await;
        if result.is_ok() {
            self.connection_state = ConnectionState::Disconnected;
        } else {
            self.connection_state = ConnectionState::Unknown;
        }
        result
    }

    /// Run a raw command line on the host, as typed in an SSH session (see
    /// [`crate::hosts::raw`]): in a pseudo-terminal, outside any engine, with no
    /// host lock and no facts. Its output bytes go to `on_output` as they come,
    /// untouched. Connects first if needed.
    ///
    /// Cancelling `cancel`, or reaching `options.timeout`, interrupts the
    /// command (Ctrl+C), then closes its session after
    /// `options.interrupt_grace`. Always returns a result: failures to run the
    /// command are in [`RawResult::outcome`].
    pub async fn run_raw(
        &mut self,
        line: &str,
        options: &RawOptions,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
        cancel: CancellationToken,
    ) -> RawResult {
        let started_at = chrono::Utc::now();
        let mut output_bytes = 0u64;
        let mut stopped = None;
        let mut terminal_refused = false;
        let outcome = if cancel.is_cancelled() {
            stopped = Some(RawStop::Cancelled);
            Err(RegentError::FailureToRunCommand(
                "cancelled before it started".to_string(),
            ))
        } else {
            match self.connect().await {
                Err(error) => Err(error),
                Ok(()) => {
                    let interrupt = CancellationToken::new();
                    let mut counting = |bytes: &[u8]| {
                        output_bytes += bytes.len() as u64;
                        on_output(bytes)
                    };
                    let run = self.handler.run_raw(
                        line,
                        options.pty,
                        &mut counting,
                        &interrupt,
                        options.interrupt_grace,
                    );
                    tokio::pin!(run);
                    let deadline = tokio::time::sleep(options.timeout);
                    tokio::pin!(deadline);
                    let ended = loop {
                        tokio::select! {
                            outcome = &mut run => break outcome,
                            _ = cancel.cancelled(), if stopped.is_none() => {
                                stopped = Some(RawStop::Cancelled);
                                interrupt.cancel();
                            }
                            _ = &mut deadline, if stopped.is_none() => {
                                stopped = Some(RawStop::TimedOut);
                                interrupt.cancel();
                            }
                        }
                    };
                    ended.map(|end| {
                        terminal_refused = end.terminal_refused;
                        end.exit
                    })
                }
            }
        };
        RawResult {
            host_id: self.id.clone(),
            started_at,
            finished_at: chrono::Utc::now(),
            outcome,
            stopped,
            output_bytes,
            terminal_refused,
        }
    }

    /// Assess compliance of the host with the desired state.
    ///
    /// This method checks each attribute in the desired state and determines
    /// whether the host is compliant. It does not make any changes to the host.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHost;
    /// use regent_sdk::state::{DesiredState, Attribute};
    ///
    /// let mut host = /* create and connect host */;
    /// let desired_state = DesiredState::new()
    ///     .with_attribute(Attribute::service(/* ... */))
    ///     .build();
    ///
    /// let status = host.assess_compliance(&desired_state).await.unwrap();
    ///
    /// if status.is_compliant() {
    ///     println!("Host is compliant!");
    /// } else {
    ///     println!("Host needs remediation");
    /// }
    /// ```
    ///
    /// Holds a **shared** host lock meanwhile (see [`crate::hosts::lock`]): it runs
    /// in parallel with other assessments, never during a remediation. Fails with
    /// [`RegentError::HostBusy`] if the lock is not acquired in time.
    // Defaults to sequential assessment
    pub async fn assess_compliance(
        &mut self,
        desired_state: &DesiredState,
        logging: bool,
    ) -> Result<ManagedHostStatus, RegentError> {
        self.assess_compliance_cancellable(desired_state, logging, &CancellationToken::new())
            .await
    }

    /// Same as [`ManagedHost::assess_compliance`], but can be cancelled through `cancel`.
    ///
    /// An assessment is read-only, so it stops as soon as `cancel` is triggered, even
    /// in the middle of an attribute (also while waiting for the host lock). It then
    /// returns [`ManagedHostStatus::cancelled`] with the remediations found so far.
    ///
    /// After an abort in the middle of an attribute, the state of the connection is
    /// unspecified: drop this `ManagedHost` (or reconnect) rather than reusing it.
    pub async fn assess_compliance_cancellable(
        &mut self,
        desired_state: &DesiredState,
        logging: bool,
        cancel: &CancellationToken,
    ) -> Result<ManagedHostStatus, RegentError> {
        let run_id = random_key();
        let span = run_span(&run_id, &self.id, Mode::Assess);
        self.assess_in_run(desired_state, logging, cancel, &run_id)
            .instrument(span)
            .await
    }

    /// The assessment of run `run_id` (the caller provides the `run` span).
    pub(crate) async fn assess_in_run(
        &mut self,
        desired_state: &DesiredState,
        logging: bool,
        cancel: &CancellationToken,
        run_id: &str,
    ) -> Result<ManagedHostStatus, RegentError> {
        if !self.is_connected().await {
            return Err(RegentError::NotConnectedToHost);
        }

        let host_lock = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(ManagedHostStatus::cancelled(Vec::new())),
            lock = self.acquire_host_lock(HostLockMode::Shared) => lock?,
        };
        let result = self
            .assess_compliance_locked(desired_state, logging, cancel, run_id)
            .await;
        host_lock.release().await;
        result
    }

    async fn fill_answer_pool(
        &mut self,
        attributes: &[Result<Attribute, RegentError>],
    ) -> Option<AnswerPool> {
        let settings = self.answer_pool.as_ref()?;
        let commands: Vec<_> = attributes
            .iter()
            .flatten()
            .flat_map(|attribute| attribute.pool_commands(&self.host_facts))
            .collect();
        let listed = commands.len();
        let pool = AnswerPool::fill(&mut self.handler, commands, settings).await;
        debug!(target: "run", listed, answered = pool.len(), "Answer pool filled");
        Some(pool)
    }

    pub(crate) async fn assess_compliance_locked(
        &mut self,
        desired_state: &DesiredState,
        logging: bool,
        cancel: &CancellationToken,
        run_id: &str,
    ) -> Result<ManagedHostStatus, RegentError> {
        // Enable secret caching to ensure idempotency
        self.enable_secret_caching();

        let mut compliant = true;
        let mut final_remediations_list: Vec<Remediation> = Vec::new();
        let redactor = self.redactor();
        let live = self.live_context(run_id, Mode::Assess, &redactor);
        let live = live.as_ref();
        let emit = |event| {
            if let Some(live) = live {
                live.emit(event);
            }
        };

        let mut would_change: Vec<String> = Vec::new();

        let rendered: Vec<Result<Attribute, RegentError>> = desired_state
            .attributes
            .iter()
            .map(|attribute| attribute.consider_context(&self.context))
            .collect();
        let pool = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!(target: "run", "Assessment cancelled");
                emit(LiveEvent::Cancelled);
                return Ok(ManagedHostStatus::cancelled(Vec::new()));
            }
            pool = self.fill_answer_pool(&rendered) => pool,
        };

        for (index, (attribute, rendered)) in
            desired_state.attributes.iter().zip(rendered).enumerate()
        {
            let attribute_span = span!(Level::INFO, "attribute", attr_name = attribute.name());
            if let Some((remediation, by)) = attribute.triggered(&would_change) {
                info!(target: "run", attr_name = attribute.name(), triggered_by = ?by, remediation = remediation.display(), "Would run at an Apply, after these changes");
            }

            // We execute the entire loop iteration inside an instrumented async block for tracing consistency
            let iteration = async {
                emit(LiveEvent::AttributeStarted {
                    index,
                    name: attribute.name(),
                });
                let mut pooled = PooledTransport::new(&mut self.handler, pool.as_ref());
                let mut handler = LiveHandler::new(&mut pooled, live);
                match rendered {
                    Ok(context_aware_attribute) => {
                        let assessment = assess_retrying(
                            &context_aware_attribute,
                            &mut handler,
                            &self.host_facts,
                            &self.secret_providers,
                            &CancellationToken::new(),
                        )
                        .await
                        .unwrap_or(Err(RegentError::InternalLogicError(
                            "assessment cancelled".to_string(),
                        )));
                        match assessment {
                            Ok(attribute_compliance_assessment) => {
                                match attribute_compliance_assessment {
                                    AttributeComplianceAssessment::Compliant => {
                                        if logging {
                                            info!(target: "run", "Compliant");
                                        }
                                        emit(LiveEvent::AttributeAssessed {
                                            index,
                                            verdict: AttributeVerdict::Compliant,
                                        });
                                        Ok(Some(Vec::new())) // Compliant, no remediations
                                    }
                                    AttributeComplianceAssessment::NonCompliant(remediations) => {
                                        if logging {
                                            let redaction = redactor.snapshot().await;
                                            warn!(target: "run", remediations = redaction.debug(&remediations.remediations()), "Not compliant");
                                        }
                                        emit(LiveEvent::AttributeAssessed {
                                            index,
                                            verdict: AttributeVerdict::NonCompliant {
                                                remediations: remediations.remediations().len(),
                                            },
                                        });
                                        Ok(Some(remediations.into_inner()))
                                    }
                                    AttributeComplianceAssessment::NonCompliantFatal(details) => {
                                        let details = redactor.snapshot().await.apply(&details);
                                        if logging {
                                            error!(target: "run", details, "Not compliant and no remediation possible");
                                        }
                                        emit(LiveEvent::AttributeAssessed {
                                            index,
                                            verdict: AttributeVerdict::NonCompliantFatal { details },
                                        });
                                        Ok(None) // Non-compliant fatal, can't remediate
                                    }
                                }
                            }
                            Err(details) => {
                                emit(LiveEvent::AttributeAssessed {
                                    index,
                                    verdict: AttributeVerdict::Failed {
                                        error: redactor.snapshot().await.apply(&details.to_string()),
                                    },
                                });
                                Err(details)
                            }
                        }
                    }
                    Err(details) => {
                        let redaction = redactor.snapshot().await;
                        let content = match &details {
                            RegentError::FailureToConsiderContext(content) => redaction.apply(content),
                            _ => redaction.debug(&details),
                        };
                        error!("{}", content);
                        emit(LiveEvent::AttributeAssessed {
                            index,
                            verdict: AttributeVerdict::Failed { error: content },
                        });
                        Err(details)
                    }
                }
            }
            .instrument(attribute_span); // <-- Captures EVERYTHING inside the async block

            // Read-only: abort at once, even in the middle of an attribute
            let iteration_result = tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                result = iteration => Some(result),
            };
            let Some(iteration_result) = iteration_result else {
                info!(target: "run", "Assessment cancelled");
                emit(LiveEvent::Cancelled);
                return Ok(ManagedHostStatus::cancelled(
                    final_remediations_list
                        .into_iter()
                        .map(|remediation| Change::from(remediation, None))
                        .collect(),
                ));
            };

            // Process the control-flow state safely outside the span tracking lifecycle
            match iteration_result {
                Ok(Some(remediations)) => {
                    if !remediations.is_empty() {
                        compliant = false;
                        final_remediations_list.extend(remediations);
                        would_change.extend(attribute.name.clone());
                    }
                }
                Ok(None) => {
                    compliant = false;
                    would_change.extend(attribute.name.clone());
                }
                Err(details) => {
                    return Err(details);
                }
            }
        }

        if compliant {
            Ok(ManagedHostStatus::compliant())
        } else {
            Ok(ManagedHostStatus::non_compliant(final_remediations_list))
        }
    }

    /// Apply the desired state: remediate every non-compliant attribute.
    ///
    /// This method assesses compliance and then automatically performs the necessary
    /// remediations to bring the host into the desired state. It will stop at the
    /// first failure unless all remediations are marked as allowed to fail.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::hosts::managed_host::ManagedHost;
    /// use regent_sdk::state::{DesiredState, Attribute};
    ///
    /// let mut host = /* create and connect host */;
    /// let desired_state = DesiredState::new()
    ///     .with_attribute(Attribute::service(/* ... */))
    ///     .build();
    ///
    /// let result = host.apply_desired_state(&desired_state).await.unwrap();
    ///
    /// if result.is_remediated() {
    ///     println!("Desired state applied successfully!");
    /// } else if result.is_failed() {
    ///     println!("Failed to apply the desired state");
    /// }
    /// ```
    ///
    /// Holds an **exclusive** host lock for the whole run, its own assessment
    /// included (see [`crate::hosts::lock`]): no other remediation and no assessment
    /// meanwhile. Fails with [`RegentError::HostBusy`] if the lock is not acquired
    /// in time.
    ///
    /// The details of the actions taken (often the output of a command) have the
    /// run's secrets redacted (see [`crate::secrets::redact`]).
    pub async fn apply_desired_state(
        &mut self,
        desired_state: &DesiredState,
    ) -> Result<ManagedHostStatus, RegentError> {
        self.apply_desired_state_cancellable(desired_state, &CancellationToken::new())
            .await
    }

    /// Same as [`ManagedHost::apply_desired_state`], but can be cancelled through `cancel`.
    ///
    /// Cancellation is **cooperative**: it is checked before each attribute and
    /// before each remediation action, never in the middle of one, so the host is
    /// never left halfway through an action. While waiting for the host lock, it
    /// stops at once. It then returns [`ManagedHostStatus::cancelled`] with the actions
    /// performed so far.
    pub async fn apply_desired_state_cancellable(
        &mut self,
        desired_state: &DesiredState,
        cancel: &CancellationToken,
    ) -> Result<ManagedHostStatus, RegentError> {
        let run_id = random_key();
        let span = run_span(&run_id, &self.id, Mode::Apply);
        self.apply_in_run(desired_state, cancel, &run_id)
            .instrument(span)
            .await
    }

    /// The apply run `run_id` (the caller provides the `run` span).
    pub(crate) async fn apply_in_run(
        &mut self,
        desired_state: &DesiredState,
        cancel: &CancellationToken,
        run_id: &str,
    ) -> Result<ManagedHostStatus, RegentError> {
        if !self.is_connected().await {
            return Err(RegentError::NotConnectedToHost);
        }

        let host_lock = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(ManagedHostStatus::cancelled(Vec::new())),
            lock = self.acquire_host_lock(HostLockMode::Exclusive) => lock?,
        };
        let result = self
            .apply_desired_state_locked(desired_state, cancel, run_id)
            .await;
        host_lock.release().await;
        result
    }

    pub(crate) async fn apply_desired_state_locked(
        &mut self,
        desired_state: &DesiredState,
        cancel: &CancellationToken,
        run_id: &str,
    ) -> Result<ManagedHostStatus, RegentError> {
        // Enable secret caching to ensure idempotency
        self.enable_secret_caching();

        let mut final_host_status = HostStatus::Compliant;
        let mut changes: Vec<Change> = Vec::new();

        let mut cancelled = false;
        let redactor = self.redactor();
        let live = self.live_context(run_id, Mode::Apply, &redactor);
        let live = live.as_ref();
        let emit = |event| {
            if let Some(live) = live {
                live.emit(event);
            }
        };

        let mut remediated: Vec<AttributeReport> = Vec::new();
        let mut changed_names: Vec<String> = Vec::new();
        self.check_runbooks(desired_state)?;
        let mut history = self.remediation_history.clone();

        let rendered: Vec<Result<Attribute, RegentError>> = desired_state
            .attributes
            .iter()
            .map(|attribute| attribute.consider_context(&self.context))
            .collect();
        let mut apply_pool = ApplyPool::new(
            self.answer_pool.as_ref(),
            rendered
                .iter()
                .map(|attribute| match attribute {
                    Ok(attribute) => PooledAttribute {
                        commands: attribute.pool_commands(&self.host_facts),
                        may_change_the_host: attribute.assessment_may_change_the_host(),
                    },
                    Err(_) => PooledAttribute {
                        commands: Vec::new(),
                        may_change_the_host: false,
                    },
                })
                .collect(),
        );

        for (index, (attribute, rendered)) in
            desired_state.attributes.iter().zip(rendered).enumerate()
        {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            let changed = &changed_names;
            let history_now = &history;
            let history_key = attribute.history_key(index);
            let pool = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cancelled = true;
                    break;
                }
                pool = apply_pool.at(index, &mut self.handler) => pool,
            };
            let mut pooled = PooledTransport::new(&mut self.handler, pool);

            let attribute_span = span!(Level::INFO, "attribute", attr_name = attribute.name());

            // Wrap the logic into an instrumented async block to facilitate tracing
            let iteration_result = async {
                emit(LiveEvent::AttributeStarted {
                    index,
                    name: attribute.name(),
                });
                let mut handler = LiveHandler::new(&mut pooled, live);
                match rendered {
                    Ok(context_aware_attribute) => {
                        let timeout_duration = context_aware_attribute.timeout();

                        let Some(assessment) = assess_retrying(
                            &context_aware_attribute,
                            &mut handler,
                            &self.host_facts,
                            &self.secret_providers,
                            cancel,
                        )
                        .await
                        else {
                            return Ok(LoopControl::Cancelled {
                                actions: Vec::new(),
                            });
                        };
                        let assessment = with_triggered(
                            assessment,
                            context_aware_attribute.triggered(changed),
                        );
                        match assessment {
                            Ok(attribute_compliance) => {
                                match attribute_compliance {
                                    AttributeComplianceAssessment::Compliant => {
                                        info!(target: "run", "Compliant");
                                        emit(LiveEvent::AttributeAssessed {
                                            index,
                                            verdict: AttributeVerdict::Compliant,
                                        });
                                        // Return progress updates back to the parent collector
                                        Ok(LoopControl::Continue)
                                    }
                                    AttributeComplianceAssessment::NonCompliant(remediations) => {
                                        let redaction = redactor.snapshot().await;
                                        warn!(target: "run", remediations = redaction.debug(&remediations.remediations()), "Not compliant");
                                        emit(LiveEvent::AttributeAssessed {
                                            index,
                                            verdict: AttributeVerdict::NonCompliant {
                                                remediations: remediations.remediations().len(),
                                            },
                                        });

                                        let check_output = match remediations.iter().next() {
                                            Some(Remediation::Runbook(operation)) => operation.check_output.clone(),
                                            _ => None,
                                        };
                                        if let Some(reached) = history_now.limited(
                                            &history_key,
                                            context_aware_attribute.remediation_limit(),
                                        ) {
                                            warn!(target: "run", limit = reached.limit, failures = reached.failures, "Remediation limit reached, not remediated");
                                            emit(LiveEvent::RemediationLimitReached {
                                                index,
                                                limit: reached.clone(),
                                            });
                                            return Ok(LoopControl::Limited {
                                                limit: reached,
                                                check_output,
                                            });
                                        }

                                        let mut local_failed = false;
                                        let mut local_actions = Vec::new();
                                        let mut local_runbook = None;

                                        handler.forget_answers();
                                        for remediation in remediations.iter() {
                                            // Cooperative cancellation: between actions only
                                            if cancel.is_cancelled() {
                                                return Ok(LoopControl::Cancelled {
                                                    actions: local_actions,
                                                });
                                            }

                                            let redaction = match live {
                                                Some(live) => live.redaction().await,
                                                None => redactor.snapshot().await,
                                            };
                                            let remediation_span = span!(Level::INFO, "remediation", action = redaction.debug(remediation));

                                            if let Remediation::Runbook(operation) = remediation {
                                                let Some(runbook) = runbook::find(&self.runbooks, &operation.runbook) else {
                                                    return Err(RegentError::IncoherentDesiredState(format!("no runbook named {}", operation.runbook)));
                                                };
                                                if runbook.from == RunFrom::Runner && !(self.runner_runbooks || self.runner_delegate.is_some()) {
                                                    let reason = format!("runbook {} needs a runner (From: Runner)", runbook.name);
                                                    warn!(target: "run", reason, "Remediation refused");
                                                    return Ok(LoopControl::Refused {
                                                        reason,
                                                        check_output,
                                                    });
                                                }
                                            }
                                            emit(LiveEvent::RemediationStarted {
                                                index,
                                                remediation: remediation.clone(),
                                            });
                                            let remediation_result = match remediation {
                                                Remediation::Runbook(operation) => {
                                                    let runbook = runbook::find(&self.runbooks, &operation.runbook)
                                                        .cloned()
                                                        .ok_or_else(|| RegentError::IncoherentDesiredState(format!("no runbook named {}", operation.runbook)))?;
                                                    let report = runbook_in_run(
                                                        &mut handler,
                                                        &RunbookSite {
                                                            host_id: &self.id,
                                                            vars: &self.vars,
                                                            template: &self.context,
                                                            host_facts: &self.host_facts,
                                                            secrets: &self.secret_providers,
                                                            run_id,
                                                            live,
                                                            redactor: &redactor,
                                                            cancel,
                                                            delegate: self.runner_delegate.as_deref(),
                                                        },
                                                        &runbook,
                                                        &operation.inputs,
                                                        RunbookTrigger::Remediation {
                                                            attribute: operation.attribute.clone(),
                                                        },
                                                        operation.check_output.clone(),
                                                        Some(index),
                                                    )
                                                    .instrument(remediation_span.clone())
                                                    .await;
                                                    let outcome = if report.succeeded() {
                                                        InternalOperationOutcome::Success(Some(report.summary()))
                                                    } else {
                                                        InternalOperationOutcome::Failure(report.summary())
                                                    };
                                                    local_runbook = Some(report);
                                                    Ok(outcome)
                                                }
                                                _ => {
                                                    remediation
                                                        .apply_desired_state(
                                                            &mut handler,
                                                            &self.host_facts,
                                                            &self.secret_providers,
                                                            timeout_duration,
                                                        )
                                                        .instrument(remediation_span.clone())
                                                        .await
                                                }
                                            };

                                            // Secrets resolved by the remediation itself included
                                            let redaction = redactor.snapshot().await;
                                            let remediation_result = remediation_result
                                                .map(|outcome| redaction.outcome(outcome));

                                            let _remediation_span_guard = remediation_span.enter();
                                            emit(LiveEvent::RemediationFinished {
                                                index,
                                                outcome: remediation_result.as_ref().ok().cloned(),
                                            });

                                            match remediation_result {
                                                Ok(internal_operation_outcome) => {
                                                    local_actions.push(Change::from(
                                                        remediation.clone(),
                                                        Some(internal_operation_outcome.clone()),
                                                    ));

                                                    match &internal_operation_outcome {
                                                        InternalOperationOutcome::Success(details) => {
                                                            info!(target: "run", remediation_outcome = "Success", details = details.clone().unwrap_or("none".to_string()));
                                                        }
                                                        InternalOperationOutcome::AllowedFailure(details) => {
                                                            info!(target: "run", remediation_outcome = "AllowedFailure", details);
                                                        }
                                                        InternalOperationOutcome::Failure(details) => {
                                                            local_failed = true;
                                                            warn!(remediation_outcome = "Failure", details);
                                                            // Break the local remediation sub-loop
                                                            break;
                                                        }
                                                    }
                                                }
                                                Err(details) => {
                                                    warn!(error = redaction.apply(&details.to_string()), "Failed to apply remediation");
                                                    return Err(details);
                                                }
                                            }
                                        }

                                        if local_failed || !context_aware_attribute.rechecks() {
                                            return Ok(LoopControl::Remediated {
                                                failed: local_failed,
                                                actions: local_actions,
                                                recheck: None,
                                                runbook: local_runbook,
                                                check_output,
                                            });
                                        }
                                        let Some(recheck) = assess_retrying(
                                            &context_aware_attribute,
                                            &mut handler,
                                            &self.host_facts,
                                            &self.secret_providers,
                                            cancel,
                                        )
                                        .await
                                        else {
                                            return Ok(LoopControl::Cancelled {
                                                actions: local_actions,
                                            });
                                        };
                                        let redaction = redactor.snapshot().await;
                                        let verdict = match recheck {
                                            Ok(AttributeComplianceAssessment::Compliant) => {
                                                AttributeVerdict::Compliant
                                            }
                                            Ok(AttributeComplianceAssessment::NonCompliant(remediations)) => {
                                                AttributeVerdict::NonCompliant {
                                                    remediations: remediations.len(),
                                                }
                                            }
                                            Ok(AttributeComplianceAssessment::NonCompliantFatal(details)) => {
                                                AttributeVerdict::NonCompliantFatal {
                                                    details: redaction.apply(&details),
                                                }
                                            }
                                            Err(details) => AttributeVerdict::Failed {
                                                error: redaction.apply(&details.to_string()),
                                            },
                                        };
                                        let fixed = verdict == AttributeVerdict::Compliant;
                                        if fixed {
                                            info!(target: "run", "Compliant after remediation");
                                        } else {
                                            warn!(target: "run", verdict = ?verdict, "Still not compliant after remediation");
                                        }
                                        emit(LiveEvent::AttributeRechecked {
                                            index,
                                            verdict: verdict.clone(),
                                        });
                                        Ok(LoopControl::Remediated {
                                            failed: !fixed,
                                            actions: local_actions,
                                            recheck: Some(verdict),
                                            runbook: local_runbook,
                                            check_output,
                                        })
                                    }
                                    AttributeComplianceAssessment::NonCompliantFatal(details) => {
                                        let details = redactor.snapshot().await.apply(&details);
                                        let left = context_aware_attribute.is_check();
                                        if left {
                                            warn!(target: "run", details, "Not compliant, no remediation to run");
                                        } else {
                                            error!(target: "run", details, "Not compliant and no remediation possible");
                                        }
                                        emit(LiveEvent::AttributeAssessed {
                                            index,
                                            verdict: AttributeVerdict::NonCompliantFatal { details: details.clone() },
                                        });
                                        if left {
                                            Ok(LoopControl::LeftNonCompliant { check_output: details })
                                        } else {
                                            Ok(LoopControl::Fatal)
                                        }
                                    }
                                }
                            }
                            Err(details) => {
                                let error = redactor.snapshot().await.apply(&details.to_string());
                                warn!(reason = error, "Failed assessment");
                                emit(LiveEvent::AttributeAssessed {
                                    index,
                                    verdict: AttributeVerdict::Failed { error },
                                });
                                Err(details)
                            }
                        }
                    }
                    Err(details) => {
                        let redaction = redactor.snapshot().await;
                        let content = match &details {
                            RegentError::FailureToConsiderContext(content) => redaction.apply(content),
                            _ => redaction.debug(&details),
                        };
                        error!("{}", content);
                        emit(LiveEvent::AttributeAssessed {
                            index,
                            verdict: AttributeVerdict::Failed { error: content },
                        });
                        Err(details)
                    }
                }
            }
            .instrument(attribute_span) // <-- Seamlessly maintains 'attribute' tracing span across everything
            .await;

            let outdated = pooled.is_forgotten();
            let remediated_now = matches!(
                iteration_result,
                Ok(LoopControl::Remediated {
                    failed: _,
                    actions: _,
                    recheck: _,
                    runbook: _,
                    check_output: _,
                })
            );
            apply_pool.done(index, remediated_now, outdated);

            // Process loop control and state changes outside of the tracing block context
            match iteration_result {
                Ok(LoopControl::Continue) => {
                    history.reset(&history_key);
                }
                Ok(LoopControl::Cancelled { actions: done }) => {
                    changes.extend(done);
                    cancelled = true;
                    break;
                }
                Ok(LoopControl::Fatal) => {
                    final_host_status = HostStatus::Failed;
                }
                Ok(LoopControl::LeftNonCompliant { check_output }) => {
                    if !matches!(final_host_status, HostStatus::Failed) {
                        final_host_status = HostStatus::NonCompliant;
                    }
                    let mut report = AttributeReport::new(index, attribute.name());
                    report.check_output = Some(check_output);
                    remediated.push(report);
                }
                Ok(LoopControl::Limited {
                    limit,
                    check_output,
                }) => {
                    if !matches!(final_host_status, HostStatus::Failed) {
                        final_host_status = HostStatus::NonCompliant;
                    }
                    let mut report = AttributeReport::new(index, attribute.name());
                    report.check_output = check_output;
                    report.remediation_limit_reached = Some(limit);
                    remediated.push(report);
                }
                Ok(LoopControl::Refused {
                    reason,
                    check_output,
                }) => {
                    if !matches!(final_host_status, HostStatus::Failed) {
                        final_host_status = HostStatus::NonCompliant;
                    }
                    let mut report = AttributeReport::new(index, attribute.name());
                    report.check_output = check_output;
                    report.refused = Some(reason);
                    remediated.push(report);
                }
                Ok(LoopControl::Remediated {
                    failed,
                    actions: done,
                    recheck,
                    runbook,
                    check_output,
                }) => {
                    changes.extend(done);
                    let mut report = AttributeReport::new(index, attribute.name());
                    report.recheck = recheck;
                    report.runbook = runbook;
                    report.check_output = check_output;
                    remediated.push(report);
                    if failed {
                        history.failed(&history_key, chrono::Utc::now());
                        final_host_status = HostStatus::Failed;
                        break;
                    }
                    history.reset(&history_key);
                    if matches!(final_host_status, HostStatus::Compliant) {
                        final_host_status = HostStatus::Remediated;
                    }
                    changed_names.extend(attribute.name.clone());
                }
                Err(details) => {
                    return Err(details);
                }
            }
        }

        if cancelled {
            info!(target: "run", "Remediation cancelled");
            emit(LiveEvent::Cancelled);
            return Ok(ManagedHostStatus::cancelled(changes)
                .with_attributes(remediated)
                .with_remediation_history(history));
        }

        let status = match final_host_status {
            HostStatus::Compliant => ManagedHostStatus::compliant(),
            HostStatus::Failed => ManagedHostStatus::failed(changes),
            HostStatus::NonCompliant => ManagedHostStatus::left_non_compliant(changes),
            _ => ManagedHostStatus::remediated(changes),
        };
        Ok(status
            .with_attributes(remediated)
            .with_remediation_history(history))
    }
}

/// What a runbook run needs from its host and run.
struct RunbookSite<'a> {
    host_id: &'a str,
    vars: &'a BTreeMap<String, String>,
    template: &'a tera::Context,
    host_facts: &'a Option<HostFacts>,
    secrets: &'a Option<SecretProvidersPool>,
    run_id: &'a str,
    live: Option<&'a LiveContext>,
    redactor: &'a Redactor,
    cancel: &'a CancellationToken,
    delegate: Option<&'a dyn RunnerDelegate>,
}

/// Run `runbook`: `From: Host` through `host` (the host's transport, live
/// view included), `From: Runner` on this machine or by the delegate.
async fn runbook_in_run<H: Transport>(
    host: &mut H,
    site: &RunbookSite<'_>,
    runbook: &Runbook,
    inputs: &BTreeMap<String, InputValue>,
    trigger: RunbookTrigger,
    check_output: Option<String>,
    attribute_index: Option<usize>,
) -> RunbookReport {
    let invocation = runbook::run::Invocation {
        runbook,
        inputs,
        trigger,
        check_output,
        host_id: site.host_id,
        run_id: site.run_id,
        vars: site.vars,
        template: site.template,
        attribute_index,
    };
    match runbook.from {
        RunFrom::Host => {
            runbook::run::run(
                invocation,
                host,
                runbook::run::host_target(site.host_facts),
                site.host_facts,
                site.secrets,
                site.live,
                site.redactor,
                site.cancel,
            )
            .await
        }
        RunFrom::Runner => match site.delegate {
            Some(delegate) => {
                let request = RunnerRunbookRequest {
                    run_id: site.run_id.to_string(),
                    runbook: runbook.name.clone(),
                    attribute: match (&invocation.trigger, attribute_index) {
                        (RunbookTrigger::Remediation { attribute }, Some(index)) => {
                            Some(AttributeRef {
                                index,
                                name: attribute.clone(),
                            })
                        }
                        _ => None,
                    },
                    check_output: invocation.check_output.clone(),
                };
                tokio::select! {
                    biased;
                    _ = site.cancel.cancelled() => {
                        let mut report = RunbookReport::refused(
                            &runbook.name,
                            runbook.from,
                            invocation.trigger.clone(),
                            "cancelled while the runner ran it",
                        );
                        report.cancelled = true;
                        report
                    }
                    report = delegate.run(request) => report,
                }
            }
            None => {
                let mut local = LocalTransport::from(WhichUser::CurrentUser);
                let mut handler = LiveHandler::new(&mut local, site.live);
                runbook::run::run(
                    invocation,
                    &mut handler,
                    runbook::run::runner_target(),
                    &None,
                    site.secrets,
                    site.live,
                    site.redactor,
                    site.cancel,
                )
                .await
            }
        },
    }
}

/// Trait for types that can assess compliance of a host.
///
/// Implement this trait for custom attribute types that need to check
/// whether a host is compliant with a specific configuration.
///
/// # Type Parameters
///
/// * `Handler` - The type of host handler
pub trait AssessCompliance<Handler: Transport> {
    /// Assess whether the host is compliant.
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError>;
}

/// Trait for types that can perform remediation to apply the desired state.
///
/// Implement this trait for custom remediation types that need to make
/// changes to a host to bring it into compliance.
///
/// # Type Parameters
///
/// * `Handler` - The type of host handler
pub trait ApplyDesiredState<Handler: Transport> {
    /// Perform remediation on the host.
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError>;
}

/// Trait for types that have a default timeout.
///
/// Implement this trait for operations that should have a configurable timeout.
pub trait Timeout {
    /// Get the default timeout for this operation.
    fn default_timeout(&self) -> Duration;
}

/// Default wait between two assessments of an attribute's `Retries`.
pub const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Trait for attributes whose assessment may be retried (`Retries`).
///
/// Override `default_delay` where the usual time to converge differs from
/// [`DEFAULT_RETRY_DELAY`] (a package manager lock, a slow service start…);
/// the attribute's `Delay` still wins.
pub trait RetryDelay {
    fn default_delay(&self) -> Duration {
        DEFAULT_RETRY_DELAY
    }
}

/// Outcome of an attribute-level operation.
///
/// This enum represents the possible results of assessing and/or remediating
/// a single attribute on a host.
///
/// # Variants
///
/// - `Compliant`: The attribute was already compliant
/// - `NonCompliant`: The attribute was not compliant, with list of required remediations
/// - `Failed`: Attempt to apply the desired state failed
/// - `RemediatedWithAllowedFailure`: Desired state applied but with allowed failures
/// - `Remediated`: Compliance successfully reached with list of actions taken
#[derive(Serialize, Deserialize)]
pub enum AttributeLevelOperationOutcome {
    /// The attribute was already compliant.
    Compliant,
    /// The attribute was not compliant.
    ///
    /// Contains the list of remediations that would be needed to apply the desired state.
    NonCompliant(Vec<Remediation>),
    /// Attempt to apply the desired state failed.
    ///
    /// Contains the failure outcome.
    Failed(InternalOperationOutcome),
    /// Desired state applied but with allowed failures.
    ///
    /// Some remediations failed but were marked as allowed to fail.
    RemediatedWithAllowedFailure(InternalOperationOutcome),
    /// Compliance successfully reached.
    ///
    /// Contains the list of remediations performed and their outcomes.
    Remediated(Vec<(Remediation, InternalOperationOutcome)>),
}

/// Outcome of an internal API call (remediation execution).
///
/// This enum represents the result of executing a single remediation action.
///
/// # Variants
///
/// - `Success`: The remediation succeeded, with optional details
/// - `Failure`: The remediation failed, with error details
/// - `AllowedFailure`: The remediation failed but was allowed to fail
#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum InternalOperationOutcome {
    /// The remediation succeeded.
    ///
    /// Contains optional details about the success.
    Success(Option<String>),
    /// The remediation failed.
    ///
    /// Contains error details.
    Failure(String),
    /// The remediation failed but was marked as allowed to fail.
    ///
    /// This allows for "best effort" compliance where some failures are acceptable.
    AllowedFailure(String),
}

/// Add to an Apply's assessment the reload / restart `triggered` by earlier
/// attributes remediated in this run (`RestartOn` / `ReloadOn`); nothing is
/// added when the service is started or restarted anyway.
fn with_triggered(
    assessment: Result<AttributeComplianceAssessment, RegentError>,
    triggered: Option<(Remediation, Vec<String>)>,
) -> Result<AttributeComplianceAssessment, RegentError> {
    let Some((remediation, by)) = triggered else {
        return assessment;
    };
    let mut remediations = match assessment {
        Ok(AttributeComplianceAssessment::Compliant) => Vec::new(),
        Ok(AttributeComplianceAssessment::NonCompliant(list)) => list.into_inner(),
        other => return other,
    };
    let starts = remediations.iter().any(|r| {
        matches!(r, Remediation::Service(operation) if matches!(
            operation.operation,
            ServiceInternalOperation::Start(_) | ServiceInternalOperation::Restart(_)
        ))
    });
    if !starts {
        info!(target: "run", triggered_by = ?by, remediation = remediation.display(), "Due after a change in this run");
        remediations.push(remediation);
    }
    RemediationsList::from(remediations).map(AttributeComplianceAssessment::NonCompliant)
}

/// Assess `attribute`, again up to `Retries` times (`Delay` apart) while it
/// is not compliant; `None` when cancelled during a delay.
async fn assess_retrying<H: Transport>(
    attribute: &Attribute,
    transport: &mut H,
    host_facts: &Option<HostFacts>,
    secret_providers: &Option<SecretProvidersPool>,
    cancel: &CancellationToken,
) -> Option<Result<AttributeComplianceAssessment, RegentError>> {
    let mut left = attribute.retries();
    loop {
        let result = Box::pin(attribute.assess(transport, host_facts, secret_providers)).await;
        if matches!(result, Ok(AttributeComplianceAssessment::Compliant)) || left == 0 {
            return Some(result);
        }
        left -= 1;
        transport.forget_answers();
        debug!(target: "run", retries_left = left, "Not compliant yet, assessing again");
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep(attribute.delay()) => {}
        }
    }
}

// Internal state tracking helper for out-of-span control flow
enum LoopControl {
    Continue,
    Remediated {
        failed: bool,
        actions: Vec<Change>,
        recheck: Option<AttributeVerdict>,
        runbook: Option<RunbookReport>,
        check_output: Option<String>,
    },
    /// The remediation limit is reached: not remediated, not failed.
    Limited {
        limit: crate::runbook::LimitReached,
        check_output: Option<String>,
    },
    /// The remediation may not run here (a runner's runbook, no runner).
    Refused {
        reason: String,
        check_output: Option<String>,
    },
    /// Cancellation seen between two actions; carries the actions already done
    Cancelled {
        actions: Vec<Change>,
    },
    Fatal,
    /// A check failed: nothing to run, the host stays non-compliant.
    LeftNonCompliant {
        check_output: String,
    },
}

#[cfg(test)]
mod triggered_tests {
    use super::*;
    use crate::state::attribute::system::service::ServiceOperation;

    fn service(operation: ServiceInternalOperation) -> Remediation {
        Remediation::Service(ServiceOperation::new(operation, Become::None))
    }

    fn reload() -> Option<(Remediation, Vec<String>)> {
        Some((
            service(ServiceInternalOperation::Reload("nginx".into())),
            vec!["config".into()],
        ))
    }

    fn remediations(assessment: Result<AttributeComplianceAssessment, RegentError>) -> Vec<String> {
        match assessment {
            Ok(AttributeComplianceAssessment::NonCompliant(list)) => {
                list.iter().map(Remediation::display).collect()
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_compliant_service_gets_the_reload() {
        let merged = with_triggered(Ok(AttributeComplianceAssessment::Compliant), reload());
        assert_eq!(remediations(merged), ["Reload service nginx"]);
    }

    #[test]
    fn a_service_being_started_needs_no_reload() {
        let start = RemediationsList::from(vec![service(ServiceInternalOperation::Start(
            "nginx".into(),
        ))])
        .unwrap();
        let merged = with_triggered(
            Ok(AttributeComplianceAssessment::NonCompliant(start)),
            reload(),
        );
        assert_eq!(remediations(merged), ["Start service nginx"]);
    }

    #[test]
    fn other_remediations_keep_the_reload() {
        let enable = RemediationsList::from(vec![service(ServiceInternalOperation::Enable(
            "nginx".into(),
        ))])
        .unwrap();
        let merged = with_triggered(
            Ok(AttributeComplianceAssessment::NonCompliant(enable)),
            reload(),
        );
        assert_eq!(remediations(merged).len(), 2);
    }

    #[test]
    fn nothing_triggered_changes_nothing() {
        assert!(matches!(
            with_triggered(Ok(AttributeComplianceAssessment::Compliant), None),
            Ok(AttributeComplianceAssessment::Compliant)
        ));
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/hosts__managed_host.rs"]
mod proto_conv;
