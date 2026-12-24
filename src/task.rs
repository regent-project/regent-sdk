//! Task distribution module
//!
//! This module provides the [`RegentTask`] type for distributing configuration management
//! workloads across multiple workers. A `RegentTask` is a self-contained unit of work
//! that can be serialized and sent across a network (via gRPC, AMQP, REST, etc.) to be
//! processed by a worker node.
//!
//! ## Idempotency: Attribute-level vs Task-level
//!
//! Regent SDK implements idempotency at two distinct levels:
//!
//! - **Attribute-level idempotency**: Is the host compliant with its desired state, as described by its attributes ?
//!
//! - **Task-level idempotency**: Has this task already been executed, meaning has this host compliance already been checked/fixed by some other worker ? The idempotency key in [`RegentTask`] is a helper that allows external middleware to implement task-level idempotency. If the same task is delivered multiple times (due to network retries, message queue redelivery, etc.), external systems can use this key to deduplicate the task execution. Note: **The regent-sdk crate itself does not handle task idempotency** — it only provides the key. You must implement deduplication logic in your message queue, API gateway, or other middleware.
//!

use crate::engine::{self, EngineInfo, EngineKind, EngineSettings, EngineState, RunContext};
use crate::hosts::live::{LiveMode, LiveSink};
use crate::hosts::managed_host::run_span;
use crate::secrets::SecretProvidersPool;
use crate::state::compliance::ManagedHostStatus;
use crate::{error::RegentError, hosts::managed_host::ManagedHostBuilder};

use chrono::{DateTime, Utc};
use nanoid::nanoid;
use serde::{Deserialize, Serialize};

use crate::hosts::managed_host::ManagedHost;
use crate::hosts::transports::Handler;
use crate::runbook::{
    RemediationHistory, RunFrom, Runbook, RunbookCall, RunbookReport, RunbookTrigger,
    RunnerDelegate, RunnerRunbookRequest,
};
use crate::state::DesiredState;
use crate::{LocalTransport, WhichUser};
/// Cancellation signal accepted by [`RegentTask::run_with_cancellation`]
/// (re-exported from `tokio-util`, so callers need no extra dependency).
pub use tokio_util::sync::CancellationToken;
use tracing::Instrument;

/// A unit of work for distributed configuration management: one host, one
/// engine's desired state ([`EngineState`], see [`crate::engine`]), one mode.
///
/// # Example
/// ```no_run
/// # use regent_sdk::task::{RegentTask, Mode};
/// # use regent_sdk::hosts::managed_host::ManagedHostBuilder;
/// # use regent_sdk::state::DesiredState;
/// # use regent_sdk::hosts::transports::{Connection, TargetUser};
/// let host_builder = ManagedHostBuilder::new(
///     "server-01",
///     "192.168.1.100:22",
///     Some(Connection::Localhost(TargetUser::current_user())),
/// );
///
/// let desired_state = DesiredState::new();
/// let task = RegentTask::from(host_builder, desired_state, Mode::Assess);
/// ```
#[derive(Serialize, Deserialize, Clone)]
pub struct RegentTask {
    managed_host_builder: ManagedHostBuilder,
    state: EngineState,
    mode: Mode,
    idempotency_key: String,
    /// The runbooks its attributes name (`Remediate: !Runbook`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    runbooks: Vec<Runbook>,
    /// Remediation failure counts of earlier Applies (see
    /// [`crate::runbook::history`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remediation_history: Option<RemediationHistory>,
    /// Set for a task running this runbook on its own (see [`RegentTask::runbook`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runbook_run: Option<RunbookCall>,
    /// `From: Runner` runbooks refused on the machine running the task;
    /// not serialized.
    #[serde(skip)]
    runner_runbooks_refused: bool,
    /// Where `From: Runner` runbooks go instead (D65); not serialized.
    #[serde(skip)]
    runner_delegate: Option<std::sync::Arc<dyn RunnerDelegate>>,
    /// Live mode of the run (see [`crate::hosts::live`]); not serialized.
    #[serde(skip)]
    live: Option<LiveMode>,
    /// Engine settings of the machine running the task; not serialized.
    #[serde(skip)]
    engine_settings: EngineSettings,
}

impl RegentTask {
    /// Create a new `RegentTask` from a host builder, a desired state of any engine
    /// (a [`DesiredState`](crate::DesiredState) for the embedded engine, an
    /// [`AnsibleState`](crate::engine::ansible::AnsibleState), or an [`EngineState`]),
    /// and a mode.
    /// Returns a new `RegentTask` with a randomly generated idempotency key for task-level idempotency.
    /// This allows external systems to detect and skip duplicate task deliveries.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::task::{RegentTask, Mode};
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    /// use regent_sdk::state::DesiredState;
    /// use regent_sdk::hosts::transports::{Connection, TargetUser};
    ///
    /// let host_builder = ManagedHostBuilder::new(
    ///     "my-host",
    ///     "localhost",
    ///     Some(Connection::Localhost(TargetUser::current_user())),
    /// );
    ///
    /// let desired_state = DesiredState::new();
    /// let task = RegentTask::from(host_builder, desired_state, Mode::Assess);
    /// ```
    pub fn from(
        managed_host_builder: ManagedHostBuilder,
        state: impl Into<EngineState>,
        mode: Mode,
    ) -> Self {
        Self {
            managed_host_builder,
            state: state.into(),
            mode,
            idempotency_key: random_key(),
            runbooks: Vec::new(),
            remediation_history: None,
            runbook_run: None,
            runner_runbooks_refused: false,
            runner_delegate: None,
            live: None,
            engine_settings: EngineSettings::default(),
        }
    }

    /// A task running the runbook `call` names on its own, under the exclusive
    /// host lock (an Apply, whatever the runbook does). `runbooks` must hold it.
    /// Its report's status is `Remediated` when the runbook succeeded, else
    /// `Failed` (or `Cancelled`), with the [`RunbookReport`] in
    /// [`ManagedHostStatus::runbook`].
    pub fn runbook(
        managed_host_builder: ManagedHostBuilder,
        call: RunbookCall,
        runbooks: Vec<Runbook>,
    ) -> Self {
        let mut task = Self::from(managed_host_builder, DesiredState::new(), Mode::Apply)
            .with_runbooks(runbooks);
        task.runbook_run = Some(call);
        task
    }

    /// The runbook this task runs on its own, if it is a runbook task.
    pub fn runbook_run(&self) -> Option<&RunbookCall> {
        self.runbook_run.as_ref()
    }

    /// The runbooks its attributes name, kept without their documentation
    /// ([`Runbook::without_documentation`]).
    pub fn with_runbooks(mut self, runbooks: Vec<Runbook>) -> Self {
        self.runbooks = runbooks
            .into_iter()
            .map(Runbook::without_documentation)
            .collect();
        self
    }

    pub fn runbooks(&self) -> &[Runbook] {
        &self.runbooks
    }

    /// The remediation failure counts of earlier Applies; the report's
    /// status gives the new ones.
    pub fn with_remediation_history(mut self, history: RemediationHistory) -> Self {
        self.remediation_history = Some(history);
        self
    }

    /// Refuse `From: Runner` runbooks (where nothing plays the runner's part,
    /// e.g. regops on its own). Not serialized.
    pub fn refuse_runner_runbooks(&mut self) {
        self.runner_runbooks_refused = true;
    }

    /// Hand `From: Runner` runbooks to `delegate` (an agent asking the runner
    /// that sent its task, D65); wins over
    /// [`RegentTask::refuse_runner_runbooks`]. Not serialized.
    pub fn delegate_runner_runbooks(&mut self, delegate: std::sync::Arc<dyn RunnerDelegate>) {
        self.runner_delegate = Some(delegate);
    }

    /// On the runner that sent this task to an agent: run the `From: Runner`
    /// runbook the agent asks for (D65). What runs comes from this task only
    /// (the runbook, its inputs, the host's vars); the request only says which
    /// call of the task and the check's output. A request this task does not
    /// allow gives a refused report.
    pub async fn run_runner_runbook(
        &self,
        request: &RunnerRunbookRequest,
        optional_secret_provider: Option<SecretProvidersPool>,
        live: Option<LiveSink>,
        cancel: CancellationToken,
    ) -> RunbookReport {
        let (call, trigger, index) = match self.runner_call(request) {
            Ok(found) => found,
            Err(why) => {
                return RunbookReport::refused(
                    &request.runbook,
                    RunFrom::Runner,
                    RunbookTrigger::Direct,
                    why,
                );
            }
        };
        let Some(runbook) = crate::runbook::find(&self.runbooks, &call.name) else {
            return RunbookReport::refused(
                &call.name,
                RunFrom::Runner,
                trigger,
                format!("no runbook named {} in the task", call.name),
            );
        };
        if runbook.from != RunFrom::Runner {
            return RunbookReport::refused(
                &call.name,
                runbook.from,
                trigger,
                format!("runbook {} does not run From: Runner", call.name),
            );
        }
        let mut stand_in = ManagedHost::new(
            self.managed_host_builder.id.clone(),
            &self.managed_host_builder.id,
            Handler::localhost(LocalTransport::from(WhichUser::CurrentUser)),
            self.managed_host_builder.host_vars.clone(),
            None,
            optional_secret_provider,
        );
        if self.live.is_some() || live.is_some() {
            stand_in.enable_live(live);
        }
        stand_in
            .run_runner_runbook_here(
                runbook,
                &call.inputs,
                trigger,
                request.check_output.clone(),
                index,
                &self.idempotency_key,
                &cancel,
            )
            .await
    }

    fn runner_call(
        &self,
        request: &RunnerRunbookRequest,
    ) -> Result<(RunbookCall, RunbookTrigger, Option<usize>), String> {
        let Some(attribute) = &request.attribute else {
            return match &self.runbook_run {
                Some(call) if call.name == request.runbook => {
                    Ok((call.clone(), RunbookTrigger::Direct, None))
                }
                _ => Err(format!(
                    "this task does not run runbook {} on its own",
                    request.runbook
                )),
            };
        };
        let EngineState::Embedded(state) = &self.state else {
            return Err("this task has no attributes".to_string());
        };
        let Some(found) = state.attributes.get(attribute.index) else {
            return Err(format!("this task has no attribute #{}", attribute.index));
        };
        let Some(call) = found
            .runbook_calls()
            .into_iter()
            .find(|call| call.name == request.runbook)
        else {
            return Err(format!(
                "attribute #{} ({}) does not call runbook {}",
                attribute.index,
                found.name(),
                request.runbook
            ));
        };
        Ok((
            call.clone(),
            RunbookTrigger::Remediation {
                attribute: found.name(),
            },
            Some(attribute.index),
        ))
    }

    /// Set the engine settings of the machine running the task (e.g. where the
    /// Ansible engine keeps its content cache). Not part of the task's serialized
    /// form: a worker receiving a task sets its own.
    pub fn set_engine_settings(&mut self, settings: EngineSettings) {
        self.engine_settings = settings;
    }

    /// Turn the live mode on for the runs of this task (see [`crate::hosts::live`]):
    /// the run reports what it does as tracing events and, if `sink` is given, as
    /// [`LiveUpdate`](crate::hosts::live::LiveUpdate)s whose `run_id` is the task's
    /// idempotency key. The outcome is the same either way.
    ///
    /// Not part of the task's serialized form: a worker receiving a task turns it
    /// on itself.
    ///
    /// ```no_run
    /// # use regent_sdk::task::{Mode, RegentTask};
    /// # use regent_sdk::hosts::live::LiveSink;
    /// # async fn example(mut task: RegentTask) {
    /// let (sink, mut updates) = LiveSink::channel(1024);
    /// task.enable_live(Some(sink));
    /// let forwarder = tokio::spawn(async move {
    ///     while let Some(update) = updates.recv().await {
    ///         // e.g. publish it; `update.run_id == task's idempotency key`
    ///     }
    /// });
    /// let result = task.run(None).await;
    /// task.disable_live(); // drops the sink: the forwarder ends
    /// forwarder.await.unwrap();
    /// # }
    /// ```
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

    /// Get the task-level idempotency key for this task.
    ///
    /// This key is a unique identifier that enables task-level idempotency. When the same
    /// task is delivered multiple times to a worker, external systems can use this key to
    /// deduplicate the execution. Note: this is separate from attribute-level idempotency,
    /// which ensures each configuration change is safely repeatable
    ///
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// Let the caller choose the idempotency key.
    ///
    /// Useful when several producers may create the same logical task (e.g. replicated
    /// schedulers firing the same recurring rule): deriving the key deterministically
    /// lets consumers deduplicate them.
    ///
    /// # Choosing a key
    ///
    /// Two producers must derive the **same** key for the same logical task, and
    /// **different** keys for tasks that must both run. Build it only from facts every
    /// producer agrees on (host id, mode, rule or order id, scheduled time, …) and never
    /// from producer-local data (replica name, process id, `Utc::now()` at firing time,
    /// random values). Including the host id and the mode keeps keys from colliding
    /// across hosts and between `Assess` and `Apply`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use chrono::{DateTime, Utc};
    /// use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    /// use regent_sdk::state::DesiredState;
    /// use regent_sdk::task::{Mode, RegentTask};
    ///
    /// let web_01 = ManagedHostBuilder::new("web-01", "10.0.0.1:22", None);
    ///
    /// // 1. Recurring rule: host + rule + scheduled slot. Every replica computes the
    /// //    same slot from the rule's period, whatever the instant it actually fires.
    /// //    Rule "rule-42": assess web-01 every 10 minutes.
    /// let period_secs: i64 = 600;
    /// let now = Utc::now().timestamp();
    /// let slot = DateTime::<Utc>::from_timestamp(now - now.rem_euclid(period_secs), 0).unwrap();
    /// let recurring = RegentTask::from(web_01.clone(), DesiredState::new(), Mode::Assess)
    ///     .with_idempotency_key(format!("web-01:assess:rule-42:{}", slot.to_rfc3339()));
    /// // e.g. "web-01:assess:rule-42:2026-11-01T10:00:00+00:00"
    ///
    /// // 2. User order: the id of the request that triggered the task, generated once
    /// //    on the client side. A double click or a resubmit after a timeout reuses it.
    /// let order_id = "01JBX4Z8Q7R3V2K9M5N6P0T1WS";
    /// let user_order = RegentTask::from(web_01.clone(), DesiredState::new(), Mode::Apply)
    ///     .with_idempotency_key(format!("order:{order_id}:web-01:apply"));
    ///
    /// // 3. Change of desired state: the revision that changed it (e.g. a Git commit).
    /// //    Every watcher noticing the same commit produces the same key; the next
    /// //    commit produces a new one.
    /// let commit_sha = "3f9c2a1e";
    /// let state_change = RegentTask::from(web_01, DesiredState::new(), Mode::Apply)
    ///     .with_idempotency_key(format!("web-01:apply:git:{commit_sha}"));
    ///
    /// // 4. Fan-out of a batch: batch id + host. A batch targeting a whole inventory
    /// //    yields one key per host, and re-publishing the batch is harmless.
    /// let batch_id = "batch-2026-11-01-001";
    /// let batch: Vec<RegentTask> = ["web-01", "web-02", "db-01"]
    ///     .into_iter()
    ///     .map(|host_id| {
    ///         RegentTask::from(
    ///             ManagedHostBuilder::new(host_id, host_id, None),
    ///             DesiredState::new(),
    ///             Mode::Assess,
    ///         )
    ///         .with_idempotency_key(format!("{batch_id}:{host_id}:assess"))
    ///     })
    ///     .collect();
    /// ```
    ///
    /// A key built from a hash of the task content alone (host + mode + desired state)
    /// also deduplicates, but it suppresses *legitimate* repetitions of an identical
    /// task too; add a time slot or a trigger id as above. Note also that
    /// `std::hash::DefaultHasher` output is not guaranteed stable across Rust releases,
    /// so use a stable hash (e.g. SHA-256) if producers may run different builds.
    pub fn with_idempotency_key(mut self, idempotency_key: impl Into<String>) -> Self {
        self.idempotency_key = idempotency_key.into();
        self
    }

    /// Identifier of the managed host this task targets.
    pub fn host_id(&self) -> &str {
        &self.managed_host_builder.id
    }

    /// The mode of this task (assess or apply).
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The host builder this task will use to reach the managed host.
    pub fn managed_host_builder(&self) -> &ManagedHostBuilder {
        &self.managed_host_builder
    }

    /// The desired state this task assesses or applies, for its engine.
    pub fn state(&self) -> &EngineState {
        &self.state
    }

    pub fn engine(&self) -> EngineKind {
        self.state.kind()
    }

    /// Execute the task.
    ///
    /// This method builds the managed host, connects to it, and performs the
    /// specified mode (assess or apply).
    ///
    /// Always returns a [`RegentTaskReport`]: a failure (host unreachable, secret
    /// missing, ...) is reported in its outcome, with the same timestamps as a success.
    ///
    pub async fn run(
        &mut self,
        optional_secret_provider: Option<SecretProvidersPool>,
    ) -> RegentTaskReport {
        self.run_with_cancellation(optional_secret_provider, CancellationToken::new())
            .await
    }

    /// Execute the task, abortable through `cancel`.
    ///
    /// Behaves like [`RegentTask::run`] until `cancel` is triggered (e.g. by
    /// `cancel.cancel()` from another task). Then:
    ///
    /// - before the host is reached (building, connecting, waiting for the host
    ///   lock): the run stops at once;
    /// - [`Mode::Assess`]: stops at once (read-only);
    /// - [`Mode::Apply`]: **cooperative**, stops before the next attribute or
    ///   remediation action; the action in progress always completes, so the host is
    ///   never left halfway through an action. The Ansible engine is weaker: see
    ///   [`crate::engine::ansible`].
    ///
    /// A cancelled run still returns a [`RegentTaskReport`], whose outcome is
    /// `Ok(status)` with [`ManagedHostStatus::is_cancelled`] true and the actions done
    /// so far (see [`ManagedHostStatus::cancelled`]). A run that completes before it
    /// sees the cancellation returns its normal outcome.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use regent_sdk::task::{CancellationToken, Mode, RegentTask};
    /// # use regent_sdk::hosts::managed_host::ManagedHostBuilder;
    /// # use regent_sdk::state::DesiredState;
    /// # async fn example() {
    /// let builder = ManagedHostBuilder::new("server-01", "192.168.1.100:22", None);
    /// let mut task = RegentTask::from(builder, DesiredState::new(), Mode::Apply);
    ///
    /// let cancel = CancellationToken::new();
    /// let abort_handle = cancel.clone(); // e.g. given to an "abort requests" listener
    /// # abort_handle.cancel();
    /// let result = task.run_with_cancellation(None, cancel).await;
    /// if result.host_status().is_some_and(|status| status.is_cancelled()) {
    ///     println!("cancelled");
    /// }
    /// # }
    /// ```
    pub async fn run_with_cancellation(
        &mut self,
        optional_secret_provider: Option<SecretProvidersPool>,
        cancel: CancellationToken,
    ) -> RegentTaskReport {
        let started_at = Utc::now();
        let (engine, outcome) = self.execute(optional_secret_provider, &cancel).await;

        RegentTaskReport::from(
            self.idempotency_key.clone(),
            self.managed_host_builder.id.clone(),
            self.mode,
            started_at,
            Utc::now(),
            outcome,
        )
        .with_engine(engine)
    }

    async fn execute(
        &self,
        optional_secret_provider: Option<SecretProvidersPool>,
        cancel: &CancellationToken,
    ) -> (EngineInfo, Result<ManagedHostStatus, RegentError>) {
        // Every log line of the run carries the task's key as `run_id`
        let span = run_span(
            &self.idempotency_key,
            &self.managed_host_builder.id,
            self.mode,
        );
        // boxed: callers would otherwise reach rustc's query depth limit
        Box::pin(
            self.execute_in_run(optional_secret_provider, cancel)
                .instrument(span),
        )
        .await
    }

    async fn execute_in_run(
        &self,
        optional_secret_provider: Option<SecretProvidersPool>,
        cancel: &CancellationToken,
    ) -> (EngineInfo, Result<ManagedHostStatus, RegentError>) {
        let kind = self.state.kind();
        let engine = match engine::check_available(kind, &self.engine_settings).await {
            Ok(info) => info,
            Err(error) => {
                let unknown = EngineInfo {
                    kind,
                    version: String::new(),
                };
                return (unknown, Err(error));
            }
        };
        let outcome = self
            .execute_with_engine(optional_secret_provider, cancel)
            .await;
        (engine, outcome)
    }

    async fn execute_with_engine(
        &self,
        optional_secret_provider: Option<SecretProvidersPool>,
        cancel: &CancellationToken,
    ) -> Result<ManagedHostStatus, RegentError> {
        // Build a ManagedHost and connect to it; nothing has touched the host yet, so
        // this can stop at once
        let prepare = async {
            let mut managed_host = self
                .managed_host_builder
                .clone()
                .build(optional_secret_provider)
                .await?;
            if let Some(mode) = &self.live {
                managed_host.enable_live(mode.sink.clone());
            }
            managed_host.set_runbooks(self.runbooks.clone());
            if let Some(history) = &self.remediation_history {
                managed_host.set_remediation_history(history.clone());
            }
            if self.runner_runbooks_refused {
                managed_host.refuse_runner_runbooks();
            }
            if let Some(delegate) = &self.runner_delegate {
                managed_host.delegate_runner_runbooks(delegate.clone());
            }
            managed_host.connect().await?;
            Ok::<_, RegentError>(managed_host)
        };
        let mut managed_host = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(ManagedHostStatus::cancelled(Vec::new())),
            managed_host = prepare => managed_host?,
        };

        // The host lock (D4) surrounds the whole run, whatever the engine: shared to
        // assess, exclusive to apply
        let Some(mut host_lock) = managed_host.lock_for_run(self.mode, cancel).await? else {
            return Ok(ManagedHostStatus::cancelled(Vec::new()));
        };
        if let Some(call) = &self.runbook_run {
            let report = managed_host
                .run_runbook_locked(call, &self.idempotency_key, cancel)
                .await;
            host_lock.release().await;
            return report.map(runbook_status);
        }
        let mut ctx = RunContext {
            host: &mut managed_host,
            builder: &self.managed_host_builder,
            lock: &mut host_lock,
            settings: &self.engine_settings,
            cancel,
            run_id: &self.idempotency_key,
        };
        let result = engine::run(&mut ctx, &self.state, self.mode).await;
        host_lock.release().await;
        result
    }
}

fn runbook_status(report: RunbookReport) -> ManagedHostStatus {
    let status = if report.cancelled {
        ManagedHostStatus::cancelled(Vec::new())
    } else if report.succeeded() {
        ManagedHostStatus::remediated(Vec::new())
    } else {
        ManagedHostStatus::failed(Vec::new())
    };
    status.with_runbook(report)
}

/// A random 16-character hexadecimal key (default idempotency keys, run ids).
pub(crate) fn random_key() -> String {
    nanoid!(
        16,
        &[
            '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'
        ]
    )
}

/// The mode of a [`RegentTask`]: assess (read-only) or apply (remediate).
///
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Assess compliance only (read-only operation).
    ///
    /// This will check if the host is compliant with the desired state
    /// and return the compliance status without making any changes.
    Assess,
    /// Assess and remediate compliance (read-write operation).
    ///
    /// This will check compliance and automatically perform the necessary
    /// remediations to bring the host into the desired state.
    Apply,
}

impl Mode {
    /// `"assess"` or `"apply"` (as in logs).
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Assess => "assess",
            Mode::Apply => "apply",
        }
    }
}

/// Result of executing a [`RegentTask`].
///
/// Contains the task-level idempotency key for deduplication purposes, the host and mode
/// it concerns, when it started and finished, and its outcome: the host's compliance
/// status, or the error that made the task fail. This key allows external systems
/// to identify duplicate task deliveries, which is separate from attribute-level idempotency.
///
#[derive(Serialize, Deserialize, Debug)]
pub struct RegentTaskReport {
    /// The idempotency key of the task that produced this result.
    idempotency_key: String,
    /// Identifier of the managed host the task ran against.
    host_id: String,
    /// The mode of the run.
    mode: Mode,
    /// When the task started (before connecting to the host).
    started_at: DateTime<Utc>,
    /// When the task finished, successfully or not.
    finished_at: DateTime<Utc>,
    /// The compliance status of the host, or the error that made the task fail.
    outcome: Result<ManagedHostStatus, RegentError>,
    /// The engine that ran the task (`None` in reports of regent-sdk < 0.28.0,
    /// which only had the embedded engine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    engine: Option<EngineInfo>,
}

impl RegentTaskReport {
    /// Create a new task result.
    ///
    pub fn from(
        idempotency_key: String,
        host_id: String,
        mode: Mode,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
        outcome: Result<ManagedHostStatus, RegentError>,
    ) -> Self {
        Self {
            idempotency_key,
            host_id,
            mode,
            started_at,
            finished_at,
            outcome,
            engine: None,
        }
    }

    /// Set the engine that ran the task (done by [`RegentTask::run`]).
    pub fn with_engine(mut self, engine: EngineInfo) -> Self {
        self.engine = Some(engine);
        self
    }

    /// The engine that ran the task; `None` for reports made by regent-sdk before
    /// 0.28.0 (embedded engine only) or built without [`Self::with_engine`].
    pub fn engine(&self) -> Option<&EngineInfo> {
        self.engine.as_ref()
    }

    /// When the task started (before connecting to the host).
    pub fn started_at(&self) -> DateTime<Utc> {
        self.started_at
    }

    /// When the task finished, successfully or not.
    pub fn finished_at(&self) -> DateTime<Utc> {
        self.finished_at
    }

    /// The idempotency key of the task that produced this result.
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// Identifier of the managed host the task ran against.
    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    /// The mode of the run.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether the task ran to completion, i.e. a compliance status was obtained.
    ///
    /// This says nothing about the host being compliant: an assessment that finds the
    /// host non-compliant still ran to completion. Check [`Self::host_status`] for that.
    pub fn task_ran_to_completion(&self) -> bool {
        self.outcome.is_ok()
    }

    /// The outcome of the task: the host's compliance status, or the error that made it fail.
    pub fn outcome(&self) -> &Result<ManagedHostStatus, RegentError> {
        &self.outcome
    }

    /// The compliance status of the host, if the task succeeded.
    pub fn host_status(&self) -> Option<&ManagedHostStatus> {
        self.outcome.as_ref().ok()
    }

    /// The error that made the task fail, if any.
    pub fn error(&self) -> Option<&RegentError> {
        self.outcome.as_ref().err()
    }

    /// Consume the result and return its outcome.
    pub fn into_outcome(self) -> Result<ManagedHostStatus, RegentError> {
        self.outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DesiredState;
    use crate::state::compliance::ManagedHostStatus;

    fn sample_task() -> RegentTask {
        let host_builder = ManagedHostBuilder::new("server-01", "192.168.1.100:22", None);
        RegentTask::from(host_builder, DesiredState::new(), Mode::Apply)
    }

    #[tokio::test]
    async fn cancelled_task_returns_aborted_result() {
        let host_builder = ManagedHostBuilder::new(
            "server-01",
            "localhost",
            Some(crate::hosts::transports::Connection::Localhost(
                crate::hosts::transports::TargetUser::current_user(),
            )),
        );
        let mut task = RegentTask::from(host_builder, DesiredState::new(), Mode::Apply)
            .with_idempotency_key("fixed-key");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let result = task.run_with_cancellation(None, cancel).await;

        assert_eq!(result.idempotency_key(), "fixed-key");
        assert!(result.task_ran_to_completion());
        assert!(result.host_status().unwrap().is_cancelled());
        assert!(result.host_status().unwrap().changes().is_empty());
        assert_eq!(result.engine(), Some(&EngineInfo::embedded()));
    }

    #[cfg(not(feature = "ansible"))]
    #[tokio::test]
    async fn engine_not_compiled_in_gives_an_error_report() {
        let host_builder = ManagedHostBuilder::new(
            "server-01",
            "localhost",
            Some(crate::hosts::transports::Connection::Localhost(
                crate::hosts::transports::TargetUser::current_user(),
            )),
        );
        let state: EngineState = serde_json::from_str(
            r#"{"Ansible": {"Source": {"Repo": "https://example.com/a.git", "Revision": "abc"}, "Stack": []}}"#,
        )
        .unwrap();
        let mut task = RegentTask::from(host_builder, state, Mode::Assess);
        assert_eq!(task.engine(), EngineKind::Ansible);

        let report = task.run(None).await;
        assert!(matches!(
            report.error(),
            Some(RegentError::EngineUnavailable(_))
        ));
        assert_eq!(report.engine().unwrap().kind, EngineKind::Ansible);
    }

    #[test]
    fn task_accessors_survive_serde_roundtrip() {
        let task = sample_task().with_idempotency_key("fixed-key");
        let raw = serde_json::to_string(&task).unwrap();
        let task = serde_json::from_str::<RegentTask>(&raw).unwrap();

        assert_eq!(task.idempotency_key(), "fixed-key");
        assert_eq!(task.host_id(), "server-01");
        assert_eq!(task.mode(), Mode::Apply);
        assert_eq!(task.engine(), EngineKind::Embedded);
        assert!(raw.contains(r#""state":{"Embedded":"#));
    }

    #[test]
    fn result_accessors_survive_serde_roundtrip() {
        let started_at = Utc::now();
        let finished_at = started_at + chrono::Duration::seconds(3);
        let result = RegentTaskReport::from(
            "fixed-key".to_string(),
            "server-01".to_string(),
            Mode::Assess,
            started_at,
            finished_at,
            Ok(ManagedHostStatus::compliant()),
        );
        let raw = serde_json::to_string(&result).unwrap();
        let result = serde_json::from_str::<RegentTaskReport>(&raw).unwrap();

        assert_eq!(result.idempotency_key(), "fixed-key");
        assert_eq!(result.host_id(), "server-01");
        assert_eq!(result.mode(), Mode::Assess);
        assert_eq!(result.started_at(), started_at);
        assert_eq!(result.finished_at(), finished_at);
        assert!(result.task_ran_to_completion());
        assert!(result.host_status().unwrap().is_compliant());
    }

    #[test]
    fn failed_result_keeps_error_and_timestamps() {
        let started_at = Utc::now();
        let finished_at = started_at + chrono::Duration::seconds(1);
        let result = RegentTaskReport::from(
            "fixed-key".to_string(),
            "server-01".to_string(),
            Mode::Apply,
            started_at,
            finished_at,
            Err(RegentError::FailureToEstablishConnection(
                "connection refused".to_string(),
            )),
        );
        let raw = serde_json::to_string(&result).unwrap();
        let result = serde_json::from_str::<RegentTaskReport>(&raw).unwrap();

        assert!(!result.task_ran_to_completion());
        assert!(result.host_status().is_none());
        assert_eq!(result.finished_at(), finished_at);
        assert!(matches!(
            result.error(),
            Some(RegentError::FailureToEstablishConnection(msg)) if msg == "connection refused"
        ));
    }
}

#[cfg(feature = "proto")]
#[path = "proto/conv/task.rs"]
mod proto_conv;
