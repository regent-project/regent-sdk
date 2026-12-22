use nanoid::nanoid;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::task::JoinSet;
use tracing::Instrument;

use crate::DesiredState;
use crate::error::RegentError;
use crate::hosts::live::LiveSink;
use crate::hosts::managed_host::ManagedHost;
use crate::hosts::managed_host::ManagedHostBuilder;
use crate::hosts::transports::Connection;
use crate::runbook::{Runbook, RunbookCall, RunbookReport};
use crate::secrets::SecretProvider;
use crate::secrets::SecretProvidersPool;
use crate::state::compliance::HostStatus;
use crate::state::compliance::ManagedHostStatus;
use crate::task::CancellationToken;

#[allow(unused)]
use tracing::{Level, debug, error, info, span, trace, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
struct InventoryBuilder {
    name: Option<String>,
    hosts: Vec<ManagedHostBuilder>,
    default_connection: Option<Connection>,
    global_vars: Option<HashMap<String, String>>,
}

impl InventoryBuilder {
    pub fn from_raw_yaml(raw_yaml: &str) -> Result<Inventory, RegentError> {
        match yaml_serde::from_str::<Self>(raw_yaml) {
            Ok(inventory_builder) => {
                debug!("Successfully parsed YAML inventory");
                inventory_builder.build()
            }
            Err(details) => {
                error!("Failed to parse YAML inventory: {:?}", details);
                Err(RegentError::FailureToParseContent(format!("{:?}", details)))
            }
        }
    }

    pub fn from_raw_json(raw_json: &str) -> Result<Inventory, RegentError> {
        match serde_json::from_str::<Self>(raw_json) {
            Ok(inventory_builder) => {
                debug!("Successfully parsed JSON inventory");
                inventory_builder.build()
            }
            Err(details) => {
                error!("Failed to parse JSON inventory: {:?}", details);
                Err(RegentError::FailureToParseContent(format!("{:?}", details)))
            }
        }
    }

    pub fn build(self) -> Result<Inventory, RegentError> {
        let mut final_hosts: HashMap<String, ManagedHostBuilder> = HashMap::new();
        let inventory_name = match self.name {
            Some(name_value) => name_value,
            None => nanoid!(
                12,
                &[
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
                ]
            ),
        };

        let span = span!(
            Level::INFO,
            "inventory_building",
            inventory = inventory_name
        );
        let _enter = span.enter();

        for mut host in self.hosts {
            // Vars merging and overloading
            if let Some(global_vars) = &self.global_vars {
                let mut final_host_vars: HashMap<String, String> = global_vars.clone();

                if let Some(host_vars) = &host.host_vars {
                    final_host_vars.extend(host_vars.clone());
                }

                host.set_host_vars(Some(final_host_vars));
            }

            // Connection overloading
            if let None = host.connection {
                match &self.default_connection {
                    Some(connection) => {
                        host.set_connection(connection.clone());
                    }
                    None => {
                        // In this branch, neither host Connection nor global Connection are set. We don't know how to connect to this host. Abord
                        let error_msg = format!(
                            "No Connection or DefaultConnection set. At least one of them must be set.",
                        );
                        error!(name = host.id, "{}", error_msg);
                        return Err(RegentError::WrongInitialization(error_msg));
                    }
                }
            }

            // When saving ManageHostBuilder for final result, check unicity of hosts by their id
            if let Some(old_managed_host_builder) = final_hosts.insert(host.id.to_string(), host) {
                error!(name = old_managed_host_builder.id, "duplicate host id");
                return Err(RegentError::WrongInitialization(format!(
                    "duplicate host id : {}",
                    old_managed_host_builder.id
                )));
            }
        }

        info!(target: "inventory","Inventory built with {} host(s)", final_hosts.len());
        Ok(Inventory::from(inventory_name, final_hosts))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    name: String,
    hosts: HashMap<String, ManagedHostBuilder>, // HostId -> ManagedHostBuilder
}

impl Inventory {
    pub fn from(name: String, hosts: HashMap<String, ManagedHostBuilder>) -> Self {
        Self { name, hosts }
    }

    pub fn from_raw_yaml(raw_yaml: &str) -> Result<Inventory, RegentError> {
        InventoryBuilder::from_raw_yaml(raw_yaml)
    }

    pub fn from_raw_json(raw_json: &str) -> Result<Inventory, RegentError> {
        InventoryBuilder::from_raw_json(raw_json)
    }

    pub async fn init(
        &mut self,
        optional_secret_provider: Option<SecretProvidersPool>,
    ) -> Result<ConnectedInventory, RegentError> {
        let span = span!(Level::INFO, "inventory_init", inventory = self.name);
        let _enter = span.enter();

        let mut set = JoinSet::new();

        for (host_id, managed_host_builder) in self.hosts.clone() {
            let optional_secret_provider_clone = optional_secret_provider.clone();
            set.spawn(async move {
                // Try to build a ManagedHost out of a ManagedHostBuilder (implies fetching secrets when needed)
                match managed_host_builder
                    .build(optional_secret_provider_clone)
                    .await
                {
                    Ok(mut managed_host) => {
                        let host_span = span!(Level::DEBUG, "host_connection", host_id);
                        let _host_enter = host_span.enter();

                        match managed_host.connect().await {
                            Ok(()) => {
                                debug!(host_id, "Successfully connected to host");
                                Ok(managed_host)
                            }
                            Err(connection_error) => {
                                error!(
                                    host_id,
                                    "Failed to connect to host : {:?}", connection_error
                                );
                                Err((managed_host.id().to_string(), connection_error))
                            }
                        }
                    }
                    Err(detail) => {
                        error!(host_id, "Failed to build host: {:?}", detail);
                        Err((host_id, detail))
                    }
                }
            });
        }

        let mut managed_hosts: HashMap<String, ManagedHost> = HashMap::new();
        let results = set.join_all().await;
        let mut failures = Vec::new();

        for result in results {
            match result {
                Ok(managed_host) => {
                    managed_hosts.insert(managed_host.id().to_string(), managed_host);
                }
                Err((host_id, error_details)) => {
                    failures.push(format!("{}: {}", host_id, error_details));
                    // TODO : add an "allowed-failure" mode here : some hosts init failed but we can go on with the ones who worked
                }
            }
        }

        if failures.is_empty() {
            info!(target: "inventory","Successfully connected to {} host(s)", managed_hosts.len());
            Ok(ConnectedInventory::from(self.name.clone(), managed_hosts))
        } else {
            Err(RegentError::ProblemWithHostConnection(format!(
                "Following hosts encountered problems while trying to init: {}",
                failures.join(", ")
            )))
        }
    }
}

pub struct ConnectedInventory {
    name: String,
    hosts: HashMap<String, ManagedHost>,
}

impl ConnectedInventory {
    pub fn from(name: String, hosts: HashMap<String, ManagedHost>) -> Self {
        Self { name, hosts }
    }

    /// Turn the live mode on for every host (see [`ManagedHost::enable_live`] and
    /// [`crate::hosts::live`]); each update carries its host id and run id.
    ///
    /// The hosts keep a clone of the sink: call [`ConnectedInventory::disable_live`]
    /// once the run is over so that the receiver sees the end of the channel.
    pub fn enable_live(&mut self, sink: Option<LiveSink>) {
        for managed_host in self.hosts.values_mut() {
            managed_host.enable_live(sink.clone());
        }
    }

    /// Turn the live mode off for every host (drops their sinks).
    pub fn disable_live(&mut self) {
        for managed_host in self.hosts.values_mut() {
            managed_host.disable_live();
        }
    }

    /// The runbooks the hosts' desired states may name, and that
    /// [`ConnectedInventory::run_runbook`] runs (every host).
    pub fn set_runbooks(&mut self, runbooks: Vec<Runbook>) {
        for managed_host in self.hosts.values_mut() {
            managed_host.set_runbooks(runbooks.clone());
        }
    }

    /// Refuse `From: Runner` runbooks on every host (see
    /// [`ManagedHost::refuse_runner_runbooks`]).
    pub fn refuse_runner_runbooks(&mut self) {
        for managed_host in self.hosts.values_mut() {
            managed_host.refuse_runner_runbooks();
        }
    }

    /// Run the runbook `call` names on its own on every host, in parallel, each
    /// under its host's exclusive lock.
    pub async fn run_runbook(
        &mut self,
        call: &RunbookCall,
        cancel: &CancellationToken,
    ) -> HashMap<String, Result<RunbookReport, RegentError>> {
        let hosts = std::mem::take(&mut self.hosts);
        let mut set = JoinSet::new();
        for (host_id, mut managed_host) in hosts {
            let call = call.clone();
            let cancel = cancel.clone();
            set.spawn(async move {
                let report = managed_host.run_runbook(&call, &cancel).await;
                (host_id, managed_host, report)
            });
        }
        let mut reports = HashMap::new();
        for (host_id, managed_host, report) in set.join_all().await {
            self.hosts.insert(host_id.clone(), managed_host);
            reports.insert(host_id, report);
        }
        reports
    }

    // TODO : is it worth it to make this parallel through tokio tasks ?
    pub fn add_var(&mut self, key: String, value: String) {
        let span = span!(Level::DEBUG, "connected_inventory_add_var");
        let _enter = span.enter();

        debug!(key, value, "Adding variable");

        let _ = self.hosts.iter_mut().map(|(host_id, managed_host)| {
            trace!(host_id, key, value, "Adding variable to host");
            managed_host.add_var(key.clone(), value.clone())
        });

        info!(key, "Added variable to all hosts");
    }

    pub async fn gather_facts(&mut self) -> Result<(), RegentError> {
        let span = span!(Level::INFO, "connected_inventory_gather_facts");
        let _enter = span.enter();

        info!(
            "Starting property collection for {} hosts",
            self.hosts.len()
        );

        let mut set = JoinSet::new();

        for (host_id, managed_host) in self.hosts.iter_mut() {
            let host_id = host_id.clone();
            let mut managed_host = managed_host.clone();
            set.spawn(async move {
                let host_span = span!(Level::DEBUG, "gather_facts_host", host_id);
                let _host_enter = host_span.enter();

                debug!("Collecting properties");
                (host_id, managed_host.gather_facts().await)
            });
        }

        let results = set.join_all().await;

        let failures: Vec<(String, RegentError)> = results
            .iter()
            .filter(|(_host_id, result)| result.is_err())
            .map(|(host_id, result)| (host_id.to_string(), result.clone().unwrap_err()))
            .collect();

        if failures.is_empty() {
            info!("Successfully collected facts from all hosts");
            Ok(())
        } else {
            error!("Failed to collect facts for {:?}", failures);
            return Err(RegentError::AnyOtherError(format!(
                "Failure to collect facts for {:?}",
                failures
            )));
        }
    }

    pub async fn disconnect(&mut self) -> Result<(), RegentError> {
        let span = span!(Level::INFO, "inventory_disconnect");
        let _enter = span.enter();

        info!("Disconnecting from {} hosts", self.hosts.len());

        // Take ownership of hosts to avoid borrowing issues
        let hosts = std::mem::take(&mut self.hosts);

        let mut set = JoinSet::new();

        for (host_id, mut managed_host) in hosts {
            // for (host_id, mut managed_host) in hosts.drain() {
            set.spawn(async move {
                let host_span = span!(Level::DEBUG, "disconnect_host", host_id);
                let _host_enter = host_span.enter();

                debug!("Disconnecting from host {}", host_id);
                match managed_host.disconnect().await {
                    Ok(()) => Ok(managed_host),
                    Err(error_details) => Err((managed_host, error_details)),
                }
            });
        }

        let results = set.join_all().await;

        let mut failures = Vec::new();

        for result in results {
            match result {
                Ok(managed_host) => {
                    self.hosts
                        .insert(managed_host.id().to_string(), managed_host);
                }
                Err((managed_host, error_details)) => {
                    failures.push(format!("{}: {}", managed_host.id(), error_details));
                    self.hosts
                        .insert(managed_host.id().to_string(), managed_host);
                }
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(RegentError::ProblemWithHostConnection(format!(
                "Following hosts encountered problems while trying to disconnect: {}",
                failures.join(", ")
            )))
        }
    }

    pub async fn assess_compliance(
        &mut self,
        desired_state: &DesiredState,
    ) -> Result<HashMap<String, ManagedHostStatus>, RegentError> {
        let job_span = span!(Level::INFO, "job", inventory = self.name, goal = "assess");
        let _enter = job_span.enter();

        info!("Assessing compliance for {} hosts", self.hosts.len());

        // Take ownership of hosts to avoid borrowing issues
        let hosts = std::mem::take(&mut self.hosts);

        let mut set = JoinSet::new();

        for (host_id, mut managed_host) in hosts {
            let desired_state_clone = desired_state.clone();

            let current_job_span = job_span.clone();
            let host_span = span!(parent: &current_job_span, Level::INFO, "host", host_id);

            set.spawn(
                async move {
                    debug!(host_id, "Assessing compliance");
                    match managed_host
                        .assess_compliance(&desired_state_clone, true)
                        .await
                    {
                        Ok(managed_host_status) => {
                            debug!("Compliance assessment complete");
                            Ok((host_id.to_string(), managed_host_status))
                        }
                        Err(details) => {
                            error!("Failed to assess compliance : {:?}", details);
                            Err((host_id, details))
                        }
                    }
                }
                .instrument(host_span),
            );
        }

        let results = set.join_all().await;
        let mut results_map = HashMap::new();
        let mut failures = Vec::new();

        for result in results {
            match result {
                Ok((host_id, managed_host_status)) => {
                    results_map.insert(host_id, managed_host_status);
                }
                Err((host_id, error_details)) => {
                    failures.push(format!("{}: {}", host_id, error_details));
                }
            }
        }

        if failures.is_empty() {
            info!(
                "Completed compliance assessment for {} hosts",
                results_map.len()
            );
            Ok(results_map)
        } else {
            Err(RegentError::FailedDryRunEvaluation(format!(
                "Following hosts encountered problems while trying to assess compliance: {}",
                failures.join(", ")
            )))
        }
    }

    pub async fn apply_desired_state(
        &mut self,
        desired_state: &DesiredState,
    ) -> Result<HashMap<String, ManagedHostStatus>, RegentError> {
        let job_span = span!(Level::INFO, "job", inventory = self.name, goal = "apply");
        let _enter = job_span.enter();

        info!("Enforcing compliance for {} hosts", self.hosts.len());

        // Take ownership of hosts to avoid borrowing issues
        let hosts = std::mem::take(&mut self.hosts);

        let mut set = JoinSet::new();

        for (host_id, mut managed_host) in hosts {
            let desired_state_clone = desired_state.clone();

            let current_job_span = job_span.clone();
            let host_span = span!(parent: &current_job_span, Level::INFO, "host", host_id);

            set.spawn(
                async move {
                    info!(target: "run",
                        "Starting to apply the desired state (described by {} step(s))",
                        desired_state_clone.attributes.len()
                    );
                    match managed_host.apply_desired_state(&desired_state_clone).await {
                        Ok(managed_host_status) => {
                            match managed_host_status.state {
                                HostStatus::Compliant => {
                                    info!(target: "run","Already compliant");
                                }
                                HostStatus::NonCompliant => {
                                    warn!("Not compliant");
                                }
                                HostStatus::Remediated => {
                                    info!(target: "run","Desired state applied")
                                }
                                HostStatus::Failed => {
                                    warn!("Failed to apply the desired state");
                                }
                                HostStatus::Cancelled => {
                                    warn!("Cancelled");
                                }
                                HostStatus::PartiallyAssessed => {
                                    warn!("Partially assessed");
                                }
                            }
                            Ok((managed_host, managed_host_status))
                        }
                        Err(details) => {
                            warn!("Failed to apply the desired state");
                            Err((managed_host, details))
                        }
                    }
                }
                .instrument(host_span),
            );
        }

        let results = set.join_all().await;
        let mut results_map = HashMap::new();
        let mut failures = Vec::new();

        for result in results {
            match result {
                Ok((managed_host, managed_host_status)) => {
                    let host_id = managed_host.id().to_string();
                    self.hosts.insert(host_id.clone(), managed_host);
                    results_map.insert(host_id, managed_host_status);
                }
                Err((managed_host, error_details)) => {
                    let host_id = managed_host.id().to_string();
                    failures.push(format!("{}: {}", host_id, error_details));
                    self.hosts.insert(host_id, managed_host);
                }
            }
        }

        if failures.is_empty() {
            info!(target: "run","All hosts handled");
            Ok(results_map)
        } else {
            Err(RegentError::ProblemWithHostConnection(format!(
                "Following hosts encountered problems while trying to apply the desired state: {}",
                failures.join(", ")
            )))
        }
    }
}
