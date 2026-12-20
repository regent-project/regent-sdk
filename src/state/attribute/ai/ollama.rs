//! Ollama AI management attribute
//!
//! This module provides the `OllamaDesiredState` type for managing the Ollama
//! AI inference engine, including installation, service management, model pulling,
//! and API configuration.
//!
//! **Compatible OS:** Linux, macOS
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::ai::ollama::{
//!     OllamaApiConfig, OllamaDesiredState, OllamaModel,
//! };
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Install Ollama, expose the API on all interfaces, and pull a model
//! let ollama = OllamaDesiredState::present_with_default_config()
//!     .with_api_config(OllamaApiConfig::new().with_listening_endpoint("0.0.0.0:11434"))
//!     .with_models(vec![OllamaModel::present("llama3")]);
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::ollama(ollama, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Ollama with the llama3 model must be installed
//!     Become: !Sudo
//!     Timeout: 10m
//!     Detail: !Ollama
//!       State: Present
//!       ApiConfig:
//!         Host: '0.0.0.0:11434'
//!         Origins:
//!           - '*'
//!       Models:
//!         - Name: llama3
//!           State: Present
//! ```
//!
//! To remove Ollama:
//!
//! ```yaml
//! Attributes:
//!   - Name: Ollama must be removed
//!     Become: !Sudo
//!     Timeout: 10m
//!     Detail: !Ollama
//!       State: Absent
//! ```
//!
//! The API configuration is written to
//! `/etc/systemd/system/ollama.service.d/override.conf` and applied to the
//! running service: writing it restarts the service when it is active, and a
//! running daemon that does not listen on the expected address yet is
//! reported as non-compliant until it is restarted.
//!
//! Ollama is installed when `command -v ollama` finds it. A missing Ollama is
//! installed, configured and gets its `Present` models pulled in a single run.
//!
//! Models are listed and managed through the API (`ollama list`, `ollama pull`,
//! `ollama rm`, run with `OLLAMA_HOST` set to the configured `Host`): the
//! ollama service must be running and reachable, otherwise the assessment is
//! `NonCompliantFatal`.
//!
//! ## Version management
//!
//! The optional `Version` field pins Ollama to a specific release or tracks
//! the latest one. During assessment, the installed version (`ollama --version`)
//! is compared with the expected one:
//!
//! - `Latest`: the latest release tag is fetched from the GitHub API; when the
//!   installed version differs, an `Upgrade` remediation re-runs the install
//!   script to get the newest release.
//! - A specific version (e.g. `0.5.4`): when the installed version differs, a
//!   `SetVersion` remediation re-runs the install script with `OLLAMA_VERSION`
//!   set, which upgrades or downgrades as needed.
//!
//! When Ollama is not installed yet, a specific version is installed directly
//! (instead of the latest). The `Latest` expectation cannot be checked on a
//! fresh install: the install script always installs the newest release.
//!
//! ```yaml
//! Attributes:
//!   - Name: Ollama must run the latest release
//!     Become: !Sudo
//!     Detail: !Ollama
//!       State: Present
//!       Version: Latest
//!       ApiConfig: {}
//!       Models: []
//! ```
//!
//! ```yaml
//! Attributes:
//!   - Name: Ollama must be pinned to 0.5.4
//!     Become: !Sudo
//!     Detail: !Ollama
//!       State: Present
//!       Version: '0.5.4'
//!       ApiConfig: {}
//!       Models: []
//! ```
//!
//! `Absent` follows Ollama's Linux uninstall instructions: the `ollama` unit is
//! stopped and disabled, then the binary, `/usr/local/lib/ollama`,
//! `/usr/lib/ollama`, `/usr/share/ollama` (home of the `ollama` user, holding
//! the downloaded models), the unit file and its override directory are
//! removed, and the `ollama` user and group are deleted. Models stored in a
//! custom `ModelsPath` are kept.

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::hosts::transports::shell_quote;
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::attribute::container::container_spec::quoted_command;
use crate::state::attribute::shared::{
    UnitEnablement, download, is_success, make_temp_dir, query, remove_temp_dir, run_step,
    run_steps, unit_state,
};
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OllamaModelState {
    Present,
    Absent,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OllamaVersion {
    Latest,
    SpecificVersion(String),
}

// Custom serde: a plain string in YAML — `Latest` or a version like `0.5.4`.
// A derived enum representation (externally tagged) cannot nest inside the
// internally tagged `OllamaDesiredState`.
#[cfg(feature = "schema")]
impl schemars::JsonSchema for OllamaVersion {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "OllamaVersion".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "`Latest`, or a version such as `0.5.4`"
        })
    }
}

impl Serialize for OllamaVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            OllamaVersion::Latest => serializer.serialize_str("Latest"),
            OllamaVersion::SpecificVersion(version) => serializer.serialize_str(version),
        }
    }
}

impl<'de> Deserialize<'de> for OllamaVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text == "Latest" {
            Ok(OllamaVersion::Latest)
        } else {
            Ok(OllamaVersion::SpecificVersion(text))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OllamaModel {
    /// Name of the model (e.g., "llama3", "mistral:7b")
    pub name: String,
    pub state: OllamaModelState,
}

impl OllamaModel {
    pub fn present(name: &str) -> OllamaModel {
        OllamaModel {
            name: name.to_string(),
            state: OllamaModelState::Present,
        }
    }

    pub fn absent(name: &str) -> OllamaModel {
        OllamaModel {
            name: name.to_string(),
            state: OllamaModelState::Absent,
        }
    }
}

/// REST API and environment configuration for Ollama
///
/// These settings are written to `/etc/systemd/system/ollama.service.d/override.conf`
/// and control the Ollama service behavior.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OllamaApiConfig {
    /// OLLAMA_HOST env var - the address the server listens on, e.g. "0.0.0.0:11434"
    pub host: Option<String>,
    /// OLLAMA_ORIGINS - allowed origins for CORS, e.g. ["*"] or specific URLs
    pub origins: Option<Vec<String>>,
    /// OLLAMA_MODELS - custom model storage path
    pub models_path: Option<String>,
    /// OLLAMA_KEEP_ALIVE - how long to keep models in memory, e.g. "5m", "0", "24h"
    pub keep_alive: Option<String>,
    /// OLLAMA_NUM_PARALLEL - number of parallel requests to process
    pub num_parallel: Option<u32>,
    /// OLLAMA_MAX_LOADED_MODELS - maximum number of models to keep loaded in memory
    pub max_loaded_models: Option<u32>,
    /// OLLAMA_GPU_LAYERS - number of GPU layers to load (-1 for all available)
    pub gpu_layers: Option<i32>,
}

impl OllamaApiConfig {
    pub fn new() -> OllamaApiConfig {
        OllamaApiConfig::default()
    }

    /// Address the API listens on, e.g. "0.0.0.0:11434"
    pub fn with_listening_endpoint(mut self, host: &str) -> Self {
        self.host = Some(host.to_string());
        self
    }

    pub fn with_cors_origins(mut self, origins: &[&str]) -> Self {
        self.origins = Some(origins.iter().map(|origin| origin.to_string()).collect());
        self
    }

    pub fn with_models_path(mut self, models_path: &str) -> Self {
        self.models_path = Some(models_path.to_string());
        self
    }

    /// How long an idle model stays loaded in memory
    pub fn with_keep_alive(mut self, keep_alive: Duration) -> Self {
        self.keep_alive = Some(format!("{}ms", keep_alive.as_millis()));
        self
    }

    pub fn with_models_kept_loaded_forever(mut self) -> Self {
        self.keep_alive = Some("-1".to_string());
        self
    }

    /// Number of requests each model processes in parallel
    pub fn with_num_parallel(mut self, num_parallel: u32) -> Self {
        self.num_parallel = Some(num_parallel);
        self
    }

    pub fn with_max_loaded_models(mut self, max_loaded_models: u32) -> Self {
        self.max_loaded_models = Some(max_loaded_models);
        self
    }

    pub fn with_gpu_layers(mut self, gpu_layers: u16) -> Self {
        self.gpu_layers = Some(gpu_layers.into());
        self
    }

    pub fn with_all_gpu_layers(mut self) -> Self {
        self.gpu_layers = Some(-1);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "State",
    rename_all = "PascalCase",
    rename_all_fields = "PascalCase"
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OllamaDesiredState {
    Present {
        /// Written to the systemd override file
        api_config: OllamaApiConfig,
        models: Vec<OllamaModel>,
        version: Option<OllamaVersion>,
    },
    Absent,
}

impl Timeout for OllamaDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(600)
    }
}

impl RetryDelay for OllamaDesiredState {}

impl OllamaDesiredState {
    pub fn absent() -> OllamaDesiredState {
        OllamaDesiredState::Absent
    }

    pub fn present_with_default_config() -> OllamaDesiredState {
        OllamaDesiredState::Present {
            api_config: OllamaApiConfig::new(),
            models: Vec::new(),
            version: None,
        }
    }

    pub fn present_with_config(api_config: OllamaApiConfig) -> OllamaDesiredState {
        OllamaDesiredState::Present {
            api_config,
            models: Vec::new(),
            version: None,
        }
    }

    pub fn present_with_models(models: Vec<OllamaModel>) -> OllamaDesiredState {
        OllamaDesiredState::Present {
            api_config: OllamaApiConfig::new(),
            models,
            version: None,
        }
    }

    pub fn present_with_config_and_models(
        api_config: OllamaApiConfig,
        models: Vec<OllamaModel>,
    ) -> OllamaDesiredState {
        OllamaDesiredState::Present {
            api_config,
            models,
            version: None,
        }
    }

    /// Pin Ollama to a specific version or track the latest release
    pub fn with_version(mut self, version: OllamaVersion) -> Self {
        if let OllamaDesiredState::Present { version: v, .. } = &mut self {
            *v = Some(version);
        }
        self
    }

    /// Upgrade Ollama whenever a new release is available
    pub fn with_latest_version(self) -> Self {
        self.with_version(OllamaVersion::Latest)
    }

    /// Install and enforce a specific Ollama version (e.g. `"0.5.4"`)
    pub fn with_specific_version(self, version: &str) -> Self {
        self.with_version(OllamaVersion::SpecificVersion(version.to_string()))
    }

    fn api_host(&self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Present { api_config, .. } => api_config.host.clone(),
        }
    }

    /// Ollama is missing: install it, configure it and pull the `Present`
    /// models in the same run (`Absent` models can't exist yet)
    fn installation_operations(&self) -> Vec<OllamaInternalOperation> {
        let mut operations = Vec::new();

        if let OllamaDesiredState::Present {
            api_config,
            models,
            version,
        } = self
        {
            // Install with the requested version, or latest when unspecified
            match version {
                Some(OllamaVersion::SpecificVersion(v)) => {
                    operations.push(OllamaInternalOperation::SetVersion { version: v.clone() });
                }
                _ => {
                    operations.push(OllamaInternalOperation::Install);
                }
            }

            operations.push(OllamaInternalOperation::WriteApiConfig {
                content: build_api_config_content(api_config),
            });

            operations.extend(
                models
                    .iter()
                    .filter(|model| model.state == OllamaModelState::Present)
                    .map(|model| OllamaInternalOperation::PullModel {
                        name: normalize_model_name(&model.name),
                        host: self.api_host(),
                    }),
            );
        }
        operations
    }

    /// Ollama is installed: the API calls bringing its configuration and
    /// models to the desired state, or why models can't be managed
    async fn configuration_operations<Handler: Transport>(
        &self,
        transport: &mut Handler,
        r#become: &Become,
    ) -> Result<Result<Vec<OllamaInternalOperation>, String>, RegentError> {
        let mut operations = Vec::new();
        // Models are listed before the remediations run: through the address
        // the daemon listens on now, which differs from the configured one
        // while the new configuration is not applied.
        let mut current_host = self.api_host();

        if let OllamaDesiredState::Present {
            api_config,
            models,
            version,
        } = self
        {
            // Version check: compare the installed version with the expected one.
            // When the current or latest version can't be determined, the check
            // is skipped (the model listing below still validates the install).
            if let Some(expected_version) = version {
                let current = current_ollama_version(transport).await?;
                let version_call = match (expected_version, current) {
                    (OllamaVersion::SpecificVersion(expected), Some(current))
                        if normalize_version(&current) == normalize_version(expected) =>
                    {
                        None
                    }
                    (OllamaVersion::SpecificVersion(expected), _) => {
                        Some(OllamaInternalOperation::SetVersion {
                            version: expected.clone(),
                        })
                    }
                    (OllamaVersion::Latest, Some(current)) => {
                        match latest_ollama_version(transport).await? {
                            Some(latest)
                                if normalize_version(&current) == normalize_version(&latest) =>
                            {
                                None
                            }
                            Some(_) => Some(OllamaInternalOperation::Upgrade),
                            // Can't determine the latest version: skip
                            None => None,
                        }
                    }
                    // Can't determine the current version: skip
                    (OllamaVersion::Latest, None) => None,
                };
                if let Some(operation) = version_call {
                    operations.push(operation);
                }
            }

            let expected_content = build_api_config_content(api_config);
            let current = query(
                transport,
                &quoted_command(&["cat", OVERRIDE_FILE]),
                r#become,
            )
            .await?;
            let current_content = if current.return_code == 0 {
                current.stdout
            } else {
                String::new()
            };

            if current_content != expected_content {
                current_host = host_in_override(&current_content);
                operations.push(OllamaInternalOperation::WriteApiConfig {
                    content: expected_content,
                });
            } else if let Some((address, port)) =
                api_config.host.as_deref().and_then(api_listen_address)
            {
                // The override file matches, but the running daemon may
                // predate it: it must listen on the expected address.
                // A stopped service is left alone: the Service
                // attribute starts it with the override in place.
                if unit_state(transport, OLLAMA_UNIT, &Become::None)
                    .await?
                    .active
                {
                    let sockets =
                        query(transport, &quoted_command(&["ss", "-tln"]), &Become::None).await?;
                    if sockets.return_code == 0 && !listens_on(&sockets.stdout, &address, port) {
                        // Started without the override: on Ollama's default address
                        current_host = None;
                        operations.push(OllamaInternalOperation::RestartService);
                    }
                }
            }

            let list_command = ollama_command(current_host.as_deref(), &["list"]);
            let listing = query(transport, &list_command, &Become::None).await?;
            if listing.return_code != 0 {
                return Ok(Err(format!(
                    "Unable to list the Ollama models, {} failed (RC {}): {}{}. The ollama service must be running and reachable to manage models.",
                    list_command, listing.return_code, listing.stdout, listing.stderr
                )));
            }
            let installed_models = parse_ollama_list(&listing.stdout);

            for model in models {
                let name = normalize_model_name(&model.name);
                let is_installed = installed_models.contains(&name);
                match model.state {
                    OllamaModelState::Present if !is_installed => {
                        operations.push(OllamaInternalOperation::PullModel {
                            name,
                            host: self.api_host(),
                        });
                    }
                    OllamaModelState::Absent if is_installed => {
                        operations.push(OllamaInternalOperation::RemoveModel {
                            name,
                            host: self.api_host(),
                        });
                    }
                    _ => {}
                }
            }
        }

        Ok(Ok(operations))
    }
}

impl Check for OllamaDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        check_linux_host(host_facts)
    }
}

fn check_linux_host(host_facts: &HostFacts) -> Result<(), RegentError> {
    match host_facts.os_kind() {
        OsKind::Linux(_) => Ok(()),
        incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
            "Host is {:?} but Ollama Attribute is only supported for Linux",
            incompatible_os_kind
        ))),
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for OllamaDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        let binary_path = locate_ollama(transport).await?;
        let operations = match (&self, binary_path) {
            (OllamaDesiredState::Absent, None) => Vec::new(),
            (OllamaDesiredState::Absent, Some(binary_path)) => {
                vec![OllamaInternalOperation::Uninstall { binary_path }]
            }
            (
                OllamaDesiredState::Present {
                    api_config: _api_config,
                    models: _models,
                    version: _version,
                },
                None,
            ) => self.installation_operations(),
            (
                OllamaDesiredState::Present {
                    api_config: _api_config,
                    models: _models,
                    version: _version,
                },
                Some(_),
            ) => match self.configuration_operations(transport, r#become).await? {
                Ok(operations) => operations,
                Err(reason) => {
                    return Ok(AttributeComplianceAssessment::NonCompliantFatal(reason));
                }
            },
        };

        if operations.is_empty() {
            return Ok(AttributeComplianceAssessment::Compliant);
        }
        let remediations = operations
            .into_iter()
            .map(|operation| {
                Remediation::Ollama(OllamaOperation::from(operation, r#become.clone()))
            })
            .collect();
        Ok(AttributeComplianceAssessment::NonCompliant(
            RemediationsList::from(remediations)?,
        ))
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const OLLAMA_UNIT: &str = "ollama";
const UNIT_FILE: &str = "/etc/systemd/system/ollama.service";
const OVERRIDE_DIR: &str = "/etc/systemd/system/ollama.service.d";
const OVERRIDE_FILE: &str = "/etc/systemd/system/ollama.service.d/override.conf";
const INSTALL_SCRIPT_URL: &str = "https://ollama.com/install.sh";
const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/ollama/ollama/releases/latest";
/// Where the install script puts the binary, whatever `command -v` finds first
const WELL_KNOWN_BINARIES: [&str; 2] = ["/usr/local/bin/ollama", "/usr/bin/ollama"];
const INSTALLATION_DIRECTORIES: [&str; 4] = [
    "/usr/local/lib/ollama",
    "/usr/lib/ollama",
    "/usr/share/ollama",
    OVERRIDE_DIR,
];

/// Appends `:latest` if the model name contains no `:`.
fn normalize_model_name(name: &str) -> String {
    if name.contains(':') {
        name.to_string()
    } else {
        format!("{}:latest", name)
    }
}

/// `ollama <args>` talking to the API at `host` (Ollama's default address when `None`)
fn ollama_command(host: Option<&str>, args: &[&str]) -> String {
    let mut words = vec!["ollama"];
    words.extend(args);
    let command = quoted_command(&words);
    match host {
        Some(host) => format!("OLLAMA_HOST={} {}", shell_quote(host), command),
        None => command,
    }
}

fn locate_command() -> String {
    quoted_command(&["command", "-v", "ollama"])
}

/// Path printed by `command -v ollama`. With sudo, stderr is folded into
/// stdout: only the last line holding an absolute path counts.
fn parse_command_v(return_code: i64, stdout: &str) -> Option<String> {
    if return_code != 0 {
        return None;
    }
    stdout
        .lines()
        .map(str::trim)
        .rfind(|line| line.starts_with('/'))
        .map(str::to_string)
}

/// `ollama --version` (local command, no API host needed)
fn ollama_version_command() -> String {
    quoted_command(&["ollama", "--version"])
}

/// Latest release tag from the GitHub API, e.g. `v0.5.4`
fn latest_version_command() -> String {
    format!(
        "curl -fsSL '{}' | grep -o '\"tag_name\": *\"[^\"]*\"' | head -1 | cut -d'\"' -f4",
        GITHUB_LATEST_RELEASE_API
    )
}

/// Version string from `ollama --version` output, e.g. `"0.5.4"` from
/// `"ollama version is 0.5.4"` or `"ollama version is 0.5.4 (build abc)"`
fn parse_ollama_version(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("ollama version is ")
            .map(|rest| rest.split_whitespace().next().unwrap_or(rest).to_string())
    })
}

/// Tag from the GitHub releases API response body, e.g. `"v0.5.4"`
fn parse_github_tag(output: &str) -> Option<String> {
    let tag = output.trim();
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_string())
    }
}

/// Strips a leading `v` so `v0.5.4` and `0.5.4` compare equal
fn normalize_version(version: &str) -> String {
    version.trim().trim_start_matches('v').to_string()
}

/// Compares two version strings numerically by dot-separated components.
/// Missing components are treated as zero (`0.5` == `0.5.0`).
#[allow(dead_code)]
fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |v: &str| -> Vec<u32> {
        normalize_version(v)
            .split('.')
            .map(|part| part.parse::<u32>().unwrap_or(0))
            .collect()
    };
    let mut a_parts = parse(a);
    let mut b_parts = parse(b);
    let max_len = a_parts.len().max(b_parts.len());
    a_parts.resize(max_len, 0);
    b_parts.resize(max_len, 0);
    a_parts.cmp(&b_parts)
}

/// Path of the `ollama` binary, `None` when Ollama is not installed
async fn locate_ollama<Handler: Transport>(
    transport: &mut Handler,
) -> Result<Option<String>, RegentError> {
    let result = query(transport, &locate_command(), &Become::None).await?;
    Ok(parse_command_v(result.return_code, &result.stdout))
}

/// Current ollama version from `ollama --version`, `None` when it can't be read
async fn current_ollama_version<Handler: Transport>(
    transport: &mut Handler,
) -> Result<Option<String>, RegentError> {
    let result = query(transport, &ollama_version_command(), &Become::None).await?;
    if result.return_code != 0 {
        return Ok(None);
    }
    Ok(parse_ollama_version(&result.stdout))
}

/// Latest ollama version tag from the GitHub releases API, `None` when
/// it can't be determined (no network, rate limited, ...)
async fn latest_ollama_version<Handler: Transport>(
    transport: &mut Handler,
) -> Result<Option<String>, RegentError> {
    let result = query(transport, &latest_version_command(), &Become::None).await?;
    if result.return_code != 0 {
        return Ok(None);
    }
    Ok(parse_github_tag(&result.stdout))
}

/// Model names, first column of `ollama list` (header skipped)
fn parse_ollama_list(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// `OLLAMA_HOST` set by an override file written by [`build_api_config_content`]
fn host_in_override(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Environment=\"OLLAMA_HOST=")
            .and_then(|rest| rest.strip_suffix('"'))
            .map(str::to_string)
    })
}

/// Builds the content of `/etc/systemd/system/ollama.service.d/override.conf`
/// from an `OllamaApiConfig`.
pub fn build_api_config_content(api: &OllamaApiConfig) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("[Service]".to_string());

    if let Some(host) = &api.host {
        lines.push(format!("Environment=\"OLLAMA_HOST={}\"", host));
    }
    if let Some(origins) = &api.origins {
        lines.push(format!(
            "Environment=\"OLLAMA_ORIGINS={}\"",
            origins.join(",")
        ));
    }
    if let Some(models_path) = &api.models_path {
        lines.push(format!("Environment=\"OLLAMA_MODELS={}\"", models_path));
    }
    if let Some(keep_alive) = &api.keep_alive {
        lines.push(format!("Environment=\"OLLAMA_KEEP_ALIVE={}\"", keep_alive));
    }
    if let Some(num_parallel) = api.num_parallel {
        lines.push(format!(
            "Environment=\"OLLAMA_NUM_PARALLEL={}\"",
            num_parallel
        ));
    }
    if let Some(max_loaded_models) = api.max_loaded_models {
        lines.push(format!(
            "Environment=\"OLLAMA_MAX_LOADED_MODELS={}\"",
            max_loaded_models
        ));
    }
    if let Some(gpu_layers) = api.gpu_layers {
        lines.push(format!("Environment=\"OLLAMA_GPU_LAYERS={}\"", gpu_layers));
    }

    // The trailing newline is part of the file written by WriteApiConfig: the
    // assessment compares the whole file content.
    format!("{}\n", lines.join("\n"))
}

/// Splits an `OLLAMA_HOST` value into a listen address and port. Returns
/// `None` when the value has no port or the address is not an IP literal
/// (e.g. a hostname): the live listen check only applies to IP literals.
fn api_listen_address(host: &str) -> Option<(String, u16)> {
    let (address, port) = host.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    let address = address.trim_start_matches('[').trim_end_matches(']');
    match address.parse::<std::net::IpAddr>() {
        Ok(address) => Some((address.to_string(), port)),
        Err(_details) => None,
    }
}

/// Whether `ss -tln` output shows a LISTEN socket bound to `address:port`.
/// A wildcard expectation (`0.0.0.0`, `::`) is also satisfied by the other
/// wildcard representations (`*`, `[::]`).
fn listens_on(ss_output: &str, address: &str, port: u16) -> bool {
    let expected = format!("{}:{}", address, port);
    let expected_v6 = format!("[{}]:{}", address, port);
    let wildcard = matches!(address, "0.0.0.0" | "::" | "*");
    ss_output.lines().any(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 4 || columns[0] != "LISTEN" {
            return false;
        }
        let local = columns[3];
        local == expected || local == expected_v6 || (wildcard && is_wildcard_bind(local, port))
    })
}

fn is_wildcard_bind(local: &str, port: u16) -> bool {
    match local.strip_suffix(&format!(":{}", port)) {
        Some(address) => matches!(address, "0.0.0.0" | "*" | "::" | "[::]"),
        None => false,
    }
}

fn systemctl(args: &[&str]) -> String {
    let mut words = vec!["systemctl"];
    words.extend(args);
    quoted_command(&words)
}

/// Write the override file and make systemd read it
fn write_override_commands(content: &str) -> Vec<String> {
    vec![
        quoted_command(&["mkdir", "-p", OVERRIDE_DIR]),
        format!(
            "printf '%s' {} > {}",
            shell_quote(content),
            shell_quote(OVERRIDE_FILE)
        ),
        systemctl(&["daemon-reload"]),
    ]
}

/// Remove the files of an installation whose binary was found at `binary_path`
fn removal_commands(binary_path: &str) -> Vec<String> {
    let mut binaries = vec![binary_path];
    binaries.extend(
        WELL_KNOWN_BINARIES
            .iter()
            .filter(|path| **path != binary_path),
    );
    let mut remove_binaries = vec!["rm", "-f"];
    remove_binaries.extend(binaries);
    let mut remove_directories = vec!["rm", "-rf"];
    remove_directories.extend(INSTALLATION_DIRECTORIES);
    vec![
        quoted_command(&remove_binaries),
        quoted_command(&remove_directories),
        quoted_command(&["rm", "-f", UNIT_FILE]),
        systemctl(&["daemon-reload"]),
    ]
}

/// The platform helpers report a command that could not be run as an
/// assessment error: during a remediation, it is a failure to run it.
fn as_remediation_error(error: RegentError) -> RegentError {
    match error {
        RegentError::FailedDryRunEvaluation(details) => RegentError::FailureToRunCommand(details),
        other => other,
    }
}

async fn install<Handler: Transport>(
    transport: &mut Handler,
    r#become: &Become,
    version: Option<&str>,
) -> Result<InternalOperationOutcome, RegentError> {
    let tmp = match make_temp_dir(transport, r#become)
        .await
        .map_err(as_remediation_error)?
    {
        Ok(tmp) => tmp,
        Err(failure) => return Ok(failure),
    };
    let script = format!("{}/install.sh", tmp);
    let mut outcome = download(transport, INSTALL_SCRIPT_URL, &script, r#become).await;
    if is_success(&outcome) {
        let command = match version {
            Some(v) => format!(
                "OLLAMA_VERSION={} {}",
                shell_quote(v),
                quoted_command(&["sh", &script])
            ),
            None => quoted_command(&["sh", &script]),
        };
        outcome = run_step(transport, &command, r#become).await;
    }
    remove_temp_dir(transport, &tmp, r#become).await;
    if !is_success(&outcome) {
        return Ok(outcome);
    }

    match locate_ollama(transport)
        .await
        .map_err(as_remediation_error)?
    {
        Some(_) => {
            // When a specific version was requested, verify it was installed
            if let Some(expected) = version {
                let result = query(transport, &ollama_version_command(), &Become::None)
                    .await
                    .map_err(as_remediation_error)?;
                match parse_ollama_version(&result.stdout) {
                    Some(installed)
                        if normalize_version(&installed) == normalize_version(expected) =>
                    {
                        Ok(outcome)
                    }
                    Some(installed) => Ok(InternalOperationOutcome::Failure(format!(
                        "ollama version {} is installed but version {} was requested",
                        installed, expected
                    ))),
                    None => Ok(InternalOperationOutcome::Failure(
                        "Unable to determine the installed ollama version".to_string(),
                    )),
                }
            } else {
                Ok(outcome)
            }
        }
        None => Ok(InternalOperationOutcome::Failure(format!(
            "The Ollama install script succeeded but {} does not find ollama",
            locate_command()
        ))),
    }
}

async fn write_api_config<Handler: Transport>(
    transport: &mut Handler,
    content: &str,
    r#become: &Become,
) -> Result<InternalOperationOutcome, RegentError> {
    let outcome = run_steps(transport, &write_override_commands(content), r#become).await;
    if !is_success(&outcome) {
        return Ok(outcome);
    }
    // A stopped service is started later (Service attribute) with the
    // override in place.
    let unit = unit_state(transport, OLLAMA_UNIT, r#become)
        .await
        .map_err(as_remediation_error)?;
    if unit.active {
        return Ok(run_step(transport, &systemctl(&["restart", OLLAMA_UNIT]), r#become).await);
    }
    Ok(outcome)
}

/// Following https://docs.ollama.com/linux#uninstall
async fn uninstall<Handler: Transport>(
    transport: &mut Handler,
    binary_path: &str,
    r#become: &Become,
) -> Result<InternalOperationOutcome, RegentError> {
    let unit = unit_state(transport, OLLAMA_UNIT, r#become)
        .await
        .map_err(as_remediation_error)?;
    let mut steps = Vec::new();
    if unit.active {
        steps.push(systemctl(&["stop", OLLAMA_UNIT]));
    }
    if unit.enablement == UnitEnablement::Enabled {
        steps.push(systemctl(&["disable", OLLAMA_UNIT]));
    }
    steps.extend(removal_commands(binary_path));
    let outcome = run_steps(transport, &steps, r#become).await;
    if !is_success(&outcome) {
        return Ok(outcome);
    }

    // userdel may remove the group too: the group is looked up afterwards
    let account_removals: [(&[&str], &[&str]); 2] = [
        (&["id", "ollama"], &["userdel", "ollama"]),
        (&["getent", "group", "ollama"], &["groupdel", "ollama"]),
    ];
    for (lookup, removal) in account_removals {
        let lookup = quoted_command(lookup);
        let exists = transport
            .run_command(&lookup, r#become)
            .await
            .map_err(|e| {
                RegentError::FailureToRunCommand(format!("Unable to run {:?}: {:?}", lookup, e))
            })?
            .return_code
            == 0;
        if exists {
            let outcome = run_step(transport, &quoted_command(removal), r#become).await;
            if !is_success(&outcome) {
                return Ok(outcome);
            }
        }
    }

    match locate_ollama(transport)
        .await
        .map_err(as_remediation_error)?
    {
        Some(path) => Ok(InternalOperationOutcome::Failure(format!(
            "ollama is still found at {} after the uninstallation",
            path
        ))),
        None => Ok(outcome),
    }
}

// ── Operation variants ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum OllamaInternalOperation {
    /// Install Ollama using the official install script
    Install,
    /// Uninstall Ollama and clean up all files
    Uninstall {
        /// Found by `command -v ollama` during the assessment
        binary_path: String,
    },
    PullModel {
        name: String,
        /// Address of the API (`OLLAMA_HOST`), Ollama's default when `None`
        #[serde(default)]
        host: Option<String>,
    },
    RemoveModel {
        name: String,
        /// Address of the API (`OLLAMA_HOST`), Ollama's default when `None`
        #[serde(default)]
        host: Option<String>,
    },
    WriteApiConfig {
        content: String,
    },
    /// Restart the ollama service so the API configuration takes effect
    RestartService,
    /// Upgrade Ollama to the latest version by re-running the install script
    Upgrade,
    /// Install a specific version of Ollama (upgrade or downgrade) via the
    /// install script with `OLLAMA_VERSION` set
    SetVersion {
        version: String,
    },
}

impl std::fmt::Display for OllamaInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OllamaInternalOperation::Install => write!(f, "install ollama"),
            OllamaInternalOperation::Uninstall { .. } => write!(f, "uninstall ollama"),
            OllamaInternalOperation::PullModel { name, .. } => {
                write!(f, "pull model {}", name)
            }
            OllamaInternalOperation::RemoveModel { name, .. } => {
                write!(f, "remove model {}", name)
            }
            OllamaInternalOperation::WriteApiConfig { .. } => {
                write!(f, "write ollama api config")
            }
            OllamaInternalOperation::RestartService => {
                write!(f, "restart the ollama service")
            }
            OllamaInternalOperation::Upgrade => {
                write!(f, "upgrade ollama to the latest version")
            }
            OllamaInternalOperation::SetVersion { version } => {
                write!(f, "set ollama version to {}", version)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OllamaOperation {
    pub operation: OllamaInternalOperation,
    r#become: Become,
}

impl OllamaOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            OllamaInternalOperation::Install => "Install ollama".to_string(),
            OllamaInternalOperation::Uninstall { binary_path } => {
                format!("Uninstall ollama ({})", binary_path)
            }
            OllamaInternalOperation::PullModel { name, .. } => {
                format!("Pull model {}", name)
            }
            OllamaInternalOperation::RemoveModel { name, .. } => {
                format!("Remove model {}", name)
            }
            OllamaInternalOperation::WriteApiConfig { .. } => {
                "Configure ollama REST API".to_string()
            }
            OllamaInternalOperation::RestartService => {
                "Restart the ollama service (to apply the API configuration)".to_string()
            }
            OllamaInternalOperation::Upgrade => "Upgrade ollama to the latest version".to_string(),
            OllamaInternalOperation::SetVersion { version } => {
                format!("Set ollama version to {}", version)
            }
        }
    }

    fn from(operation: OllamaInternalOperation, r#become: Become) -> OllamaOperation {
        OllamaOperation {
            operation,
            r#become,
        }
    }
}

impl Check for OllamaOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        check_linux_host(host_facts)
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for OllamaOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        let r#become = &self.r#become;
        match &self.operation {
            OllamaInternalOperation::Install => install(transport, r#become, None).await,
            OllamaInternalOperation::Upgrade => install(transport, r#become, None).await,
            OllamaInternalOperation::SetVersion { version } => {
                install(transport, r#become, Some(version)).await
            }
            OllamaInternalOperation::Uninstall { binary_path } => {
                uninstall(transport, binary_path, r#become).await
            }
            OllamaInternalOperation::WriteApiConfig { content } => {
                write_api_config(transport, content, r#become).await
            }
            OllamaInternalOperation::PullModel { name, host } => Ok(run_step(
                transport,
                &ollama_command(host.as_deref(), &["pull", name]),
                r#become,
            )
            .await),
            OllamaInternalOperation::RemoveModel { name, host } => Ok(run_step(
                transport,
                &ollama_command(host.as_deref(), &["rm", name]),
                r#become,
            )
            .await),
            OllamaInternalOperation::RestartService => {
                Ok(run_step(transport, &systemctl(&["restart", OLLAMA_UNIT]), r#become).await)
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::attribute::Attribute;

    #[test]
    fn model_constructors_set_the_state() {
        assert_eq!(
            OllamaModel::present("llama3"),
            OllamaModel {
                name: "llama3".to_string(),
                state: OllamaModelState::Present,
            }
        );
        assert_eq!(
            OllamaModel::absent("mistral:7b"),
            OllamaModel {
                name: "mistral:7b".to_string(),
                state: OllamaModelState::Absent,
            }
        );
    }

    #[test]
    fn scratch_probe_yaml_format() {
        let present = OllamaDesiredState::present_with_config_and_models(
            OllamaApiConfig::new().with_listening_endpoint("0.0.0.0:11434"),
            vec![OllamaModel::present("llama3")],
        );
        println!(
            "=== serialized present ===\n{}",
            yaml_serde::to_string(&present).unwrap()
        );
        println!(
            "=== serialized absent ===\n{}",
            yaml_serde::to_string(&OllamaDesiredState::absent()).unwrap()
        );

        let candidates = [
            (
                "externally_tagged_map",
                "---\nPresent:\n  ApiConfig:\n    Host: '0.0.0.0:11434'\n  Models:\n    - Name: llama3\n      State: Present\n",
            ),
            ("plain_absent", "---\nAbsent\n"),
            (
                "old_struct_format",
                "---\nState: Present\nApiConfig:\n  Host: '0.0.0.0:11434'\nModels:\n  - Name: llama3\n    State: Present\n",
            ),
        ];
        for (label, raw) in candidates {
            match yaml_serde::from_str::<OllamaDesiredState>(raw) {
                Ok(value) => println!("{label}: OK -> {value:?}"),
                Err(error) => println!("{label}: ERR -> {error}"),
            }
        }

        let envelope_candidates = [
            (
                "nested_externally_tagged",
                "---\nName: test\nBecome: !Sudo\nDetail: !Ollama\n  Present:\n    ApiConfig:\n      Host: '0.0.0.0:11434'\n    Models:\n      - Name: llama3\n        State: Present\n",
            ),
            (
                "nested_absent_scalar",
                "---\nName: test\nBecome: !Sudo\nDetail: !Ollama Absent\n",
            ),
            (
                "nested_absent_block",
                "---\nName: test\nBecome: !Sudo\nDetail: !Ollama\n  Absent\n",
            ),
        ];
        for (label, raw) in envelope_candidates {
            match yaml_serde::from_str::<Attribute>(raw) {
                Ok(value) => println!("{label}: OK -> {value:?}"),
                Err(error) => println!("{label}: ERR -> {error}"),
            }
        }

        let full = "\
Attributes:
  - Name: Ollama must be installed with qwen2.5:1.5b
    Become: !Sudo
    Timeout: 30m
    Detail: !Ollama
      Present:
        ApiConfig:
          Host: '0.0.0.0:11434'
        Models:
          - Name: qwen2.5:1.5b
            State: Present
";
        match crate::state::DesiredState::from_raw_yaml(full) {
            Ok(value) => println!(
                "full_desired_state: OK -> {} attributes",
                value.attributes().count()
            ),
            Err(error) => println!("full_desired_state: ERR -> {error}"),
        }
    }

    #[test]
    fn parsing_ollama_module_block_from_yaml_str() {
        let raw = "---
State: Present
ApiConfig:
  Host: '0.0.0.0:11434'
  Origins:
    - '*'
  KeepAlive: 5m
  NumParallel: 4
  MaxLoadedModels: 2
  GpuLayers: -1
Models:
  - Name: llama3
    State: Present
  - Name: mistral:7b
    State: Absent
";
        let block: OllamaDesiredState = yaml_serde::from_str(raw).unwrap();
        assert!(block.check().is_ok());

        let OllamaDesiredState::Present {
            api_config,
            models,
            version,
        } = &block
        else {
            panic!("expected Present, got {block:?}");
        };
        assert_eq!(api_config.host, Some("0.0.0.0:11434".to_string()));
        assert_eq!(api_config.origins, Some(vec!["*".to_string()]));
        assert_eq!(api_config.keep_alive, Some("5m".to_string()));
        assert_eq!(api_config.num_parallel, Some(4));
        assert_eq!(api_config.max_loaded_models, Some(2));
        assert_eq!(api_config.gpu_layers, Some(-1));
        assert_eq!(version, &None);

        assert_eq!(models.len(), 2);
        assert_eq!(models[0].name, "llama3");
        assert_eq!(models[0].state, OllamaModelState::Present);
        assert_eq!(models[1].name, "mistral:7b");
        assert_eq!(models[1].state, OllamaModelState::Absent);

        // Absent carries neither config nor models
        let raw = "---
State: Absent
";
        let block: OllamaDesiredState = yaml_serde::from_str(raw).unwrap();
        assert_eq!(block, OllamaDesiredState::absent());
        assert!(block.check().is_ok());

        // Extra fields on a unit variant are silently ignored by serde's
        // internally tagged enum deserializer.
        let raw = "---
State: Absent
Models:
  - Name: llama3
    State: Present
";
        let block: OllamaDesiredState = yaml_serde::from_str(raw).unwrap();
        assert_eq!(block, OllamaDesiredState::absent());
    }

    #[test]
    fn parsing_full_ollama_attribute_envelope_from_yaml_str() {
        // Regression test: the payload of `Detail: !Ollama` is a struct, so the
        // whole attribute must parse from YAML (an enum payload nested in
        // another enum's tag is not supported by the YAML deserializer).
        let raw_attribute = "---
Name: Ollama with the llama3 model must be installed
Become: !Sudo
Timeout: 10m
Detail: !Ollama
  State: Present
  ApiConfig:
    Host: '0.0.0.0:11434'
  Models:
    - Name: llama3
      State: Present
";
        let attribute: Attribute = yaml_serde::from_str(raw_attribute).unwrap();
        assert!(attribute.check().is_ok());
        assert_eq!(
            attribute.name(),
            "Ollama with the llama3 model must be installed"
        );
    }

    #[test]
    fn parsing_ollama_desired_state_from_raw_yaml() {
        // The exact entry point the `reg` CLI uses.
        let raw = "
Attributes:
  - Name: Ollama must be installed with qwen2.5:1.5b
    Become: !Sudo
    Timeout: 30m
    Detail: !Ollama
      State: Present
      ApiConfig:
        Host: '0.0.0.0:11434'
      Models:
        - Name: qwen2.5:1.5b
          State: Present
";
        let desired_state = crate::state::DesiredState::from_raw_yaml(raw).unwrap();
        assert_eq!(desired_state.attributes().count(), 1);
    }

    #[test]
    fn model_name_normalization() {
        assert_eq!(normalize_model_name("llama3"), "llama3:latest");
        assert_eq!(normalize_model_name("mistral:7b"), "mistral:7b");
        assert_eq!(normalize_model_name("codellama:13b"), "codellama:13b");
    }

    #[test]
    fn command_v_output_is_parsed() {
        assert_eq!(
            parse_command_v(0, "/usr/local/bin/ollama\n"),
            Some("/usr/local/bin/ollama".to_string())
        );
        assert_eq!(
            parse_command_v(0, "sudo: some warning\n/usr/bin/ollama\n"),
            Some("/usr/bin/ollama".to_string())
        );
        assert_eq!(parse_command_v(1, ""), None);
        assert_eq!(parse_command_v(1, "/usr/bin/ollama\n"), None);
        // An alias or a function is not an installed binary
        assert_eq!(parse_command_v(0, "ollama\n"), None);
        assert_eq!(locate_command(), "'command' '-v' 'ollama'");
    }

    #[test]
    fn ollama_list_output_is_parsed() {
        let output = "\
NAME            ID              SIZE      MODIFIED
llama3:latest   365c0bd3c000    4.7 GB    2 days ago
qwen2.5:1.5b    65ec06548149    986 MB    3 weeks ago
";
        assert_eq!(
            parse_ollama_list(output),
            vec!["llama3:latest", "qwen2.5:1.5b"]
        );
        assert!(parse_ollama_list("NAME ID SIZE MODIFIED\n").is_empty());
    }

    #[test]
    fn host_is_read_from_the_override_file() {
        let content = build_api_config_content(
            &OllamaApiConfig::new()
                .with_listening_endpoint("0.0.0.0:11500")
                .with_cors_origins(&["*"]),
        );
        assert_eq!(
            host_in_override(&content),
            Some("0.0.0.0:11500".to_string())
        );
        assert_eq!(
            host_in_override(&build_api_config_content(&OllamaApiConfig::new())),
            None
        );
        assert_eq!(host_in_override(""), None);
    }

    #[test]
    fn missing_ollama_is_installed_configured_and_gets_its_models_in_one_run() {
        let desired_state = OllamaDesiredState::present_with_config_and_models(
            OllamaApiConfig::new().with_listening_endpoint("0.0.0.0:11500"),
            vec![
                OllamaModel::present("llama3"),
                OllamaModel::absent("mistral"),
            ],
        );
        assert_eq!(
            desired_state.installation_operations(),
            vec![
                OllamaInternalOperation::Install,
                OllamaInternalOperation::WriteApiConfig {
                    content: "[Service]\nEnvironment=\"OLLAMA_HOST=0.0.0.0:11500\"\n".to_string()
                },
                OllamaInternalOperation::PullModel {
                    name: "llama3:latest".to_string(),
                    host: Some("0.0.0.0:11500".to_string()),
                },
            ]
        );
        assert_eq!(
            OllamaDesiredState::present_with_default_config().installation_operations(),
            vec![
                OllamaInternalOperation::Install,
                OllamaInternalOperation::WriteApiConfig {
                    content: "[Service]\n".to_string()
                },
            ]
        );
    }

    #[test]
    fn api_listen_address_parses_ip_literals() {
        assert_eq!(
            api_listen_address("0.0.0.0:11434"),
            Some(("0.0.0.0".to_string(), 11434))
        );
        assert_eq!(
            api_listen_address("127.0.0.1:11434"),
            Some(("127.0.0.1".to_string(), 11434))
        );
        assert_eq!(
            api_listen_address("[::]:11434"),
            Some(("::".to_string(), 11434))
        );
        // Hostnames are not checked live.
        assert_eq!(api_listen_address("localhost:11434"), None);
        assert_eq!(api_listen_address("0.0.0.0"), None);
        assert_eq!(api_listen_address("0.0.0.0:notaport"), None);
        assert_eq!(api_listen_address("0.0.0.0:99999"), None);
    }

    #[test]
    fn listens_on_matches_ss_output() {
        let ss = "\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0      4096   127.0.0.1:11434    0.0.0.0:*
LISTEN 0      128    0.0.0.0:22         0.0.0.0:*
LISTEN 0      128    [::]:22            [::]:*
";
        assert!(listens_on(ss, "127.0.0.1", 11434));
        // No match: bound to loopback only.
        assert!(!listens_on(ss, "0.0.0.0", 11434));
        // Wildcard expectation satisfied by the other wildcard forms.
        assert!(listens_on(ss, "0.0.0.0", 22));
        assert!(listens_on(ss, "::", 22));
        assert!(!listens_on(ss, "0.0.0.0", 8080));
        // Header line is never a match.
        assert!(!listens_on("State Recv-Q Send-Q Local Peer\n", "State", 0));

        let ss_star = "LISTEN 0 4096 *:11434 0.0.0.0:*\n";
        assert!(listens_on(ss_star, "0.0.0.0", 11434));
        assert!(listens_on(ss_star, "::", 11434));
        assert!(!listens_on(ss_star, "127.0.0.1", 11434));
    }

    #[test]
    fn commands_quote_every_value() {
        assert_eq!(ollama_command(None, &["list"]), "'ollama' 'list'");
        assert_eq!(
            ollama_command(Some("0.0.0.0:11500"), &["list"]),
            "OLLAMA_HOST='0.0.0.0:11500' 'ollama' 'list'"
        );
        assert_eq!(
            ollama_command(Some("0.0.0.0:11500"), &["pull", "qwen2.5:1.5b"]),
            "OLLAMA_HOST='0.0.0.0:11500' 'ollama' 'pull' 'qwen2.5:1.5b'"
        );
        assert_eq!(
            ollama_command(None, &["rm", "x'; rm -rf /; '"]),
            "'ollama' 'rm' 'x'\\''; rm -rf /; '\\'''"
        );
        assert_eq!(
            systemctl(&["restart", OLLAMA_UNIT]),
            "'systemctl' 'restart' 'ollama'"
        );
    }

    #[test]
    fn override_file_is_written_in_separate_steps() {
        let content = "[Service]\nEnvironment=\"OLLAMA_ORIGINS=it's\"\n";
        assert_eq!(
            write_override_commands(content),
            vec![
                "'mkdir' '-p' '/etc/systemd/system/ollama.service.d'".to_string(),
                "printf '%s' '[Service]\nEnvironment=\"OLLAMA_ORIGINS=it'\\''s\"\n' > '/etc/systemd/system/ollama.service.d/override.conf'".to_string(),
                "'systemctl' 'daemon-reload'".to_string(),
            ]
        );
    }

    #[test]
    fn uninstallation_removes_every_installed_file() {
        assert_eq!(
            removal_commands("/usr/local/bin/ollama"),
            vec![
                "'rm' '-f' '/usr/local/bin/ollama' '/usr/bin/ollama'".to_string(),
                "'rm' '-rf' '/usr/local/lib/ollama' '/usr/lib/ollama' '/usr/share/ollama' '/etc/systemd/system/ollama.service.d'".to_string(),
                "'rm' '-f' '/etc/systemd/system/ollama.service'".to_string(),
                "'systemctl' 'daemon-reload'".to_string(),
            ]
        );
        assert_eq!(
            removal_commands("/opt/bin/ollama")[0],
            "'rm' '-f' '/opt/bin/ollama' '/usr/local/bin/ollama' '/usr/bin/ollama'"
        );
    }

    #[test]
    fn restart_service_is_displayed() {
        assert_eq!(
            OllamaInternalOperation::RestartService.to_string(),
            "restart the ollama service"
        );
        let operation =
            OllamaOperation::from(OllamaInternalOperation::RestartService, Become::Sudo);
        assert_eq!(
            operation.display(),
            "Restart the ollama service (to apply the API configuration)"
        );
        let operation = OllamaOperation::from(
            OllamaInternalOperation::Uninstall {
                binary_path: "/usr/local/bin/ollama".to_string(),
            },
            Become::Sudo,
        );
        assert_eq!(operation.operation.to_string(), "uninstall ollama");
        assert_eq!(
            operation.display(),
            "Uninstall ollama (/usr/local/bin/ollama)"
        );
    }

    #[test]
    fn api_config_builder_methods() {
        let api_config = OllamaApiConfig::new()
            .with_listening_endpoint("0.0.0.0:11434")
            .with_cors_origins(&["*"])
            .with_models_path("/data/ollama")
            .with_keep_alive(Duration::from_secs(300))
            .with_num_parallel(4)
            .with_max_loaded_models(2)
            .with_all_gpu_layers();
        assert_eq!(
            build_api_config_content(&api_config),
            "[Service]
Environment=\"OLLAMA_HOST=0.0.0.0:11434\"
Environment=\"OLLAMA_ORIGINS=*\"
Environment=\"OLLAMA_MODELS=/data/ollama\"
Environment=\"OLLAMA_KEEP_ALIVE=300000ms\"
Environment=\"OLLAMA_NUM_PARALLEL=4\"
Environment=\"OLLAMA_MAX_LOADED_MODELS=2\"
Environment=\"OLLAMA_GPU_LAYERS=-1\"
"
        );

        let api_config = OllamaApiConfig::new()
            .with_models_kept_loaded_forever()
            .with_gpu_layers(33);
        assert_eq!(api_config.keep_alive, Some("-1".to_string()));
        assert_eq!(api_config.gpu_layers, Some(33));
    }

    #[test]
    fn ollama_version_output_is_parsed() {
        assert_eq!(
            parse_ollama_version("ollama version is 0.5.4\n"),
            Some("0.5.4".to_string())
        );
        assert_eq!(
            parse_ollama_version("ollama version is 0.5.4 (build abc123)\n"),
            Some("0.5.4".to_string())
        );
        assert_eq!(
            parse_ollama_version("ollama version is 0.12.0-rc1\n"),
            Some("0.12.0-rc1".to_string())
        );
        assert_eq!(parse_ollama_version(""), None);
        assert_eq!(parse_ollama_version("some other output\n"), None);
        assert_eq!(ollama_version_command(), "'ollama' '--version'");
    }

    #[test]
    fn github_tag_is_parsed() {
        assert_eq!(parse_github_tag("v0.5.4\n"), Some("v0.5.4".to_string()));
        assert_eq!(parse_github_tag("v0.5.4"), Some("v0.5.4".to_string()));
        assert_eq!(parse_github_tag(""), None);
        assert_eq!(parse_github_tag("  \n"), None);
    }

    #[test]
    fn version_normalization_strips_v_prefix() {
        assert_eq!(normalize_version("0.5.4"), "0.5.4");
        assert_eq!(normalize_version("v0.5.4"), "0.5.4");
        assert_eq!(normalize_version("  v0.5.4  "), "0.5.4");
        assert_eq!(normalize_version("0.12.0-rc1"), "0.12.0-rc1");
        assert_eq!(normalize_version("v0.12.0-rc1"), "0.12.0-rc1");
    }

    #[test]
    fn versions_are_compared_numerically() {
        use std::cmp::Ordering;
        assert_eq!(compare_versions("0.5.4", "0.5.4"), Ordering::Equal);
        assert_eq!(compare_versions("v0.5.4", "0.5.4"), Ordering::Equal);
        assert_eq!(compare_versions("0.5.4", "0.5.5"), Ordering::Less);
        assert_eq!(compare_versions("0.5.5", "0.5.4"), Ordering::Greater);
        assert_eq!(compare_versions("0.5", "0.5.0"), Ordering::Equal);
        assert_eq!(compare_versions("0.5", "0.5.1"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0", "0.99.99"), Ordering::Greater);
        assert_eq!(compare_versions("0.10.0", "0.9.0"), Ordering::Greater);
    }

    #[test]
    fn latest_version_command_targets_github_api() {
        let cmd = latest_version_command();
        assert!(cmd.contains(GITHUB_LATEST_RELEASE_API));
        assert!(cmd.contains("tag_name"));
    }

    #[test]
    fn version_builder_methods_set_the_version_field() {
        let state = OllamaDesiredState::present_with_default_config().with_latest_version();
        assert_eq!(
            state,
            OllamaDesiredState::Present {
                api_config: OllamaApiConfig::new(),
                models: Vec::new(),
                version: Some(OllamaVersion::Latest),
            }
        );

        let state =
            OllamaDesiredState::present_with_default_config().with_specific_version("0.5.4");
        assert_eq!(
            state,
            OllamaDesiredState::Present {
                api_config: OllamaApiConfig::new(),
                models: Vec::new(),
                version: Some(OllamaVersion::SpecificVersion("0.5.4".to_string())),
            }
        );

        // with_version on Absent is a no-op
        let state = OllamaDesiredState::absent().with_latest_version();
        assert_eq!(state, OllamaDesiredState::Absent);
    }

    #[test]
    fn installation_with_specific_version_uses_set_version() {
        let desired_state = OllamaDesiredState::present_with_config_and_models(
            OllamaApiConfig::new(),
            vec![OllamaModel::present("llama3")],
        )
        .with_specific_version("0.5.4");
        assert_eq!(
            desired_state.installation_operations(),
            vec![
                OllamaInternalOperation::SetVersion {
                    version: "0.5.4".to_string(),
                },
                OllamaInternalOperation::WriteApiConfig {
                    content: "[Service]\n".to_string(),
                },
                OllamaInternalOperation::PullModel {
                    name: "llama3:latest".to_string(),
                    host: None,
                },
            ]
        );
    }

    #[test]
    fn installation_with_latest_version_uses_install() {
        let desired_state = OllamaDesiredState::present_with_default_config().with_latest_version();
        assert_eq!(
            desired_state.installation_operations(),
            vec![
                OllamaInternalOperation::Install,
                OllamaInternalOperation::WriteApiConfig {
                    content: "[Service]\n".to_string(),
                },
            ]
        );
    }

    #[test]
    fn installation_without_version_uses_install() {
        let desired_state = OllamaDesiredState::present_with_default_config();
        assert_eq!(
            desired_state.installation_operations(),
            vec![
                OllamaInternalOperation::Install,
                OllamaInternalOperation::WriteApiConfig {
                    content: "[Service]\n".to_string(),
                },
            ]
        );
    }

    #[test]
    fn version_operations_are_displayed() {
        assert_eq!(
            OllamaInternalOperation::Upgrade.to_string(),
            "upgrade ollama to the latest version"
        );
        assert_eq!(
            OllamaInternalOperation::SetVersion {
                version: "0.5.4".to_string(),
            }
            .to_string(),
            "set ollama version to 0.5.4"
        );

        let operation = OllamaOperation::from(OllamaInternalOperation::Upgrade, Become::Sudo);
        assert_eq!(operation.display(), "Upgrade ollama to the latest version");

        let operation = OllamaOperation::from(
            OllamaInternalOperation::SetVersion {
                version: "0.5.4".to_string(),
            },
            Become::Sudo,
        );
        assert_eq!(operation.display(), "Set ollama version to 0.5.4");
    }

    #[test]
    fn yaml_parses_version_field() {
        // SpecificVersion
        let raw = "---
State: Present
Version: '0.5.4'
ApiConfig: {}
Models: []
";
        let block: OllamaDesiredState = yaml_serde::from_str(raw).unwrap();
        assert_eq!(
            block,
            OllamaDesiredState::Present {
                api_config: OllamaApiConfig::new(),
                models: Vec::new(),
                version: Some(OllamaVersion::SpecificVersion("0.5.4".to_string())),
            }
        );

        // Latest
        let raw = "---
State: Present
Version: Latest
ApiConfig: {}
Models: []
";
        let block: OllamaDesiredState = yaml_serde::from_str(raw).unwrap();
        assert_eq!(
            block,
            OllamaDesiredState::Present {
                api_config: OllamaApiConfig::new(),
                models: Vec::new(),
                version: Some(OllamaVersion::Latest),
            }
        );

        // No version field defaults to None
        let raw = "---
State: Present
ApiConfig: {}
Models: []
";
        let block: OllamaDesiredState = yaml_serde::from_str(raw).unwrap();
        assert_eq!(
            block,
            OllamaDesiredState::Present {
                api_config: OllamaApiConfig::new(),
                models: Vec::new(),
                version: None,
            }
        );
    }

    #[test]
    fn full_yaml_envelope_with_version_parses() {
        let raw = "
Attributes:
  - Name: Ollama pinned to 0.5.4
    Become: !Sudo
    Timeout: 30m
    Detail: !Ollama
      State: Present
      Version: '0.5.4'
      ApiConfig:
        Host: '0.0.0.0:11434'
      Models:
        - Name: llama3
          State: Present
";
        let desired_state = crate::state::DesiredState::from_raw_yaml(raw).unwrap();
        assert_eq!(desired_state.attributes().count(), 1);
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__ai__ollama.rs"]
mod proto_conv;
