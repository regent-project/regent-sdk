//! APT repository management attribute
//!
//! This module provides the `AptRepoDesiredState` type for managing APT repository
//! sources in `/etc/apt/sources.list.d/`. Supports both legacy `.list` format and modern
//! `.sources` (deb822) format.
//!
//! **Compatible OS:** Linux (Debian-based distributions: Debian, Ubuntu, etc.)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::package::apt_repo::AptRepoDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Add a repository using legacy format, then update the APT cache
//! let repo = AptRepoDesiredState::present_legacy(
//!     "docker",
//!     "deb [arch=amd64] https://download.docker.com/linux/ubuntu jammy stable",
//!     true,
//! );
//!
//! // Add a repository using deb822 format (binary packages only)
//! let repo_deb822 = AptRepoDesiredState::present_deb822(
//!     "docker",
//!     vec!["https://download.docker.com/linux/ubuntu".to_string()],
//!     vec!["jammy".to_string()],
//!     Some(vec!["stable".to_string()]),
//!     Some("/etc/apt/keyrings/docker.asc".to_string()),
//!     None,
//!     Some(vec!["amd64".to_string()]),
//!     true,
//! );
//!
//! // Remove a repository
//! let repo_absent = AptRepoDesiredState::absent("docker", true);
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::apt_repo(repo, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Docker repository must be present
//!     Become: !Sudo
//!     Detail: !AptRepo
//!       Filename: docker
//!       State: Present
//!       Format:
//!         Repo: "deb [arch=amd64] https://download.docker.com/linux/ubuntu jammy stable"
//!       CacheUpToDate: true
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::hosts::transports::shell_quote;
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::attribute::package::RepoState;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AptRepoType {
    Deb,
    DebSrc,
}

impl AptRepoType {
    fn as_str(&self) -> &str {
        match self {
            AptRepoType::Deb => "deb",
            AptRepoType::DebSrc => "deb-src",
        }
    }
}

/// Configuration for an APT repository
///
/// Manages an APT repository source file in `/etc/apt/sources.list.d/`.
/// Supports two formats:
///
/// **Legacy** (.list): set `repo` to the full one-liner string
///   `repo: "deb https://... focal main"`
///
/// **Deb822** (.sources): set `types`, `uris`, `suites` (and optionally `components`,
///   `signed_by`, `architectures`, `enabled`)
///
/// `filename` (without extension) is required in both cases.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AptRepoDesiredState {
    /// Filename (without extension) for the repository file in /etc/apt/sources.list.d/
    filename: String,
    state: RepoState,
    /// Whether to run apt-get update after the repository file is written or removed
    #[serde(default)]
    cache_up_to_date: bool,
    #[serde(default)]
    format: Option<AptRepoFormat>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AptRepoFormat {
    #[serde(rename_all = "PascalCase")]
    Legacy {
        /// Legacy one-liner format → writes to a `.list` file
        repo: String,
    },
    #[serde(rename_all = "PascalCase")]
    Deb822 {
        /// Repository types for deb822 format → writes to a `.sources` file
        types: Vec<AptRepoType>,
        uris: Vec<String>,
        suites: Vec<String>,
        components: Option<Vec<String>>,
        signed_by: Option<String>,
        enabled: Option<bool>,
        architectures: Option<Vec<String>>,
    },
}

impl Timeout for AptRepoDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(3)
    }
}

impl RetryDelay for AptRepoDesiredState {}

impl AptRepoDesiredState {
    pub fn legacy_format(
        filename: &str,
        repo: &str,
        state: RepoState,
        cache_up_to_date: bool,
    ) -> AptRepoDesiredState {
        AptRepoDesiredState {
            filename: filename.to_string(),
            state,
            cache_up_to_date,
            format: Some(AptRepoFormat::Legacy {
                repo: repo.to_string(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deb822_format(
        filename: &str,
        state: RepoState,
        types: Vec<AptRepoType>,
        uris: Vec<String>,
        suites: Vec<String>,
        components: Option<Vec<String>>,
        signed_by: Option<String>,
        enabled: Option<bool>,
        architectures: Option<Vec<String>>,
        cache_up_to_date: bool,
    ) -> AptRepoDesiredState {
        AptRepoDesiredState {
            filename: filename.to_string(),
            state,
            cache_up_to_date,
            format: Some(AptRepoFormat::Deb822 {
                types,
                uris,
                suites,
                components,
                signed_by,
                enabled,
                architectures,
            }),
        }
    }

    /// Repository must be present, written in legacy one-liner format (`.list`)
    pub fn present_legacy(
        filename: &str,
        repo: &str,
        cache_up_to_date: bool,
    ) -> AptRepoDesiredState {
        AptRepoDesiredState::legacy_format(filename, repo, RepoState::Present, cache_up_to_date)
    }

    /// Repository must be present, written in deb822 format (`.sources`), for binary
    /// packages only (`Types: deb`)
    #[allow(clippy::too_many_arguments)]
    pub fn present_deb822(
        filename: &str,
        uris: Vec<String>,
        suites: Vec<String>,
        components: Option<Vec<String>>,
        signed_by: Option<String>,
        enabled: Option<bool>,
        architectures: Option<Vec<String>>,
        cache_up_to_date: bool,
    ) -> AptRepoDesiredState {
        AptRepoDesiredState::deb822_format(
            filename,
            RepoState::Present,
            vec![AptRepoType::Deb],
            uris,
            suites,
            components,
            signed_by,
            enabled,
            architectures,
            cache_up_to_date,
        )
    }

    /// Repository must be present, written in deb822 format (`.sources`), for binary and
    /// source packages (`Types: deb deb-src`)
    #[allow(clippy::too_many_arguments)]
    pub fn present_deb822_with_source_packages(
        filename: &str,
        uris: Vec<String>,
        suites: Vec<String>,
        components: Option<Vec<String>>,
        signed_by: Option<String>,
        enabled: Option<bool>,
        architectures: Option<Vec<String>>,
        cache_up_to_date: bool,
    ) -> AptRepoDesiredState {
        AptRepoDesiredState::deb822_format(
            filename,
            RepoState::Present,
            vec![AptRepoType::Deb, AptRepoType::DebSrc],
            uris,
            suites,
            components,
            signed_by,
            enabled,
            architectures,
            cache_up_to_date,
        )
    }

    /// Repository file must be removed (no format to describe)
    pub fn absent(filename: &str, cache_up_to_date: bool) -> AptRepoDesiredState {
        AptRepoDesiredState {
            filename: filename.to_string(),
            state: RepoState::Absent,
            cache_up_to_date,
            format: None,
        }
    }
}

impl Check for AptRepoDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        let name = self.filename.as_str();
        // apt silently ignores files of sources.list.d whose name has other characters
        let valid = !name.is_empty()
            && !name.starts_with('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !valid {
            return Err(RegentError::IncoherentDesiredState(format!(
                "AptRepo Filename {name:?}: only letters, digits, '_', '-' and '.' are allowed, not starting with '.' (apt ignores other files)"
            )));
        }
        if name.ends_with(".list") || name.ends_with(".sources") {
            return Err(RegentError::IncoherentDesiredState(format!(
                "AptRepo Filename {name:?}: give the name without extension, it is added from the format (.list or .sources)"
            )));
        }
        if self.state == RepoState::Present && self.format.is_none() {
            return Err(RegentError::IncoherentDesiredState(format!(
                "AptRepo {name:?}: State Present needs a Format (Repo, or deb822 fields)"
            )));
        }
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but APT repositories are only supported on Debian-based Linux distributions",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for AptRepoDesiredState {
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

        self.check()?;
        let remove = |path: String| {
            Remediation::AptRepo(AptRepoOperation::from(
                AptRepoInternalOperation::RemoveFile { path },
                r#become.clone(),
            ))
        };
        let mut remediations: Vec<Remediation> = Vec::new();

        match (&self.state, &self.format) {
            (RepoState::Present, Some(format)) => {
                let is_legacy = matches!(format, AptRepoFormat::Legacy { repo: _ });
                let expected_content = match format {
                    AptRepoFormat::Legacy { repo } => build_legacy_content(repo),
                    AptRepoFormat::Deb822 {
                        types: _,
                        uris: _,
                        suites: _,
                        components: _,
                        signed_by: _,
                        enabled: _,
                        architectures: _,
                    } => build_deb822_content(format),
                };
                let path = apt_repo_file_path(&self.filename, is_legacy);
                let current = read_file(transport, &path, r#become)
                    .await
                    .map_err(RegentError::FailedDryRunEvaluation)?;
                if current.as_deref().map(str::trim) != Some(expected_content.trim()) {
                    remediations.push(Remediation::AptRepo(AptRepoOperation::from(
                        AptRepoInternalOperation::WriteFile {
                            path,
                            content: expected_content,
                        },
                        r#become.clone(),
                    )));
                }
                // the same repository in the other format: apt would read both
                let other = apt_repo_file_path(&self.filename, !is_legacy);
                if file_exists(transport, &other, r#become).await? {
                    remediations.push(remove(other));
                }
            }
            (RepoState::Present, None) => unreachable!("refused by check()"),
            (RepoState::Absent, _) => {
                for is_legacy in [true, false] {
                    let path = apt_repo_file_path(&self.filename, is_legacy);
                    if file_exists(transport, &path, r#become).await? {
                        remediations.push(remove(path));
                    }
                }
            }
        }

        if self.cache_up_to_date && !remediations.is_empty() {
            remediations.push(Remediation::AptRepo(AptRepoOperation::from(
                AptRepoInternalOperation::UpdateCache,
                r#become.clone(),
            )));
        }

        if remediations.is_empty() {
            Ok(AttributeComplianceAssessment::Compliant)
        } else {
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(remediations)?,
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AptRepoInternalOperation {
    WriteFile { path: String, content: String },
    RemoveFile { path: String },
    UpdateCache,
}

impl std::fmt::Display for AptRepoInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AptRepoInternalOperation::WriteFile { path, .. } => {
                write!(f, "write apt repo file {}", path)
            }
            AptRepoInternalOperation::RemoveFile { path } => {
                write!(f, "remove apt repo file {}", path)
            }
            AptRepoInternalOperation::UpdateCache => write!(f, "apt-get update"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AptRepoOperation {
    pub operation: AptRepoInternalOperation,
    r#become: Become,
}

impl Check for AptRepoOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but APT repositories are only supported on Debian-based Linux distributions",
                incompatible_os_kind
            ))),
        }
    }
}

impl AptRepoOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            AptRepoInternalOperation::WriteFile { path, .. } => {
                format!("Write apt repo file {}", path)
            }
            AptRepoInternalOperation::RemoveFile { path } => {
                format!("Remove apt repo file {}", path)
            }
            AptRepoInternalOperation::UpdateCache => "Run apt-get update".to_string(),
        }
    }

    fn from(operation: AptRepoInternalOperation, r#become: Become) -> AptRepoOperation {
        AptRepoOperation {
            operation,
            r#become,
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for AptRepoOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        let (cmd, r#become) = match &self.operation {
            AptRepoInternalOperation::WriteFile { path, content } => (
                format!(
                    "printf '%s' {} > {}",
                    shell_quote(content),
                    shell_quote(path)
                ),
                &self.r#become,
            ),
            AptRepoInternalOperation::RemoveFile { path } => {
                (format!("rm -f {}", shell_quote(path)), &self.r#become)
            }
            AptRepoInternalOperation::UpdateCache => ("apt-get update".to_string(), &self.r#become),
        };

        let cmd_result = transport.run_command(cmd.as_str(), r#become).await.unwrap();

        if cmd_result.return_code == 0 {
            Ok(InternalOperationOutcome::Success(None))
        } else {
            Ok(InternalOperationOutcome::Failure(format!(
                "RC: {}, STDOUT: {}, STDERR: {}",
                cmd_result.return_code, cmd_result.stdout, cmd_result.stderr
            )))
        }
    }
}

fn apt_repo_file_path(filename: &str, is_legacy: bool) -> String {
    let ext = if is_legacy { "list" } else { "sources" };
    format!("/etc/apt/sources.list.d/{}.{}", filename, ext)
}

fn build_legacy_content(repo_line: &str) -> String {
    format!("{}\n", repo_line.trim())
}

fn build_deb822_content(format: &AptRepoFormat) -> String {
    let mut lines: Vec<String> = Vec::new();

    match format {
        AptRepoFormat::Legacy { .. } => {
            // This shouldn't be called for Legacy format
            unreachable!();
        }
        AptRepoFormat::Deb822 {
            types,
            uris,
            suites,
            components,
            signed_by,
            enabled,
            architectures,
        } => {
            if let Some(false) = enabled {
                lines.push("Enabled: no".to_string());
            }
            if !types.is_empty() {
                let s: Vec<&str> = types.iter().map(|t| t.as_str()).collect();
                lines.push(format!("Types: {}", s.join(" ")));
            }
            if !uris.is_empty() {
                lines.push(format!("URIs: {}", uris.join(" ")));
            }
            if !suites.is_empty() {
                lines.push(format!("Suites: {}", suites.join(" ")));
            }
            if let Some(components) = components
                && !components.is_empty()
            {
                lines.push(format!("Components: {}", components.join(" ")));
            }
            if let Some(archs) = architectures
                && !archs.is_empty()
            {
                lines.push(format!("Architectures: {}", archs.join(" ")));
            }
            if let Some(signed_by) = signed_by {
                lines.push(format!("Signed-By: {}", signed_by));
            }
        }
    }

    lines.join("\n") + "\n"
}

// Not wired into the assessment yet
#[allow(dead_code)]
/// Ensures that repository URLs are explicitly checked during assessment.
fn extract_uris_from_deb822(content: &str) -> Option<Vec<String>> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("URIs:") || trimmed.starts_with("URI:") {
            let uris_part = trimmed.split(':').nth(1).map(|s| s.trim());
            if let Some(uris_str) = uris_part {
                let uris: Vec<String> =
                    uris_str.split_whitespace().map(|s| s.to_string()).collect();
                return Some(uris);
            }
        }
    }
    None
}

async fn read_file<Handler: Transport>(
    transport: &mut Handler,
    path: &str,
    r#become: &Become,
) -> Result<Option<String>, String> {
    match transport
        .run_command(&format!("cat {}", shell_quote(path)), r#become)
        .await
    {
        Ok(result) => {
            if result.return_code == 0 {
                Ok(Some(result.stdout))
            } else {
                Ok(None) // File does not exist
            }
        }
        Err(e) => Err(format!("Failed to read {}: {:?}", path, e)),
    }
}

async fn file_exists<Handler: Transport>(
    transport: &mut Handler,
    path: &str,
    r#become: &Become,
) -> Result<bool, RegentError> {
    let result = transport
        .run_command(&format!("test -e {}", shell_quote(path)), r#become)
        .await
        .map_err(|e| RegentError::FailedDryRunEvaluation(format!("{:?}", e)))?;
    Ok(result.return_code == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_apt_repo_legacy_from_yaml() {
        let raw = "---
- Filename: docker
  State: Present
  Format:
    Repo: 'deb https://download.docker.com/linux/ubuntu focal stable'

- Filename: docker
  State: Absent
        ";
        let _attrs: Vec<AptRepoDesiredState> = yaml_serde::from_str(raw).unwrap();
    }

    #[test]
    fn parsing_apt_repo_deb822_from_yaml() {
        let raw = "---
- Filename: docker
  State: Present
  Format:
    Types:
      - Deb
    Uris:
      - https://download.docker.com/linux/ubuntu
    Suites:
      - focal
    Components:
      - stable
    SignedBy: /usr/share/keyrings/docker-archive-keyring.gpg
        ";
        let _attrs: Vec<AptRepoDesiredState> = yaml_serde::from_str(raw).unwrap();
    }

    #[test]
    fn build_legacy_content_trims_and_adds_newline() {
        let content = build_legacy_content("  deb http://example.com focal main  ");
        assert_eq!(content, "deb http://example.com focal main\n");
    }

    #[test]
    fn files_go_to_sources_list_d_with_the_format_extension() {
        assert_eq!(
            apt_repo_file_path("docker", true),
            "/etc/apt/sources.list.d/docker.list"
        );
        assert_eq!(
            apt_repo_file_path("docker", false),
            "/etc/apt/sources.list.d/docker.sources"
        );
    }

    #[test]
    fn filenames_apt_would_ignore_are_refused() {
        for name in [
            "",
            ".hidden",
            "my repo",
            "a/b",
            "docker.list",
            "docker.sources",
        ] {
            assert!(
                AptRepoDesiredState::absent(name, false).check().is_err(),
                "{name:?} accepted"
            );
        }
        for name in ["docker", "pgdg-17", "vendor_x.stable"] {
            assert!(
                AptRepoDesiredState::absent(name, false).check().is_ok(),
                "{name:?} refused"
            );
        }
    }

    #[test]
    fn present_needs_a_format() {
        let present: AptRepoDesiredState =
            yaml_serde::from_str("Filename: docker\nState: Present\n").unwrap();
        assert!(present.check().is_err());
    }

    #[test]
    fn present_and_absent_shortcuts_match_explicit_states() {
        assert_eq!(
            AptRepoDesiredState::present_legacy(
                "docker",
                "deb https://example.com focal main",
                true
            ),
            AptRepoDesiredState::legacy_format(
                "docker",
                "deb https://example.com focal main",
                RepoState::Present,
                true
            )
        );

        let uris = vec!["https://download.docker.com/linux/ubuntu".to_string()];
        let suites = vec!["focal".to_string()];
        let components = Some(vec!["stable".to_string()]);
        let signed_by = Some("/usr/share/keyrings/docker.gpg".to_string());
        let architectures = Some(vec!["amd64".to_string()]);
        let explicit = |types: Vec<AptRepoType>| {
            AptRepoDesiredState::deb822_format(
                "docker",
                RepoState::Present,
                types,
                uris.clone(),
                suites.clone(),
                components.clone(),
                signed_by.clone(),
                Some(false),
                architectures.clone(),
                false,
            )
        };
        assert_eq!(
            AptRepoDesiredState::present_deb822(
                "docker",
                uris.clone(),
                suites.clone(),
                components.clone(),
                signed_by.clone(),
                Some(false),
                architectures.clone(),
                false,
            ),
            explicit(vec![AptRepoType::Deb])
        );
        assert_eq!(
            AptRepoDesiredState::present_deb822_with_source_packages(
                "docker",
                uris.clone(),
                suites.clone(),
                components.clone(),
                signed_by.clone(),
                Some(false),
                architectures.clone(),
                false,
            ),
            explicit(vec![AptRepoType::Deb, AptRepoType::DebSrc])
        );

        // Same as `State: Absent` in YAML: no format
        let parsed: AptRepoDesiredState =
            yaml_serde::from_str("Filename: docker\nState: Absent\nCacheUpToDate: true\n").unwrap();
        assert_eq!(AptRepoDesiredState::absent("docker", true), parsed);
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__package__apt_repo.rs"]
mod proto_conv;
