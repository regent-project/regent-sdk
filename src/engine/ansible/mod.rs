//! The Ansible engine
//!
//! An Ansible desired state ([`AnsibleState`]) is a stack of roles with their
//! vars, taken from a Git repository at a given revision. A run is one
//! `ansible-playbook` process **on the machine running the task** (the
//! controller), against a generated one-host inventory and playbook:
//!
//! - **Assess** = check mode (`--check --diff`): tasks that would change the host
//!   make it non-compliant. Check mode skips `command` / `shell` tasks (and modules
//!   without check-mode support): when nothing would change but some tasks were
//!   skipped that way, the host is [`PartiallyAssessed`](crate::state::compliance::HostStatus::PartiallyAssessed),
//!   never compliant, and the skipped tasks are listed in
//!   [`ManagedHostStatus::unchecked`](crate::state::compliance::ManagedHostStatus::unchecked).
//! - **Apply** = a normal run.
//! - Facts are always gathered.
//!
//! The types below are always compiled; running needs the `ansible` feature and
//! `ansible-core` (≥ 2.15) on the controller, plus `git` features of the
//! repository's `requirements.yml` if it lists Git roles; OpenSSH 8.5 or later
//! (`KnownHostsCommand`) for hosts whose host key is given by fingerprints.
//! Ansible processes run with
//! `LC_ALL=C.UTF-8` (Ansible needs a UTF-8 locale, and the engine reads its
//! English messages).
//!
//! # Runs
//!
//! 1. **Content**: the repository is mirrored in the content cache
//!    ([`AnsibleSettings::cache_dir`]) and the revision checked out once; its
//!    `requirements.yml` (at [`AnsibleSource::path`]) is installed with
//!    `ansible-galaxy` into that revision's own `collections/` and `roles/`
//!    directories, under the [`GalaxyPolicy`]. A vendored `collections/` directory
//!    in the repository is used as is.
//! 2. **Host**: the task's [`ManagedHostBuilder`](crate::ManagedHostBuilder) becomes
//!    the inventory: SSH user and key (or password), host key verification
//!    (`StrictHostKeyChecking=yes` when the host has a
//!    [`HostKey`](crate::hosts::transports::ssh2::Ssh2HostKey): its known_hosts
//!    file, or a generated `KnownHostsCommand` accepting only the pinned
//!    fingerprints; not verified otherwise), `ansible_connection: local` for a localhost task, host vars.
//!    SSHOQ is not supported ([`RegentError::EngineUnsupported`](crate::RegentError::EngineUnsupported)).
//!    With password authentication, the password is also the `become` password,
//!    as for the embedded engine. Privilege escalation is the roles' business
//!    (`become:` in the roles).
//! 3. **Run**: `ansible-playbook` in its own process group; vars of the stack
//!    merged shallow, last wins (as Ansible's `hash_behaviour = replace`), above
//!    the host's vars. Secrets are written to `0600` files of a temporary
//!    directory removed afterwards.
//!
//! The host lock ([`crate::hosts::lock`]) is taken through the SDK's own
//! connection to the host, as for every engine, and held for the whole run; if
//! that connection dies, the run's process group is killed.
//!
//! # Cancellation
//!
//! As the embedded engine's: the run stops between tasks. The play runs with the
//! SDK's own strategy plugin (Ansible's `linear`, plus a cancel check): the
//! running task ends normally, no other task starts, notified handlers still
//! run (a changed configuration still gets its restart), and the report holds
//! the changes made so far.
//!
//! If the run has not stopped after [`AnsibleSettings::cancel_grace`] (a very
//! long task), its process group gets `SIGINT`, then `SIGKILL` 10 s later: only
//! then may a task be cut on the host.
//!
//! # Live view and reports
//!
//! Each Ansible task gives a [`LiveEvent::StepStarted`](crate::LiveEvent::StepStarted)
//! and a [`LiveEvent::StepFinished`](crate::LiveEvent::StepFinished); warnings
//! and other output of `ansible-playbook` are [`LiveEvent::Output`](crate::LiveEvent::Output)
//! lines. Tasks that change (or would change) the host, and failed ones, are the
//! report's changes, as [`Remediation::Ansible`](crate::state::attribute::Remediation::Ansible).
//! Arguments, diffs and messages have the run's secrets redacted; `no_log` tasks
//! are reported without them.

#[cfg(all(feature = "ansible", unix))]
mod callback;
#[cfg(all(feature = "ansible", unix))]
mod content;
#[cfg(all(feature = "ansible", unix))]
mod run;
#[cfg(all(feature = "ansible", unix))]
pub(crate) use run::Ansible;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::time::Duration;

use super::StepStatus;
use crate::secrets::SecretReference;

/// An Ansible desired state: roles from a repository, in order, with their vars.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnsibleState {
    pub source: AnsibleSource,
    /// The roles, base first: they run in this order, and later vars override
    /// earlier ones.
    pub stack: Vec<AnsibleLayer>,
}

/// The repository holding the Ansible content.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnsibleSource {
    pub repo: String,
    /// Commit (full sha): the run is reproducible.
    pub revision: String,
    /// Folder of the repository holding `roles/` and `requirements.yml`
    /// (default: its root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Access token for an `https` repository (references only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<SecretReference>,
}

/// One role and its vars.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnsibleLayer {
    /// Name of a role in the repository's `roles/`, or a collection role's
    /// fully qualified name.
    pub role: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub vars: Map<String, Value>,
}

impl AnsibleState {
    /// The finite desired state of a run: the roles in stack order (a role listed
    /// twice runs once, at its first place, as Ansible does in a play), and the
    /// vars merged shallow, last wins (a top-level key replaces the earlier one
    /// whole, like Ansible's default `hash_behaviour = replace`).
    pub fn merged(&self) -> (Vec<&str>, Map<String, Value>) {
        let mut vars = Map::new();
        for layer in &self.stack {
            for (key, value) in &layer.vars {
                vars.insert(key.clone(), value.clone());
            }
        }
        let mut roles: Vec<&str> = Vec::new();
        for layer in &self.stack {
            if !roles.contains(&layer.role.as_str()) {
                roles.push(&layer.role);
            }
        }
        (roles, vars)
    }
}

/// One Ansible task that changed (or would change) the host, or failed: a
/// [`Remediation::Ansible`](crate::state::attribute::Remediation::Ansible) of a
/// report.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AnsibleTaskOperation {
    pub role: Option<String>,
    pub task: String,
    /// e.g. `ansible.builtin.template`
    pub module: String,
    /// Its arguments as JSON (secrets redacted; `None` for `no_log` tasks).
    pub args: Option<String>,
    pub status: StepStatus,
    /// Its `--diff` output, cropped (secrets redacted; `None` for `no_log` tasks).
    pub diff: Option<String>,
    /// Its message (e.g. the error of a failed task; secrets redacted).
    pub message: Option<String>,
}

impl AnsibleTaskOperation {
    pub fn display(&self) -> String {
        let name = match &self.role {
            Some(role) => format!("{role} : {}", self.task),
            None => self.task.clone(),
        };
        format!("{name} ({}): {}", self.module, self.status.as_str())
    }
}

/// Settings of the Ansible engine on the controller (see [`EngineSettings`](super::EngineSettings)).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnsibleSettings {
    /// Folder of `ansible-playbook` and `ansible-galaxy` (default: found on `PATH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_dir: Option<PathBuf>,
    /// Content cache: repository mirrors and prepared revisions (default:
    /// `regent-ansible` in the temporary directory).
    #[serde(default = "default_cache_dir")]
    pub cache_dir: PathBuf,
    /// How many prepared revisions the cache keeps (least recently used ones are
    /// removed first).
    #[serde(default = "default_cache_revisions")]
    pub cache_revisions: usize,
    /// Galaxy servers to install `requirements.yml` from, in order (default:
    /// Ansible's, i.e. galaxy.ansible.com).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub galaxy_servers: Vec<GalaxyServer>,
    #[serde(default)]
    pub galaxy_policy: GalaxyPolicy,
    /// How long a cancelled run may take to stop between tasks before it is
    /// interrupted.
    #[serde(default = "default_cancel_grace", with = "humantime_serde")]
    pub cancel_grace: Duration,
    /// Size limit of a task's diff in a report (bytes).
    #[serde(default = "default_diff_max_bytes")]
    pub diff_max_bytes: usize,
}

fn default_cache_dir() -> PathBuf {
    std::env::temp_dir().join("regent-ansible")
}

fn default_cache_revisions() -> usize {
    32
}

fn default_cancel_grace() -> Duration {
    Duration::from_secs(30)
}

fn default_diff_max_bytes() -> usize {
    64 * 1024
}

impl Default for AnsibleSettings {
    fn default() -> Self {
        Self {
            program_dir: None,
            cache_dir: default_cache_dir(),
            cache_revisions: default_cache_revisions(),
            galaxy_servers: Vec::new(),
            galaxy_policy: GalaxyPolicy::default(),
            cancel_grace: default_cancel_grace(),
            diff_max_bytes: default_diff_max_bytes(),
        }
    }
}

/// A Galaxy server (Ansible Galaxy, Automation Hub, a Pulp mirror…).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct GalaxyServer {
    /// Its name in the generated `ansible.cfg` (letters, digits, `_`).
    pub name: String,
    pub url: String,
    /// API token (references only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<SecretReference>,
    /// SSO token endpoint (Automation Hub).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
}

/// Rules for installing `requirements.yml`. All off by default (Ansible's own
/// behaviour); a program mapping security levels sets them (e.g. regency: https
/// servers and pinned versions at level 2, signatures at level 3).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct GalaxyPolicy {
    /// Galaxy servers and Git sources of `requirements.yml` over `https` only.
    #[serde(default)]
    pub require_https: bool,
    /// Every collection and role of `requirements.yml` pinned to an exact
    /// version (collections: `version: 1.2.3` or `==1.2.3`; Git sources: a
    /// version, i.e. a tag or commit).
    #[serde(default)]
    pub require_pinned_versions: bool,
    /// Verify collection signatures (`ansible-galaxy --keyring`, every
    /// collection must be signed).
    #[serde(default)]
    pub verify_signatures: bool,
    /// GPG keyring of the signature checks (required by `verify_signatures`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merge_is_shallow_last_wins_in_stack_order() {
        let state: AnsibleState = serde_json::from_value(json!({
            "Source": {"Repo": "https://example.com/a.git", "Revision": "abc"},
            "Stack": [
                {"Role": "baseline", "Vars": {"ntp": ["a"], "users": {"alice": 1, "bob": 2}}},
                {"Role": "web", "Vars": {"users": {"carol": 3}, "port": 80}},
                {"Role": "baseline"},
            ]
        }))
        .unwrap();
        let (roles, vars) = state.merged();
        assert_eq!(roles, vec!["baseline", "web"]);
        assert_eq!(vars["ntp"], json!(["a"]));
        // replaced whole, not deep-merged
        assert_eq!(vars["users"], json!({"carol": 3}));
        assert_eq!(vars["port"], json!(80));
    }

    #[test]
    fn settings_defaults_and_serde() {
        let settings: AnsibleSettings = yaml_serde::from_str("CancelGrace: 5s").unwrap();
        assert_eq!(settings.cancel_grace, Duration::from_secs(5));
        assert_eq!(settings.cache_revisions, 32);
        assert!(!settings.galaxy_policy.require_https);
    }
}

#[cfg(feature = "proto")]
#[path = "../../proto/conv/engine__ansible.rs"]
mod proto_conv;
