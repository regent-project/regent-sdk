//! The Ansible engine
//!
//! An Ansible desired state ([`AnsibleState`]) is a stack of roles with their
//! vars, or a playbook, taken from a Git repository at a given revision. A run is one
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
//! # Existing repositories
//!
//! A team's repository runs as it is:
//!
//! - **Inventory, groups, `group_vars`, `host_vars`:** with
//!   [`AnsibleSource::inventory`], the repository's inventory comes first
//!   (`-i`), then the generated one-host inventory (the task's connection
//!   wins), limited to the task's host: its groups and their vars apply. The
//!   inventory hostname is the host's id. `group_vars` / `host_vars` next to
//!   the inventory and next to the playbook (for a role stack: in
//!   [`AnsibleSource::path`]) are read by Ansible itself, with its own
//!   precedence: below the stack's vars (play vars) and a playbook's `Vars`
//!   (extra vars).
//! - **Playbooks:** [`AnsibleState::playbook`] runs one of the repository's
//!   playbooks, limited to the task's host.
//! - **Vault:** [`AnsibleSettings::vault_password`]. Without it, a run
//!   reaching an encrypted file fails as `ansible-playbook` would.
//! - The repository's `ansible.cfg` is not read (the run uses its own:
//!   callback, strategy, roles and collections paths).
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

/// An Ansible desired state from a repository: a stack of roles with their
/// vars, or one of the repository's playbooks (exactly one of `stack` and
/// `playbook`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnsibleState {
    pub source: AnsibleSource,
    /// The roles, base first: they run in this order, and later vars override
    /// earlier ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<AnsibleLayer>,
    /// A playbook of the repository (relative to [`AnsibleSource::path`]),
    /// run as it is against the task's host only. Its plays keep their own
    /// `hosts:`, `gather_facts` and `strategy` (cancellation between tasks
    /// needs the default strategy, which the run sets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook: Option<String>,
    /// The playbook's extra vars (`-e`; above every other var, as in Ansible).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub vars: Map<String, Value>,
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
    /// The repository's Ansible inventory (file or folder, relative to
    /// `path`). When set, the task's host takes part in it as in a plain
    /// `ansible-playbook -i <inventory> --limit <host>` run: its groups, and
    /// the `group_vars` / `host_vars` next to the inventory, apply. The host
    /// is matched by its id (the inventory hostname); the connection
    /// settings of the task win over the inventory's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<String>,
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
    /// A stack of roles, or a playbook (a safe relative path, with `vars`
    /// only then); the inventory path is relative and safe too.
    pub fn check(&self) -> Result<(), String> {
        match (&self.playbook, self.stack.is_empty()) {
            (Some(_), false) => {
                return Err("an Ansible state has a `Stack` or a `Playbook`, not both".to_string());
            }
            (None, true) => {
                return Err("an Ansible state needs a `Stack` of roles or a `Playbook`".to_string());
            }
            (None, false) if !self.vars.is_empty() => {
                return Err(
                    "`Vars` of an Ansible state go with a `Playbook`; a stack has them per role"
                        .to_string(),
                );
            }
            _ => {}
        }
        if let Some(playbook) = &self.playbook {
            relative_path("Playbook", playbook)?;
        }
        if let Some(inventory) = &self.source.inventory {
            relative_path("Inventory", inventory)?;
        }
        Ok(())
    }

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

/// A path inside the repository: relative, without `..`.
fn relative_path(what: &str, path: &str) -> Result<(), String> {
    let path = std::path::Path::new(path);
    let inside = path.components().all(|component| {
        matches!(
            component,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    });
    if path.as_os_str().is_empty() || !inside {
        return Err(format!(
            "`{what}` must be a path inside the repository, not `{}`",
            path.display()
        ));
    }
    Ok(())
}

/// One Ansible module call, as `ansible <host> -m <module> -a <args>` or a line
/// of ansible-console: no repository, the modules of the controller's
/// collections only. Run as a one-task play (same facts, callback, strategy,
/// lock and cancellation as roles).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnsibleModuleCall {
    /// Fully qualified module name, e.g. `ansible.builtin.apt`.
    pub module: String,
    /// The module's arguments: a map, or a string (`name=htop state=present`,
    /// or the free-form command of `shell` / `command`); `null` for none.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub args: Value,
    /// Ansible's `become` (privilege escalation with its default method).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub r#become: bool,
}

impl AnsibleModuleCall {
    /// Parse an ansible-console line: `<module> [args]`. A module name without
    /// a dot gets `ansible.builtin.`; the rest of the line is passed on as
    /// Ansible's own `k=v` / free-form argument string.
    pub fn from_line(line: &str, r#become: bool) -> Result<Self, String> {
        let line = line.trim();
        let (module, args) = match line.split_once(char::is_whitespace) {
            Some((module, args)) => (module, args.trim()),
            None => (line, ""),
        };
        if module.is_empty() {
            return Err("no module given".to_string());
        }
        let valid = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
        if !module.chars().all(valid) || module.starts_with('.') || module.ends_with('.') {
            return Err(format!("`{module}` is not a module name"));
        }
        let module = if module.contains('.') {
            module.to_string()
        } else {
            format!("ansible.builtin.{module}")
        };
        let args = if args.is_empty() {
            Value::Null
        } else {
            Value::String(args.to_string())
        };
        let call = AnsibleModuleCall {
            module,
            args,
            r#become,
        };
        call.check()?;
        Ok(call)
    }

    /// The arguments are a map, a string or nothing (what a task accepts).
    pub fn check(&self) -> Result<(), String> {
        match &self.args {
            Value::Null | Value::String(_) | Value::Object(_) => Ok(()),
            other => Err(format!(
                "the arguments of `{}` must be a map or a string, not {other}",
                self.module
            )),
        }
    }

    /// The play's single task.
    pub fn task(&self) -> Value {
        let mut task = Map::new();
        let shown = match &self.args {
            Value::String(args) => format!("{} {args}", self.module),
            _ => self.module.clone(),
        };
        task.insert("name".to_string(), Value::String(shown));
        task.insert(self.module.clone(), self.args.clone());
        if self.r#become {
            task.insert("become".to_string(), Value::Bool(true));
        }
        Value::Object(task)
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
    /// Ansible Vault password of the repositories' encrypted files and
    /// strings (references only). Handed to `ansible-playbook` through its
    /// environment (`--vault-password-file` is a script printing it): never
    /// in a file, the command line, a task or a report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_password: Option<SecretReference>,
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
            vault_password: None,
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
    fn a_state_is_a_stack_or_a_playbook() {
        let state = |extra: Value| -> AnsibleState {
            let mut state = json!({
                "Source": {"Repo": "https://example.com/a.git", "Revision": "abc"},
            });
            for (key, value) in extra.as_object().unwrap() {
                state[key] = value.clone();
            }
            serde_json::from_value(state).unwrap()
        };
        assert!(state(json!({"Stack": [{"Role": "web"}]})).check().is_ok());
        assert!(
            state(json!({"Playbook": "site.yml", "Vars": {"port": 80}}))
                .check()
                .is_ok()
        );
        assert!(state(json!({})).check().is_err());
        assert!(
            state(json!({"Stack": [{"Role": "web"}], "Playbook": "site.yml"}))
                .check()
                .is_err()
        );
        assert!(
            state(json!({"Stack": [{"Role": "web"}], "Vars": {"port": 80}}))
                .check()
                .is_err()
        );
        assert!(state(json!({"Playbook": "../site.yml"})).check().is_err());
        assert!(state(json!({"Playbook": "/etc/site.yml"})).check().is_err());
        let mut inventory = state(json!({"Playbook": "playbooks/site.yml"}));
        inventory.source.inventory = Some("inventories/prod/hosts.yml".to_string());
        assert!(inventory.check().is_ok());
        inventory.source.inventory = Some("../hosts".to_string());
        assert!(inventory.check().is_err());
    }

    #[test]
    fn settings_defaults_and_serde() {
        let settings: AnsibleSettings = yaml_serde::from_str("CancelGrace: 5s").unwrap();
        assert_eq!(settings.cancel_grace, Duration::from_secs(5));
        assert_eq!(settings.cache_revisions, 32);
        assert!(!settings.galaxy_policy.require_https);
    }

    #[test]
    fn module_lines_as_in_ansible_console() {
        let call = AnsibleModuleCall::from_line("apt name=htop state=present", true).unwrap();
        assert_eq!(call.module, "ansible.builtin.apt");
        assert_eq!(call.args, json!("name=htop state=present"));
        assert_eq!(
            call.task(),
            json!({
                "name": "ansible.builtin.apt name=htop state=present",
                "ansible.builtin.apt": "name=htop state=present",
                "become": true,
            })
        );
        let call =
            AnsibleModuleCall::from_line("  community.general.ufw  rule=allow port=22 ", false)
                .unwrap();
        assert_eq!(call.module, "community.general.ufw");
        assert_eq!(call.args, json!("rule=allow port=22"));
        assert!(call.task().get("become").is_none());
        let call = AnsibleModuleCall::from_line("ping", false).unwrap();
        assert_eq!(call.args, Value::Null);
        assert_eq!(call.task()["ansible.builtin.ping"], Value::Null);
        assert!(AnsibleModuleCall::from_line("", false).is_err());
        assert!(AnsibleModuleCall::from_line("apt; reboot", false).is_err());
    }

    #[test]
    fn module_calls_in_yaml() {
        let call: AnsibleModuleCall = yaml_serde::from_str(
            "Module: ansible.builtin.copy\nArgs:\n  dest: /etc/motd\n  content: hi\nBecome: true\n",
        )
        .unwrap();
        assert_eq!(call.args, json!({ "dest": "/etc/motd", "content": "hi" }));
        assert!(call.r#become);
        let wrong: AnsibleModuleCall =
            yaml_serde::from_str("Module: ansible.builtin.copy\nArgs: [1, 2]\n").unwrap();
        assert!(wrong.check().is_err());
    }
}

#[cfg(feature = "proto")]
#[path = "../../proto/conv/engine__ansible.rs"]
mod proto_conv;
