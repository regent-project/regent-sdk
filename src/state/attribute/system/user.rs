//! User account management attribute
//!
//! This module provides the `UserDesiredState` type for managing user accounts
//! on Unix-like systems and Windows.
//!
//! **Compatible OS:**
//! - Linux (all distributions) - uses useradd/usermod/userdel
//! - Windows (when `windows` feature is enabled) - uses net user commands
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::system::user::{UserDetails, UserDesiredState};
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Create a user with specific properties
//! let alice = UserDesiredState::present_with_details(
//!     "alice",
//!     UserDetails::default()
//!         .with_uid(1001)
//!         .with_shell("/bin/bash")
//!         .with_home("/home/alice")
//!         .with_comment("Alice Smith")
//!         .finish(),
//! );
//!
//! // Remove a user along with its home directory
//! let bob = UserDesiredState::absent_remove_home("bob");
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::user(alice, Become::Sudo, None))
//!     .with_attribute(Attribute::user(bob, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: User alice must be present
//!     Become: !Sudo
//!     Detail: !User
//!       Name: alice
//!       State: !Present
//!         Uid: 1001
//!         Shell: /bin/bash
//!         Home: /home/alice
//!         Comment: Alice Smith
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, InitSystem, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::hosts::pool::{PoolCommand, PoolCommands};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum UserState {
    Absent {
        /// Whether to remove home directory when deleting user
        remove_home: Option<bool>,
    },
    #[serde(rename_all = "PascalCase")]
    Present { details: UserDetails },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UserDetails {
    uid: Option<u32>,
    /// Primary group name
    group: Option<String>,
    /// Supplementary groups the user should belong to
    groups: Option<Vec<String>>,
    /// Whether to append to existing supplementary groups instead of replacing them
    append: Option<bool>,
    shell: Option<String>,
    home: Option<String>,
    /// GECOS comment field
    comment: Option<String>,
    /// Hashed password
    password: Option<String>,
    /// Whether this is a system user (no login shell, no home directory by default)
    system: Option<bool>,
    /// Whether to create home directory when creating user
    create_home: Option<bool>,
}

impl UserDetails {
    pub fn default() -> Self {
        Self {
            uid: None,
            group: None,
            groups: None,
            append: None,
            shell: None,
            home: None,
            comment: None,
            password: None,
            system: None,
            create_home: None,
        }
    }

    pub fn with_uid(&mut self, uid: u32) -> &mut Self {
        self.uid = Some(uid);
        self
    }

    pub fn with_group(&mut self, group: &str) -> &mut Self {
        self.group = Some(group.to_string());
        self
    }

    pub fn with_groups(&mut self, groups: Vec<String>) -> &mut Self {
        self.groups = Some(groups);
        self
    }

    pub fn with_append(&mut self, append: bool) -> &mut Self {
        self.append = Some(append);
        self
    }

    pub fn with_shell(&mut self, shell: &str) -> &mut Self {
        self.shell = Some(shell.to_string());
        self
    }

    pub fn with_home(&mut self, home: &str) -> &mut Self {
        self.home = Some(home.to_string());
        self
    }

    pub fn with_comment(&mut self, comment: &str) -> &mut Self {
        self.comment = Some(comment.to_string());
        self
    }

    pub fn with_password(&mut self, password: &str) -> &mut Self {
        self.password = Some(password.to_string());
        self
    }

    pub fn with_system(&mut self, system: bool) -> &mut Self {
        self.system = Some(system);
        self
    }

    pub fn with_create_home(&mut self, create_home: bool) -> &mut Self {
        self.create_home = Some(create_home);
        self
    }

    pub fn finish(&mut self) -> Self {
        self.clone()
    }
}

/// Configuration for a user account
///
/// The `append` field controls whether supplementary groups are appended to existing groups
/// or replaced entirely.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UserDesiredState {
    name: String,
    /// Desired state of the user (defaults to Present if not specified)
    state: UserState,
}

impl Timeout for UserDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
}

impl RetryDelay for UserDesiredState {}

impl UserDesiredState {
    pub fn absent(&mut self, username: &str, remove_home: Option<bool>) -> UserDesiredState {
        UserDesiredState {
            name: username.to_string(),
            state: UserState::Absent { remove_home },
        }
    }

    /// Create a configuration for a user that must not exist, keeping its home directory
    pub fn absent_keep_home(username: &str) -> UserDesiredState {
        UserDesiredState {
            name: username.to_string(),
            state: UserState::Absent {
                remove_home: Some(false),
            },
        }
    }

    /// Create a configuration for a user that must not exist, removing its home directory too
    pub fn absent_remove_home(username: &str) -> UserDesiredState {
        UserDesiredState {
            name: username.to_string(),
            state: UserState::Absent {
                remove_home: Some(true),
            },
        }
    }

    pub fn present_with_defaults(username: &str) -> UserDesiredState {
        UserDesiredState {
            name: username.to_string(),
            state: UserState::Present {
                details: UserDetails::default(),
            },
        }
    }

    pub fn present_with_details(username: &str, details: UserDetails) -> UserDesiredState {
        UserDesiredState {
            name: username.to_string(),
            state: UserState::Present { details },
        }
    }
}

impl Check for UserDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) => Ok(()),
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but user management is only supported on Linux or Windows (with windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl PoolCommands for UserDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, _become: &Become) -> Vec<PoolCommand> {
        if let Some(facts) = host_facts
            && !matches!(facts.os_kind(), OsKind::Linux(_))
        {
            return Vec::new();
        }
        let mut commands = vec![exists_command(&self.name)];
        if let UserState::Present { details } = &self.state {
            commands.push(passwd_entry_command(&self.name));
            if details.group.is_some() || details.groups.is_some() {
                commands.push(primary_group_command(&self.name));
            }
            if details.groups.is_some() {
                commands.push(all_groups_command(&self.name));
            }
        }
        commands
            .into_iter()
            .map(|command| PoolCommand::new(command, &Become::None))
            .collect()
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for UserDesiredState {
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

        // Determine the effective OS kind - assume Linux if HostFacts is None
        let os_kind = host_facts
            .as_ref()
            .map(|props| props.os_kind())
            .unwrap_or(&OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                init_system: InitSystem::Systemd,
            }));

        let user_exists = match os_kind {
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => match windows_user_exists(transport, &self.name).await {
                Ok(exists) => exists,
                Err(e) => return Err(RegentError::FailedDryRunEvaluation(e)),
            },
            OsKind::Linux(_) => match user_exists(transport, &self.name).await {
                Ok(exists) => exists,
                Err(e) => return Err(RegentError::FailedDryRunEvaluation(e)),
            },
            OsKind::MacOs(_) | OsKind::FreeBsd(_) | OsKind::Unknown => {
                return Err(RegentError::FailedDryRunEvaluation(format!(
                    "User management is not supported on {:?}",
                    os_kind
                )));
            }
        };

        match &self.state {
            UserState::Absent { remove_home } => {
                if !user_exists {
                    return Ok(AttributeComplianceAssessment::Compliant);
                }
                Ok(AttributeComplianceAssessment::NonCompliant(
                    RemediationsList::from(vec![Remediation::User(UserOperation::from(
                        UserInternalOperation::Delete {
                            username: self.name.clone(),
                            remove_home: remove_home.unwrap_or(false),
                        },
                        r#become.clone(),
                    ))])
                    .unwrap(),
                ))
            }
            UserState::Present { details } => {
                if !user_exists {
                    return Ok(AttributeComplianceAssessment::NonCompliant(
                        RemediationsList::from(vec![Remediation::User(UserOperation::from(
                            UserInternalOperation::Add {
                                username: self.name.clone(),
                                uid: details.uid,
                                group: details.group.clone(),
                                groups: details.groups.clone(),
                                shell: details.shell.clone(),
                                home: details.home.clone(),
                                comment: details.comment.clone(),
                                password: details.password.clone(),
                                system: details.system.unwrap_or(false),
                                create_home: details.create_home.unwrap_or(true),
                            },
                            r#become.clone(),
                        ))])
                        .unwrap(),
                    ));
                }

                // For Windows, many user properties don't map directly, so we'll do a simpler check
                // On Unix systems, we can check detailed properties
                match os_kind {
                    #[cfg(feature = "windows")]
                    OsKind::Windows(_) => Ok(AttributeComplianceAssessment::Compliant),
                    OsKind::Linux(_) => {
                        let mut mod_uid: Option<u32> = None;
                        let mut mod_group: Option<String> = None;
                        let mut mod_groups: Option<Vec<String>> = None;
                        let mut mod_shell: Option<String> = None;
                        let mut mod_home: Option<String> = None;
                        let mut mod_comment: Option<String> = None;
                        let append = details.append.unwrap_or(true);

                        let passwd_entry = match get_passwd_entry(transport, &self.name).await {
                            Ok(entry) => entry,
                            Err(e) => return Err(RegentError::FailedDryRunEvaluation(e)),
                        };

                        if let Some(expected_uid) = details.uid
                            && passwd_entry.uid != expected_uid
                        {
                            mod_uid = Some(expected_uid);
                        }

                        if let Some(expected_shell) = &details.shell
                            && passwd_entry.shell != *expected_shell
                        {
                            mod_shell = Some(expected_shell.clone());
                        }

                        if let Some(expected_home) = &details.home
                            && passwd_entry.home != *expected_home
                        {
                            mod_home = Some(expected_home.clone());
                        }

                        if let Some(expected_comment) = &details.comment
                            && passwd_entry.comment != *expected_comment
                        {
                            mod_comment = Some(expected_comment.clone());
                        }

                        if let Some(expected_group) = &details.group {
                            let current_group = match get_primary_group(transport, &self.name).await
                            {
                                Ok(g) => g,
                                Err(e) => return Err(RegentError::FailedDryRunEvaluation(e)),
                            };
                            if &current_group != expected_group {
                                mod_group = Some(expected_group.clone());
                            }
                        }

                        if let Some(expected_groups) = &details.groups {
                            let current_supp_groups =
                                match get_supplementary_groups(transport, &self.name).await {
                                    Ok(g) => g,
                                    Err(e) => return Err(RegentError::FailedDryRunEvaluation(e)),
                                };

                            let groups_compliant = if append {
                                expected_groups
                                    .iter()
                                    .all(|g| current_supp_groups.contains(g))
                            } else {
                                let mut expected_sorted = expected_groups.clone();
                                let mut current_sorted = current_supp_groups.clone();
                                expected_sorted.sort();
                                current_sorted.sort();
                                expected_sorted == current_sorted
                            };

                            if !groups_compliant {
                                if append {
                                    let missing_groups: Vec<String> = expected_groups
                                        .iter()
                                        .filter(|g| !current_supp_groups.contains(g))
                                        .cloned()
                                        .collect();
                                    if !missing_groups.is_empty() {
                                        mod_groups = Some(missing_groups);
                                    }
                                } else {
                                    mod_groups = Some(expected_groups.clone());
                                }
                            }
                        }

                        let needs_non_password_modification = mod_uid.is_some()
                            || mod_group.is_some()
                            || mod_groups.is_some()
                            || mod_shell.is_some()
                            || mod_home.is_some()
                            || mod_comment.is_some();

                        // Check if password needs modification (can't verify current password, so only if specified)
                        let password_needs_modification = details.password.is_some();

                        if needs_non_password_modification || password_needs_modification {
                            // If both password and other properties need modification, include both
                            // If only other properties need modification, don't include password
                            // If only password needs modification, only include password
                            let mod_password = if password_needs_modification {
                                details.password.clone()
                            } else {
                                None
                            };

                            return Ok(AttributeComplianceAssessment::NonCompliant(
                                RemediationsList::from(vec![Remediation::User(
                                    UserOperation::from(
                                        UserInternalOperation::Modify {
                                            username: self.name.clone(),
                                            uid: mod_uid,
                                            group: mod_group,
                                            groups: mod_groups,
                                            append,
                                            shell: mod_shell,
                                            home: mod_home,
                                            comment: mod_comment,
                                            password: mod_password,
                                        },
                                        r#become.clone(),
                                    ),
                                )])
                                .unwrap(),
                            ));
                        }

                        Ok(AttributeComplianceAssessment::Compliant)
                    }
                    OsKind::MacOs(_) | OsKind::FreeBsd(_) | OsKind::Unknown => {
                        Err(RegentError::FailedDryRunEvaluation(format!(
                            "Detailed user management is not supported on {:?}",
                            os_kind
                        )))
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum UserInternalOperation {
    Add {
        username: String,
        uid: Option<u32>,
        group: Option<String>,
        groups: Option<Vec<String>>,
        shell: Option<String>,
        home: Option<String>,
        comment: Option<String>,
        password: Option<String>,
        system: bool,
        create_home: bool,
    },
    Modify {
        username: String,
        uid: Option<u32>,
        group: Option<String>,
        groups: Option<Vec<String>>,
        append: bool,
        shell: Option<String>,
        home: Option<String>,
        comment: Option<String>,
        password: Option<String>,
    },
    Delete {
        username: String,
        remove_home: bool,
    },
}

impl std::fmt::Display for UserInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserInternalOperation::Add { username, .. } => {
                write!(f, "add user {}", username)
            }
            UserInternalOperation::Modify { username, .. } => {
                write!(f, "modify user {}", username)
            }
            UserInternalOperation::Delete { username, .. } => {
                write!(f, "delete user {}", username)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserOperation {
    pub operation: UserInternalOperation,
    r#become: Become,
}

impl UserOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            UserInternalOperation::Add { username, .. } => format!("Add user {}", username),
            UserInternalOperation::Modify { username, .. } => {
                format!("Modify user {}", username)
            }
            UserInternalOperation::Delete { username, .. } => {
                format!("Delete user {}", username)
            }
        }
    }

    fn from(operation: UserInternalOperation, r#become: Become) -> UserOperation {
        UserOperation {
            operation,
            r#become,
        }
    }
}

impl Check for UserOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) => Ok(()),
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but user management is only supported on Linux or Windows (with windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for UserOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        // Determine the effective OS kind - assume Linux if HostFacts is None
        let os_kind = host_facts
            .as_ref()
            .map(|props| props.os_kind())
            .unwrap_or(&OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                init_system: InitSystem::Systemd,
            }));

        match os_kind {
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => {
                let cmd_result = match &self.operation {
                    UserInternalOperation::Add {
                        username,
                        password,
                        comment,
                        ..
                    } => {
                        // net user username password /add /comment:"comment"
                        let mut cmd = format!("net user {} /add", username);

                        if let Some(pass) = password {
                            // Note: This sets a plaintext password - in real usage, this should be handled securely
                            cmd.push_str(&format!(" {}", pass));
                        }

                        if let Some(comm) = comment {
                            cmd.push_str(&format!(" /comment:\"{}\"", comm));
                        }

                        transport.run_windows_command(&cmd).await
                    }
                    UserInternalOperation::Modify {
                        username,
                        comment,
                        password,
                        ..
                    } => {
                        let mut cmd = format!("net user {}", username);

                        if let Some(_pass) = password {
                            cmd.push_str(" * /password:req"); // This prompts for password change
                        }

                        if let Some(comm) = comment {
                            cmd.push_str(&format!(" /comment:\"{}\"", comm));
                        }

                        transport.run_windows_command(&cmd).await
                    }
                    UserInternalOperation::Delete { username, .. } => {
                        let cmd = format!("net user {} /delete", username);
                        transport.run_windows_command(&cmd).await
                    }
                };

                match cmd_result {
                    Ok(result) => {
                        if result.return_code == 0 {
                            Ok(InternalOperationOutcome::Success(None))
                        } else {
                            Ok(InternalOperationOutcome::Failure(format!(
                                "RC: {}, STDOUT: {}, STDERR: {}",
                                result.return_code, result.stdout, result.stderr
                            )))
                        }
                    }
                    Err(e) => Ok(InternalOperationOutcome::Failure(format!(
                        "Command execution failed: {:?}",
                        e
                    ))),
                }
            }
            OsKind::Linux(_) => {
                let (cmd, r#become) = match &self.operation {
                    UserInternalOperation::Add {
                        username,
                        uid,
                        group,
                        groups,
                        shell,
                        home,
                        comment,
                        password,
                        system,
                        create_home,
                    } => {
                        let mut args: Vec<String> = Vec::new();
                        if let Some(u) = uid {
                            args.push(format!("-u {}", u));
                        }
                        if let Some(g) = group {
                            args.push(format!("-g {}", g));
                        }
                        if let Some(gs) = groups
                            && !gs.is_empty()
                        {
                            args.push(format!("-G {}", gs.join(",")));
                        }
                        if let Some(s) = shell {
                            args.push(format!("-s {}", s));
                        }
                        if let Some(h) = home {
                            args.push(format!("-d {}", h));
                        }
                        if let Some(c) = comment {
                            args.push(format!("-c '{}'", c));
                        }
                        if let Some(p) = password {
                            args.push(format!("-p '{}'", p));
                        }
                        if *system {
                            args.push("-r".to_string());
                        }
                        if *create_home {
                            args.push("-m".to_string());
                        } else {
                            args.push("-M".to_string());
                        }
                        (
                            format!("useradd {} {}", args.join(" "), username),
                            &self.r#become,
                        )
                    }
                    UserInternalOperation::Modify {
                        username,
                        uid,
                        group,
                        groups,
                        append,
                        shell,
                        home,
                        comment,
                        password,
                    } => {
                        let mut args: Vec<String> = Vec::new();
                        if let Some(u) = uid {
                            args.push(format!("-u {}", u));
                        }
                        if let Some(g) = group {
                            args.push(format!("-g {}", g));
                        }
                        if let Some(gs) = groups {
                            // Quote the value to handle empty list (removes all supplementary groups)
                            args.push(format!("-G \"{}\"", gs.join(",")));
                            if *append && !gs.is_empty() {
                                args.push("-a".to_string());
                            }
                        }
                        if let Some(s) = shell {
                            args.push(format!("-s {}", s));
                        }
                        if let Some(h) = home {
                            args.push(format!("-d {}", h));
                        }
                        if let Some(c) = comment {
                            args.push(format!("-c '{}'", c));
                        }
                        if let Some(p) = password {
                            args.push(format!("-p '{}'", p));
                        }
                        (
                            format!("usermod {} {}", args.join(" "), username),
                            &self.r#become,
                        )
                    }
                    UserInternalOperation::Delete {
                        username,
                        remove_home,
                    } => {
                        let flags = if *remove_home { "-r " } else { "" };
                        (format!("userdel {}{}", flags, username), &self.r#become)
                    }
                };

                let cmd_result = transport.run_command(cmd.as_str(), r#become).await;

                match cmd_result {
                    Ok(result) => {
                        if result.return_code == 0 {
                            Ok(InternalOperationOutcome::Success(None))
                        } else {
                            Ok(InternalOperationOutcome::Failure(format!(
                                "RC: {}, STDOUT: {}, STDERR: {}",
                                result.return_code, result.stdout, result.stderr
                            )))
                        }
                    }
                    Err(e) => Ok(InternalOperationOutcome::Failure(format!(
                        "Command execution failed: {:?}",
                        e
                    ))),
                }
            }
            OsKind::MacOs(_) | OsKind::FreeBsd(_) | OsKind::Unknown => {
                Err(RegentError::FailedDryRunEvaluation(format!(
                    "User management is not supported on {:?}",
                    os_kind
                )))
            }
        }
    }
}

struct PasswdEntry {
    uid: u32,
    comment: String,
    home: String,
    shell: String,
}

fn exists_command(username: &str) -> String {
    format!("id {username}")
}

fn passwd_entry_command(username: &str) -> String {
    format!("getent passwd {username}")
}

fn primary_group_command(username: &str) -> String {
    format!("id -gn {username}")
}

fn all_groups_command(username: &str) -> String {
    format!("id -Gn {username}")
}

async fn user_exists<Handler: Transport>(
    transport: &mut Handler,
    username: &str,
) -> Result<bool, String> {
    match transport
        .run_command(&exists_command(username), &Become::None)
        .await
    {
        Ok(result) => Ok(result.return_code == 0),
        Err(e) => Err(format!("Unable to check if user exists: {:?}", e)),
    }
}

#[cfg(feature = "windows")]
async fn windows_user_exists<Handler: Transport>(
    transport: &mut Handler,
    username: &str,
) -> Result<bool, String> {
    match transport
        .run_windows_command(&format!("net user {}", username))
        .await
    {
        Ok(result) => {
            // net user returns 0 for success (user exists), non-zero if user doesn't exist
            // But it also returns non-zero for other errors, so we need to check the output
            if result.return_code == 0 {
                Ok(true)
            } else if result.stderr.contains("not found") || result.stdout.contains("not found") {
                Ok(false)
            } else {
                // Could be an error, but we'll assume user doesn't exist
                Ok(false)
            }
        }
        Err(e) => Err(format!(
            "Unable to check if user exists on Windows: {:?}",
            e
        )),
    }
}

async fn get_passwd_entry<Handler: Transport>(
    transport: &mut Handler,
    username: &str,
) -> Result<PasswdEntry, String> {
    match transport
        .run_command(&passwd_entry_command(username), &Become::None)
        .await
    {
        Ok(result) => {
            if result.return_code != 0 {
                return Err(format!("getent passwd failed for user {}", username));
            }
            // Format: username:x:uid:gid:comment:home:shell
            let fields: Vec<&str> = result.stdout.trim().splitn(7, ':').collect();
            if fields.len() < 7 {
                return Err(format!(
                    "Unexpected getent passwd output for {}: {}",
                    username, result.stdout
                ));
            }
            let uid = fields[2]
                .parse::<u32>()
                .map_err(|e| format!("Invalid UID '{}': {}", fields[2], e))?;
            Ok(PasswdEntry {
                uid,
                comment: fields[4].to_string(),
                home: fields[5].to_string(),
                shell: fields[6].to_string(),
            })
        }
        Err(e) => Err(format!(
            "Unable to get passwd entry for {}: {:?}",
            username, e
        )),
    }
}

async fn get_primary_group<Handler: Transport>(
    transport: &mut Handler,
    username: &str,
) -> Result<String, String> {
    match transport
        .run_command(&primary_group_command(username), &Become::None)
        .await
    {
        Ok(result) => {
            if result.return_code != 0 {
                return Err(format!("id -gn failed for user {}", username));
            }
            Ok(result.stdout.trim().to_string())
        }
        Err(e) => Err(format!(
            "Unable to get primary group for {}: {:?}",
            username, e
        )),
    }
}

async fn get_supplementary_groups<Handler: Transport>(
    transport: &mut Handler,
    username: &str,
) -> Result<Vec<String>, String> {
    let primary_group = get_primary_group(transport, username).await?;

    match transport
        .run_command(&all_groups_command(username), &Become::None)
        .await
    {
        Ok(result) => {
            if result.return_code != 0 {
                return Err(format!("id -Gn failed for user {}", username));
            }
            // id -Gn returns all groups (primary + supplementary); subtract primary
            Ok(result
                .stdout
                .split_whitespace()
                .map(|s| s.to_string())
                .filter(|g| g != &primary_group)
                .collect())
        }
        Err(e) => Err(format!(
            "Unable to get supplementary groups for {}: {:?}",
            username, e
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_user_module_block_from_yaml_str() {
        let raw_attributes = "---
- Name: alice
  State: !Present
    Details:
      Shell: /bin/bash
      Comment: Alice Smith
      Groups:
        - sudo
        - docker

- Name: bob
  State: !Absent
        ";

        let _attributes: Vec<UserDesiredState> = yaml_serde::from_str(raw_attributes).unwrap();
    }

    #[test]
    fn yaml_and_rusty_api_matching() {
        let raw_yaml_attribute = "---
Name: alice
State: !Present
  Details:
    Shell: /bin/bash
    Comment: Alice Smith
    Groups:
      - sudo
      - docker
";

        let yaml_defined: UserDesiredState = yaml_serde::from_str(raw_yaml_attribute).unwrap();

        let rusty_defined = UserDesiredState::present_with_details(
            "alice",
            UserDetails::default()
                .with_shell("/bin/bash")
                .with_comment("Alice Smith")
                .with_groups(vec!["sudo".to_string(), "docker".to_string()])
                .finish(),
        );

        assert_eq!(yaml_defined, rusty_defined);
    }

    #[test]
    fn absent_constructors_match_explicit_form() {
        let mut any = UserDesiredState::present_with_defaults("placeholder");
        assert_eq!(
            UserDesiredState::absent_keep_home("bob"),
            any.absent("bob", Some(false))
        );
        assert_eq!(
            UserDesiredState::absent_remove_home("bob"),
            any.absent("bob", Some(true))
        );
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__system__user.rs"]
mod proto_conv;
