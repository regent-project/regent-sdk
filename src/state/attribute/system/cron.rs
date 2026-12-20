//! Cron job management attribute
//!
//! This module provides the `CronDesiredState` type for managing cron jobs
//! on Unix-like systems, supporting both user crontabs and system cron.d files.
//!
//! **Compatible OS:** Linux (all distributions)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::system::cron::{
//!     CronCommand, CronDesiredState, CronSchedule, CronSpecialTime, CronTarget,
//! };
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Schedule a daily backup job for the current user's crontab
//! let backup = CronDesiredState::daily("backup", "/usr/local/bin/backup.sh");
//!
//! // Schedule a weekly cleanup job in /etc/cron.d/cleanup_jobs, run as a specific user
//! let cleanup = CronDesiredState::weekly("cleanup", "/usr/local/bin/cleanup.sh")
//!     .in_cron_d_file("backupuser", "cleanup_jobs");
//!
//! // Schedule a job at boot in the crontab of a specific user
//! let warmup = CronDesiredState::at_reboot("warmup", "/usr/local/bin/warmup.sh")
//!     .in_crontab_of("appuser");
//!
//! // Custom schedules and absent jobs use the explicit form
//! let report = CronDesiredState::present(
//!     CronSchedule::Custom {
//!         minute: Some("30".to_string()),
//!         hour: Some("2".to_string()),
//!         day: None,
//!         month: None,
//!         weekday: Some("1-5".to_string()),
//!     },
//!     CronCommand::Specific("/usr/local/bin/report.sh".to_string()),
//!     Some("report".to_string()),
//!     CronTarget::Crontab(None),
//! );
//!
//! // Ensure a cron job is absent
//! let remove_old_job = CronDesiredState::absent(
//!     CronSchedule::SpecialTime(CronSpecialTime::Daily),
//!     CronCommand::Any,
//!     Some("old_job".to_string()),
//!     CronTarget::Crontab(None),
//! )
//! .in_crontab_of("user");
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::cron(backup, Become::Sudo, None))
//!     .with_attribute(Attribute::cron(cleanup, Become::Sudo, None))
//!     .with_attribute(Attribute::cron(warmup, Become::Sudo, None))
//!     .with_attribute(Attribute::cron(report, Become::Sudo, None))
//!     .with_attribute(Attribute::cron(remove_old_job, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   # User crontab example
//!   - Name: Daily backup job must be present
//!     Become: !Sudo
//!     Detail: !Cron
//!       Name: backup
//!       Job: /usr/local/bin/backup.sh
//!       SpecialTime: !Daily
//!       Target: !Crontab null
//!
//!   # System cron.d file example
//!   - Name: Weekly cleanup job must be present
//!     Become: !Sudo
//!     Detail: !Cron
//!       Name: cleanup
//!       Job: /usr/local/bin/cleanup.sh
//!       SpecialTime: !Weekly
//!       Target: !CronDFile ["backupuser", "cleanup_jobs"]
//!
//!   # Ensure a job is absent
//!   - Name: Old job must be absent
//!     Become: !Sudo
//!     Detail: !Cron
//!       Name: old_job
//!       State: !Absent
//!       Target: !Crontab ["user"]
//! ```

/// Configuration for a cron job
///
/// Use the `present` or `absent` constructors to create cron jobs with the desired state.
/// Each cron job must have a unique name and a job command when state is Present.
/// You can specify timing using either individual time fields (minute, hour, day, month, weekday)
/// or special_time shortcuts like Daily, Weekly, etc.
///
/// For system-wide cron jobs, use `CronTarget::CronDFile(user, filename)` to specify a file in /etc/cron.d/.
/// For user-specific jobs, use `CronTarget::Crontab(user)` to specify the username (or None for current user).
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
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const REGENT_MARKER_PREFIX: &str = "# regent: ";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CronState {
    Present,
    Absent,
}

/// Special time strings for cron schedules
///
/// These are shortcuts for common scheduling patterns like @daily, @weekly, etc.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CronSpecialTime {
    /// Run at boot time
    Reboot,
    /// Run once a year at midnight on Jan 1
    Yearly,
    /// Run once a year at midnight on Jan 1 (alias for Yearly)
    Annually,
    /// Run once a month at midnight on the first day
    Monthly,
    /// Run once a week at midnight on Sunday
    Weekly,
    /// Run once a day at midnight
    Daily,
    /// Run once an hour at the beginning of the hour
    Hourly,
}

impl std::fmt::Display for CronSpecialTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            CronSpecialTime::Reboot => "reboot",
            CronSpecialTime::Yearly => "yearly",
            CronSpecialTime::Annually => "annually",
            CronSpecialTime::Monthly => "monthly",
            CronSpecialTime::Weekly => "weekly",
            CronSpecialTime::Daily => "daily",
            CronSpecialTime::Hourly => "hourly",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CronSchedule {
    Custom {
        /// Minute field (0-59, or * for any)
        minute: Option<String>,
        /// Hour field (0-23, or * for any)
        hour: Option<String>,
        /// Day of month field (1-31, or * for any)
        day: Option<String>,
        /// Month field (1-12, or * for any)
        month: Option<String>,
        /// Weekday field (0-6, where 0 is Sunday, or * for any)
        weekday: Option<String>,
    },
    SpecialTime(CronSpecialTime),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CronCommand {
    Any,
    #[serde(untagged)]
    Specific(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CronFile {
    All,
    #[serde(untagged)]
    Specific(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CronTarget {
    Crontab(Option<String>), // potential user
    /// User to run the cron job as, and file to work on
    #[serde(untagged)]
    CronDFile(String, String), // user, file
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CronDesiredState {
    schedule: CronSchedule,
    /// Command to execute
    command: CronCommand,
    state: CronState,
    /// Unique identifier for this cron job (used in marker comment)
    name: Option<String>,
    target: CronTarget,
}

impl Timeout for CronDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
}

impl RetryDelay for CronDesiredState {}

impl CronDesiredState {
    pub fn absent(
        schedule: CronSchedule,
        command: CronCommand,
        name: Option<String>,
        target: CronTarget,
    ) -> CronDesiredState {
        CronDesiredState {
            schedule,
            command,
            state: CronState::Absent,
            name,
            target,
        }
    }

    pub fn present(
        schedule: CronSchedule,
        command: CronCommand,
        name: Option<String>,
        target: CronTarget,
    ) -> CronDesiredState {
        CronDesiredState {
            schedule,
            command,
            state: CronState::Present,
            name,
            target,
        }
    }

    // --- Present jobs on a special time, in the current user's crontab ---

    /// Create a job run once at boot time (`@reboot`)
    pub fn at_reboot(name: &str, command: &str) -> CronDesiredState {
        Self::present_on_special_time(name, command, CronSpecialTime::Reboot)
    }

    /// Create a job run once an hour (`@hourly`)
    pub fn hourly(name: &str, command: &str) -> CronDesiredState {
        Self::present_on_special_time(name, command, CronSpecialTime::Hourly)
    }

    /// Create a job run once a day at midnight (`@daily`)
    pub fn daily(name: &str, command: &str) -> CronDesiredState {
        Self::present_on_special_time(name, command, CronSpecialTime::Daily)
    }

    /// Create a job run once a week at midnight on Sunday (`@weekly`)
    pub fn weekly(name: &str, command: &str) -> CronDesiredState {
        Self::present_on_special_time(name, command, CronSpecialTime::Weekly)
    }

    /// Create a job run once a month at midnight on the first day (`@monthly`)
    pub fn monthly(name: &str, command: &str) -> CronDesiredState {
        Self::present_on_special_time(name, command, CronSpecialTime::Monthly)
    }

    /// Create a job run once a year at midnight on Jan 1 (`@yearly`)
    pub fn yearly(name: &str, command: &str) -> CronDesiredState {
        Self::present_on_special_time(name, command, CronSpecialTime::Yearly)
    }

    fn present_on_special_time(
        name: &str,
        command: &str,
        special_time: CronSpecialTime,
    ) -> CronDesiredState {
        Self::present(
            CronSchedule::SpecialTime(special_time),
            CronCommand::Specific(command.to_string()),
            Some(name.to_string()),
            CronTarget::Crontab(None),
        )
    }

    // --- Target selection ---

    /// Work on the crontab of `user` instead of the current user's one
    pub fn in_crontab_of(mut self, user: &str) -> Self {
        self.target = CronTarget::Crontab(Some(user.to_string()));
        self
    }

    /// Work on `/etc/cron.d/<file>` instead of a crontab, the job running as `user`
    pub fn in_cron_d_file(mut self, user: &str, file: &str) -> Self {
        self.target = CronTarget::CronDFile(user.to_string(), file.to_string());
        self
    }
}

impl Check for CronDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but cron management is only supported on Linux",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for CronDesiredState {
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

        match &self.target {
            CronTarget::Crontab(_) => {
                if !transport
                    .is_this_command_available("crontab", r#become)
                    .await?
                {
                    return Err(RegentError::FailedDryRunEvaluation(
                        "crontab not available on this host".to_string(),
                    ));
                }
            }
            CronTarget::CronDFile(_, _) => {
                // No additional check needed for cron.d files
            }
        }

        let content = match get_cron_content(transport, &self.target, r#become).await {
            Ok(c) => c,
            Err(e) => return Err(RegentError::FailedDryRunEvaluation(e)),
        };

        let name = self.name.as_ref().map_or("", |n| n.as_str());
        let existing_entry = find_cron_entry(&content, name);

        let cron_d_user = match &self.target {
            CronTarget::Crontab(_) => None,
            CronTarget::CronDFile(user, _) => Some(user.clone()),
        };

        let command = match &self.command {
            CronCommand::Any => String::new(),
            CronCommand::Specific(cmd) => cmd.clone(),
        };

        match &self.state {
            CronState::Absent => {
                if existing_entry.is_none() {
                    return Ok(AttributeComplianceAssessment::Compliant);
                }
                let (name, user, cron_file) = match &self.target {
                    CronTarget::Crontab(user) => {
                        (self.name.clone().unwrap_or_default(), user.clone(), None)
                    }
                    CronTarget::CronDFile(user, file) => (
                        self.name.clone().unwrap_or_default(),
                        Some(user.clone()),
                        Some(file.clone()),
                    ),
                };
                Ok(AttributeComplianceAssessment::NonCompliant(
                    RemediationsList::from(vec![Remediation::Cron(CronOperation::from(
                        CronInternalOperation::Remove {
                            name,
                            user,
                            cron_file,
                        },
                        r#become.clone(),
                    ))])
                    .unwrap(),
                ))
            }
            CronState::Present => {
                let expected_line = build_cron_line(&self.schedule, cron_d_user, command);
                let needs_upsert = match existing_entry {
                    None => true,
                    Some(ref current) => current != &expected_line,
                };

                if needs_upsert {
                    let (name, user, cron_file) = match &self.target {
                        CronTarget::Crontab(user) => {
                            (self.name.clone().unwrap_or_default(), user.clone(), None)
                        }
                        CronTarget::CronDFile(user, file) => (
                            self.name.clone().unwrap_or_default(),
                            Some(user.clone()),
                            Some(file.clone()),
                        ),
                    };
                    return Ok(AttributeComplianceAssessment::NonCompliant(
                        RemediationsList::from(vec![Remediation::Cron(CronOperation::from(
                            CronInternalOperation::Upsert {
                                name,
                                cron_line: expected_line,
                                user,
                                cron_file,
                            },
                            r#become.clone(),
                        ))])
                        .unwrap(),
                    ));
                }

                Ok(AttributeComplianceAssessment::Compliant)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CronInternalOperation {
    // Creates or updates a named cron entry (identified by its regent marker comment)
    Upsert {
        name: String,
        cron_line: String,
        user: Option<String>,
        cron_file: Option<String>,
    },
    Remove {
        name: String,
        user: Option<String>,
        cron_file: Option<String>,
    },
}

impl std::fmt::Display for CronInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CronInternalOperation::Upsert { name, .. } => {
                write!(f, "upsert cron entry '{}'", name)
            }
            CronInternalOperation::Remove { name, .. } => {
                write!(f, "remove cron entry '{}'", name)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CronOperation {
    pub operation: CronInternalOperation,
    r#become: Become,
}

impl CronOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            CronInternalOperation::Upsert { name, .. } => {
                format!("Upsert cron entry '{}'", name)
            }
            CronInternalOperation::Remove { name, .. } => {
                format!("Remove cron entry '{}'", name)
            }
        }
    }

    fn from(operation: CronInternalOperation, r#become: Become) -> CronOperation {
        CronOperation {
            operation,
            r#become,
        }
    }
}

impl Check for CronOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but cron management is only supported on Linux",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for CronOperation {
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
            CronInternalOperation::Upsert {
                name,
                cron_line,
                user,
                cron_file,
            } => {
                if let Some(file) = cron_file {
                    // /etc/cron.d/ approach: remove existing entry (if any) then append
                    let cmd = format!(
                        "touch /etc/cron.d/{f} && sed -i '/^# regent: {n}$/{{N;d;}}' /etc/cron.d/{f} && printf '# regent: {n}\\n{l}\\n' >> /etc/cron.d/{f}",
                        f = file,
                        n = name,
                        l = cron_line
                    );
                    (cmd, &self.r#become)
                } else {
                    return rewrite_user_crontab(
                        transport,
                        name,
                        Some(cron_line),
                        user,
                        &self.r#become,
                    )
                    .await;
                }
            }
            CronInternalOperation::Remove {
                name,
                user,
                cron_file,
            } => {
                if let Some(file) = cron_file {
                    let cmd = format!(
                        "sed -i '/^# regent: {n}$/{{N;d;}}' /etc/cron.d/{f}",
                        n = name,
                        f = file
                    );
                    (cmd, &self.r#become)
                } else {
                    return rewrite_user_crontab(transport, name, None, user, &self.r#become).await;
                }
            }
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

fn user_flag(user: &Option<String>) -> String {
    match user {
        Some(u) => format!("-u {} ", u),
        None => String::new(),
    }
}

/// Rebuild the user crontab without the managed entry (its `# regent: <name>`
/// marker plus the line after it), append a fresh entry when `cron_line` is
/// `Some`, then install. Reading and editing happen in Rust; the install
/// ships the new content through a temp file (no pipes).
async fn rewrite_user_crontab<Handler: Transport>(
    transport: &mut Handler,
    name: &str,
    cron_line: Option<&str>,
    user: &Option<String>,
    r#become: &Become,
) -> Result<InternalOperationOutcome, RegentError> {
    let uf = user_flag(user);

    // rc != 0 means "no crontab for this user": start from an empty one.
    let mut lines: Vec<String> = match transport
        .run_command(&format!("crontab {uf}-l 2>/dev/null"), r#become)
        .await
    {
        Ok(result) if result.return_code == 0 => {
            result.stdout.lines().map(str::to_string).collect()
        }
        Ok(_) => Vec::new(),
        Err(details) => {
            return Ok(InternalOperationOutcome::Failure(format!(
                "Failed to read the current crontab: {details:?}"
            )));
        }
    };

    let marker = format!("# regent: {name}");
    let mut kept: Vec<String> = Vec::new();
    let mut skip_next = false;
    for line in lines.drain(..) {
        if skip_next {
            skip_next = false;
        } else if line == marker {
            skip_next = true;
        } else {
            kept.push(line);
        }
    }
    lines = kept;

    if let Some(cron_line) = cron_line {
        lines.push(marker);
        lines.push(cron_line.to_string());
    }

    let mut install = String::from("printf '%s\\n'");
    for line in &lines {
        install.push(' ');
        install.push_str(&shell_quote(line));
    }
    install.push_str(&format!(
        " > /tmp/regent-crontab-install && crontab {uf}/tmp/regent-crontab-install && rm -f /tmp/regent-crontab-install"
    ));

    match transport.run_command(&install, r#become).await {
        Ok(result) if result.return_code == 0 => Ok(InternalOperationOutcome::Success(None)),
        Ok(result) => Ok(InternalOperationOutcome::Failure(format!(
            "RC: {}, STDOUT: {}, STDERR: {}",
            result.return_code, result.stdout, result.stderr
        ))),
        Err(details) => Ok(InternalOperationOutcome::Failure(format!(
            "Failed to install the new crontab: {details:?}"
        ))),
    }
}

async fn get_cron_content<Handler: Transport>(
    transport: &mut Handler,
    target: &CronTarget,
    r#become: &Become,
) -> Result<String, String> {
    match target {
        CronTarget::Crontab(potential_user) => {
            let cmd = match potential_user {
                Some(u) => format!("crontab -l -u {}", u),
                None => "crontab -l".to_string(),
            };
            let result = transport
                .run_command(&cmd, r#become)
                .await
                .map_err(|e| format!("Failed to read crontab: {:?}", e))?;
            // rc=1 means "no crontab for user" — treat as empty
            Ok(if result.return_code == 0 {
                result.stdout
            } else {
                String::new()
            })
        }
        CronTarget::CronDFile(_user, filename) => {
            let result = transport
                .run_command(&format!("cat /etc/cron.d/{}", filename), r#become)
                .await
                .map_err(|e| format!("Failed to read cron file: {:?}", e))?;
            Ok(if result.return_code == 0 {
                result.stdout
            } else {
                String::new()
            })
        }
    }
}

fn find_cron_entry(content: &str, name: &str) -> Option<String> {
    let marker = format!("{}{}", REGENT_MARKER_PREFIX, name);
    let mut lines = content.lines();
    while let Some(line) = lines.next() {
        if line == marker {
            // Skip empty lines to find the actual cron job line
            // Note: We don't skip lines starting with # because disabled cron jobs start with #
            return lines.find(|l| !l.trim().is_empty()).map(|l| l.to_string());
        }
    }
    None
}

fn build_cron_line(
    schedule: &CronSchedule,
    cron_d_user: Option<String>,
    command: String,
) -> String {
    let timing = match schedule {
        CronSchedule::Custom {
            minute,
            hour,
            day,
            month,
            weekday,
        } => {
            format!(
                "{} {} {} {} {}",
                minute.as_deref().unwrap_or("*"),
                hour.as_deref().unwrap_or("*"),
                day.as_deref().unwrap_or("*"),
                month.as_deref().unwrap_or("*"),
                weekday.as_deref().unwrap_or("*"),
            )
        }
        CronSchedule::SpecialTime(cron_special_time) => {
            format!("@{}", cron_special_time)
        }
    };

    match cron_d_user {
        Some(user) => {
            // /etc/cron.d/ entries require an explicit username field
            format!("{} {} {}", timing, user, command)
        }
        None => {
            format!("{} {}", timing, command)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_cron_entry_found() {
        let content = "# regent: backup\n0 2 * * * /usr/local/bin/backup.sh\n";
        assert_eq!(
            find_cron_entry(content, "backup"),
            Some("0 2 * * * /usr/local/bin/backup.sh".to_string())
        );
    }

    #[test]
    fn find_cron_entry_not_found() {
        let content = "# regent: other\n0 2 * * * /usr/local/bin/other.sh\n";
        assert!(find_cron_entry(content, "backup").is_none());
    }

    fn explicit_present(special_time: CronSpecialTime) -> CronDesiredState {
        CronDesiredState::present(
            CronSchedule::SpecialTime(special_time),
            CronCommand::Specific("/usr/local/bin/job.sh".to_string()),
            Some("job".to_string()),
            CronTarget::Crontab(None),
        )
    }

    #[test]
    fn special_time_constructors_match_explicit_form() {
        let command = "/usr/local/bin/job.sh";
        assert_eq!(
            CronDesiredState::at_reboot("job", command),
            explicit_present(CronSpecialTime::Reboot)
        );
        assert_eq!(
            CronDesiredState::hourly("job", command),
            explicit_present(CronSpecialTime::Hourly)
        );
        assert_eq!(
            CronDesiredState::daily("job", command),
            explicit_present(CronSpecialTime::Daily)
        );
        assert_eq!(
            CronDesiredState::weekly("job", command),
            explicit_present(CronSpecialTime::Weekly)
        );
        assert_eq!(
            CronDesiredState::monthly("job", command),
            explicit_present(CronSpecialTime::Monthly)
        );
        assert_eq!(
            CronDesiredState::yearly("job", command),
            explicit_present(CronSpecialTime::Yearly)
        );
    }

    #[test]
    fn target_builders_match_explicit_form() {
        assert_eq!(
            CronDesiredState::daily("job", "/usr/local/bin/job.sh").in_crontab_of("alice"),
            CronDesiredState::present(
                CronSchedule::SpecialTime(CronSpecialTime::Daily),
                CronCommand::Specific("/usr/local/bin/job.sh".to_string()),
                Some("job".to_string()),
                CronTarget::Crontab(Some("alice".to_string())),
            )
        );
        assert_eq!(
            CronDesiredState::daily("job", "/usr/local/bin/job.sh").in_cron_d_file("alice", "jobs"),
            CronDesiredState::present(
                CronSchedule::SpecialTime(CronSpecialTime::Daily),
                CronCommand::Specific("/usr/local/bin/job.sh".to_string()),
                Some("job".to_string()),
                CronTarget::CronDFile("alice".to_string(), "jobs".to_string()),
            )
        );
        assert_eq!(
            CronDesiredState::absent(
                CronSchedule::SpecialTime(CronSpecialTime::Daily),
                CronCommand::Any,
                Some("job".to_string()),
                CronTarget::Crontab(None),
            )
            .in_crontab_of("alice"),
            CronDesiredState::absent(
                CronSchedule::SpecialTime(CronSpecialTime::Daily),
                CronCommand::Any,
                Some("job".to_string()),
                CronTarget::Crontab(Some("alice".to_string())),
            )
        );
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__system__cron.rs"]
mod proto_conv;
