//! Line in file management attribute
//!
//! This module provides the `LineInFileDesiredState` type for ensuring specific lines
//! are present or absent in files. Useful for configuration files, environment files, etc.
//!
//! **Compatible OS:** All (cross-platform)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::utilities::lineinfile::LineInFileDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Ensure a line exists in /etc/environment, creating the file if needed
//! let env_line = LineInFileDesiredState::present_at_bottom(
//!     "/etc/environment",
//!     LineInFileDesiredState::raw_line_from_str("KEY=value"),
//!     Some(true),
//! );
//!
//! // Ensure no line matching a regex remains in /etc/hosts
//! let old_host = LineInFileDesiredState::absent(
//!     "/etc/hosts",
//!     LineInFileDesiredState::regexp_line(r"^192\.168\.1\.10\s"),
//!     false,
//! );
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::lineinfile(env_line, Become::Sudo, None))
//!     .with_attribute(Attribute::lineinfile(old_host, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: KEY=value must be present in /etc/environment
//!     Become: !Sudo
//!     Detail: !LineInFile
//!       FilePath: /etc/environment
//!       State: !Present
//!         Create: true
//!       Line: !Raw "KEY=value"
//! ```

use std::fmt::Display;
use std::time::Duration;

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::hosts::pool::{PoolCommand, PoolCommands};
use crate::hosts::transports::shell_quote;
use crate::secrets::{SecretProvidersPool, SecretReference};
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::compliance::AttributeComplianceAssessment;
use crate::state::desired_state::Parameter;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum LineState {
    #[serde(rename_all = "PascalCase")]
    Present {
        #[serde(default = "default_line_position")]
        position: LinePosition,
        /// When using InsertAfter/InsertBefore, match the first occurrence instead of the last.
        firstmatch: Option<bool>,
        /// Create the file if it does not exist (default: false).
        create: Option<bool>,
    },
    #[serde(rename_all = "PascalCase")]
    Absent {
        /// Line must be absent but file must be exists anyway. If set to false, no error will be triggered when trying to remove a line from a non-existing file.
        #[serde(default)]
        file_must_exist_anyway: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Line {
    /// The exact line to insert, or the replacement when regexp/search_string matches.
    Raw(Parameter<String>),
    /// Regex that selects the line(s) to replace (last match) or delete. Mutually exclusive with SearchString.
    Regexp(String),
    #[serde(rename_all = "PascalCase")]
    RegexpWithBackrefs {
        /// The regex to search for. You must include capture groups using parentheses () so the line parameter can reference them.
        regexp: String,
        /// The content to insert. It must contain backreferences like \1, \2, or \g<1> to pull the captured text from the regexp match.
        content_to_insert: String,
    },
    /// Fixed-string alternative to Regexp for matching whole lines. Mutually exclusive with Regexp.
    SearchString(String),
}

impl Display for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Line::Raw(_) => write!(f, "Line::Raw"),
            Line::Regexp(_) => write!(f, "Line::Regexp"),
            Line::RegexpWithBackrefs {
                regexp: _,
                content_to_insert: _,
            } => write!(f, "Line::RegexpWithBackrefs"),
            Line::SearchString(_) => write!(f, "Line::SearchString"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum LinePosition {
    /// Insert the line after the last line matching this regex, or after "EOF" / "BOF". Mutually exclusive with InsertBefore.
    InsertAfter(String),
    /// Insert the line before the last line matching this regex, or before "BOF". Mutually exclusive with InsertAfter.
    InsertBefore(String),
}

impl LinePosition {
    /// The regex to look for in the file; `None`: its top or its bottom.
    fn pattern(&self) -> Option<&str> {
        match self {
            LinePosition::InsertAfter(pattern) => {
                Some(pattern.as_str()).filter(|p| !["BOF", "EOF", ""].contains(p))
            }
            LinePosition::InsertBefore(pattern) => Some(pattern.as_str()).filter(|p| *p != "BOF"),
        }
    }
}

fn default_line_position() -> LinePosition {
    LinePosition::InsertAfter("EOF".to_string())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LineInFileDesiredState {
    /// Absolute path to the managed file.
    file_path: String,
    /// Line to ensure is present or absent. Default state: Present.
    state: LineState,
    line: Line,
}

impl LineInFileDesiredState {
    // --- Absent State ---

    /// Creates a block for a line that should **not** exist in the file.
    pub fn absent(
        file_path: &str,
        line: Line,
        file_must_exist_anyway: bool,
    ) -> LineInFileDesiredState {
        LineInFileDesiredState {
            file_path: file_path.to_string(),
            state: LineState::Absent {
                file_must_exist_anyway,
            },
            line,
        }
    }

    // --- Present State ---

    /// Creates a block for a line that should exist at the **top of the file**.
    pub fn present_at_top(
        file_path: &str,
        line: Line,
        create: Option<bool>,
    ) -> LineInFileDesiredState {
        LineInFileDesiredState {
            file_path: file_path.to_string(),
            state: LineState::Present {
                position: LinePosition::InsertBefore("BOF".to_string()),
                firstmatch: None,
                create,
            },
            line,
        }
    }

    /// Creates a block for a line that should exist at the **bottom of the file**.
    pub fn present_at_bottom(
        file_path: &str,
        line: Line,
        create: Option<bool>,
    ) -> LineInFileDesiredState {
        LineInFileDesiredState {
            file_path: file_path.to_string(),
            state: LineState::Present {
                position: LinePosition::InsertAfter("EOF".to_string()),
                firstmatch: None,
                create,
            },
            line,
        }
    }

    /// Creates a block for a line that should exist **after a specific pattern**.
    pub fn present_after(
        file_path: &str,
        line: Line,
        insert_after: &str,
        firstmatch: Option<bool>,
        create: Option<bool>,
    ) -> LineInFileDesiredState {
        LineInFileDesiredState {
            file_path: file_path.to_string(),
            state: LineState::Present {
                position: LinePosition::InsertAfter(insert_after.to_string()),
                firstmatch,
                create,
            },
            line,
        }
    }

    /// Creates a block for a line that should exist **before a specific pattern**.
    pub fn present_before(
        file_path: &str,
        line: Line,
        insert_before: &str,
        firstmatch: Option<bool>,
        create: Option<bool>,
    ) -> LineInFileDesiredState {
        LineInFileDesiredState {
            file_path: file_path.to_string(),
            state: LineState::Present {
                position: LinePosition::InsertBefore(insert_before.to_string()),
                firstmatch,
                create,
            },
            line,
        }
    }

    /// Creates a block for a line that should exist **somewhere in the file** (no position constraint).
    pub fn present_anywhere(
        file_path: &str,
        line: Line,
        create: Option<bool>,
    ) -> LineInFileDesiredState {
        LineInFileDesiredState {
            file_path: file_path.to_string(),
            state: LineState::Present {
                position: LinePosition::InsertAfter("EOF".to_string()),
                firstmatch: None,
                create,
            },
            line,
        }
    }

    // --- Helper Methods for Line Construction ---

    /// Helper to create a `Line::Raw` from a string.
    pub fn raw_line(content: Parameter<String>) -> Line {
        Line::Raw(content)
    }

    /// Helper to create a `Line::Raw` from a clear (non-secret) string.
    pub fn raw_line_from_str(content: &str) -> Line {
        Line::Raw(Parameter::Clear(content.to_string()))
    }

    /// Helper to create a `Line::Raw` from a secret reference.
    pub fn raw_line_from_secret(sec_ref: SecretReference) -> Line {
        Line::Raw(Parameter::Secret(sec_ref))
    }

    /// Helper to create a `Line::Regexp` from a regex pattern.
    pub fn regexp_line(pattern: &str) -> Line {
        Line::Regexp(pattern.to_string())
    }

    /// Helper to create a `Line::RegexpWithBackrefs` from a regex and replacement.
    pub fn regexp_with_backrefs_line(regexp: &str, content_to_insert: &str) -> Line {
        Line::RegexpWithBackrefs {
            regexp: regexp.to_string(),
            content_to_insert: content_to_insert.to_string(),
        }
    }

    /// Helper to create a `Line::SearchString` from a literal string.
    pub fn search_string_line(pattern: &str) -> Line {
        Line::SearchString(pattern.to_string())
    }
}

impl Check for LineInFileDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        if self.file_path.is_empty() {
            return Err(RegentError::IncoherentDesiredState(
                "FilePath cannot be empty.".to_string(),
            ));
        }
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Unix-like hosts through sed/grep; Windows hosts through PowerShell
        // (windows feature)
        Ok(())
    }
}

impl Timeout for LineInFileDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
}

impl RetryDelay for LineInFileDesiredState {}

impl PoolCommands for LineInFileDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, r#become: &Become) -> Vec<PoolCommand> {
        if is_windows(host_facts) {
            return Vec::new();
        }
        let path = &self.file_path;
        let mut commands = vec![
            PoolCommand::available("sed", r#become),
            PoolCommand::new(exists_command(path), r#become),
        ];
        let search = match (&self.line, &self.state) {
            (Line::Raw(Parameter::Clear(line)), _) => Some(grep_exact_command(line, path)),
            (Line::Raw(Parameter::Secret(_)), _) => None,
            (Line::Regexp(regexp), _)
            | (
                Line::RegexpWithBackrefs {
                    regexp,
                    content_to_insert: _,
                },
                _,
            ) => Some(grep_command(regexp, path, false)),
            (
                Line::SearchString(line),
                LineState::Present {
                    position: _,
                    firstmatch: _,
                    create: _,
                },
            ) => Some(grep_exact_command(line, path)),
            (
                Line::SearchString(pattern),
                LineState::Absent {
                    file_must_exist_anyway: _,
                },
            ) => Some(grep_command(pattern, path, false)),
        };
        let position = match &self.state {
            LineState::Present {
                position,
                firstmatch: _,
                create: _,
            } => position.pattern().map(|p| grep_command(p, path, false)),
            LineState::Absent {
                file_must_exist_anyway: _,
            } => None,
        };
        commands.extend(
            search
                .into_iter()
                .chain(position)
                .map(|command| PoolCommand::new(command, r#become)),
        );
        commands
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for LineInFileDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }
        let (file_exists, access) = if is_windows(host_facts) {
            match windows_read_lines(transport, &self.file_path).await? {
                Some((lines, _)) => (true, Access::Lines(lines)),
                None => (false, Access::Lines(Vec::new())),
            }
        } else {
            if !transport.is_this_command_available("sed", r#become).await? {
                return Err(RegentError::FailedDryRunEvaluation(
                    "sed is not available on this host".to_string(),
                ));
            }
            let exists = transport
                .run_command(&exists_command(&self.file_path), r#become)
                .await
                .unwrap()
                .return_code
                == 0;
            (exists, Access::Shell)
        };
        let access = &access;

        match &self.state {
            LineState::Absent {
                file_must_exist_anyway,
            } => match (file_exists, file_must_exist_anyway) {
                (false, true) => Err(RegentError::FailedDryRunEvaluation(format!(
                    "File {} is expected to exist but it does not",
                    self.file_path
                ))),
                (false, false) => Ok(AttributeComplianceAssessment::Compliant),
                (true, _) => {
                    assess_absence(
                        self,
                        transport,
                        r#become,
                        &self.line,
                        optional_secret_provider,
                        access,
                    )
                    .await
                }
            },
            LineState::Present {
                position: _,
                firstmatch,
                create,
            } => {
                let create = create.unwrap_or(false);
                let firstmatch = firstmatch.unwrap_or(false);

                match (file_exists, create) {
                    (true, _) => {
                        assess_presence(
                            self,
                            transport,
                            r#become,
                            &self.line,
                            firstmatch,
                            optional_secret_provider,
                            access,
                        )
                        .await
                    }
                    (false, true) => match &self.line {
                        Line::Raw(parameter_line) => {
                            let line_content = parameter_line
                                .clone()
                                .inner_raw(optional_secret_provider)
                                .await?;
                            Ok(AttributeComplianceAssessment::NonCompliant(
                                RemediationsList::from(vec![Remediation::LineInFile(
                                    LineInFileOperation {
                                        file_path: self.file_path.clone(),
                                        line: self.line.clone(),
                                        operation: LineInFileInternalOperation::CreateFile {
                                            line_content,
                                        },
                                        r#become: r#become.clone(),
                                    },
                                )])
                                .unwrap(),
                            ))
                        }
                        _ => Err(RegentError::FailedDryRunEvaluation(format!(
                            "{}: file not found and cannot be created automatically. Only Line::Raw is supported for automatic file creation",
                            self.file_path
                        ))),
                    },
                    (false, false) => Err(RegentError::FailedDryRunEvaluation(format!(
                        "{}: file not found (set Create: true to create it)",
                        self.file_path
                    ))),
                }
            }
        }
    }
}

async fn assess_absence<Handler: Transport>(
    block: &LineInFileDesiredState,
    transport: &mut Handler,
    r#become: &Become,
    line: &Line,
    optional_secret_provider: &Option<SecretProvidersPool>,
    access: &Access,
) -> Result<AttributeComplianceAssessment, RegentError> {
    match line {
        Line::Raw(parameter_line) => {
            let content_to_search = parameter_line
                .clone()
                .inner_raw(optional_secret_provider)
                .await?;
            let matches = grep_exact_line(
                transport,
                &content_to_search,
                &block.file_path,
                access,
                r#become,
            )
            .await;
            if matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(vec![Remediation::LineInFile(LineInFileOperation {
                    file_path: block.file_path.clone(),
                    line: line.clone(),
                    operation: LineInFileInternalOperation::DeleteLines {
                        line_numbers: matches,
                    },
                    r#become: r#become.clone(),
                })])
                .unwrap(),
            ))
        }
        Line::Regexp(regexp) => {
            let matches =
                grep_lines(transport, regexp, &block.file_path, false, access, r#become).await;
            if matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(vec![Remediation::LineInFile(LineInFileOperation {
                    file_path: block.file_path.clone(),
                    line: line.clone(),
                    operation: LineInFileInternalOperation::DeleteByRegexp {
                        regexp: regexp.clone(),
                    },
                    r#become: r#become.clone(),
                })])
                .unwrap(),
            ))
        }
        Line::RegexpWithBackrefs {
            regexp,
            content_to_insert: _,
        } => {
            let matches =
                grep_lines(transport, regexp, &block.file_path, false, access, r#become).await;
            if matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(vec![Remediation::LineInFile(LineInFileOperation {
                    file_path: block.file_path.clone(),
                    line: line.clone(),
                    operation: LineInFileInternalOperation::DeleteByRegexp {
                        regexp: regexp.clone(),
                    },
                    r#become: r#become.clone(),
                })])
                .unwrap(),
            ))
        }
        Line::SearchString(search_string) => {
            let matches = grep_lines(
                transport,
                search_string,
                &block.file_path,
                false,
                access,
                r#become,
            )
            .await;
            if matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(vec![Remediation::LineInFile(LineInFileOperation {
                    file_path: block.file_path.clone(),
                    line: line.clone(),
                    operation: LineInFileInternalOperation::DeleteLines {
                        line_numbers: matches,
                    },
                    r#become: r#become.clone(),
                })])
                .unwrap(),
            ))
        }
    }
}

async fn assess_presence<Handler: Transport>(
    block: &LineInFileDesiredState,
    transport: &mut Handler,
    r#become: &Become,
    line: &Line,
    firstmatch: bool,
    optional_secret_provider: &Option<SecretProvidersPool>,
    access: &Access,
) -> Result<AttributeComplianceAssessment, RegentError> {
    match line {
        Line::Raw(parameter_line) => {
            let content_to_search = parameter_line
                .clone()
                .inner_raw(optional_secret_provider)
                .await?;
            let matches = grep_exact_line(
                transport,
                &content_to_search,
                &block.file_path,
                access,
                r#become,
            )
            .await;
            if !matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
        }
        Line::Regexp(regexp) => {
            let matches =
                grep_lines(transport, regexp, &block.file_path, false, access, r#become).await;
            if !matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
        }
        Line::RegexpWithBackrefs {
            regexp,
            content_to_insert,
        } => {
            let matches =
                grep_lines(transport, regexp, &block.file_path, false, access, r#become).await;
            if !matches.is_empty() {
                let target = if firstmatch {
                    *matches.first().unwrap()
                } else {
                    *matches.last().unwrap()
                };
                return Ok(AttributeComplianceAssessment::NonCompliant(
                    RemediationsList::from(vec![Remediation::LineInFile(LineInFileOperation {
                        file_path: block.file_path.clone(),
                        line: line.clone(),
                        operation: LineInFileInternalOperation::ReplaceWithBackrefs {
                            line_content: content_to_insert.clone(),
                            line_number: target,
                            regexp: regexp.clone(),
                        },
                        r#become: r#become.clone(),
                    })])
                    .unwrap(),
                ));
            }
        }
        Line::SearchString(search_string) => {
            let matches =
                grep_exact_line(transport, search_string, &block.file_path, access, r#become).await;
            if !matches.is_empty() {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
        }
    }

    // Determine insert position
    let line_content = get_line_content(line, optional_secret_provider).await?;
    let insert_call = match &block.state {
        LineState::Present {
            position,
            firstmatch,
            ..
        } => {
            let firstmatch = firstmatch.unwrap_or(false);
            match position {
                LinePosition::InsertAfter(pattern) => match pattern.as_str() {
                    "BOF" => LineInFileInternalOperation::InsertTop {
                        line_content: line_content.clone(),
                    },
                    "EOF" | "" => LineInFileInternalOperation::InsertBottom {
                        line_content: line_content.clone(),
                    },
                    _ => {
                        let matches = grep_lines(
                            transport,
                            pattern,
                            &block.file_path,
                            false,
                            access,
                            r#become,
                        )
                        .await;
                        if matches.is_empty() {
                            LineInFileInternalOperation::InsertBottom {
                                line_content: line_content.clone(),
                            }
                        } else {
                            let n = if firstmatch {
                                *matches.first().unwrap()
                            } else {
                                *matches.last().unwrap()
                            };
                            LineInFileInternalOperation::InsertAfterLine {
                                line_content: line_content.clone(),
                                line_number: n,
                            }
                        }
                    }
                },
                LinePosition::InsertBefore(pattern) => match pattern.as_str() {
                    "BOF" => LineInFileInternalOperation::InsertTop {
                        line_content: line_content.clone(),
                    },
                    _ => {
                        let matches = grep_lines(
                            transport,
                            pattern,
                            &block.file_path,
                            false,
                            access,
                            r#become,
                        )
                        .await;
                        if matches.is_empty() {
                            LineInFileInternalOperation::InsertBottom {
                                line_content: line_content.clone(),
                            }
                        } else {
                            let n = if firstmatch {
                                *matches.first().unwrap()
                            } else {
                                *matches.last().unwrap()
                            };
                            LineInFileInternalOperation::InsertBeforeLine {
                                line_content: line_content.clone(),
                                line_number: n,
                            }
                        }
                    }
                },
            }
        }
        _ => LineInFileInternalOperation::InsertBottom {
            line_content: line_content.clone(),
        },
    };

    Ok(AttributeComplianceAssessment::NonCompliant(
        RemediationsList::from(vec![Remediation::LineInFile(LineInFileOperation {
            file_path: block.file_path.clone(),
            line: line.clone(),
            operation: insert_call,
            r#become: r#become.clone(),
        })])
        .unwrap(),
    ))
}

/// Helper function to extract line content from `Line` enum
async fn get_line_content(
    line: &Line,
    optional_secret_provider: &Option<SecretProvidersPool>,
) -> Result<String, RegentError> {
    match line {
        Line::Raw(parameter_line) => {
            parameter_line
                .clone()
                .inner_raw(optional_secret_provider)
                .await
        }
        Line::RegexpWithBackrefs {
            content_to_insert, ..
        } => Ok(content_to_insert.clone()),
        Line::Regexp(regexp) => Ok(regexp.clone()),
        Line::SearchString(search_string) => Ok(search_string.clone()),
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Where the file's lines are read: shell tools on the host (`grep`, `sed`:
/// Unix hosts), or a copy read once (Windows hosts, feature `windows`).
pub(crate) enum Access {
    Shell,
    #[cfg_attr(not(feature = "windows"), allow(dead_code))]
    Lines(Vec<String>),
}

/// 1-based numbers of the lines containing `pattern` (a fixed string, or a
/// regular expression in Rust `regex` syntax on Windows hosts).
fn matching_lines(lines: &[String], pattern: &str, fixed: bool) -> Vec<u64> {
    let matches: Box<dyn Fn(&str) -> bool> = if fixed {
        Box::new(move |l: &str| l.contains(pattern))
    } else {
        #[cfg(feature = "windows")]
        {
            match regex::Regex::new(pattern) {
                Ok(re) => Box::new(move |l: &str| re.is_match(l)),
                Err(_) => Box::new(|_: &str| false),
            }
        }
        #[cfg(not(feature = "windows"))]
        {
            Box::new(move |l: &str| l.contains(pattern))
        }
    };
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| matches(l))
        .map(|(i, _)| i as u64 + 1)
        .collect()
}

fn exists_command(file_path: &str) -> String {
    format!("test -f {file_path}")
}

fn grep_command(pattern: &str, file_path: &str, fixed: bool) -> String {
    let flag = if fixed { "-nF" } else { "-n" };
    format!("grep {flag} -e {} -- {file_path}", shell_quote(pattern))
}

fn grep_exact_command(line: &str, file_path: &str) -> String {
    format!("grep -nxF -e {} -- {file_path}", shell_quote(line))
}

async fn grep_lines<Handler: Transport>(
    transport: &mut Handler,
    pattern: &str,
    file_path: &str,
    fixed: bool,
    access: &Access,
    r#become: &Become,
) -> Vec<u64> {
    if let Access::Lines(lines) = access {
        return matching_lines(lines, pattern, fixed);
    }
    let result = transport
        .run_command(&grep_command(pattern, file_path, fixed), r#become)
        .await
        .unwrap();
    if result.return_code != 0 {
        return Vec::new();
    }
    result
        .stdout
        .lines()
        .filter_map(|l| l.split(':').next()?.parse::<u64>().ok())
        .collect()
}

async fn grep_exact_line<Handler: Transport>(
    transport: &mut Handler,
    line: &str,
    file_path: &str,
    access: &Access,
    r#become: &Become,
) -> Vec<u64> {
    if let Access::Lines(lines) = access {
        return lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.as_str() == line)
            .map(|(i, _)| i as u64 + 1)
            .collect();
    }
    let result = transport
        .run_command(&grep_exact_command(line, file_path), r#become)
        .await
        .unwrap();
    if result.return_code != 0 {
        return Vec::new();
    }
    result
        .stdout
        .lines()
        .filter_map(|l| l.split(':').next()?.parse::<u64>().ok())
        .collect()
}

#[allow(dead_code)]
async fn get_line<Handler: Transport>(
    transport: &mut Handler,
    line_number: u64,
    file_path: &str,
) -> Option<String> {
    let result = transport
        .run_command(
            &format!("sed -n '{}p' {}", line_number, file_path),
            &Become::None,
        )
        .await
        .unwrap();
    if result.return_code == 0 {
        Some(result.stdout.trim_end_matches('\n').to_string())
    } else {
        None
    }
}

async fn get_line_count<Handler: Transport>(
    transport: &mut Handler,
    file_path: &str,
    r#become: &Become,
) -> u64 {
    transport
        .run_command(&format!("wc -l < {}", file_path), r#become)
        .await
        .unwrap()
        .stdout
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
}

/// Escape content for use inside a sed `i\`, `a\`, or `c\` command (backslash only).
fn escape_sed_text(s: &str) -> String {
    s.replace('\\', "\\\\")
}

/// Escape a string for use as a sed address pattern (between `/…/`).
fn escape_sed_pattern(s: &str) -> String {
    s.replace('/', "\\/")
}

/// Escape a sed replacement string where backreferences must be preserved.
fn escape_sed_replacement_backrefs(s: &str) -> String {
    s.replace('/', "\\/")
}

// ── API call types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum LineInFileInternalOperation {
    InsertTop {
        line_content: String,
    },
    InsertBottom {
        line_content: String,
    },
    InsertAfterLine {
        line_content: String,
        line_number: u64,
    },
    InsertBeforeLine {
        line_content: String,
        line_number: u64,
    },
    ReplaceLine {
        line_content: String,
        line_number: u64,
    },
    ReplaceWithBackrefs {
        line_content: String,
        line_number: u64,
        regexp: String,
    },
    DeleteLines {
        line_numbers: Vec<u64>,
    },
    DeleteByRegexp {
        regexp: String,
    },
    CreateFile {
        line_content: String,
    },
}

impl std::fmt::Display for LineInFileInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LineInFileInternalOperation::InsertTop { line_content } => {
                write!(f, "insert line at top: '{}'", line_content)
            }
            LineInFileInternalOperation::InsertBottom { line_content } => {
                write!(f, "insert line at bottom: '{}'", line_content)
            }
            LineInFileInternalOperation::InsertAfterLine {
                line_content,
                line_number,
            } => {
                write!(
                    f,
                    "insert line '{}' after line {}",
                    line_content, line_number
                )
            }
            LineInFileInternalOperation::InsertBeforeLine {
                line_content,
                line_number,
            } => {
                write!(
                    f,
                    "insert line '{}' before line {}",
                    line_content, line_number
                )
            }
            LineInFileInternalOperation::ReplaceLine {
                line_content,
                line_number,
            } => {
                write!(f, "replace line {} with '{}'", line_number, line_content)
            }
            LineInFileInternalOperation::ReplaceWithBackrefs {
                line_content,
                line_number,
                regexp,
            } => {
                write!(
                    f,
                    "replace line {} using backrefs with regexp '{}' and content '{}'",
                    line_number, regexp, line_content
                )
            }
            LineInFileInternalOperation::DeleteLines { line_numbers } => {
                write!(f, "delete lines {:?}", line_numbers)
            }
            LineInFileInternalOperation::DeleteByRegexp { regexp } => {
                write!(f, "delete lines matching /{}/", regexp)
            }
            LineInFileInternalOperation::CreateFile { line_content } => {
                write!(f, "create file with line: '{}'", line_content)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineInFileOperation {
    pub file_path: String,
    pub line: Line,
    pub operation: LineInFileInternalOperation,
    pub r#become: Become,
}

impl LineInFileOperation {
    pub fn display(&self) -> String {
        format!("{} in {}", self.operation, self.file_path)
    }
}

impl Timeout for LineInFileOperation {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
}

impl Check for LineInFileOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Unix-like hosts through sed/grep; Windows hosts through PowerShell
        // (windows feature)
        Ok(())
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for LineInFileOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        if is_windows(host_facts) {
            return windows_call(transport, &self.file_path, &self.operation).await;
        }

        let cmd: String = match &self.operation {
            LineInFileInternalOperation::InsertBottom { line_content } => {
                format!(
                    "printf '%s\\n' '{}' >> {}",
                    escape_sed_text(line_content),
                    self.file_path
                )
            }
            LineInFileInternalOperation::InsertTop { line_content } => {
                let count = get_line_count(transport, &self.file_path, &self.r#become).await;
                if count == 0 {
                    format!(
                        "printf '%s\\n' '{}' > {}",
                        escape_sed_text(line_content),
                        self.file_path
                    )
                } else {
                    format!(
                        "sed -i '1i\\{}' {}",
                        escape_sed_text(line_content),
                        self.file_path
                    )
                }
            }
            LineInFileInternalOperation::InsertAfterLine {
                line_content,
                line_number,
            } => {
                format!(
                    "sed -i '{}a\\{}' {}",
                    line_number,
                    escape_sed_text(line_content),
                    self.file_path
                )
            }
            LineInFileInternalOperation::InsertBeforeLine {
                line_content,
                line_number,
            } => {
                format!(
                    "sed -i '{}i\\{}' {}",
                    line_number,
                    escape_sed_text(line_content),
                    self.file_path
                )
            }
            LineInFileInternalOperation::ReplaceLine {
                line_content,
                line_number,
            } => {
                format!(
                    "sed -i '{}c\\{}' {}",
                    line_number,
                    escape_sed_text(line_content),
                    self.file_path
                )
            }
            LineInFileInternalOperation::ReplaceWithBackrefs {
                line_content,
                line_number,
                regexp,
            } => {
                format!(
                    "sed -i '{} s/{}/{}/' {}",
                    line_number,
                    escape_sed_pattern(regexp),
                    escape_sed_replacement_backrefs(line_content),
                    self.file_path
                )
            }
            LineInFileInternalOperation::DeleteLines { line_numbers } => {
                let parts: Vec<String> = line_numbers.iter().map(|n| format!("{}d", n)).collect();
                format!("sed -i '{}' {}", parts.join(";"), self.file_path)
            }
            LineInFileInternalOperation::DeleteByRegexp { regexp } => {
                format!(
                    "sed -i '/{}/d' {}",
                    escape_sed_pattern(regexp),
                    self.file_path
                )
            }
            LineInFileInternalOperation::CreateFile { line_content } => {
                if line_content.is_empty() {
                    format!("touch {}", self.file_path)
                } else {
                    format!(
                        "printf '%s\\n' '{}' > {}",
                        escape_sed_text(line_content),
                        self.file_path
                    )
                }
            }
        };

        let before = match &self.operation {
            LineInFileInternalOperation::DeleteLines { line_numbers: _ } => {
                read_file_content(transport, &self.file_path, &self.r#become).await
            }
            _ => None,
        };

        let result = transport
            .run_command(cmd.as_str(), &self.r#become)
            .await
            .unwrap();

        if result.return_code == 0 {
            // Post-application verification: verify the change was actually applied
            let verification_result = verify_file_state(
                transport,
                &self.file_path,
                &self.operation,
                &self.r#become,
                before.as_deref(),
            )
            .await;

            if verification_result {
                Ok(InternalOperationOutcome::Success(None))
            } else {
                Ok(InternalOperationOutcome::Failure(
                    "Command succeeded but post-verification failed: file state does not match expected".to_string(),
                ))
            }
        } else {
            Ok(InternalOperationOutcome::Failure(format!(
                "RC: {}, STDOUT: {}, STDERR: {}",
                result.return_code, result.stdout, result.stderr
            )))
        }
    }
}

/// Verify that the file state matches the desired state after a modification.
/// This implements post-application verification for idempotency.
async fn verify_file_state<Handler: Transport>(
    transport: &mut Handler,
    file_path: &str,
    operation: &LineInFileInternalOperation,
    r#become: &Become,
    before: Option<&str>,
) -> bool {
    match operation {
        LineInFileInternalOperation::InsertTop { line_content } => {
            // Verify the line exists at the beginning of the file
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                content
                    .lines()
                    .next()
                    .is_some_and(|first_line| first_line.trim() == line_content.trim())
            } else {
                false
            }
        }
        LineInFileInternalOperation::InsertBottom { line_content } => {
            // Verify the line exists at the end of the file
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                content
                    .lines()
                    .last()
                    .is_some_and(|last_line| last_line.trim() == line_content.trim())
            } else {
                false
            }
        }
        LineInFileInternalOperation::InsertAfterLine {
            line_content,
            line_number,
        } => {
            // Verify the line exists after the specified line number
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                let lines: Vec<&str> = content.lines().collect();
                let insert_pos = *line_number as usize;
                if insert_pos < lines.len() {
                    let next_pos = insert_pos + 1;
                    if next_pos < lines.len() {
                        return lines[next_pos].trim() == line_content.trim();
                    }
                }
                false
            } else {
                false
            }
        }
        LineInFileInternalOperation::InsertBeforeLine {
            line_content,
            line_number,
        } => {
            // Verify the line exists before the specified line number
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                let lines: Vec<&str> = content.lines().collect();
                let insert_pos = *line_number as usize;
                if insert_pos > 0 && insert_pos <= lines.len() {
                    return lines[insert_pos - 1].trim() == line_content.trim();
                }
                false
            } else {
                false
            }
        }
        LineInFileInternalOperation::ReplaceLine {
            line_content,
            line_number,
        } => {
            // Verify the line at position `line_number` matches the expected line
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                let lines: Vec<&str> = content.lines().collect();
                let pos = *line_number as usize;
                if pos > 0 && pos <= lines.len() {
                    return lines[pos - 1].trim() == line_content.trim();
                }
                false
            } else {
                false
            }
        }
        LineInFileInternalOperation::ReplaceWithBackrefs {
            line_content,
            line_number,
            regexp: _,
        } => {
            // For backrefs, check that the line exists at the expected position
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                let lines: Vec<&str> = content.lines().collect();
                let pos = *line_number as usize;
                if pos > 0 && pos <= lines.len() {
                    return lines[pos - 1].trim() == line_content.trim();
                }
                false
            } else {
                false
            }
        }
        LineInFileInternalOperation::DeleteLines { line_numbers: _ } => {
            // the lines after `sed` are those before it, less the deleted ones
            let Some(before) = before else { return false };
            let Ok(expected) = apply_edit(Some(file_lines(before)), operation) else {
                return false;
            };
            read_file_content(transport, file_path, r#become)
                .await
                .is_some_and(|after| file_lines(&after) == expected)
        }
        LineInFileInternalOperation::DeleteByRegexp { regexp } => {
            // Verify no lines matching the pattern exist
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                !content.lines().any(|line| line.contains(regexp.as_str()))
            } else {
                false
            }
        }
        LineInFileInternalOperation::CreateFile { line_content } => {
            // Verify the file exists and contains the expected line
            if let Some(content) = read_file_content(transport, file_path, r#become).await {
                content
                    .lines()
                    .next()
                    .is_some_and(|first_line| first_line.trim() == line_content.trim())
            } else {
                false
            }
        }
    }
}

/// Read the content of a file from the remote host.
async fn read_file_content<Handler: Transport>(
    transport: &mut Handler,
    file_path: &str,
    r#become: &Become,
) -> Option<String> {
    let result = transport
        .run_command(&format!("cat {}", file_path), r#become)
        .await
        .unwrap();
    if result.return_code == 0 {
        Some(result.stdout)
    } else {
        None
    }
}

/// Whether the host is Windows (feature `windows`).
fn is_windows(host_facts: &Option<HostFacts>) -> bool {
    #[cfg(feature = "windows")]
    if let Some(props) = host_facts {
        return matches!(props.os_kind(), crate::hosts::facts::OsKind::Windows(_));
    }
    let _ = host_facts;
    false
}

/// A Windows host's file as lines (with its line ending); `None` if missing.
#[cfg(feature = "windows")]
async fn windows_read_lines<Handler: Transport>(
    transport: &mut Handler,
    file_path: &str,
) -> Result<Option<(Vec<String>, &'static str)>, RegentError> {
    let bytes = crate::hosts::windows::read_file(transport, file_path)
        .await
        .map_err(|e| RegentError::FailedDryRunEvaluation(format!("{file_path}: {e:?}")))?;
    Ok(bytes.map(|b| crate::hosts::windows::split_lines(&String::from_utf8_lossy(&b))))
}

#[cfg(not(feature = "windows"))]
async fn windows_read_lines<Handler: Transport>(
    _transport: &mut Handler,
    file_path: &str,
) -> Result<Option<(Vec<String>, &'static str)>, RegentError> {
    Err(RegentError::FailedDryRunEvaluation(format!(
        "{file_path}: Windows hosts need regent-sdk's windows feature"
    )))
}

/// `\1` / `\g<1>` (sed style) to `${1}` (Rust regex replacement).
#[cfg_attr(not(feature = "windows"), allow(dead_code))]
fn rust_replacement(sed: &str) -> String {
    let mut out = String::new();
    let mut chars = sed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek().copied() {
                Some(d) if d.is_ascii_digit() => {
                    chars.next();
                    out.push_str(&format!("${{{d}}}"));
                }
                Some('g') => {
                    chars.next();
                    let mut name = String::new();
                    if chars.peek() == Some(&'<') {
                        chars.next();
                        for n in chars.by_ref() {
                            if n == '>' {
                                break;
                            }
                            name.push(n);
                        }
                    }
                    out.push_str(&format!("${{{name}}}"));
                }
                Some(other) => {
                    chars.next();
                    out.push(other);
                }
                None => out.push('\\'),
            },
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out
}

fn file_lines(content: &str) -> Vec<String> {
    content.lines().map(str::to_string).collect()
}

/// The edit of an API call applied to a file's lines (`None` = no file).
fn apply_edit(
    lines: Option<Vec<String>>,
    operation: &LineInFileInternalOperation,
) -> Result<Vec<String>, String> {
    use LineInFileInternalOperation as Call;
    let index = |lines: &Vec<String>, n: u64| -> Result<usize, String> {
        let i = n as usize;
        if i == 0 || i > lines.len() {
            Err(format!(
                "line {n} out of range (file has {} lines)",
                lines.len()
            ))
        } else {
            Ok(i - 1)
        }
    };
    if let Call::CreateFile { line_content } = operation {
        return Ok(if line_content.is_empty() {
            Vec::new()
        } else {
            vec![line_content.clone()]
        });
    }
    let mut lines = lines.ok_or_else(|| "file not found".to_string())?;
    match operation {
        Call::InsertTop { line_content } => lines.insert(0, line_content.clone()),
        Call::InsertBottom { line_content } => lines.push(line_content.clone()),
        Call::InsertAfterLine {
            line_content,
            line_number,
        } => {
            let i = index(&lines, *line_number)?;
            lines.insert(i + 1, line_content.clone());
        }
        Call::InsertBeforeLine {
            line_content,
            line_number,
        } => {
            let i = index(&lines, *line_number)?;
            lines.insert(i, line_content.clone());
        }
        Call::ReplaceLine {
            line_content,
            line_number,
        } => {
            let i = index(&lines, *line_number)?;
            lines[i] = line_content.clone();
        }
        Call::ReplaceWithBackrefs {
            line_content,
            line_number,
            regexp,
        } => {
            let i = index(&lines, *line_number)?;
            #[cfg(feature = "windows")]
            {
                let re = regex::Regex::new(regexp).map_err(|e| format!("regexp: {e}"))?;
                lines[i] = re
                    .replace(&lines[i], rust_replacement(line_content).as_str())
                    .to_string();
            }
            #[cfg(not(feature = "windows"))]
            {
                let _ = (i, line_content, regexp);
                return Err("needs regent-sdk's windows feature".to_string());
            }
        }
        Call::DeleteLines { line_numbers } => {
            let doomed: std::collections::BTreeSet<u64> = line_numbers.iter().copied().collect();
            lines = lines
                .into_iter()
                .enumerate()
                .filter(|(i, _)| !doomed.contains(&(*i as u64 + 1)))
                .map(|(_, l)| l)
                .collect();
        }
        Call::DeleteByRegexp { regexp } => {
            let doomed = matching_lines(&lines, regexp, false);
            lines = lines
                .into_iter()
                .enumerate()
                .filter(|(i, _)| !doomed.contains(&(*i as u64 + 1)))
                .map(|(_, l)| l)
                .collect();
        }
        Call::CreateFile { .. } => unreachable!("handled above"),
    }
    Ok(lines)
}

/// Apply on a Windows host: read, edit in process, write, verify.
#[cfg(feature = "windows")]
async fn windows_call<Handler: Transport>(
    transport: &mut Handler,
    file_path: &str,
    operation: &LineInFileInternalOperation,
) -> Result<InternalOperationOutcome, RegentError> {
    let current = windows_read_lines(transport, file_path).await?;
    let ending = current.as_ref().map(|(_, e)| *e).unwrap_or("\r\n");
    let edited = match apply_edit(current.map(|(lines, _)| lines), operation) {
        Ok(lines) => lines,
        Err(e) => {
            return Ok(InternalOperationOutcome::Failure(format!(
                "{file_path}: {e}"
            )));
        }
    };
    let content = crate::hosts::windows::join_lines(&edited, ending);
    if let Err(e) =
        crate::hosts::windows::write_file(transport, file_path, content.as_bytes()).await
    {
        return Ok(InternalOperationOutcome::Failure(e));
    }
    match windows_read_lines(transport, file_path).await? {
        Some((lines, _)) if lines == edited => Ok(InternalOperationOutcome::Success(None)),
        _ => Ok(InternalOperationOutcome::Failure(format!(
            "{file_path}: post-verification failed"
        ))),
    }
}

#[cfg(not(feature = "windows"))]
async fn windows_call<Handler: Transport>(
    _transport: &mut Handler,
    file_path: &str,
    _operation: &LineInFileInternalOperation,
) -> Result<InternalOperationOutcome, RegentError> {
    Err(RegentError::IncompatibleHost(format!(
        "{file_path}: Windows hosts need regent-sdk's windows feature"
    )))
}

#[cfg(test)]
mod windows_edit_tests {
    use super::*;
    use LineInFileInternalOperation as Call;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn edits_like_sed() {
        let file = Some(lines(&["a", "b", "c"]));
        let edit = |call: Call| apply_edit(file.clone(), &call).unwrap();
        assert_eq!(
            edit(Call::InsertTop {
                line_content: "x".into()
            }),
            lines(&["x", "a", "b", "c"])
        );
        assert_eq!(
            edit(Call::InsertBottom {
                line_content: "x".into()
            }),
            lines(&["a", "b", "c", "x"])
        );
        assert_eq!(
            edit(Call::InsertAfterLine {
                line_content: "x".into(),
                line_number: 2
            }),
            lines(&["a", "b", "x", "c"])
        );
        assert_eq!(
            edit(Call::InsertBeforeLine {
                line_content: "x".into(),
                line_number: 1
            }),
            lines(&["x", "a", "b", "c"])
        );
        assert_eq!(
            edit(Call::ReplaceLine {
                line_content: "x".into(),
                line_number: 3
            }),
            lines(&["a", "b", "x"])
        );
        assert_eq!(
            edit(Call::DeleteLines {
                line_numbers: vec![1, 3]
            }),
            lines(&["b"])
        );
        assert_eq!(
            apply_edit(
                None,
                &Call::CreateFile {
                    line_content: "x".into()
                }
            )
            .unwrap(),
            lines(&["x"])
        );
        assert!(
            apply_edit(
                None,
                &Call::InsertTop {
                    line_content: "x".into()
                }
            )
            .is_err()
        );
        assert!(
            apply_edit(
                file.clone(),
                &Call::ReplaceLine {
                    line_content: "x".into(),
                    line_number: 9
                }
            )
            .is_err()
        );
    }

    #[test]
    fn fixed_and_exact_matches() {
        let file = lines(&["port 22", "#port 2222", "x"]);
        assert_eq!(matching_lines(&file, "port", true), vec![1, 2]);
    }

    #[cfg(feature = "windows")]
    #[test]
    fn regexps_and_backrefs() {
        let file = Some(lines(&["Port 22", "#Port 2222", "x"]));
        assert_eq!(
            matching_lines(file.as_ref().unwrap(), "^Port [0-9]+$", false),
            vec![1]
        );
        assert_eq!(
            apply_edit(
                file.clone(),
                &Call::DeleteByRegexp {
                    regexp: "^#".into()
                }
            )
            .unwrap(),
            lines(&["Port 22", "x"])
        );
        assert_eq!(
            apply_edit(
                file,
                &Call::ReplaceWithBackrefs {
                    line_content: "Port \\1\\g<1> $5".into(),
                    line_number: 1,
                    regexp: "^Port ([0-9]+)$".into(),
                },
            )
            .unwrap()[0],
            "Port 2222 $5"
        );
        assert_eq!(rust_replacement("a\\1b\\g<2>"), "a${1}b${2}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    // lines starting with `-` (iptables rules) or holding a quote are found
    // by the shell commands too (grep read them as options / broke quoting)
    #[cfg(unix)]
    #[tokio::test]
    async fn grep_finds_lines_starting_with_a_dash_or_quoted() {
        use crate::hosts::transports::localhost::{LocalTransport, WhichUser};
        let dir = std::env::temp_dir().join(format!("regent-grep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rules");
        std::fs::write(
            &file,
            "# rules\n-A INPUT -m conntrack --ctstate INVALID -j DROP\necho 'it''s'\n",
        )
        .unwrap();
        let path = file.to_str().unwrap();
        let mut handler = LocalTransport::from(WhichUser::CurrentUser);
        let dash = "-A INPUT -m conntrack --ctstate INVALID -j DROP";
        assert_eq!(
            grep_exact_line(&mut handler, dash, path, &Access::Shell, &Become::None).await,
            [2]
        );
        assert_eq!(
            grep_exact_line(
                &mut handler,
                "echo 'it''s'",
                path,
                &Access::Shell,
                &Become::None
            )
            .await,
            [3]
        );
        assert!(
            grep_exact_line(
                &mut handler,
                "-A INPUT",
                path,
                &Access::Shell,
                &Become::None
            )
            .await
            .is_empty()
        );
        assert_eq!(
            grep_lines(
                &mut handler,
                "-A INPUT",
                path,
                true,
                &Access::Shell,
                &Become::None
            )
            .await,
            [2]
        );
        assert_eq!(
            grep_lines(
                &mut handler,
                "^-A .*DROP$",
                path,
                false,
                &Access::Shell,
                &Become::None
            )
            .await,
            [2]
        );
        assert_eq!(
            grep_lines(
                &mut handler,
                "'it'",
                path,
                true,
                &Access::Shell,
                &Become::None
            )
            .await,
            [3]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // a line deleted from the middle of a file leaves a line at its number:
    // the fix is checked against the file before it, not the line numbers
    #[cfg(unix)]
    #[tokio::test]
    async fn deleting_a_middle_line_is_verified() {
        use crate::hosts::transports::localhost::{LocalTransport, WhichUser};
        let dir = std::env::temp_dir().join(format!("regent-delete-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sshd_config");
        std::fs::write(
            &file,
            "Port 22\nPasswordAuthentication no\nPermitRootLogin yes\nClientAliveInterval 30\nMaxStartups 100:30:200\n",
        )
        .unwrap();
        let path = file.to_str().unwrap().to_string();
        let mut handler = LocalTransport::from(WhichUser::CurrentUser);
        let operation = LineInFileOperation {
            file_path: path.clone(),
            line: Line::Raw(Parameter::Clear("PermitRootLogin yes".to_string())),
            operation: LineInFileInternalOperation::DeleteLines {
                line_numbers: vec![3],
            },
            r#become: Become::None,
        };
        let outcome = operation.call(&mut handler, &None, &None).await.unwrap();
        assert_matches!(outcome, InternalOperationOutcome::Success(_));
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "Port 22\nPasswordAuthentication no\nClientAliveInterval 30\nMaxStartups 100:30:200\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_secret_line_is_not_for_the_pool() {
        let secret = SecretReference::from("token", None);
        let block = LineInFileDesiredState::present_at_bottom(
            "/f",
            LineInFileDesiredState::raw_line_from_secret(secret),
            None,
        );
        assert_eq!(block.pool_commands(&None, &Become::None).len(), 2);
    }

    #[test]
    fn parsing_lineinfile_module_block_from_yaml_str() {
        let raw = "---
- FilePath: /etc/hosts
  Line: !Raw '192.168.1.10 myhost'
  State: !Present

- FilePath: /etc/hosts
  Line: !Raw '192.168.1.10 myhost'
  State: !Present
    Position: !InsertAfter '^127\\.0\\.0\\.1'

- FilePath: /etc/hosts
  Line: !Raw '# managed block'
  State: !Present
    Position: !InsertBefore BOF

- FilePath: /etc/sysctl.conf
  Line: !Regexp '^net\\.ipv4\\.ip_forward'
  State: !Present

- FilePath: /etc/sysctl.conf
  Line: !RegexpWithBackrefs
    Regexp: '^(net\\.ipv4\\.ip_forward)\\s*=.*'
    ContentToInsert: '\\1 = 1'
  State: !Present

- FilePath: /etc/hosts
  Line: !Regexp '^192\\.168\\.1\\.10'
  State: !Absent

- FilePath: /etc/motd
  Line: !Raw 'welcome'
  State: !Present
    Create: true
        ";
        let _: Vec<LineInFileDesiredState> = yaml_serde::from_str(raw).unwrap();
    }
    #[test]
    fn test_deserialize_line_in_file_block_desired_state_present_raw() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
          Position: !InsertAfter EOF
          Firstmatch: true
          Create: false
        Line: !Raw
          "hello world"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(result.file_path, "/tmp/test.txt");
        assert_matches!(
            result.state,
            LineState::Present {
                position: LinePosition::InsertAfter(_),
                firstmatch: Some(true),
                create: Some(false),
            }
        );
        assert_matches!(result.line, Line::Raw(_));
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_absent() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Absent
          FileMustExistAnyway: false
        Line: !Raw
          "hello world"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(result.file_path, "/tmp/test.txt");
        assert_matches!(
            result.state,
            LineState::Absent {
                file_must_exist_anyway: false,
            }
        );
        assert_matches!(result.line, Line::Raw(_));
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_regexp() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
          Position: !InsertBefore BOF
          Firstmatch: false
          Create: true
        Line: !Regexp
          "^hello.*$"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(result.file_path, "/tmp/test.txt");
        assert_matches!(
            result.state,
            LineState::Present {
                position: LinePosition::InsertBefore(_),
                firstmatch: Some(false),
                create: Some(true),
            }
        );
        assert_matches!(result.line, Line::Regexp(_));
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_regexp_with_backrefs() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
        Line: !RegexpWithBackrefs
          Regexp: "^hello (\\w+)$"
          ContentToInsert: "hi \\1"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(result.file_path, "/tmp/test.txt");
        assert_matches!(result.state, LineState::Present { .. });
        assert_matches!(
            result.line,
            Line::RegexpWithBackrefs {
                regexp: _,
                content_to_insert: _,
            }
        );
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_search_string() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
        Line: !SearchString
          "hello world"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(result.file_path, "/tmp/test.txt");
        assert_matches!(result.state, LineState::Present { .. });
        assert_matches!(result.line, Line::SearchString(_));
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_position_bof() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
          Position: !InsertBefore
            BOF
        Line: !Raw
          "hello world"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_matches!(
            result.state,
            LineState::Present {
                position: LinePosition::InsertBefore(_),
                ..
            }
        );
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_position_eof() {
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
          Position: !InsertAfter EOF
        Line: !Raw
          "hello world"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_matches!(
            result.state,
            LineState::Present {
                position: LinePosition::InsertAfter(_),
                ..
            }
        );
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_minimal() {
        // Test minimal YAML (all optional fields omitted)
        let yaml = r#"
        FilePath: /tmp/test.txt
        Line: !Raw "hello world"
    "#;

        let result = yaml_serde::from_str::<LineInFileDesiredState>(yaml);
        assert!(result.is_err()); // Missing required State field
    }

    #[test]
    fn test_deserialize_line_in_file_block_desired_state_invalid() {
        // Test invalid YAML (e.g., unknown fields at top level)
        let yaml = r#"
        FilePath: /tmp/test.txt
        UnknownField: true
        Line: !Raw
          "hello world"
    "#;

        let result = yaml_serde::from_str::<LineInFileDesiredState>(yaml);
        assert!(result.is_err()); // Should fail due to unknown field at top level
    }

    #[test]
    fn test_line_in_file_block_desired_state_defaults() {
        // Test default values for optional fields
        let yaml = r#"
        FilePath: /tmp/test.txt
        State: !Present
        Line: !Raw
          "hello world"
    "#;

        let result: LineInFileDesiredState = yaml_serde::from_str(yaml).unwrap();
        assert_matches!(
            result.state,
            LineState::Present {
                position: _,
                firstmatch: None,
                create: None,
            }
        );
    }

    #[test]
    fn raw_line_helpers_match_explicit_form() {
        assert_eq!(
            LineInFileDesiredState::raw_line_from_str("KEY=value"),
            Line::Raw(Parameter::Clear("KEY=value".to_string()))
        );
        assert_eq!(
            LineInFileDesiredState::raw_line_from_secret(SecretReference::from("line", None)),
            Line::Raw(Parameter::Secret(SecretReference::from("line", None)))
        );
        assert_eq!(
            LineInFileDesiredState::raw_line_from_str("KEY=value"),
            LineInFileDesiredState::raw_line(Parameter::Clear("KEY=value".to_string()))
        );
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__utilities__lineinfile.rs"]
mod proto_conv;
