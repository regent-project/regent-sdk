//! Windows attributes (feature `windows`): IIS application pools and sites,
//! Windows features.
//!
//! The types are always compiled, so any consumer reads and reports them;
//! running them needs a Windows host and regent-sdk's `windows` feature.
//!
//! IIS is driven through the `WebAdministration` PowerShell module when the
//! host has it, else through `%windir%\system32\inetsrv\appcmd.exe` (both
//! come with IIS; the module with its management scripts and tools,
//! `Web-Scripting-Tools`).

pub mod feature;
pub mod iis_app_pool;
pub mod iis_site;

use crate::error::RegentError;
use crate::hosts::command::CommandResult;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::state::attribute::Transport;

/// Refuse any host but Windows.
pub(crate) fn windows_only(host_facts: &HostFacts, what: &str) -> Result<(), RegentError> {
    #[cfg(feature = "windows")]
    if matches!(
        host_facts.os_kind(),
        crate::hosts::facts::OsKind::Windows(_)
    ) {
        return Ok(());
    }
    Err(RegentError::IncompatibleHost(format!(
        "Host is {:?} but {what} needs a Windows host (and regent-sdk's windows feature)",
        host_facts.os_kind()
    )))
}

pub(crate) fn check_windows(host_facts: &Option<HostFacts>, what: &str) -> Result<(), RegentError> {
    match host_facts {
        Some(facts) => windows_only(facts, what),
        None => Ok(()),
    }
}

/// A PowerShell single-quoted string literal.
pub(crate) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(feature = "windows")]
pub(crate) async fn powershell<Handler: Transport>(
    transport: &mut Handler,
    script: &str,
) -> Result<CommandResult, RegentError> {
    crate::hosts::windows::run_powershell(transport, script).await
}

#[cfg(not(feature = "windows"))]
pub(crate) async fn powershell<Handler: Transport>(
    _transport: &mut Handler,
    _script: &str,
) -> Result<CommandResult, RegentError> {
    Err(RegentError::IncompatibleHost(
        "Windows hosts need regent-sdk's windows feature".to_string(),
    ))
}

/// The JSON object a reading script printed last.
pub(crate) fn json_of<T: serde::de::DeserializeOwned>(
    result: &CommandResult,
    what: &str,
) -> Result<T, RegentError> {
    if result.return_code != 0 {
        return Err(RegentError::FailedTaskDryRun(format!(
            "{what}: exit code {}: {}",
            result.return_code,
            result.stderr.trim()
        )));
    }
    let line = result
        .stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with('{'))
        .ok_or_else(|| {
            RegentError::FailedTaskDryRun(format!("{what}: no answer: {}", result.stdout.trim()))
        })?;
    serde_json::from_str(line).map_err(|e| {
        RegentError::FailedTaskDryRun(format!("{what}: unreadable answer {line}: {e}"))
    })
}

/// The outcome of an operation's script: its output, if any, on success.
pub(crate) fn outcome(result: Result<CommandResult, RegentError>) -> InternalOperationOutcome {
    match result {
        Ok(result) if result.return_code == 0 => {
            let out = result.stdout.trim();
            InternalOperationOutcome::Success((!out.is_empty()).then(|| out.to_string()))
        }
        Ok(result) => InternalOperationOutcome::Failure(format!(
            "exit code {}: {}",
            result.return_code,
            result.stderr.trim()
        )),
        Err(e) => InternalOperationOutcome::Failure(e.to_string()),
    }
}

/// Loads `WebAdministration` when present (`$useModule`), else checks for
/// appcmd; `Invoke-Appcmd` stops on a failing appcmd.
pub(crate) const IIS_PRELUDE: &str = r#"$appcmd = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
$useModule = $false
if (Get-Module -ListAvailable -Name WebAdministration) {
  Import-Module WebAdministration
  $useModule = $true
} elseif (-not (Test-Path -LiteralPath $appcmd)) {
  throw 'IIS is not installed: neither the WebAdministration module nor appcmd.exe was found'
}
function Invoke-Appcmd {
  $out = & $appcmd @args 2>&1
  if ($LASTEXITCODE -ne 0) { throw ('appcmd ' + ($args -join ' ') + ': ' + ($out | Out-String).Trim()) }
  $out
}
function Read-Appcmd {
  $out = & $appcmd @args 2>&1
  if ($LASTEXITCODE -ne 0) { return $null }
  [xml](($out | Out-String))
}
"#;

/// An IIS script: the prelude, then `body`.
pub(crate) fn iis_script(body: &str) -> String {
    format!("{IIS_PRELUDE}{body}")
}

/// `hh:mm:ss`, or `d.hh:mm:ss` from a day on (.NET `TimeSpan`, read by
/// both the module and appcmd).
pub(crate) fn timespan(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let hms = format!(
        "{:02}:{:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    );
    if days > 0 {
        format!("{days}.{hms}")
    } else {
        hms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn timespans() {
        assert_eq!(timespan(Duration::from_secs(0)), "00:00:00");
        assert_eq!(timespan(Duration::from_secs(20 * 60)), "00:20:00");
        assert_eq!(timespan(Duration::from_secs(29 * 3600)), "1.05:00:00");
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("it's"), "'it''s'");
    }

    #[test]
    fn answers() {
        let result = |code: i64, stdout: &str| CommandResult {
            return_code: code,
            stdout: stdout.to_string(),
            stderr: "boom".to_string(),
        };
        let value: serde_json::Value =
            json_of(&result(0, "WARNING: x\n{\"exists\":false}\n"), "pool").unwrap();
        assert_eq!(value["exists"], false);
        assert!(json_of::<serde_json::Value>(&result(1, "{}"), "pool").is_err());
        assert!(json_of::<serde_json::Value>(&result(0, "nothing"), "pool").is_err());
    }
}
