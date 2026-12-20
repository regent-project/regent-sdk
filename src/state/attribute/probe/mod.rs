//! Probes: is it answering, seen from the host itself?
//!
//! A probe is an HTTP request, a TCP connection or a command, run **on the
//! host** through the transport, so a runner over SSH and regops on the host
//! probe the same `localhost`. Probes are the checks of
//! [`HttpCheck` / `TcpCheck` / `CommandCheck`](check), of groups
//! ([`ProbeCheck`](group)) and of [`Liveness`](liveness::Liveness).
//!
//! ```yaml
//! !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200], Body: 'ok', Timeout: 10s }
//! !Tcp  { Host: localhost, Port: 5432, Timeout: 3s }
//! !Command { Cmd: 'test -s /var/run/app.pid', Timeout: 5s }
//! ```
//!
//! - `Http` succeeds when the answer's status is in `Status` (default: 200
//!   to 399, like Kubernetes' `httpGet`; redirects are not followed) and
//!   its body contains `Body` when given. TLS: `CaFile`, `ServerName` (SNI
//!   and `Host`, the connection still goes to the URL's host) and
//!   `Insecure` (no certificate check, for labs).
//! - `Tcp` succeeds when a connection opens (`Host` defaults to `localhost`).
//! - `Command` succeeds when the command exits 0 (POSIX `sh`; PowerShell on
//!   Windows hosts). It runs as the attribute's `Become`.
//!
//! Each probe has a `Timeout` (default 10 s). Several probes run in
//! parallel, in one command on the host.
//!
//! **Compatible OS:** POSIX hosts, with `curl` for `Http` and `bash` +
//! `timeout` or `nc` for `Tcp`; Windows hosts (feature `windows`) through
//! PowerShell, without `CaFile` and `ServerName`.

pub mod check;
pub mod group;
pub mod liveness;
mod posix;
#[cfg(feature = "windows")]
mod windows;

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
#[cfg(feature = "windows")]
use crate::hosts::facts::OsKind;
use crate::secrets::SecretProvidersPool;
use crate::state::attribute::{Become, Transport};
use crate::state::desired_state::Parameter;

pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Room left to the command running the probes, on top of their timeouts.
pub(crate) const PROBE_MARGIN: Duration = Duration::from_secs(10);

const DETAIL_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Probe {
    Http(HttpProbe),
    Tcp(TcpProbe),
    Command(CommandProbe),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HttpProbe {
    url: Parameter<String>,
    /// Accepted statuses (default: 200 to 399).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    status: Vec<u16>,
    /// Text the body must contain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    timeout: Option<Duration>,
    /// CA certificates (PEM file on the host) to verify the server with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_file: Option<String>,
    /// Name sent in TLS SNI and `Host`; the connection still goes to the
    /// URL's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
    /// Do not verify the server's certificate (labs only).
    #[serde(default, skip_serializing_if = "is_false")]
    insecure: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TcpProbe {
    #[serde(default = "localhost")]
    host: String,
    port: u16,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    timeout: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandProbe {
    cmd: Parameter<String>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    timeout: Option<Duration>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn localhost() -> String {
    "localhost".to_string()
}

impl HttpProbe {
    pub fn new(url: &str) -> Self {
        Self::with_url(Parameter::Clear(url.to_string()))
    }

    pub fn with_url(url: Parameter<String>) -> Self {
        Self {
            url,
            status: Vec::new(),
            body: None,
            timeout: None,
            ca_file: None,
            server_name: None,
            insecure: false,
        }
    }

    pub fn with_status(mut self, status: &[u16]) -> Self {
        self.status = status.to_vec();
        self
    }

    pub fn with_body(mut self, body: &str) -> Self {
        self.body = Some(body.to_string());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_ca_file(mut self, path: &str) -> Self {
        self.ca_file = Some(path.to_string());
        self
    }

    pub fn with_server_name(mut self, name: &str) -> Self {
        self.server_name = Some(name.to_string());
        self
    }

    pub fn insecure(mut self) -> Self {
        self.insecure = true;
        self
    }
}

impl TcpProbe {
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            host: host.to_string(),
            port,
            timeout: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl CommandProbe {
    pub fn new(cmd: &str) -> Self {
        Self::with_cmd(Parameter::Clear(cmd.to_string()))
    }

    pub fn with_cmd(cmd: Parameter<String>) -> Self {
        Self { cmd, timeout: None }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl Probe {
    pub fn timeout(&self) -> Option<Duration> {
        match self {
            Probe::Http(probe) => probe.timeout,
            Probe::Tcp(probe) => probe.timeout,
            Probe::Command(probe) => probe.timeout,
        }
    }

    /// What the probe looks at, for reports (secret references stay references).
    pub fn label(&self) -> String {
        match self {
            Probe::Http(probe) => format!("http {}", probe.url),
            Probe::Tcp(probe) => format!("tcp {}:{}", probe.host, probe.port),
            Probe::Command(probe) => format!("command {}", probe.cmd),
        }
    }

    pub fn check(&self) -> Result<(), RegentError> {
        let refuse = |why: String| Err(RegentError::AttributeError(why));
        if self.timeout().is_some_and(|t| t.is_zero()) {
            return refuse(format!("{}: Timeout must be above zero", self.label()));
        }
        match self {
            Probe::Http(probe) => {
                if let Parameter::Clear(url) = &probe.url
                    && split_url(url).is_none()
                {
                    return refuse(format!("Http probe: {url} is no http:// or https:// URL"));
                }
                if let Some(status) = probe.status.iter().find(|s| !(100..=599).contains(*s)) {
                    return refuse(format!("Http probe: {status} is no HTTP status"));
                }
                if probe
                    .body
                    .as_ref()
                    .is_some_and(|b| b.is_empty() || b.contains('\n'))
                {
                    return refuse(
                        "Http probe: Body must be one line of text, not empty".to_string(),
                    );
                }
                if probe.server_name.as_ref().is_some_and(|n| !valid_host(n)) {
                    return refuse("Http probe: ServerName is no host name".to_string());
                }
                if probe.insecure && probe.ca_file.is_some() {
                    return refuse(
                        "Http probe: CaFile and Insecure exclude each other".to_string(),
                    );
                }
                Ok(())
            }
            Probe::Tcp(probe) => {
                if !valid_host(&probe.host) {
                    return refuse(format!("Tcp probe: {} is no host name", probe.host));
                }
                if probe.port == 0 {
                    return refuse("Tcp probe: Port must be above zero".to_string());
                }
                Ok(())
            }
            Probe::Command(probe) => match &probe.cmd {
                Parameter::Clear(cmd) if cmd.trim().is_empty() => {
                    refuse("Command probe: Cmd is empty".to_string())
                }
                _ => Ok(()),
            },
        }
    }

    pub fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        #[cfg(feature = "windows")]
        if let (OsKind::Windows(_), Probe::Http(probe)) = (host_facts.os_kind(), self)
            && (probe.ca_file.is_some() || probe.server_name.is_some())
        {
            return Err(RegentError::IncompatibleHost(
                "Http probe: CaFile and ServerName are not supported on Windows hosts (trust the CA in the machine store)"
                    .to_string(),
            ));
        }
        #[cfg(not(feature = "windows"))]
        let _ = host_facts;
        Ok(())
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

/// `scheme://`, the authority's user info (with its `@`), host, port and
/// the rest of the URL.
fn split_url(url: &str) -> Option<(&str, &str, &str, u16, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(at) => authority.split_at(at + 1),
        None => ("", authority),
    };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let close = v6.find(']')?;
        let host = &hostport[..close + 2];
        match &v6[close + 1..] {
            "" => (host, default_port),
            port => (host, port.strip_prefix(':')?.parse().ok()?),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (hostport, default_port),
        }
    };
    if host.is_empty() || !valid_host(host) {
        return None;
    }
    Some((&url[..scheme.len() + 3], userinfo, host, port, path))
}

/// How many of a group's probes must succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeRule {
    AnyOf,
    AllOf,
    MinSuccess(usize),
}

impl ProbeRule {
    pub fn holds(&self, successes: usize, total: usize) -> bool {
        match self {
            ProbeRule::AnyOf => successes >= 1,
            ProbeRule::AllOf => successes == total,
            ProbeRule::MinSuccess(n) => successes >= *n,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeResult {
    pub probe: String,
    pub success: bool,
    pub detail: String,
    pub elapsed: Option<Duration>,
}

impl std::fmt::Display for ProbeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let verdict = if self.success { "ok" } else { "failed" };
        write!(f, "{} {verdict}", self.probe)?;
        if let Some(elapsed) = self.elapsed {
            write!(f, " in {} ms", elapsed.as_millis())?;
        }
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeOutcome {
    pub rule: ProbeRule,
    pub results: Vec<ProbeResult>,
}

impl ProbeOutcome {
    pub fn holds(&self) -> bool {
        let successes = self.results.iter().filter(|r| r.success).count();
        self.rule.holds(successes, self.results.len())
    }

    pub fn summary(&self) -> String {
        let successes = self.results.iter().filter(|r| r.success).count();
        let rule = match self.rule {
            ProbeRule::AnyOf => "any of".to_string(),
            ProbeRule::AllOf => "all of".to_string(),
            ProbeRule::MinSuccess(n) => format!("at least {n} of"),
        };
        let results: Vec<String> = self.results.iter().map(|r| r.to_string()).collect();
        format!(
            "{successes} of {} probes succeeded ({rule} needed): {}",
            self.results.len(),
            results.join("; ")
        )
    }
}

/// A probe with its parameters resolved, ready to be written into a script.
pub(crate) enum Resolved {
    Http {
        url: String,
        connect_to: Option<String>,
        status: Vec<u16>,
        body: Option<String>,
        ca_file: Option<String>,
        insecure: bool,
        timeout: Duration,
    },
    Tcp {
        host: String,
        port: u16,
        timeout: Duration,
    },
    Command {
        cmd: String,
        timeout: Duration,
    },
}

async fn resolve(
    probe: &Probe,
    default_timeout: Duration,
    secrets: &Option<SecretProvidersPool>,
) -> Result<Resolved, RegentError> {
    let timeout = probe.timeout().unwrap_or(default_timeout);
    let secret = |e: RegentError| RegentError::FailedToGetSecret(format!("{}: {e}", probe.label()));
    match probe {
        Probe::Http(http) => {
            let url = http.url.clone().inner_raw(secrets).await.map_err(secret)?;
            let (url, connect_to) = match &http.server_name {
                None => (url, None),
                Some(name) => {
                    let (scheme, userinfo, host, port, rest) =
                        split_url(&url).ok_or_else(|| {
                            RegentError::AttributeError(format!(
                                "{}: no http:// or https:// URL",
                                probe.label()
                            ))
                        })?;
                    (
                        format!("{scheme}{userinfo}{name}:{port}{rest}"),
                        Some(format!(
                            "{name}:{port}:{}:{port}",
                            host.trim_start_matches('[').trim_end_matches(']')
                        )),
                    )
                }
            };
            Ok(Resolved::Http {
                url,
                connect_to,
                status: http.status.clone(),
                body: http.body.clone(),
                ca_file: http.ca_file.clone(),
                insecure: http.insecure,
                timeout,
            })
        }
        Probe::Tcp(tcp) => Ok(Resolved::Tcp {
            host: tcp.host.clone(),
            port: tcp.port,
            timeout,
        }),
        Probe::Command(command) => Ok(Resolved::Command {
            cmd: command
                .cmd
                .clone()
                .inner_raw(secrets)
                .await
                .map_err(secret)?,
            timeout,
        }),
    }
}

/// Whole seconds, at least one (`timeout`, `nc -w` and PowerShell's waits).
pub(crate) fn whole_seconds(duration: Duration) -> u64 {
    duration.as_millis().div_ceil(1000).max(1) as u64
}

/// The longest wait of these probes.
pub fn longest_timeout(probes: &[Probe], default_timeout: Duration) -> Duration {
    probes
        .iter()
        .map(|p| Duration::from_secs(whole_seconds(p.timeout().unwrap_or(default_timeout))))
        .max()
        .unwrap_or(default_timeout)
}

/// Run `probes` in parallel on the host. An error means the probes could
/// not run at all (transport, secrets); a probe that fails is a result.
pub async fn run_probes<Handler: Transport>(
    probes: &[Probe],
    default_timeout: Duration,
    transport: &mut Handler,
    host_facts: &Option<HostFacts>,
    r#become: &Become,
    secrets: &Option<SecretProvidersPool>,
) -> Result<Vec<ProbeResult>, RegentError> {
    let mut resolved = Vec::with_capacity(probes.len());
    for probe in probes {
        probe.check()?;
        if let Some(facts) = host_facts {
            probe.check_host_compatibility(facts)?;
        }
        resolved.push(resolve(probe, default_timeout, secrets).await?);
    }
    #[cfg(feature = "windows")]
    if let Some(facts) = host_facts
        && matches!(facts.os_kind(), OsKind::Windows(_))
    {
        let result =
            crate::hosts::windows::run_powershell(transport, &windows::script(&resolved)).await?;
        return results(probes, &result);
    }
    let script = posix::script(&resolved);
    let result = transport
        .run_command(
            &format!("sh -c {}", crate::hosts::transports::shell_quote(&script)),
            r#become,
        )
        .await?;
    results(probes, &result)
}

/// Read the lines `regent-probe <index> <exit code> <ms or -> <detail>` the
/// scripts print, one per probe.
fn results(
    probes: &[Probe],
    result: &crate::hosts::command::CommandResult,
) -> Result<Vec<ProbeResult>, RegentError> {
    let mut found: Vec<Option<ProbeResult>> = vec![None; probes.len()];
    for line in result.stdout.lines() {
        let Some(rest) = line.strip_prefix("regent-probe ") else {
            continue;
        };
        let mut fields = rest.splitn(4, ' ');
        let (Some(index), Some(code), Some(ms)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Ok(index) = index.parse::<usize>() else {
            continue;
        };
        let Some(probe) = probes.get(index) else {
            continue;
        };
        let code: i64 = code.parse().unwrap_or(255);
        let output: String = fields
            .next()
            .unwrap_or("")
            .trim()
            .chars()
            .take(DETAIL_CHARS)
            .collect();
        let detail = match probe {
            Probe::Command(_) if code == 0 => output,
            Probe::Command(_) if output.is_empty() => format!("exit {code}"),
            Probe::Command(_) => format!("exit {code}: {output}"),
            _ => output,
        };
        found[index] = Some(ProbeResult {
            probe: probe.label(),
            success: code == 0,
            detail,
            elapsed: ms.parse::<u64>().ok().map(Duration::from_millis),
        });
    }
    if found.iter().all(Option::is_none) {
        let stderr: String = result.stderr.trim().chars().take(DETAIL_CHARS).collect();
        return Err(RegentError::FailureToRunCommand(format!(
            "the probes did not run (exit {}): {stderr}",
            result.return_code
        )));
    }
    Ok(found
        .into_iter()
        .zip(probes)
        .map(|(result, probe)| {
            result.unwrap_or_else(|| ProbeResult {
                probe: probe.label(),
                success: false,
                detail: "no result".to_string(),
                elapsed: None,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::command::CommandResult;

    #[test]
    fn yaml_forms() {
        let probes: Vec<Probe> = yaml_serde::from_str(
            "- !Http { Url: 'http://localhost/ping?db=sales', Status: [200], Body: ok, Timeout: 10s }\n\
             - !Tcp { Port: 5432, Timeout: 3s }\n\
             - !Command { Cmd: 'test -s /run/app.pid' }\n",
        )
        .unwrap();
        assert_eq!(
            probes,
            vec![
                Probe::Http(
                    HttpProbe::new("http://localhost/ping?db=sales")
                        .with_status(&[200])
                        .with_body("ok")
                        .with_timeout(Duration::from_secs(10))
                ),
                Probe::Tcp(TcpProbe::new("localhost", 5432).with_timeout(Duration::from_secs(3))),
                Probe::Command(CommandProbe::new("test -s /run/app.pid")),
            ]
        );
        assert!(yaml_serde::from_str::<Probe>("!Tcp { Port: 1, Prot: 2 }").is_err());
        assert_eq!(
            yaml_serde::to_string(&Probe::Tcp(TcpProbe::new("db", 5432))).unwrap(),
            "!Tcp\nHost: db\nPort: 5432\n"
        );
    }

    #[test]
    fn checks() {
        assert!(Probe::Http(HttpProbe::new("ftp://x/")).check().is_err());
        assert!(Probe::Http(HttpProbe::new("http://")).check().is_err());
        assert!(
            Probe::Http(HttpProbe::new("http://x/").with_status(&[42]))
                .check()
                .is_err()
        );
        assert!(
            Probe::Http(HttpProbe::new("http://x/").with_body("a\nb"))
                .check()
                .is_err()
        );
        assert!(
            Probe::Http(HttpProbe::new("https://x/").with_ca_file("/ca").insecure())
                .check()
                .is_err()
        );
        assert!(Probe::Tcp(TcpProbe::new("x; rm", 1)).check().is_err());
        assert!(Probe::Tcp(TcpProbe::new("x", 0)).check().is_err());
        assert!(Probe::Command(CommandProbe::new(" ")).check().is_err());
        assert!(
            Probe::Command(CommandProbe::new("true").with_timeout(Duration::ZERO))
                .check()
                .is_err()
        );
        assert!(
            Probe::Http(HttpProbe::new("https://[::1]:8443/x"))
                .check()
                .is_ok()
        );
    }

    #[test]
    fn urls_split() {
        assert_eq!(
            split_url("https://u:p@example.org:8443/a?b"),
            Some(("https://", "u:p@", "example.org", 8443, "/a?b"))
        );
        assert_eq!(
            split_url("http://localhost"),
            Some(("http://", "", "localhost", 80, ""))
        );
        assert_eq!(
            split_url("https://[::1]/x"),
            Some(("https://", "", "[::1]", 443, "/x"))
        );
        assert_eq!(split_url("http://host:port/"), None);
    }

    #[tokio::test]
    async fn a_server_name_rewrites_the_url_and_connects_to_its_host() {
        let probe = Probe::Http(
            HttpProbe::new("https://10.0.0.5:8443/health").with_server_name("app.example.org"),
        );
        let Resolved::Http {
            url,
            connect_to,
            status: _,
            body: _,
            ca_file: _,
            insecure: _,
            timeout,
        } = resolve(&probe, DEFAULT_PROBE_TIMEOUT, &None).await.unwrap()
        else {
            panic!("not http");
        };
        assert_eq!(url, "https://app.example.org:8443/health");
        assert_eq!(
            connect_to.as_deref(),
            Some("app.example.org:8443:10.0.0.5:8443")
        );
        assert_eq!(timeout, DEFAULT_PROBE_TIMEOUT);
    }

    #[test]
    fn rules() {
        assert!(ProbeRule::AnyOf.holds(1, 3));
        assert!(!ProbeRule::AnyOf.holds(0, 3));
        assert!(ProbeRule::AllOf.holds(3, 3));
        assert!(!ProbeRule::AllOf.holds(2, 3));
        assert!(ProbeRule::MinSuccess(2).holds(2, 3));
        assert!(!ProbeRule::MinSuccess(2).holds(1, 3));
    }

    #[test]
    fn script_output_is_read() {
        let probes = vec![
            Probe::Http(HttpProbe::new("http://localhost/")),
            Probe::Command(CommandProbe::new("false")),
            Probe::Tcp(TcpProbe::new("localhost", 1)),
        ];
        let output = CommandResult {
            return_code: 0,
            stdout: "regent-probe 1 1 - \nregent-probe 0 0 12 status 200\n".to_string(),
            stderr: String::new(),
        };
        let results = results(&probes, &output).unwrap();
        assert!(results[0].success);
        assert_eq!(results[0].detail, "status 200");
        assert_eq!(results[0].elapsed, Some(Duration::from_millis(12)));
        assert!(!results[1].success);
        assert_eq!(results[1].detail, "exit 1");
        assert_eq!(results[1].elapsed, None);
        assert!(!results[2].success);
        assert_eq!(results[2].detail, "no result");
        let nothing = CommandResult {
            return_code: 3,
            stdout: String::new(),
            stderr: "regent-probe: no temporary directory".to_string(),
        };
        assert!(super::results(&probes, &nothing).is_err());
    }
}
