//! The PowerShell script (5.1 and 7) running probes in parallel in a
//! runspace pool, printing the same lines as the POSIX one. A probe still
//! running two seconds after its timeout is stopped.

use std::fmt::Write;

use super::{Resolved, whole_seconds};
use crate::hosts::windows::ps_quote;

const WORK: &str = r#"$work = {
  param($p)
  $ErrorActionPreference = 'Stop'
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $r = & {
    switch ($p.Kind) {
      'Http' {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $req = [Net.HttpWebRequest]::Create($p.Url)
        $req.Timeout = $p.Ms
        $req.ReadWriteTimeout = $p.Ms
        $req.AllowAutoRedirect = $false
        if ($p.Insecure) { $req.ServerCertificateValidationCallback = { $true } }
        try { $resp = $req.GetResponse() } catch [Net.WebException] {
          if ($null -eq $_.Exception.Response) {
            if ($_.Exception.Status -eq [Net.WebExceptionStatus]::Timeout) { return @{ Ok = $false; Detail = "timed out after $($p.Seconds)s" } }
            return @{ Ok = $false; Detail = $_.Exception.Message }
          }
          $resp = $_.Exception.Response
        }
        $code = [int]$resp.StatusCode
        $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
        $resp.Close()
        $accepted = if ($p.Status.Count -gt 0) { $p.Status -contains $code } else { $code -ge 200 -and $code -lt 400 }
        if (-not $accepted) { return @{ Ok = $false; Detail = "status $code" } }
        if ($p.Body -and -not $text.Contains($p.Body)) { return @{ Ok = $false; Detail = "status $code, the body lacks the expected text" } }
        return @{ Ok = $true; Detail = "status $code" }
      }
      'Tcp' {
        $client = New-Object Net.Sockets.TcpClient
        try {
          if (-not $client.ConnectAsync($p.Address, $p.Port).Wait($p.Ms)) { return @{ Ok = $false; Detail = "timed out after $($p.Seconds)s" } }
          return @{ Ok = $true; Detail = 'connected' }
        } catch { return @{ Ok = $false; Detail = $_.Exception.GetBaseException().Message } } finally { $client.Close() }
      }
      'Command' {
        $global:LASTEXITCODE = 0
        try { $out = & ([scriptblock]::Create($p.Cmd)) 2>&1 | Out-String } catch { return @{ Ok = $false; Code = 1; Detail = $_.Exception.Message } }
        $code = if ($LASTEXITCODE) { $LASTEXITCODE } else { 0 }
        return @{ Ok = ($code -eq 0); Code = $code; Detail = $out }
      }
    }
  }
  $r.Ms = $sw.ElapsedMilliseconds
  $r
}
"#;

const RUN: &str = r#"$pool = [RunspaceFactory]::CreateRunspacePool(1, $probes.Count)
$pool.Open()
$jobs = @(foreach ($p in $probes) {
  $ps = [PowerShell]::Create()
  $ps.RunspacePool = $pool
  [void]$ps.AddScript($work).AddArgument($p)
  @{ Ps = $ps; Handle = $ps.BeginInvoke(); Watch = [Diagnostics.Stopwatch]::StartNew(); P = $p }
})
for ($i = 0; $i -lt $jobs.Count; $i++) {
  $j = $jobs[$i]
  $left = [Math]::Max(0, $j.P.Ms + 2000 - $j.Watch.ElapsedMilliseconds)
  if ($j.Handle.AsyncWaitHandle.WaitOne([int]$left)) {
    try { $r = @($j.Ps.EndInvoke($j.Handle))[-1] } catch { $r = @{ Ok = $false; Detail = $_.Exception.GetBaseException().Message } }
    if ($null -eq $r) { $r = @{ Ok = $false; Detail = 'no result' } }
  } else {
    [void]$j.Ps.BeginStop($null, $null)
    $r = @{ Ok = $false; Detail = "timed out after $($j.P.Seconds)s" }
  }
  $code = if ($r.Code) { $r.Code } elseif ($r.Ok) { 0 } else { 1 }
  $ms = if ($null -ne $r.Ms) { $r.Ms } else { '-' }
  $detail = ("$($r.Detail)" -replace '[\r\n]+', ' ').Trim()
  if ($detail.Length -gt 300) { $detail = $detail.Substring(0, 300) }
  Write-Output "regent-probe $i $code $ms $detail"
}
"#;

pub(super) fn script(probes: &[Resolved]) -> String {
    let mut script = String::from("$probes = @(\n");
    for probe in probes {
        let entry = match probe {
            Resolved::Http {
                url,
                connect_to: _,
                status,
                body,
                ca_file: _,
                insecure,
                timeout,
            } => {
                let status: Vec<String> = status.iter().map(|s| s.to_string()).collect();
                format!(
                    "Kind = 'Http'; Url = {}; Status = @({}); Body = {}; Insecure = ${}",
                    ps_quote(url),
                    status.join(", "),
                    body.as_deref()
                        .map(ps_quote)
                        .unwrap_or_else(|| "$null".to_string()),
                    insecure,
                ) + &seconds(*timeout)
            }
            Resolved::Tcp {
                host,
                port,
                timeout,
            } => format!(
                "Kind = 'Tcp'; Address = {}; Port = {port}{}",
                ps_quote(host),
                seconds(*timeout)
            ),
            Resolved::Command { cmd, timeout } => {
                format!(
                    "Kind = 'Command'; Cmd = {}{}",
                    ps_quote(cmd),
                    seconds(*timeout)
                )
            }
        };
        let _ = writeln!(script, "  @{{ {entry} }}");
    }
    script.push_str(")\n");
    script.push_str(WORK);
    script.push_str(RUN);
    script
}

fn seconds(timeout: std::time::Duration) -> String {
    let seconds = whole_seconds(timeout);
    format!("; Seconds = {seconds}; Ms = {}", seconds * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn values_are_quoted() {
        let script = script(&[
            Resolved::Http {
                url: "http://localhost/it's".to_string(),
                connect_to: None,
                status: vec![200, 204],
                body: None,
                ca_file: None,
                insecure: true,
                timeout: Duration::from_millis(1500),
            },
            Resolved::Command {
                cmd: "Get-Item 'C:\\x'".to_string(),
                timeout: Duration::from_secs(5),
            },
        ]);
        assert!(script.contains(
            "@{ Kind = 'Http'; Url = 'http://localhost/it''s'; Status = @(200, 204); Body = $null; Insecure = $true; Seconds = 2; Ms = 2000 }"
        ));
        assert!(
            script.contains(
                "@{ Kind = 'Command'; Cmd = 'Get-Item ''C:\\x'''; Seconds = 5; Ms = 5000 }"
            )
        );
    }
}
