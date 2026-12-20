//! A C# application on IIS that hangs silently: it counts as dead only when
//! none of its per-database pings answers. The pool's `Liveness` probes it;
//! on failure a runbook keeps a trace of the worker process, then recycles
//! the pool, and the re-check probes again. IIS itself, the site and the
//! pool are declared too. Needs a Windows host (OpenSSH server) and the
//! `windows` feature.

use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::runbook::RemediationHistory;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder};
use regent_sdk::{DesiredState, Runbook};

#[tokio::main]
async fn main() {
    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&SecretProvider::files("files"))
        .build()
        .unwrap();

    let host_description = r#"---
Id: <host-id>
Endpoint: <address:port>
Connection: !Ssh2
  AuthMethod: !UsernamePassword
    SecRef: /path/to/credentials/secret
    Provider: files
"#;

    let mut managed_host = ManagedHostBuilder::from_raw_yaml(host_description)
        .unwrap()
        .build(Some(secrets_providers_pool))
        .await
        .unwrap();
    managed_host.connect().await.unwrap();

    let trace_then_recycle = Runbook::from_yaml(
        r#"---
Name: trace-then-recycle
From: Host
Inputs:
  pool: { Type: String, Required: true }
  trace_dir: { Type: String, Default: 'C:\regent\traces' }
Actions:
  - Name: keep a trace
    ContinueOnError: true
    Detail: !Script
      Interpreter: PowerShell
      Inline: |
        New-Item -ItemType Directory -Force -Path $env:REGENT_INPUT_TRACE_DIR | Out-Null
        $file = Join-Path $env:REGENT_INPUT_TRACE_DIR ("$env:REGENT_INPUT_POOL-" + (Get-Date -Format yyyyMMdd-HHmmss) + '.txt')
        "$env:REGENT_ATTRIBUTE: $env:REGENT_CHECK_OUTPUT" | Out-File $file
        Get-CimInstance Win32_Process -Filter "Name = 'w3wp.exe'" |
          Where-Object { $_.CommandLine -like "*$env:REGENT_INPUT_POOL*" } |
          Select-Object ProcessId, CreationDate, WorkingSetSize, ThreadCount |
          Format-List | Out-File $file -Append
  - Name: recycle
    Detail: !IisAppPool { Name: '{{ inputs.pool }}', Do: Recycle }
"#,
    )
    .unwrap();
    managed_host.set_runbooks(vec![trace_then_recycle]);

    let desired_state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: iis
    Become: !None
    Detail: !WindowsFeature { Name: Web-Server, State: Present, IncludeManagementTools: true }
  - Name: iis scripting
    Become: !None
    Detail: !WindowsFeature { Name: Web-Scripting-Tools, State: Present }
  - Name: myapp pool
    Become: !None
    Detail: !IisAppPool
      Name: MyAppPool
      State: Started
      AutoStart: true
      StartMode: AlwaysRunning
      ManagedRuntimeVersion: v4.0
      ManagedPipelineMode: Integrated
      Identity: ApplicationPoolIdentity
      IdleTimeout: 0s
      Recycling: { PeriodicRestart: 0s, Schedule: ['03:00'] }
      Liveness:
        AnyOf:
          - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
          - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
        Timeout: 10s
        OnFailure: !Runbook { Name: trace-then-recycle, Inputs: { pool: MyAppPool } }
    RemediationLimit: 3
    Retries: 2
    Delay: 10s
  - Name: myapp site
    Become: !None
    Detail: !IisSite
      Name: MyApp
      State: Started
      PhysicalPath: 'C:\inetpub\myapp'
      ApplicationPool: MyAppPool
      Bindings:
        - { Protocol: http, Port: 80 }
"#,
    )
    .unwrap();

    // The counts the previous Apply returned, kept by the caller (a file, a database…)
    managed_host.set_remediation_history(RemediationHistory::new());
    let status = managed_host
        .apply_desired_state(&desired_state)
        .await
        .unwrap();
    println!("host: {:?}", status.state);
    for attribute in status.attributes() {
        println!("{}: re-check {:?}", attribute.name, attribute.recheck);
        if let Some(output) = &attribute.check_output {
            println!("  check: {output}");
        }
        if let Some(runbook) = &attribute.runbook {
            println!("  {}", runbook.summary());
        }
    }
}
