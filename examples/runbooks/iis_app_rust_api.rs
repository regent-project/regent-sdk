//! A C# application on IIS that hangs silently: it counts as dead only when
//! none of its per-database pings answers. The pool's `Liveness` probes it;
//! on failure a runbook keeps a trace of the worker process, then recycles
//! the pool, and the re-check probes again. IIS itself, the site and the
//! pool are declared too. Needs a Windows host (OpenSSH server) and the
//! `windows` feature.

use std::collections::BTreeMap;
use std::time::Duration;

use regent_sdk::attribute::probe::liveness::{Liveness, OnFailure};
use regent_sdk::attribute::probe::{HttpProbe, Probe};
use regent_sdk::attribute::windows::feature::WindowsFeatureDesiredState;
use regent_sdk::attribute::windows::iis_app_pool::{
    IisAppPoolDesiredState, PipelineMode, PoolIdentity, Recycling, StartMode,
};
use regent_sdk::attribute::windows::iis_site::{IisBinding, IisSiteDesiredState};
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::ssh2::Ssh2Auth;
use regent_sdk::runbook::{
    ActionDetail, IisAppPoolAction, InputDecl, InputType, InputValue, Interpreter, PoolDo,
    RemediationHistory, RunFrom, RunbookAction, ScriptAction,
};
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder, SecretReference};
use regent_sdk::{Attribute, DesiredState, Runbook, RunbookCall};

const TRACE: &str = r#"New-Item -ItemType Directory -Force -Path $env:REGENT_INPUT_TRACE_DIR | Out-Null
$file = Join-Path $env:REGENT_INPUT_TRACE_DIR ("$env:REGENT_INPUT_POOL-" + (Get-Date -Format yyyyMMdd-HHmmss) + '.txt')
"$env:REGENT_ATTRIBUTE: $env:REGENT_CHECK_OUTPUT" | Out-File $file
Get-CimInstance Win32_Process -Filter "Name = 'w3wp.exe'" |
  Where-Object { $_.CommandLine -like "*$env:REGENT_INPUT_POOL*" } |
  Select-Object ProcessId, CreationDate, WorkingSetSize, ThreadCount |
  Format-List | Out-File $file -Append
"#;

#[tokio::main]
async fn main() {
    let files = SecretProvider::files("files");
    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&files)
        .build()
        .unwrap();

    let mut managed_host = ManagedHostBuilder::new(
        "<host-id>",
        "<address:port>",
        Some(Connection::Ssh2(Ssh2Auth::username_password(
            SecretReference::from_provider("/path/to/credentials/secret", &files),
        ))),
    )
    .build(Some(secrets_providers_pool))
    .await
    .unwrap();
    managed_host.connect().await.unwrap();

    let string = |required: bool, default: Option<&str>| InputDecl {
        r#type: InputType::String,
        required,
        default: default.map(|d| InputValue::Text(d.to_string())),
        description: None,
    };
    let trace_then_recycle = Runbook {
        name: "trace-then-recycle".to_string(),
        from: RunFrom::Host,
        inputs: BTreeMap::from([
            ("pool".to_string(), string(true, None)),
            (
                "trace_dir".to_string(),
                string(false, Some("C:\\regent\\traces")),
            ),
        ]),
        timeout: None,
        actions: vec![
            RunbookAction::new(ActionDetail::Script(ScriptAction {
                interpreter: Interpreter::PowerShell,
                inline: Some(TRACE.to_string()),
                file: None,
                render: false,
            }))
            .named("keep a trace")
            .continue_on_error(),
            RunbookAction::new(ActionDetail::IisAppPool(IisAppPoolAction {
                name: "{{ inputs.pool }}".to_string(),
                r#do: PoolDo::Recycle,
            }))
            .named("recycle"),
        ],
    };
    trace_then_recycle.check().unwrap();
    managed_host.set_runbooks(vec![trace_then_recycle]);

    let ping = |db: &str| {
        Probe::Http(
            HttpProbe::new(&format!("http://localhost/myapp/api/ping?db={db}")).with_status(&[200]),
        )
    };
    let pool = IisAppPoolDesiredState::started("MyAppPool")
        .with_auto_start(true)
        .with_start_mode(StartMode::AlwaysRunning)
        .with_runtime("v4.0", PipelineMode::Integrated)
        .with_identity(PoolIdentity::ApplicationPoolIdentity)
        .with_idle_timeout(Duration::ZERO)
        .with_recycling(Recycling {
            periodic_restart: Some(Duration::ZERO),
            schedule: Some(vec!["03:00".to_string()]),
            private_memory_kb: None,
            requests: None,
        })
        .with_liveness(
            Liveness::any_of(vec![ping("sales"), ping("stock")])
                .with_timeout(Duration::from_secs(10))
                .with_on_failure(OnFailure::Runbook(
                    RunbookCall::new("trace-then-recycle")
                        .with_input("pool", InputValue::Text("MyAppPool".into())),
                )),
        );
    let site = IisSiteDesiredState::started("MyApp")
        .with_physical_path("C:\\inetpub\\myapp")
        .with_application_pool("MyAppPool")
        .with_bindings(vec![IisBinding::http(80, "")]);

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::windows_feature(
            WindowsFeatureDesiredState::present("Web-Server").with_management_tools(),
            Some("iis".to_string()),
        ))
        .with_attribute(Attribute::windows_feature(
            WindowsFeatureDesiredState::present("Web-Scripting-Tools"),
            Some("iis scripting".to_string()),
        ))
        .with_attribute(
            Attribute::iis_app_pool(pool, Some("myapp pool".to_string()))
                .with_remediation_limit(3)
                .with_retries(2, Some(Duration::from_secs(10))),
        )
        .with_attribute(Attribute::iis_site(site, Some("myapp site".to_string())))
        .build();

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
