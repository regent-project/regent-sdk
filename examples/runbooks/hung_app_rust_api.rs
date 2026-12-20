//! A web application that hangs silently: it counts as dead only when none
//! of its per-database pings answers. Its remediation is a runbook (keep a
//! trace, restart it), then the check decides; after 3 failed remediations
//! in a row, later Applies stop remediating it.

use std::collections::BTreeMap;
use std::time::Duration;

use regent_sdk::attribute::probe::group::ProbeGroup;
use regent_sdk::attribute::probe::{HttpProbe, Probe};
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::ssh2::Ssh2Auth;
use regent_sdk::runbook::RemediationHistory;
use regent_sdk::runbook::{
    ActionDetail, InputDecl, InputType, InputValue, Interpreter, RunFrom, RunbookAction,
    ScriptAction, ServiceAction, ServiceDo,
};
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder, SecretReference};
use regent_sdk::{Attribute, Become, DesiredState, Runbook, RunbookCall};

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

    let restart_myapp = Runbook {
        name: "restart-myapp".to_string(),
        from: RunFrom::Host,
        inputs: BTreeMap::from([(
            "service".to_string(),
            InputDecl {
                r#type: InputType::String,
                required: true,
                default: None,
                description: None,
            },
        )]),
        timeout: None,
        actions: vec![
            RunbookAction::new(ActionDetail::Script(ScriptAction {
                interpreter: Interpreter::Bash,
                inline: Some(
                    "echo \"$REGENT_ATTRIBUTE: $REGENT_CHECK_OUTPUT\"\njournalctl -u \"$REGENT_INPUT_SERVICE\" -n 200 > \"/var/tmp/$REGENT_INPUT_SERVICE-hang.log\"\n"
                        .to_string(),
                ),
                file: None,
                render: false,
            }))
            .named("keep a trace")
            .with_become(Become::Sudo)
            .continue_on_error(),
            RunbookAction::new(ActionDetail::Service(ServiceAction {
                name: "{{ inputs.service }}".to_string(),
                r#do: ServiceDo::Restart,
            }))
            .named("restart")
            .with_become(Become::Sudo),
        ],
    };
    restart_myapp.check().unwrap();
    managed_host.set_runbooks(vec![restart_myapp]);

    let ping = |db: &str| {
        Probe::Http(
            HttpProbe::new(&format!("http://localhost:8080/api/ping?db={db}")).with_status(&[200]),
        )
    };
    let myapp_answers = Attribute::probe_check(
        ProbeGroup::any_of(vec![ping("sales"), ping("stock")])
            .with_timeout(Duration::from_secs(10)),
        Become::None,
        Some("myapp answers".to_string()),
    )
    .with_runbook(
        RunbookCall::new("restart-myapp").with_input("service", InputValue::Text("myapp".into())),
    )
    .with_remediation_limit(3)
    .with_retries(2, Some(Duration::from_secs(10)));

    let desired_state = DesiredState::new().with_attribute(myapp_answers).build();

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
        if let Some(limit) = &attribute.remediation_limit_reached {
            println!(
                "  not remediated: {} failures in a row since {}",
                limit.failures, limit.since
            );
        }
    }
    println!(
        "remediation counts for the next Apply: {:?}",
        status.remediation_history()
    );
}
