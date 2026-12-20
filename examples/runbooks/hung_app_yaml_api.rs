//! A web application that hangs silently: it counts as dead only when none
//! of its per-database pings answers. Its remediation is a runbook (keep a
//! trace, restart it), then the check decides; after 3 failed remediations
//! in a row, later Applies stop remediating it.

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

    let restart_myapp = Runbook::from_yaml(
        r#"---
Name: restart-myapp
From: Host
Inputs:
  service: { Type: String, Required: true }
Actions:
  - Name: keep a trace
    ContinueOnError: true
    Become: !Sudo
    Detail: !Script
      Interpreter: Bash
      Inline: |
        echo "$REGENT_ATTRIBUTE: $REGENT_CHECK_OUTPUT"
        journalctl -u "$REGENT_INPUT_SERVICE" -n 200 > "/var/tmp/$REGENT_INPUT_SERVICE-hang.log"
  - Name: restart
    Become: !Sudo
    Detail: !Service { Name: '{{ inputs.service }}', Do: Restart }
"#,
    )
    .unwrap();
    managed_host.set_runbooks(vec![restart_myapp]);

    let desired_state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: myapp answers
    Become: !None
    Detail: !ProbeCheck
      AnyOf:
        - !Http { Url: 'http://localhost:8080/api/ping?db=sales', Status: [200] }
        - !Http { Url: 'http://localhost:8080/api/ping?db=stock', Status: [200] }
      Timeout: 10s
    Remediate: !Runbook { Name: restart-myapp, Inputs: { service: myapp } }
    RemediationLimit: 3
    Retries: 2
    Delay: 10s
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
