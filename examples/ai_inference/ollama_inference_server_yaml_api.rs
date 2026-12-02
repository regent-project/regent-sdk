use regent_sdk::DesiredState;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use tracing::{error, info, warn};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    info!("Let's handle an inference server from YAML descriptions");

    let secret_providers =
        SecretProvidersPool::with_default_provider(&SecretProvider::files("file"));

    let host_description = r#"---
Id: srv-inference
Endpoint: <host-address>
Connection: !Ssh2
  AuthMethod: !Key
    Username: inference
    Key:
      SecRef: <ssh-private-key-path>
      Provider: file
"#;

    let mut managed_host = ManagedHostBuilder::from_raw_yaml(host_description)
        .unwrap()
        .build(Some(secret_providers))
        .await
        .unwrap();

    assert!(managed_host.connect().await.is_ok());

    let desired_state_description = r#"---
Attributes:
  - Name: NVIDIA driver is installed
    Become: !Sudo
    Detail: !NvidiaDriver
      State: !Present
        KernelModules: !Proprietary 580
    Timeout: 1h
  - Name: Ollama is installed with the Qwen2.5 1.5B model
    Become: !Sudo
    Detail: !Ollama
      State: Present
      ApiConfig:
        Host: 0.0.0.0:11434
      Models:
        - Name: qwen2.5:1.5b
          State: Present
    Timeout: 30m
  - Name: Ollama service is running and enabled at boot
    Become: !Sudo
    Detail: !Service
      Name: ollama
      State: Started
      Enabled: true
    Timeout: 5m
  - Name: Port is open
    Become: !Sudo
    Detail: !Iptables
      State: Present
      Action:
        Insert:
          Position: 1
      Table: Filter
      Details:
        Chain: Input
        Criteria:
          Protocol:
            Tcp:
              DestPort: 11434
        Target: Accept
    Timeout: 5m
  - Name: Docker storage has at least 5% free on /var/lib/docker
    Become: !Sudo
    Detail: !Storage
      Target: !MountPoint /var/lib/docker
      Threshold: !PercentUsed 95
      Cleanup:
        - docker system prune -af
        - journalctl --vacuum-time=3d
    Timeout: 5m
"#;

    let desired_state = DesiredState::from_raw_yaml(desired_state_description).unwrap();

    match managed_host.assess_compliance(&desired_state, true).await {
        Ok(compliance_status) => {
            if compliance_status.is_compliant() {
                info!("Congratulations, host is already compliant !");
            } else {
                warn!(
                    "Oups ! Host is not compliant. Here is the list of required remediations : {:#?}",
                    compliance_status.all_remediations()
                );

                // If not, try once to apply the desired state
                match managed_host.apply_desired_state(&desired_state).await {
                    Ok(outcome) => {
                        info!("Apply outcome : {:#?}", outcome.changes());
                    }
                    Err(error_detail) => {
                        error!(
                            "Unable to try to apply the desired state : {:#?}",
                            error_detail
                        );
                    }
                }
            }
        }
        Err(error_detail) => {
            error!("Failed to assess compliance : {:?}", error_detail);
        }
    }
}
