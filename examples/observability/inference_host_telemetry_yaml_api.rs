use regent_sdk::DesiredState;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use tracing::{error, info, warn};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    info!("Let's ship the telemetry of an inference server from YAML descriptions");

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

    // Metrics: Node Exporter, with a textfile directory where the inference jobs drop *.prom files
    // Logs: Fluent Bit forwards the journal to Loki
    // Traces: the OpenTelemetry Collector receives the OTLP spans of the inference server
    let desired_state_description = r#"---
Attributes:
  - Name: Node Exporter exposes the host metrics
    Become: !Sudo
    Detail: !NodeExporter
      State: Present
      Version: '1.12.1'
      EnabledCollectors: [systemd, processes]
      DisabledCollectors: [wifi]
      TextfileDirectory: /var/lib/node_exporter/textfile
  - Name: Node Exporter runs
    Become: !Sudo
    Detail: !Service
      Name: node_exporter
      State: Started
      Enabled: true
  - Name: Prometheus can scrape the Node Exporter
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
              DestPort: 9100
        Target: Accept
  - Name: Fluent Bit ships the journal to Loki
    Become: !Sudo
    Timeout: 15m
    Detail: !FluentBit
      State: Present
      Version: '4.0.3'
      Config:
        Format: Yaml
        Content: |
          service:
            flush: 1
            log_level: info
          pipeline:
            inputs:
              - name: systemd
                tag: journal.*
                read_from_tail: on
            outputs:
              - name: loki
                match: 'journal.*'
                host: loki.example.com
                port: 3100
                labels: mode=fluentbit, host=srv-inference
  - Name: Fluent Bit runs
    Become: !Sudo
    Detail: !Service
      Name: fluent-bit
      State: Started
      Enabled: true
  - Name: The OpenTelemetry Collector forwards the inference traces
    Become: !Sudo
    Timeout: 15m
    Detail: !OtelCollector
      State: Present
      Distribution: Contrib
      Version: '0.164.0'
      Config: |
        receivers:
          otlp:
            protocols:
              grpc:
                endpoint: 127.0.0.1:4317
              http:
                endpoint: 127.0.0.1:4318
        processors:
          batch:
        exporters:
          otlphttp:
            endpoint: https://otel-gateway.example.com
        service:
          pipelines:
            traces:
              receivers: [otlp]
              processors: [batch]
              exporters: [otlphttp]
  - Name: The OpenTelemetry Collector runs
    Become: !Sudo
    Detail: !Service
      Name: otelcol-contrib
      State: Started
      Enabled: true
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
