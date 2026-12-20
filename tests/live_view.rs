//! Live view (`regent_sdk::hosts::live`) of a run on localhost: the sink, and (with
//! feature `logging`) its tracing form, redaction included.

use regent_sdk::hosts::live::{AttributeVerdict, LiveEvent, LiveSink, REDACTED};
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool, SecretProvidersPoolBuilder};
use regent_sdk::{DesiredState, ManagedHost, ManagedHostBuilder, Runbook};
use std::time::{Duration, Instant};

/// A secret given to a runbook, which prints it: it shows up in the command
/// setting it, in the output, hence in the outcome's details and in the logs.
const SECRET: &str = "/proc/s3cr3t-value";

const STATE: &str = r#"---
Attributes:
  - Name: slow
    Become: !None
    Recheck: false
    Detail: !CommandCheck { Cmd: "false" }
    Remediate: !Runbook { Name: slow }
  - Name: from a secret
    Become: !None
    Recheck: false
    Detail: !CommandCheck { Cmd: "false" }
    Remediate: !Runbook
      Name: secret
      Inputs:
        token: { SecRef: REGENT_LIVE_VIEW_TEST_CMD, Provider: env }
"#;

fn runbooks() -> Vec<Runbook> {
    vec![
        Runbook::from_yaml(
            "Name: slow\nFrom: Host\nActions:\n  - Detail: !Command { Cmd: \"printf 'first\\n'; sleep 1; printf 'second\\n'\" }\n",
        )
        .unwrap(),
        Runbook::from_yaml(
            "Name: secret\nFrom: Host\nInputs:\n  token: { Type: Secret, Required: true }\nActions:\n  - Detail: !Command { Cmd: 'echo \"token=$REGENT_INPUT_TOKEN\"' }\n",
        )
        .unwrap(),
    ]
}

fn secrets() -> SecretProvidersPool {
    // SAFETY: the only environment variable of these tests, always set to the same
    // value before being read
    unsafe { std::env::set_var("REGENT_LIVE_VIEW_TEST_CMD", SECRET) };
    SecretProvidersPoolBuilder::new()
        .with_default_provider(&SecretProvider::env_var("env"))
        .build()
        .unwrap()
}

fn localhost() -> ManagedHostBuilder {
    let mut builder = ManagedHostBuilder::new(
        "local",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    builder.set_host_lock(None);
    builder
}

async fn connected_host() -> ManagedHost {
    let mut host = localhost().build(Some(secrets())).await.unwrap();
    host.connect().await.unwrap();
    host.set_runbooks(runbooks());
    host
}

#[tokio::test]
async fn reach_streams_commands_while_they_run() {
    let mut host = connected_host().await;
    let (sink, mut updates) = LiveSink::channel(1024);
    host.enable_live(Some(sink));

    // Receive while the run goes on, noting when each update arrived
    let receiver = tokio::spawn(async move {
        let mut received = Vec::new();
        while let Some(update) = updates.recv().await {
            received.push((Instant::now(), update));
        }
        received
    });

    let state = DesiredState::from_raw_yaml(STATE).unwrap();
    let status = host.apply_desired_state(&state).await.unwrap();
    assert!(status.is_remediated());
    host.disable_live(); // last sender: ends the receiver
    let received = receiver.await.unwrap();

    // One run of one host, numbered in order
    let first = &received[0].1;
    assert_eq!(first.host_id, "local");
    assert!(
        received
            .iter()
            .all(|(_, update)| update.run_id == first.run_id)
    );
    let seqs: Vec<u64> = received.iter().map(|(_, update)| update.seq).collect();
    assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
    let events: Vec<&LiveEvent> = received.iter().map(|(_, update)| &update.event).collect();

    // Attribute, check, then the runbook remediating it, in order
    assert!(matches!(events[0], LiveEvent::AttributeStarted { index: 0, name } if name == "slow"));
    assert!(matches!(
        events[1],
        LiveEvent::CommandStarted {
            exec_id: 1,
            command: _
        }
    ));
    let position = |wanted: &dyn Fn(&LiveEvent) -> bool| {
        events
            .iter()
            .position(|event| wanted(event))
            .unwrap_or_else(|| panic!("not in {events:#?}"))
    };
    let assessed = position(&|event| {
        matches!(
            event,
            LiveEvent::AttributeAssessed {
                index: 0,
                verdict: AttributeVerdict::NonCompliant { remediations: 1 }
            }
        )
    });
    let started = position(
        &|event| matches!(event, LiveEvent::RunbookStarted { attribute: Some(0), runbook, from: _ } if runbook == "slow"),
    );
    let action = position(
        &|event| matches!(event, LiveEvent::RunbookActionStarted { action: 0, name } if name == "Command"),
    );
    assert!(assessed < started && started < action);

    // The slow command: its lines come one second apart, i.e. while it runs
    let line_at = |wanted: &str| {
        received
            .iter()
            .find_map(|(at, update)| match &update.event {
                LiveEvent::Output {
                    exec_id: 2,
                    stream: _,
                    line,
                } if line == wanted => Some(*at),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no line {wanted:?} in {events:#?}"))
    };
    assert!(line_at("second") - line_at("first") >= Duration::from_millis(800));
    assert!(events.iter().any(|event| matches!(
        event,
        LiveEvent::CommandFinished {
            exec_id: 2,
            return_code: Some(0)
        }
    )));
    assert!(
        events
            .iter()
            .any(|event| matches!(event, LiveEvent::RunbookFinished { exit_code: 0 }))
    );

    // The secret is hidden in the command, its output and the outcome's details
    assert!(events.iter().any(|event| matches!(
        event,
        LiveEvent::CommandStarted { exec_id: 4, command } if command.contains(REDACTED)
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        LiveEvent::Output { exec_id: 4, stream: _, line } if *line == format!("token={REDACTED}")
    )));
    assert!(matches!(
        events.last().unwrap(),
        LiveEvent::RemediationFinished {
            index: 1,
            outcome: Some(_)
        }
    ));
    assert!(!format!("{events:?}").contains("/proc/"));
    let outcome = serde_json::to_string(&status).unwrap();
    assert!(
        outcome.contains(REDACTED) && !outcome.contains("/proc/"),
        "{outcome}"
    );
}

/// A run must fit in a small thread stack, also in debug builds, where every future
/// is copied along each `.await` (0.24.0 needed more than tokio's 2 MiB: a command's
/// read buffers were part of its future).
#[test]
fn a_run_fits_in_a_small_stack() {
    let run = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut host = connected_host().await;
                let (sink, _updates) = LiveSink::channel(1024);
                host.enable_live(Some(sink));
                let state = DesiredState::from_raw_yaml(STATE).unwrap();
                host.apply_desired_state(&state).await.unwrap();
                host.assess_compliance(&state, true).await.unwrap();
            });
        })
        .unwrap();
    assert!(run.join().is_ok());
}

#[tokio::test]
async fn no_live_view_by_default() {
    let host = localhost().build(None).await.unwrap();
    assert!(!host.is_live());
}

#[cfg(feature = "logging")]
mod logs {
    use super::*;
    use regent_sdk::logging::{JsonLayer, non_blocking};
    use regent_sdk::task::{Mode, RegentTask};
    use serde_json::Value;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run `run` with the JSON layer installed (on this thread), return the lines.
    /// (Boxed: a run's future is large in debug builds, keep it off the stack.)
    async fn json_logs(run: std::pin::Pin<Box<dyn Future<Output = ()>>>) -> (String, Vec<Value>) {
        let buffer = Buffer::default();
        let (writer, guard) = non_blocking(buffer.clone(), 4096);
        let subscriber = tracing_subscriber::registry().with(JsonLayer::new(writer));
        let default = tracing::subscriber::set_default(subscriber);
        run.await;
        drop(default);
        drop(guard);
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let lines = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (text, lines)
    }

    #[tokio::test]
    async fn live_events_are_flat_tracing_events_of_the_run() {
        let (text, lines) = json_logs(Box::pin(async {
            let mut host = connected_host().await;
            host.enable_live(None); // logs only
            let state = DesiredState::from_raw_yaml(STATE).unwrap();
            host.apply_desired_state(&state).await.unwrap();
        }))
        .await;

        // Nothing shows the secret: live events, the SDK's other logs, spans
        assert!(!text.contains("/proc/"), "secret in logs:\n{text}");

        let live: Vec<&Value> = lines
            .iter()
            .filter(|line| {
                line["target"]
                    .as_str()
                    .unwrap()
                    .starts_with("regent_sdk::live")
            })
            .collect();
        let run_id = live[0]["run_id"].as_str().unwrap();
        assert_eq!(run_id.len(), 16);
        for (n, line) in live.iter().enumerate() {
            assert_eq!(line["run_id"], run_id);
            assert_eq!(line["host_id"], "local");
            assert_eq!(line["mode"], "apply");
            assert_eq!(line["seq"], n as u64 + 1, "in order, numbered from 1");
        }
        let output: Vec<&Value> = live
            .iter()
            .copied()
            .filter(|line| line["target"] == "regent_sdk::live::output" && line["exec_id"] == 2)
            .collect();
        assert_eq!(output[0]["event"], "output");
        assert_eq!(output[0]["line"], "first");
        assert_eq!(output[0]["exec_id"], 2, "after the check");
        assert_eq!(output[0]["stream"], "stdout");
        assert_eq!(output[0]["attribute_index"], 0);
        assert_eq!(output[0]["attribute"], "slow");

        // The SDK's other logs of the run carry the run too (through its span)
        let non_compliant = lines
            .iter()
            .find(|line| line["message"] == "Not compliant")
            .unwrap();
        assert_eq!(non_compliant["run_id"], run_id);
    }

    #[tokio::test]
    async fn a_task_run_is_identified_by_its_key() {
        let (_, lines) = json_logs(Box::pin(async {
            let state = DesiredState::from_raw_yaml(STATE).unwrap();
            let mut task = RegentTask::from(localhost(), state, Mode::Assess)
                .with_idempotency_key("task-key-1");
            task.run(Some(secrets())).await;
        }))
        .await;
        let non_compliant = lines
            .iter()
            .find(|line| line["message"] == "Not compliant")
            .unwrap();
        assert_eq!(non_compliant["run_id"], "task-key-1");
        assert_eq!(non_compliant["mode"], "assess");
    }
}

#[tokio::test]
async fn task_runs_live_with_its_key_as_run_id() {
    use regent_sdk::hosts::live::RunLog;
    use regent_sdk::task::{Mode, RegentTask};

    let state = DesiredState::from_raw_yaml(STATE).unwrap();
    let mut task =
        RegentTask::from(localhost(), state, Mode::Assess).with_idempotency_key("job-42");
    assert!(!task.is_live());
    let (sink, mut updates) = LiveSink::channel(1024);
    task.enable_live(Some(sink));
    assert!(task.is_live());
    let collector = tokio::spawn(async move {
        let mut log = RunLog::new(0);
        while let Some(update) = updates.recv().await {
            log.push(update);
        }
        log
    });
    let result = task.run(Some(secrets())).await;
    assert!(result.task_ran_to_completion(), "{:?}", result.outcome());
    task.disable_live();
    let log = collector.await.unwrap();
    assert!(!log.updates().is_empty());
    assert!(
        log.updates()
            .iter()
            .all(|u| u.run_id == "job-42" && u.host_id == "local")
    );
    assert!(
        log.updates()
            .iter()
            .any(|u| matches!(u.event, LiveEvent::AttributeStarted { .. }))
    );
    // the serialized task does not carry the live mode
    let json = serde_json::to_string(&task).unwrap();
    assert!(
        !json.contains("\"live\"") && !json.contains("\"Live\""),
        "{json}"
    );
}
