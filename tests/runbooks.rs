//! Runbooks (D63) on localhost: direct runs, inputs and context, failures,
//! `From: Runner`, remediation of attributes and the remediation limit.

use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::runbook::{InputValue, RemediationHistory, RunbookTrigger};
use regent_sdk::task::{CancellationToken, Mode, RegentTask};
use regent_sdk::{DesiredState, ManagedHost, ManagedHostBuilder, Runbook, RunbookCall};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("regent-runbooks-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn builder() -> ManagedHostBuilder {
    let mut builder = ManagedHostBuilder::new(
        "local",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    builder.set_host_lock(None);
    builder
}

async fn host(runbooks: &[&str]) -> ManagedHost {
    let mut host = builder().build(None).await.unwrap();
    host.connect().await.unwrap();
    host.add_var("datacenter".to_string(), "paris-2".to_string());
    host.set_runbooks(
        runbooks
            .iter()
            .map(|yaml| Runbook::from_yaml(yaml).unwrap())
            .collect(),
    );
    host
}

async fn run(host: &mut ManagedHost, call: RunbookCall) -> regent_sdk::RunbookReport {
    host.run_runbook(&call, &CancellationToken::new())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_script_sees_its_inputs_host_and_context() {
    let mut host = host(&[r#"
Name: show
From: Host
Inputs:
  pool: { Type: String }
  dbs: { Type: List, Default: [sales, stock] }
  count: { Type: Number, Default: 3 }
Actions:
  - Name: environment
    Detail: !Script
      Interpreter: Sh
      Inline: |
        echo "$REGENT_HOST_ID $REGENT_RUNBOOK $REGENT_MODE"
        echo "pool=$REGENT_INPUT_POOL dbs=$REGENT_INPUT_DBS count=$REGENT_INPUT_COUNT"
        echo "dc=$REGENT_VAR_DATACENTER"
        cat "$REGENT_CONTEXT_FILE"
  - Name: rendered keys
    Detail: !Command { Cmd: 'echo {{ host_id }}-{{ datacenter }}-{{ inputs.count }}' }
"#])
    .await;

    let report = run(
        &mut host,
        RunbookCall::new("show").with_input("pool", InputValue::Text("it's $(x)".into())),
    )
    .await;

    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(report.trigger, RunbookTrigger::Direct);
    let out = &report.actions[0].stdout;
    assert!(out.contains("local show Direct"), "{out}");
    assert!(
        out.contains(r#"pool=it's $(x) dbs=["sales","stock"] count=3"#),
        "{out}"
    );
    assert!(out.contains("dc=paris-2"), "{out}");
    let context: serde_json::Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(context["inputs"]["dbs"][1], "stock");
    assert_eq!(context["inputs"]["count"], 3);
    assert_eq!(context["vars"]["datacenter"], "paris-2");
    assert_eq!(report.actions[1].stdout.trim(), "local-paris-2-3");
}

#[tokio::test]
async fn the_first_failing_line_stops_the_runbook() {
    let scratch = Scratch::new("stops");
    let mut host = host(&[&format!(
        r#"
Name: stops
From: Host
Actions:
  - Name: sh
    ContinueOnError: true
    Detail: !Script
      Interpreter: Sh
      Inline: |
        false
        touch {after_sh}
  - Name: pipe
    Detail: !Script
      Interpreter: Bash
      Inline: |
        false | true
        touch {after_pipe}
  - Name: never
    Detail: !Command {{ Cmd: 'touch {never}' }}
"#,
        after_sh = scratch.path("after_sh"),
        after_pipe = scratch.path("after_pipe"),
        never = scratch.path("never"),
    )])
    .await;

    let report = run(&mut host, RunbookCall::new("stops")).await;

    assert!(!report.succeeded());
    assert_eq!(report.exit_code, 1);
    assert_eq!(report.actions.len(), 2, "{report:#?}");
    assert!(report.actions[0].continued);
    assert!(!report.actions[1].continued);
    for file in ["after_sh", "after_pipe", "never"] {
        assert!(
            !std::path::Path::new(&scratch.path(file)).exists(),
            "{file}"
        );
    }
    assert!(
        report.summary().contains("pipe failed"),
        "{}",
        report.summary()
    );
}

#[tokio::test]
async fn python_reads_the_context_file() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let mut host = host(&[r#"
Name: py
From: Host
Inputs:
  dbs: { Type: List }
Actions:
  - Detail: !Script
      Interpreter: Python
      Inline: |
        import json, os
        context = json.load(open(os.environ["REGENT_CONTEXT_FILE"]))
        print(",".join(context["inputs"]["dbs"]))
        raise SystemExit(7)
"#])
    .await;

    let report = run(
        &mut host,
        RunbookCall::new("py").with_input("dbs", InputValue::List(vec!["a".into(), "b".into()])),
    )
    .await;

    assert_eq!(report.actions[0].stdout.trim(), "a,b");
    assert_eq!(report.exit_code, 7);
}

#[tokio::test]
async fn timeouts_and_refused_inputs() {
    let mut host = host(&[
        "Name: slow\nFrom: Host\nTimeout: 1s\nActions:\n  - Detail: !Command { Cmd: 'sleep 5' }\n",
        "Name: typed\nFrom: Host\nInputs:\n  n: { Type: Number }\nActions:\n  - Detail: !Command { Cmd: 'true' }\n",
    ])
    .await;

    let started = Instant::now();
    let report = run(&mut host, RunbookCall::new("slow")).await;
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(report.actions[0].exit_code, None);
    assert!(
        report.actions[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("runbook's Timeout (1s)")),
        "{report:#?}"
    );

    let wrong = RunbookCall::new("typed").with_input("n", InputValue::Text("many".into()));
    assert!(
        host.run_runbook(&wrong, &CancellationToken::new())
            .await
            .is_err()
    );
    assert!(
        host.run_runbook(&RunbookCall::new("missing"), &CancellationToken::new())
            .await
            .is_err()
    );
}

/// A server answering every request with `204`, giving back the request.
async fn http_server() -> (u16, tokio::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                let n = stream.read(&mut buffer).await.unwrap_or(0);
                let _ = tx
                    .send(String::from_utf8_lossy(&buffer[..n]).to_string())
                    .await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (port, rx)
}

#[tokio::test]
async fn from_runner_runs_here_and_http_actions_send_requests() {
    let (port, mut requests) = http_server().await;
    let mut host = host(&[&format!(
        r#"
Name: notify
From: Runner
Actions:
  - Detail: !Http
      Url: 'http://127.0.0.1:{port}/hook'
      Method: POST
      Headers: {{ X-Host: '{{{{ host_id }}}}' }}
      Body: '{{"text": "recycled"}}'
      Status: [204]
"#
    )])
    .await;

    let report = run(&mut host, RunbookCall::new("notify")).await;

    assert!(report.succeeded(), "{report:#?}");
    let request = requests.recv().await.unwrap();
    assert!(request.starts_with("POST /hook"), "{request}");
    assert!(request.contains("X-Host: local"), "{request}");
    assert!(request.contains(r#"{"text": "recycled"}"#), "{request}");
}

const LIMITED: &str = r#"---
Attributes:
  - Name: app answers
    Become: !None
    RemediationLimit: 2
    Detail: !CommandCheck { Cmd: 'test -f MARKER' }
    Remediate: !Runbook { Name: fix }
  - Name: later
    Become: !None
    Detail: !CommandCheck { Cmd: 'true' }
"#;

#[tokio::test]
async fn failed_remediations_stop_at_the_limit_and_compliance_resets_them() {
    let scratch = Scratch::new("limit");
    let marker = scratch.path("marker");
    let state = DesiredState::from_raw_yaml(&LIMITED.replace("MARKER", &marker)).unwrap();
    let ran = scratch.path("ran");
    let mut host = host(&[&format!(
        "Name: fix\nFrom: Host\nActions:\n  - Detail: !Command {{ Cmd: 'echo x >> {ran}' }}\n"
    )])
    .await;

    let mut history = RemediationHistory::new();
    for attempt in 1..=2 {
        host.set_remediation_history(history.clone());
        let status = host.apply_desired_state(&state).await.unwrap();
        assert!(status.is_failed(), "{status:?}");
        let report = &status.attributes()[0];
        assert_eq!(report.runbook.as_ref().unwrap().exit_code, 0);
        assert!(report.check_output.as_deref().unwrap().contains("exit 1"));
        history = status.remediation_history().unwrap().clone();
        assert_eq!(history.get("app answers").unwrap().failures, attempt);
    }

    host.set_remediation_history(history.clone());
    let status = host.apply_desired_state(&state).await.unwrap();
    assert!(status.is_non_compliant(), "limited, not failed: {status:?}");
    let limited = status.attributes()[0]
        .remediation_limit_reached
        .as_ref()
        .unwrap();
    assert_eq!((limited.limit, limited.failures), (2, 2));
    assert_eq!(std::fs::read_to_string(&ran).unwrap().lines().count(), 2);

    std::fs::write(&marker, "").unwrap();
    host.set_remediation_history(status.remediation_history().unwrap().clone());
    let status = host.apply_desired_state(&state).await.unwrap();
    assert!(status.is_compliant(), "{status:?}");
    assert!(status.remediation_history().unwrap().is_empty());
}

#[tokio::test]
async fn a_runbook_that_fixes_the_check_remediates_it() {
    let scratch = Scratch::new("fixes");
    let marker = scratch.path("marker");
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: marker
    Become: !None
    Detail: !CommandCheck {{ Cmd: 'test -f {marker}' }}
    Remediate: !Runbook {{ Name: fix, Inputs: {{ path: {marker} }} }}
"#
    ))
    .unwrap();
    let runbook = Runbook::from_yaml(
        "Name: fix\nFrom: Host\nInputs:\n  path: { Type: String }\nActions:\n  - Detail: !Script { Interpreter: Sh, Inline: 'echo \"$REGENT_ATTRIBUTE: $REGENT_CHECK_OUTPUT\"; touch \"$REGENT_INPUT_PATH\"' }\n",
    )
    .unwrap();

    let mut task = RegentTask::from(builder(), state.clone(), Mode::Assess)
        .with_runbooks(vec![runbook.clone()]);
    let assessed = task.run(None).await;
    let assessed = assessed.host_status().unwrap();
    assert!(assessed.is_non_compliant());
    assert!(
        format!("{:?}", assessed.all_remediations()).contains("run runbook fix"),
        "{assessed:?}"
    );
    assert!(
        !std::path::Path::new(&marker).exists(),
        "Assess runs nothing"
    );

    let mut task = RegentTask::from(builder(), state, Mode::Apply).with_runbooks(vec![runbook]);
    let applied = task.run(None).await;
    let applied = applied.host_status().unwrap();
    assert!(applied.is_remediated(), "{applied:?}");
    let runbook = applied.attributes()[0].runbook.as_ref().unwrap();
    assert!(
        runbook.actions[0]
            .stdout
            .starts_with("marker: command test -f"),
        "{runbook:#?}"
    );
    assert!(std::path::Path::new(&marker).exists());
}

#[tokio::test]
async fn runner_runbooks_refused_leave_the_attribute_non_compliant() {
    let state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: app answers
    Become: !None
    Detail: !CommandCheck { Cmd: 'false' }
    Remediate: !Runbook { Name: drain }
  - Name: later
    Become: !None
    Detail: !CommandCheck { Cmd: 'true' }
"#,
    )
    .unwrap();
    let mut host =
        host(&["Name: drain\nFrom: Runner\nActions:\n  - Detail: !Command { Cmd: 'true' }\n"])
            .await;
    host.refuse_runner_runbooks();

    let status = host.apply_desired_state(&state).await.unwrap();

    assert!(status.is_non_compliant(), "{status:?}");
    let report = &status.attributes()[0];
    assert!(
        report
            .refused
            .as_deref()
            .unwrap()
            .contains("needs a runner")
    );
    assert!(report.runbook.is_none());
    assert!(status.remediation_history().unwrap().is_empty());
}

#[tokio::test]
async fn an_apply_naming_a_missing_runbook_is_refused() {
    let state = DesiredState::from_raw_yaml(
        "Attributes:\n  - Name: a\n    Become: !None\n    Detail: !CommandCheck { Cmd: 'false' }\n    Remediate: !Runbook { Name: nowhere }\n",
    )
    .unwrap();
    let mut host = host(&[]).await;
    assert!(host.apply_desired_state(&state).await.is_err());
}

#[test]
fn states_needing_a_runner_are_listed() {
    let state = DesiredState::from_raw_yaml(
        "Attributes:\n  - Name: a\n    Become: !None\n    Detail: !CommandCheck { Cmd: 'false' }\n    Remediate: !Runbook { Name: drain }\n  - Name: b\n    Become: !None\n    Detail: !CommandCheck { Cmd: 'false' }\n    Remediate: !Runbook { Name: local }\n",
    )
    .unwrap();
    let runbooks = [
        Runbook::from_yaml(
            "Name: drain\nFrom: Runner\nActions:\n  - Detail: !Command { Cmd: 'true' }\n",
        )
        .unwrap(),
        Runbook::from_yaml(
            "Name: local\nFrom: Host\nActions:\n  - Detail: !Command { Cmd: 'true' }\n",
        )
        .unwrap(),
    ];
    assert_eq!(state.needing_a_runner(&runbooks), ["a"]);
    let on_failure = DesiredState::from_raw_yaml(
        "Attributes:\n  - Name: pool\n    Become: !None\n    Detail: !IisAppPool\n      Name: MyAppPool\n      State: Started\n      Liveness:\n        AnyOf: [!Tcp { Port: 80 }]\n        OnFailure: !Runbook { Name: drain }\n",
    )
    .unwrap();
    assert_eq!(on_failure.needing_a_runner(&runbooks), ["pool"]);
}

#[tokio::test]
async fn a_liveness_runbook_must_exist() {
    let state = DesiredState::from_raw_yaml(
        "Attributes:\n  - Name: web\n    Become: !None\n    Detail: !Service\n      Name: web\n      State: Started\n      Enabled: true\n      Liveness:\n        AnyOf: [!Tcp { Port: 80 }]\n        OnFailure: !Runbook { Name: nowhere }\n",
    )
    .unwrap();
    let mut host = host(&[]).await;
    let error = host.apply_desired_state(&state).await.err().unwrap();
    assert!(
        format!("{error:?}").contains("no runbook named nowhere"),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_runbook_task_runs_it_on_its_own_and_reports_it() {
    let scratch = Scratch::new("task");
    let marker = scratch.path("ran");
    let runbooks = vec![
        Runbook::from_yaml(
            "Name: touch\nFrom: Host\nInputs:\n  path: { Type: String }\nActions:\n  - Detail: !Script { Interpreter: Sh, Inline: 'echo \"$REGENT_RUNBOOK $REGENT_MODE\"; touch \"$REGENT_INPUT_PATH\"' }\n",
        )
        .unwrap(),
        Runbook::from_yaml("Name: fails\nFrom: Host\nActions:\n  - Detail: !Command { Cmd: 'exit 4' }\n")
            .unwrap(),
    ];
    let call = RunbookCall::new("touch").with_input("path", InputValue::Text(marker.clone()));

    let task = RegentTask::runbook(builder(), call.clone(), runbooks.clone())
        .with_idempotency_key("rb:c1:touch:local");
    let mut task: RegentTask =
        serde_json::from_str(&serde_json::to_string(&task).unwrap()).unwrap();
    assert_eq!(task.runbook_run(), Some(&call));
    assert_eq!(task.mode(), Mode::Apply);
    let report = task.run(None).await;
    let status = report.host_status().unwrap();
    assert!(status.is_remediated(), "{report:?}");
    let runbook = status.runbook().unwrap();
    assert_eq!(runbook.trigger, RunbookTrigger::Direct);
    assert_eq!(runbook.actions[0].stdout.trim(), "touch Direct");
    assert!(std::path::Path::new(&marker).exists());

    let mut task = RegentTask::runbook(builder(), RunbookCall::new("fails"), runbooks.clone());
    let report = task.run(None).await;
    let status = report.host_status().unwrap();
    assert!(status.is_failed(), "{report:?}");
    assert_eq!(status.runbook().unwrap().exit_code, 4);

    let mut task = RegentTask::runbook(builder(), RunbookCall::new("touch"), runbooks.clone());
    let report = task.run(None).await;
    assert!(
        format!("{:?}", report.error()).contains("path"),
        "a missing required input is refused: {report:?}"
    );

    let mut task = RegentTask::runbook(builder(), RunbookCall::new("nowhere"), runbooks);
    let report = task.run(None).await;
    assert!(
        format!("{:?}", report.error()).contains("no runbook named nowhere"),
        "{report:?}"
    );
}

#[test]
fn a_state_lists_the_runbooks_it_calls() {
    let state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: one
    Become: !None
    Detail: !CommandCheck { Cmd: 'true' }
    Remediate: !Runbook { Name: recycle }
  - Name: two
    Become: !None
    Detail: !CommandCheck { Cmd: 'true' }
    Remediate: !Runbook { Name: drain }
  - Name: three
    Become: !None
    Detail: !CommandCheck { Cmd: 'true' }
    Remediate: !Runbook { Name: recycle }
  - Name: four
    Become: !None
    Detail: !CommandCheck { Cmd: 'true' }
"#,
    )
    .unwrap();
    assert_eq!(state.runbook_names(), vec!["drain", "recycle"]);
}

/// A repository of existing scripts, as a team brings it.
fn scripts(scratch: &Scratch) -> Runbook {
    use std::os::unix::fs::PermissionsExt;
    for (path, content, mode) in [
        (
            "tools/purge.sh",
            "#!/bin/bash\n. \"$(dirname \"$0\")/lib/common.sh\"\ngrep nothing /dev/null\nsay \"$@\"\ncat config/list.txt\n./tools/bin/helper\npwd\n",
            0o644,
        ),
        (
            "tools/lib/common.sh",
            "say() { for a in \"$@\"; do echo \"<$a>\"; done; }\n",
            0o644,
        ),
        ("tools/bin/helper", "#!/bin/sh\necho helped\n", 0o755),
        ("tools/lib/common_test.sh", "exit 1\n", 0o644),
        ("config/list.txt", "it's listed\n", 0o644),
    ] {
        let path = scratch.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    std::fs::write(scratch.0.join("config/data.bin"), [0u8, 159, 146, 150]).unwrap();
    std::fs::write(
        scratch.0.join("purge.yaml"),
        r#"
Name: purge
From: Host
Inputs:
  what: { Type: String }
Actions:
  - Detail: !Script
      Interpreter: Bash
      Entrypoint: tools/purge.sh
      Include: ['tools/**', 'config/*']
      Exclude: ['*_test.sh']
      Args: ['--what', '{{ inputs.what }}']
      StopOnError: false
"#,
    )
    .unwrap();
    Runbook::from_file(&scratch.0.join("purge.yaml")).unwrap()
}

#[tokio::test]
async fn an_existing_script_runs_with_its_files_unchanged() {
    let scratch = Scratch::new("files");
    let runbook = scripts(&scratch);
    let script = runbook.scripts().next().unwrap();
    assert_eq!(
        script.files.keys().collect::<Vec<_>>(),
        [
            "config/data.bin",
            "config/list.txt",
            "tools/bin/helper",
            "tools/lib/common.sh",
            "tools/purge.sh"
        ]
    );
    let mut host = host(&[]).await;
    host.set_runbooks(vec![runbook]);

    // quotes, spaces and a would-be command stay one argument
    let what = "it's \"a\" $(touch x); b";
    let report = run(
        &mut host,
        RunbookCall::new("purge").with_input("what", InputValue::Text(what.into())),
    )
    .await;

    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(report.actions[0].name, "tools/purge.sh");
    let lines: Vec<&str> = report.actions[0].stdout.lines().collect();
    assert_eq!(lines[0], "<--what>");
    assert_eq!(lines[1], format!("<{what}>"));
    assert_eq!(lines[2], "it's listed");
    assert_eq!(lines[3], "helped");
    assert!(lines[4].ends_with("/files"), "{lines:?}");
    let base = PathBuf::from(lines[4]);
    let base = base.parent().unwrap().parent().unwrap();
    assert!(base.display().to_string().contains("regent-runbook"));
    assert!(!base.exists(), "deleted after the run");
}

#[tokio::test]
async fn large_scripts_and_the_shared_directory() {
    let scratch = Scratch::new("large");
    // above the 128 KiB an argument may have, full of quotes
    let mut large = String::from("total=0\n");
    for line in 0..20_000 {
        large.push_str(&format!("total=$((total+1)) # it's line '{line}'\n"));
    }
    large.push_str("echo $total > \"$REGENT_RUN_DIR/total\"\n");
    assert!(large.len() > 500_000);
    std::fs::write(scratch.0.join("large.sh"), large).unwrap();
    std::fs::write(
        scratch.0.join("large.yaml"),
        "Name: large\nFrom: Runner\nActions:\n  - Detail: !Script { Interpreter: Sh, Entrypoint: large.sh }\n  - Detail: !Command { Cmd: 'cat \"$REGENT_RUN_DIR/total\"; umask; echo $REGENT_RUN_DIR' }\n",
    )
    .unwrap();
    let mut host = host(&[]).await;
    host.set_runbooks(vec![
        Runbook::from_file(&scratch.0.join("large.yaml")).unwrap(),
    ]);

    let report = run(&mut host, RunbookCall::new("large")).await;

    assert!(report.succeeded(), "{report:#?}");
    let lines: Vec<&str> = report.actions[1].stdout.lines().collect();
    assert_eq!(lines[0], "20000");
    let own = std::process::Command::new("sh")
        .args(["-c", "umask"])
        .output()
        .unwrap();
    assert_eq!(lines[1], String::from_utf8_lossy(&own.stdout).trim());
    assert!(!std::path::Path::new(lines[2]).exists());
}

#[tokio::test]
async fn other_interpreters_working_directory_and_missing_content() {
    let scratch = Scratch::new("other");
    let dir = scratch.path("");
    let mut host = host(&[
        &format!(
            "Name: awk\nFrom: Host\nActions:\n  - Detail: !Script {{ Interpreter: !Other {{ Program: cat }}, Inline: 'as is' }}\n  - Detail: !Script {{ Interpreter: Sh, Inline: pwd, WorkingDirectory: '{dir}' }}\n  - Detail: !Script {{ Interpreter: !Other {{ Program: no-such-program }}, Inline: x }}\n"
        ),
        "Name: unread\nFrom: Host\nActions:\n  - Detail: !Script { Interpreter: Sh, Source: infra, Entrypoint: a.sh }\n",
    ])
    .await;

    let report = run(&mut host, RunbookCall::new("awk")).await;
    assert_eq!(report.actions[0].stdout, "as is");
    assert_eq!(
        report.actions[1].stdout.trim(),
        dir.trim_end_matches('/'),
        "{report:#?}"
    );
    assert_eq!(report.exit_code, 127);

    let report = run(&mut host, RunbookCall::new("unread")).await;
    assert!(
        report.actions[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("source infra")),
        "{report:#?}"
    );
}
