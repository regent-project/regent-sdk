//! D65: `From: Runner` runbooks of a host reached through an agent run on the
//! runner holding its task (split execution), and runbooks on an inventory.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use regent_sdk::hosts::inventory::Inventory;
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::runbook::{
    AttributeRef, InputValue, RunFrom, RunbookTrigger, RunnerDelegate, RunnerRunbookRequest,
};
use regent_sdk::task::{CancellationToken, Mode, RegentTask};
use regent_sdk::{DesiredState, ManagedHostBuilder, Runbook, RunbookCall, RunbookReport};

fn builder() -> ManagedHostBuilder {
    let mut builder = ManagedHostBuilder::new(
        "web-01",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    builder.set_host_lock(None);
    builder.host_vars = Some(HashMap::from([("role".to_string(), "web".to_string())]));
    builder
}

/// The runner's side: answers from the task it sent (a copy that went
/// through serde, as over the channel).
struct Runner {
    task: RegentTask,
    requests: Mutex<Vec<RunnerRunbookRequest>>,
}

impl RunnerDelegate for Runner {
    fn run(
        &self,
        request: RunnerRunbookRequest,
    ) -> Pin<Box<dyn Future<Output = RunbookReport> + Send + '_>> {
        self.requests.lock().unwrap().push(request.clone());
        Box::pin(async move {
            self.task
                .run_runner_runbook(&request, None, None, CancellationToken::new())
                .await
        })
    }
}

fn runner_for(task: &RegentTask) -> Arc<Runner> {
    Arc::new(Runner {
        task: serde_json::from_str(&serde_json::to_string(task).unwrap()).unwrap(),
        requests: Mutex::new(Vec::new()),
    })
}

fn scratch(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("regent-delegate-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn runbooks(marker: &str) -> Vec<Runbook> {
    vec![
        Runbook::from_yaml(&format!(
            "Name: fix\nFrom: Runner\nInputs:\n  tag: {{ Type: String, Required: true }}\nActions:\n  - Detail: !Command {{ Cmd: 'echo \"$REGENT_HOST_ID $REGENT_VAR_ROLE $REGENT_INPUT_TAG $REGENT_MODE $REGENT_ATTRIBUTE\" > {marker}' }}\n"
        ))
        .unwrap(),
        Runbook::from_yaml("Name: on-host\nFrom: Host\nActions:\n  - Detail: !Command { Cmd: 'true' }\n")
            .unwrap(),
    ]
}

#[tokio::test]
async fn the_agent_hands_a_runner_runbook_to_the_runner_then_rechecks() {
    let dir = scratch("remediation");
    let marker = dir.join("fixed").display().to_string();
    let state = DesiredState::from_raw_yaml(&format!(
        "Attributes:\n  - Name: fixed\n    Become: !None\n    Detail: !CommandCheck {{ Cmd: 'test -e {marker}' }}\n    Remediate: !Runbook {{ Name: fix, Inputs: {{ tag: from-state }} }}\n"
    ))
    .unwrap();
    let mut task = RegentTask::from(builder(), state, Mode::Apply)
        .with_runbooks(runbooks(&marker))
        .with_idempotency_key("run:c1:web-01:git/web");
    let runner = runner_for(&task);
    task.refuse_runner_runbooks();
    task.delegate_runner_runbooks(runner.clone());

    let report = task.run(None).await;

    let status = report.host_status().unwrap();
    assert!(status.is_remediated(), "{report:?}");
    let attribute = &status.attributes()[0];
    let runbook = attribute.runbook.as_ref().unwrap();
    assert!(runbook.succeeded(), "{runbook:?}");
    assert_eq!(runbook.from, RunFrom::Runner);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        "web-01 web from-state Remediation fixed"
    );
    let requests = runner.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].attribute,
        Some(AttributeRef {
            index: 0,
            name: "fixed".to_string()
        })
    );
    assert!(requests[0].check_output.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_runbook_task_from_runner_goes_to_the_runner() {
    let dir = scratch("direct");
    let marker = dir.join("ran").display().to_string();
    let call = RunbookCall::new("fix").with_input("tag", InputValue::Text("direct".to_string()));
    let mut task = RegentTask::runbook(builder(), call, runbooks(&marker));
    let runner = runner_for(&task);
    task.refuse_runner_runbooks();
    task.delegate_runner_runbooks(runner.clone());

    let report = task.run(None).await;

    let status = report.host_status().unwrap();
    assert!(status.is_remediated(), "{report:?}");
    assert_eq!(status.runbook().unwrap().trigger, RunbookTrigger::Direct);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        "web-01 web direct Direct"
    );
    assert_eq!(runner.requests.lock().unwrap()[0].attribute, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_runner_runs_only_what_its_task_allows() {
    let dir = scratch("forged");
    let marker = dir.join("never").display().to_string();
    let state = DesiredState::from_raw_yaml(
        "Attributes:\n  - Name: fixed\n    Become: !None\n    Detail: !CommandCheck { Cmd: 'false' }\n    Remediate: !Runbook { Name: fix, Inputs: { tag: x } }\n  - Name: other\n    Become: !None\n    Detail: !CommandCheck { Cmd: 'false' }\n    Remediate: !Runbook { Name: on-host }\n",
    )
    .unwrap();
    let task = RegentTask::from(builder(), state, Mode::Apply).with_runbooks(runbooks(&marker));
    let ask = |runbook: &str, attribute: Option<(usize, &str)>| RunnerRunbookRequest {
        run_id: "r".to_string(),
        runbook: runbook.to_string(),
        attribute: attribute.map(|(index, name)| AttributeRef {
            index,
            name: name.to_string(),
        }),
        check_output: None,
    };
    for (request, why) in [
        (ask("fix", Some((1, "other"))), "does not call runbook fix"),
        (ask("fix", Some((7, "fixed"))), "no attribute #7"),
        (
            ask("on-host", Some((1, "other"))),
            "does not run From: Runner",
        ),
        (ask("fix", None), "does not run runbook fix on its own"),
    ] {
        let report = task
            .run_runner_runbook(&request, None, None, CancellationToken::new())
            .await;
        let refused = report.refused.clone().unwrap_or_default();
        assert!(refused.contains(why), "{request:?}: {report:?}");
        assert!(report.actions.is_empty());
    }
    assert!(!std::path::Path::new(&marker).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_inventory_runs_a_runbook_on_every_host() {
    let dir = scratch("inventory");
    let mut hosts = HashMap::new();
    for id in ["a", "b"] {
        let mut host = builder();
        host.id = id.to_string();
        hosts.insert(id.to_string(), host);
    }
    let mut inventory = Inventory::from("lab".to_string(), hosts)
        .init(None)
        .await
        .unwrap();
    inventory.set_runbooks(vec![
        Runbook::from_yaml(&format!(
            "Name: mark\nFrom: Host\nActions:\n  - Detail: !Command {{ Cmd: 'touch {}/$REGENT_HOST_ID' }}\n",
            dir.display()
        ))
        .unwrap(),
    ]);

    let reports = inventory
        .run_runbook(&RunbookCall::new("mark"), &CancellationToken::new())
        .await;

    assert_eq!(reports.len(), 2);
    for id in ["a", "b"] {
        assert!(reports[id].as_ref().unwrap().succeeded());
        assert!(dir.join(id).exists());
    }
    let missing = inventory
        .run_runbook(&RunbookCall::new("nowhere"), &CancellationToken::new())
        .await;
    assert!(missing.values().all(|report| report.is_err()));
    let _ = std::fs::remove_dir_all(&dir);
}
