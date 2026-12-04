//! The Ansible engine end to end on localhost (feature `ansible`): a Git
//! repository with one role, assessed, applied, assessed again.
//!
//! Needs `ansible-playbook` (ansible-core ≥ 2.15) and `git`. Ignored by default:
//!
//! ```text
//! REGENT_TEST_ANSIBLE_DIR=/path/to/venv/bin cargo test -F ansible --test ansible_engine -- --ignored
//! ```
//! (`REGENT_TEST_ANSIBLE_DIR`: folder of `ansible-playbook`; default: `PATH`.)
#![cfg(all(feature = "ansible", unix))]

use regent_sdk::engine::ansible::{AnsibleLayer, AnsibleSettings, AnsibleSource, AnsibleState};
use regent_sdk::engine::{EngineKind, EngineSettings, StepStatus};
use regent_sdk::hosts::live::{LiveEvent, LiveSink};
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::state::compliance::HostStatus;
use regent_sdk::{CancellationToken, ManagedHostBuilder, Mode, RegentTask};
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

/// A repository with `ansible/roles/demo`: a file to write, and a `command`
/// task (skipped by check mode). Returns (repo, commit).
fn repository(root: &Path) -> (PathBuf, String) {
    let repo = root.join("repo");
    let tasks = repo.join("ansible/roles/demo/tasks");
    std::fs::create_dir_all(&tasks).unwrap();
    let slow = repo.join("ansible/roles/slow");
    std::fs::create_dir_all(slow.join("tasks")).unwrap();
    std::fs::create_dir_all(slow.join("handlers")).unwrap();
    std::fs::write(
        slow.join("tasks/main.yml"),
        "- name: write first\n  ansible.builtin.copy:\n    dest: \"{{ slow_dir }}/first\"\n    content: first\n  notify: write handled\n\
         - name: wait\n  ansible.builtin.command: sleep 3\n\
         - name: write second\n  ansible.builtin.copy:\n    dest: \"{{ slow_dir }}/second\"\n    content: second\n",
    )
    .unwrap();
    std::fs::write(
        slow.join("handlers/main.yml"),
        "- name: write handled\n  ansible.builtin.copy:\n    dest: \"{{ slow_dir }}/handled\"\n    content: handled\n",
    )
    .unwrap();
    std::fs::write(
        tasks.join("main.yml"),
        "- name: write the demo file\n  ansible.builtin.copy:\n    dest: \"{{ demo_dest }}\"\n    content: \"{{ demo_text }}\\n\"\n    mode: \"0644\"\n\
         - name: say hello\n  ansible.builtin.command: echo hello\n  changed_when: false\n",
    )
    .unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "demo"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    (repo, commit)
}

#[tokio::test]
#[ignore = "needs ansible-core and git"]
async fn assess_apply_assess_on_localhost() {
    let root = std::env::temp_dir().join(format!("regent-ansible-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let (repo, commit) = repository(&root);
    let dest = root.join("demo.txt");

    let state = AnsibleState {
        source: AnsibleSource {
            repo: repo.display().to_string(),
            revision: commit,
            path: Some("ansible".to_string()),
            credentials: None,
        },
        stack: vec![
            AnsibleLayer {
                role: "demo".to_string(),
                vars: serde_json::from_value(serde_json::json!({
                    "demo_dest": dest.display().to_string(),
                    "demo_text": "base",
                }))
                .unwrap(),
            },
            AnsibleLayer {
                role: "demo".to_string(),
                vars: serde_json::from_value(serde_json::json!({ "demo_text": "override" }))
                    .unwrap(),
            },
        ],
    };
    let settings = EngineSettings {
        ansible: AnsibleSettings {
            program_dir: std::env::var_os("REGENT_TEST_ANSIBLE_DIR").map(PathBuf::from),
            cache_dir: root.join("cache"),
            ..AnsibleSettings::default()
        },
    };
    let builder = ManagedHostBuilder::new(
        "localhost-test",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );

    let run = |mode| {
        let mut task = RegentTask::from(builder.clone(), state.clone(), mode);
        task.set_engine_settings(settings.clone());
        task
    };

    // 1. Assess: the file is missing; the command task is not checked
    let (sink, mut updates) = LiveSink::channel(1024);
    let mut task = run(Mode::Assess);
    task.enable_live(Some(sink));
    let report = task.run(None).await;
    task.disable_live();
    drop(task);
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert_eq!(report.engine().unwrap().kind, EngineKind::Ansible);
    assert!(
        report
            .engine()
            .unwrap()
            .version
            .starts_with("ansible-core ")
    );
    assert!(status.is_non_compliant(), "{status:?}");
    // the role is listed twice: it runs once, with the merged vars
    assert_eq!(status.all_remediations().len(), 1, "{status:?}");
    assert_eq!(status.unchecked(), ["demo : say hello"]);
    assert!(!dest.exists(), "check mode changed the host");

    let mut statuses = Vec::new();
    while let Ok(update) = updates.try_recv() {
        if let LiveEvent::StepFinished {
            index: _,
            status,
            change: _,
            outcome: _,
        } = update.event
        {
            statuses.push(status);
        }
    }
    assert!(statuses.contains(&StepStatus::WouldChange), "{statuses:?}");
    assert!(
        statuses.contains(&StepStatus::SkippedInCheck),
        "{statuses:?}"
    );

    // 2. Apply: written, with the last layer's value
    let report = run(Mode::Apply).run(None).await;
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert!(status.is_remediated(), "{status:?}");
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "override\n");

    // 3. Assess again: nothing to change, but the command task stays unchecked
    let report = run(Mode::Assess).run(None).await;
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert!(
        matches!(status.state, HostStatus::PartiallyAssessed),
        "{status:?}"
    );
    assert_eq!(status.unchecked(), ["demo : say hello"]);

    // A branch name is not a revision
    let mut moving = state.clone();
    moving.source.revision = "main".to_string();
    let mut task = RegentTask::from(builder.clone(), moving, Mode::Assess);
    task.set_engine_settings(settings.clone());
    let report = task.run(None).await;
    assert!(
        matches!(
            report.error(),
            Some(regent_sdk::RegentError::ContentUnavailable(_))
        ),
        "{:?}",
        report.outcome()
    );

    // Cancelled while `wait` runs: it ends, `write second` never starts, the
    // notified handler still runs
    let slow_dir = root.join("slow");
    std::fs::create_dir_all(&slow_dir).unwrap();
    let slow = AnsibleState {
        source: state.source.clone(),
        stack: vec![AnsibleLayer {
            role: "slow".to_string(),
            vars: serde_json::from_value(
                serde_json::json!({ "slow_dir": slow_dir.display().to_string() }),
            )
            .unwrap(),
        }],
    };
    let (sink, mut updates) = LiveSink::channel(1024);
    let mut task = RegentTask::from(builder.clone(), slow, Mode::Apply);
    task.set_engine_settings(settings.clone());
    task.enable_live(Some(sink));
    let cancel = CancellationToken::new();
    let canceller = {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let mut statuses = Vec::new();
            while let Some(update) = updates.recv().await {
                if matches!(&update.event, LiveEvent::StepStarted { index: _, name } if name.ends_with("wait"))
                {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    cancel.cancel();
                }
                if let LiveEvent::StepFinished {
                    index: _,
                    status,
                    change: _,
                    outcome: _,
                } = update.event
                {
                    statuses.push(status);
                }
            }
            statuses
        })
    };
    let report = task.run_with_cancellation(None, cancel).await;
    drop(task);
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert!(status.is_cancelled(), "{status:?}");
    assert!(slow_dir.join("first").exists());
    assert!(
        slow_dir.join("handled").exists(),
        "the notified handler did not run"
    );
    assert!(
        !slow_dir.join("second").exists(),
        "a task started after the cancellation"
    );
    let statuses = canceller.await.unwrap();
    // facts, write first, wait, write handled
    assert_eq!(
        statuses,
        [
            StepStatus::Ok,
            StepStatus::Changed,
            StepStatus::Changed,
            StepStatus::Changed
        ]
    );

    std::fs::remove_dir_all(&root).unwrap();
}

/// One module call (`EngineState::AnsibleModule`): no repository, Check then Run.
#[tokio::test]
#[ignore = "needs ansible-playbook"]
async fn module_call_on_localhost() {
    use regent_sdk::engine::ansible::AnsibleModuleCall;

    let root = std::env::temp_dir().join(format!("regent-ansible-module-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let dest = root.join("motd");
    let call: AnsibleModuleCall = serde_json::from_value(serde_json::json!({
        "Module": "ansible.builtin.copy",
        "Args": { "dest": dest.display().to_string(), "content": "hello\n" },
    }))
    .unwrap();
    let settings = EngineSettings {
        ansible: AnsibleSettings {
            program_dir: std::env::var_os("REGENT_TEST_ANSIBLE_DIR").map(PathBuf::from),
            cache_dir: root.join("cache"),
            ..AnsibleSettings::default()
        },
    };
    let builder = ManagedHostBuilder::new(
        "localhost-test",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    let run = |call: &AnsibleModuleCall, mode| {
        let mut task = RegentTask::from(builder.clone(), call.clone(), mode);
        task.set_engine_settings(settings.clone());
        task
    };

    let report = run(&call, Mode::Assess).run(None).await;
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert_eq!(report.engine().unwrap().kind, EngineKind::Ansible);
    assert!(status.is_non_compliant(), "{status:?}");
    assert!(!dest.exists(), "check mode changed the host");

    let report = run(&call, Mode::Apply).run(None).await;
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert!(status.is_remediated(), "{status:?}");
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "hello\n");

    let report = run(&call, Mode::Assess).run(None).await;
    assert!(report.host_status().unwrap().is_compliant());

    // ansible-console's line form, free-form args
    let line = AnsibleModuleCall::from_line(&format!("shell echo hi > {}/line", root.display()), false)
        .unwrap();
    let report = run(&line, Mode::Apply).run(None).await;
    assert!(
        report.host_status().unwrap_or_else(|| panic!("{:?}", report.error())).is_remediated()
    );
    assert_eq!(std::fs::read_to_string(root.join("line")).unwrap(), "hi\n");

    std::fs::remove_dir_all(&root).unwrap();
}
