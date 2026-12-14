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
            inventory: None,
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
        playbook: None,
        vars: serde_json::Map::new(),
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
        playbook: None,
        vars: serde_json::Map::new(),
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

/// A team's repository as it is (D48): its inventory and groups, `group_vars`
/// and `host_vars`, a vault-encrypted var, a playbook and a role stack.
#[tokio::test]
#[ignore = "needs ansible-core and git"]
async fn existing_repository_on_localhost() {
    use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder, SecretReference};

    const VAULT_PASSWORD: &str = "vault-pa55word";
    let root = std::env::temp_dir().join(format!("regent-ansible-repo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let repo = root.join("repo");
    for dir in ["inventory/group_vars", "host_vars", "roles/show/tasks"] {
        std::fs::create_dir_all(repo.join(dir)).unwrap();
    }
    std::fs::write(
        repo.join("inventory/hosts.yml"),
        "all:\n  children:\n    webservers:\n      hosts:\n        localhost-test:\n          ansible_host: 192.0.2.1\n        other-host:\n          ansible_host: 192.0.2.2\n",
    )
    .unwrap();

    // `secret_text`, encrypted with the vault password
    let password_file = root.join("vault-password");
    std::fs::write(&password_file, VAULT_PASSWORD).unwrap();
    let ansible_vault = match std::env::var_os("REGENT_TEST_ANSIBLE_DIR") {
        Some(dir) => PathBuf::from(dir).join("ansible-vault"),
        None => PathBuf::from("ansible-vault"),
    };
    let encrypted = Command::new(ansible_vault)
        .args(["encrypt_string", "--vault-password-file"])
        .arg(&password_file)
        .args(["from-vault", "--name", "secret_text"])
        .output()
        .expect("ansible-vault");
    assert!(encrypted.status.success(), "{encrypted:?}");
    std::fs::remove_file(&password_file).unwrap();
    let mut group_vars = String::from("group_text: from-group\n");
    group_vars.push_str(&String::from_utf8(encrypted.stdout).unwrap());
    std::fs::write(repo.join("inventory/group_vars/webservers.yml"), group_vars).unwrap();
    std::fs::write(
        repo.join("host_vars/localhost-test.yml"),
        "host_text: from-host\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("site.yml"),
        "- hosts: webservers\n  gather_facts: false\n  tasks:\n    - name: write\n      ansible.builtin.copy:\n        dest: \"{{ out }}\"\n        content: \"{{ group_text }} {{ host_text }} {{ secret_text }} {{ inventory_hostname }}\\n\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("roles/show/tasks/main.yml"),
        "- name: write\n  ansible.builtin.copy:\n    dest: \"{{ out }}\"\n    content: \"{{ group_text }} {{ host_text }} {{ group_names | join(',') }}\\n\"\n",
    )
    .unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "team repository"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);

    // SAFETY: set once, before any thread of this test reads it
    unsafe { std::env::set_var("REGENT_ANSIBLE_TEST_VAULT", VAULT_PASSWORD) };
    let env = SecretProvider::env_var("env");
    let pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&env)
        .build()
        .unwrap();
    let settings = EngineSettings {
        ansible: AnsibleSettings {
            program_dir: std::env::var_os("REGENT_TEST_ANSIBLE_DIR").map(PathBuf::from),
            cache_dir: root.join("cache"),
            vault_password: Some(SecretReference::from_provider(
                "REGENT_ANSIBLE_TEST_VAULT",
                &env,
            )),
            ..AnsibleSettings::default()
        },
    };
    let builder = ManagedHostBuilder::new(
        "localhost-test",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    let source = AnsibleSource {
        repo: repo.display().to_string(),
        revision: commit,
        path: None,
        credentials: None,
        inventory: Some("inventory/hosts.yml".to_string()),
    };
    let run = |state: &AnsibleState| {
        let mut task = RegentTask::from(builder.clone(), state.clone(), Mode::Apply);
        task.set_engine_settings(settings.clone());
        task
    };

    // The playbook: limited to this host, which the inventory puts in
    // `webservers`; the vault password never shows
    let out = root.join("playbook.txt");
    let playbook = AnsibleState {
        source: source.clone(),
        stack: Vec::new(),
        playbook: Some("site.yml".to_string()),
        vars: serde_json::from_value(serde_json::json!({ "out": out.display().to_string() }))
            .unwrap(),
    };
    let report = run(&playbook).run(Some(pool.clone())).await;
    let status = report
        .host_status()
        .unwrap_or_else(|| panic!("{:?}", report.error()));
    assert!(status.is_remediated(), "{status:?}");
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "from-group from-host from-vault localhost-test\n"
    );
    assert!(!format!("{report:?}").contains(VAULT_PASSWORD));

    // A role stack: same groups and vars (`host_vars` of the content folder)
    let out = root.join("roles.txt");
    let roles = AnsibleState {
        source: source.clone(),
        stack: vec![AnsibleLayer {
            role: "show".to_string(),
            vars: serde_json::from_value(serde_json::json!({ "out": out.display().to_string() }))
                .unwrap(),
        }],
        playbook: None,
        vars: serde_json::Map::new(),
    };
    let report = run(&roles).run(Some(pool.clone())).await;
    assert!(
        report
            .host_status()
            .unwrap_or_else(|| panic!("{:?}", report.error()))
            .is_remediated()
    );
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "from-group from-host webservers\n"
    );

    // Without the vault password, the encrypted var fails the run
    let mut no_vault = settings.clone();
    no_vault.ansible.vault_password = None;
    let mut task = RegentTask::from(builder.clone(), playbook.clone(), Mode::Apply);
    task.set_engine_settings(no_vault);
    let report = task.run(Some(pool)).await;
    assert!(
        report.host_status().is_none_or(|status| status.is_failed()),
        "{:?}",
        report.outcome()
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
    let line =
        AnsibleModuleCall::from_line(&format!("shell echo hi > {}/line", root.display()), false)
            .unwrap();
    let report = run(&line, Mode::Apply).run(None).await;
    assert!(
        report
            .host_status()
            .unwrap_or_else(|| panic!("{:?}", report.error()))
            .is_remediated()
    );
    assert_eq!(std::fs::read_to_string(root.join("line")).unwrap(), "hi\n");

    std::fs::remove_dir_all(&root).unwrap();
}
