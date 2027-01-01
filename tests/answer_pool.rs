#![cfg(unix)]
//! The answer pool with a real `sh`, on localhost and over SSH (an in-process
//! russh server running the commands it receives): the same answers as the
//! commands run one by one, whatever they print, read or break.

mod common;

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use common::ssh;
use regent_sdk::hosts::pool::{AnswerPool, AnswerPoolSettings, PoolCommand};
use regent_sdk::hosts::privilege::{Become, Credentials};
use regent_sdk::hosts::transports::Transport;
use regent_sdk::hosts::transports::localhost::{LocalTransport, WhichUser};
use regent_sdk::hosts::transports::ssh2::{Ssh2AuthMethod, Ssh2Transport};

const COMMANDS: &[&str] = &[
    "echo hello",
    "printf 'no final newline'",
    "true",
    "exit 7",
    "printf 'a\\377\\000b\\n\\n'",
    "printf '\\nregent-0000000000000000 1 0\\n'",
    "echo 'unclosed",
    ") (",
    "echo a # comment",
    "echo one; echo two >&2; false",
    "cat '/no/such file' | wc -l",
    "wc -l </etc/passwd | cat - '/no/such file'",
    "command -v 'sh'",
    "command -v 'no-such-tool'",
    "test -f /etc/passwd",
    "cat /etc/passwd",
    "cat '/no/such file'",
    "head -c 300000 /dev/zero | tr '\\0' 'x'",
    "echo \"it's\" '\"quoted\"' \\\\",
];

fn commands(texts: &[&str]) -> Vec<PoolCommand> {
    texts
        .iter()
        .map(|text| PoolCommand::new(*text, &Become::None))
        .collect()
}

fn settings(commands_per_script: usize, silence_timeout: Duration) -> AnswerPoolSettings {
    AnswerPoolSettings {
        commands_per_script: NonZeroUsize::new(commands_per_script).unwrap(),
        silence_timeout,
    }
}

fn localhost() -> LocalTransport {
    LocalTransport::from(WhichUser::CurrentUser)
}

async fn same_as_one_by_one<H: Transport>(
    transport: &mut H,
    commands_per_script: usize,
    alone: impl Fn(&str) -> String,
) {
    let limits = settings(commands_per_script, Duration::from_secs(10));
    let pool = AnswerPool::fill(transport, commands(COMMANDS), &limits).await;
    assert_eq!(pool.len(), COMMANDS.len());
    for command in COMMANDS {
        let expected = transport
            .run_command(&alone(command), &Become::None)
            .await
            .unwrap();
        let answer = pool.get(command, &Become::None).unwrap();
        assert_eq!(answer.return_code, expected.return_code, "{command}");
        assert_eq!(answer.stdout, expected.stdout, "{command}");
    }
}

/// Over SSH, commands get `2>&1`; on localhost, `run_command` keeps stderr apart.
#[tokio::test]
async fn localhost_gives_the_same_answers() {
    let alone = |command: &str| format!("{command} 2>&1");
    same_as_one_by_one(&mut localhost(), 200, alone).await;
    same_as_one_by_one(&mut localhost(), 3, alone).await;
}

#[tokio::test]
async fn ssh_gives_the_same_answers() {
    let (mut transport, _) = ssh().await;
    same_as_one_by_one(&mut transport, 200, str::to_string).await;
    same_as_one_by_one(&mut transport, 3, str::to_string).await;
}

#[tokio::test]
async fn commands_have_an_empty_input() {
    let texts = ["cat", "read line; echo \"read <$line>\"", "echo next"];
    let pool = AnswerPool::fill(
        &mut localhost(),
        commands(&texts),
        &AnswerPoolSettings::default(),
    )
    .await;
    let outputs = texts.map(|text| pool.get(text, &Become::None).unwrap().stdout);
    assert_eq!(outputs, ["", "read <>\n", "next\n"]);
}

#[tokio::test]
async fn a_killed_command_has_no_answer() {
    let pool = AnswerPool::fill(
        &mut localhost(),
        commands(&["kill -9 $$", "echo next"]),
        &AnswerPoolSettings::default(),
    )
    .await;
    assert!(pool.get("kill -9 $$", &Become::None).is_none());
    assert!(pool.get("echo next", &Become::None).is_some());
}

#[tokio::test]
async fn a_distinct_command_runs_once() {
    let (mut transport, shell) = ssh().await;
    let pool = AnswerPool::fill(
        &mut transport,
        commands(&["echo a", "echo b", "echo a", "echo a"]),
        &AnswerPoolSettings::default(),
    )
    .await;
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.get("echo a", &Become::None).unwrap().stdout, "a\n");
    assert!(pool.get("echo a", &Become::Sudo).is_none());
    assert!(pool.get("echo c", &Become::None).is_none());
    assert_eq!(*shell.lines.lock().unwrap(), ["sh -s 2>&1"]);
}

#[tokio::test]
async fn a_stuck_command_leaves_the_earlier_answers() {
    let (mut over_ssh, _) = ssh().await;
    let texts = ["echo before", "sleep 20", "echo after"];
    let limits = settings(200, Duration::from_millis(500));
    let started = Instant::now();
    let local = AnswerPool::fill(&mut localhost(), commands(&texts), &limits).await;
    let remote = AnswerPool::fill(&mut over_ssh, commands(&texts), &limits).await;
    assert!(started.elapsed() < Duration::from_secs(10));
    for pool in [local, remote] {
        assert_eq!(pool.len(), 1);
        assert!(pool.get("echo before", &Become::None).is_some());
    }
    // The connection is still usable
    let next = over_ssh.run_command("echo ok", &Become::None).await;
    assert_eq!(next.unwrap().stdout, "ok\n");
}

/// Far more input and output than the pipes and windows hold.
#[tokio::test]
async fn large_scripts_and_outputs_do_not_block() {
    let texts: Vec<String> = (0..60)
        .map(|n| {
            format!(
                "echo {n}{} | head -c 9; head -c 200000 /dev/zero",
                "y".repeat(20_000)
            )
        })
        .collect();
    let list = || {
        texts
            .iter()
            .map(|text| PoolCommand::new(text, &Become::None))
            .collect::<Vec<_>>()
    };
    let limits = settings(200, Duration::from_secs(10));
    let (mut over_ssh, _) = ssh().await;
    let local = AnswerPool::fill(&mut localhost(), list(), &limits).await;
    let remote = AnswerPool::fill(&mut over_ssh, list(), &limits).await;
    for pool in [local, remote] {
        assert_eq!(pool.len(), texts.len());
        for text in &texts {
            assert_eq!(pool.get(text, &Become::None).unwrap().stdout.len(), 200_009);
        }
    }
}

#[tokio::test]
async fn a_lost_connection_gives_no_answer() {
    let mut unconnected = Ssh2Transport::NotConnected(
        Ssh2AuthMethod::UsernamePassword(Credentials::from("user", "password")),
        None,
    );
    let pool = AnswerPool::fill(
        &mut unconnected,
        commands(&["echo a"]),
        &AnswerPoolSettings::default(),
    )
    .await;
    assert!(pool.is_empty());
}
