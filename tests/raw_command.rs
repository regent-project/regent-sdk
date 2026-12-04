//! Raw commands (`hosts::raw`) on localhost: a real pseudo-terminal, output
//! bytes untouched, exit status, signals, timeout and cancellation.
#![cfg(unix)]

use std::time::Duration;

use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::{
    CancellationToken, ManagedHost, ManagedHostBuilder, PtySize, RawExit, RawOptions, RawResult,
    RawStop,
};

async fn localhost() -> ManagedHost {
    ManagedHostBuilder::new(
        "local",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    )
    .build(None)
    .await
    .unwrap()
}

async fn run(line: &str, options: RawOptions) -> (RawResult, Vec<u8>) {
    let mut host = localhost().await;
    let mut output = Vec::new();
    let result = host
        .run_raw(
            line,
            &options,
            &mut |bytes| output.extend_from_slice(bytes),
            CancellationToken::new(),
        )
        .await;
    (result, output)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test]
async fn output_bytes_are_untouched() {
    let (result, output) = run(
        r"printf 'x\377y\033[31mred\033[0m\n'",
        RawOptions::default(),
    )
    .await;
    assert_eq!(result.outcome.unwrap(), RawExit::Status(0));
    // invalid UTF-8 and escape sequences kept; the terminal turns \n into \r\n
    assert!(
        contains(&output, b"x\xffy\x1b[31mred\x1b[0m\r\n"),
        "{output:?}"
    );
    assert_eq!(result.output_bytes, output.len() as u64);
    assert_eq!(result.host_id, "local");
}

#[tokio::test]
async fn runs_in_a_terminal_of_the_given_size() {
    let options = RawOptions {
        pty: PtySize {
            cols: 132,
            rows: 41,
        },
        ..RawOptions::default()
    };
    let (result, output) = run("test -t 0 && test -t 1 && stty size && echo $TERM", options).await;
    assert!(result.succeeded(), "{:?}", result.outcome);
    let text = String::from_utf8_lossy(&output);
    assert!(text.contains("41 132"), "{text}");
    assert!(text.contains("xterm-256color"), "{text}");
}

#[tokio::test]
async fn stdout_and_stderr_share_the_stream_in_order() {
    let (result, output) = run("echo one; echo two >&2; echo three", RawOptions::default()).await;
    assert!(result.succeeded());
    assert_eq!(String::from_utf8_lossy(&output), "one\r\ntwo\r\nthree\r\n");
}

#[tokio::test]
async fn exit_status_is_reported() {
    let (result, _) = run("exit 3", RawOptions::default()).await;
    assert_eq!(result.outcome.unwrap(), RawExit::Status(3));
    assert_eq!(result.stopped, None);
}

#[tokio::test]
async fn a_timeout_interrupts_the_command() {
    let options = RawOptions {
        timeout: Duration::from_millis(300),
        interrupt_grace: Duration::from_secs(5),
        ..RawOptions::default()
    };
    let started = std::time::Instant::now();
    let (result, _) = run("sleep 30", options).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(result.stopped, Some(RawStop::TimedOut));
    // Ctrl+C: sleep killed by SIGINT, or a shell reporting 128 + 2
    match result.outcome.unwrap() {
        RawExit::Signal(signal) => assert_eq!(signal, "INT"),
        RawExit::Status(status) => assert_eq!(status, 130),
        RawExit::Closed => panic!("closed instead of interrupted"),
    }
}

#[tokio::test]
async fn a_command_ignoring_ctrl_c_is_hung_up_after_the_grace() {
    let options = RawOptions {
        timeout: Duration::from_millis(200),
        interrupt_grace: Duration::from_millis(300),
        ..RawOptions::default()
    };
    let started = std::time::Instant::now();
    let (result, _) = run("trap '' INT; sleep 30", options).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(result.stopped, Some(RawStop::TimedOut));
    assert!(!result.succeeded());
}

#[tokio::test]
async fn cancellation_interrupts_the_command() {
    let mut host = localhost().await;
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        trigger.cancel();
    });
    let result = host
        .run_raw("sleep 30", &RawOptions::default(), &mut |_| {}, cancel)
        .await;
    assert_eq!(result.stopped, Some(RawStop::Cancelled));
}

#[tokio::test]
async fn a_raw_run_can_be_spawned() {
    let handle = tokio::spawn(async {
        let mut host = localhost().await;
        host.run_raw(
            "true",
            &RawOptions::default(),
            &mut |_| {},
            CancellationToken::new(),
        )
        .await
    });
    assert!(handle.await.unwrap().succeeded());
}
