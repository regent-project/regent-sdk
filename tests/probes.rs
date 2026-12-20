//! Probes, `HttpCheck` / `TcpCheck` / `CommandCheck` / `ProbeCheck` and `Liveness` (D63)
//! run on localhost through the POSIX script (needs `curl`, `bash` and
//! `timeout`).

use std::time::{Duration, Instant};

use regent_sdk::attribute::probe::liveness::Liveness;
use regent_sdk::attribute::probe::{CommandProbe, HttpProbe, Probe, TcpProbe, run_probes};
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::{
    Become, DesiredState, LocalTransport, ManagedHost, ManagedHostBuilder, WhichUser,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A server answering `/ok` (200, "all good"), `/down` (503) and
/// `/slow` (200 after 3 s).
async fn http_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buffer[..n]),
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let (status, body) = if request.starts_with("GET /ok ") {
                    ("200 OK", "all good")
                } else if request.starts_with("GET /slow ") {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    ("200 OK", "late")
                } else {
                    ("503 Service Unavailable", "down")
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
            });
        }
    });
    port
}

async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn host() -> ManagedHost {
    let mut builder = ManagedHostBuilder::new(
        "local",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    builder.set_host_lock(None);
    let mut host = builder.build(None).await.unwrap();
    host.connect().await.unwrap();
    host
}

async fn probe(probes: &[Probe]) -> Vec<(bool, String)> {
    let mut transport = LocalTransport::from(WhichUser::CurrentUser);
    run_probes(
        probes,
        Duration::from_secs(5),
        &mut transport,
        &None,
        &Become::None,
        &None,
    )
    .await
    .unwrap()
    .into_iter()
    .map(|result| (result.success, result.detail))
    .collect()
}

#[tokio::test]
async fn every_kind_of_probe_runs_on_the_host() {
    let port = http_server().await;
    let closed = closed_port().await;
    let base = format!("http://127.0.0.1:{port}");
    let results = probe(&[
        Probe::Http(HttpProbe::new(&format!("{base}/ok"))),
        Probe::Http(HttpProbe::new(&format!("{base}/ok")).with_body("all good")),
        Probe::Http(HttpProbe::new(&format!("{base}/ok")).with_body("nope")),
        Probe::Http(HttpProbe::new(&format!("{base}/down"))),
        Probe::Http(HttpProbe::new(&format!("{base}/down")).with_status(&[503])),
        Probe::Http(HttpProbe::new(&format!("http://127.0.0.1:{closed}/"))),
        Probe::Tcp(TcpProbe::new("127.0.0.1", port)),
        Probe::Tcp(TcpProbe::new("127.0.0.1", closed)),
        Probe::Command(CommandProbe::new("echo fine")),
        Probe::Command(CommandProbe::new("echo 'it broke' >&2; exit 3")),
    ])
    .await;
    let expected = [
        (true, "status 200"),
        (true, "status 200"),
        (false, "status 200, the body lacks the expected text"),
        (false, "status 503"),
        (true, "status 503"),
        (false, ""),
        (true, "connected"),
        (false, ""),
        (true, "fine"),
        (false, "exit 3: it broke"),
    ];
    for (index, ((success, detail), (want_success, want_detail))) in
        results.iter().zip(expected).enumerate()
    {
        assert_eq!(*success, want_success, "probe {index}: {detail}");
        if !want_detail.is_empty() {
            assert_eq!(detail, want_detail, "probe {index}");
        } else {
            assert!(!detail.is_empty(), "probe {index} says why it failed");
        }
    }
}

#[tokio::test]
async fn probes_run_in_parallel_and_time_out() {
    let port = http_server().await;
    let started = Instant::now();
    let results = probe(&[
        Probe::Command(CommandProbe::new("sleep 2")),
        Probe::Command(CommandProbe::new("sleep 2")),
        Probe::Command(CommandProbe::new("sleep 10").with_timeout(Duration::from_secs(1))),
        Probe::Http(
            HttpProbe::new(&format!("http://127.0.0.1:{port}/slow"))
                .with_timeout(Duration::from_secs(1)),
        ),
    ])
    .await;
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    assert!(results[0].0 && results[1].0, "{results:?}");
    assert_eq!(
        results[2],
        (false, "exit 124: timed out after 1s".to_string())
    );
    assert_eq!(results[3], (false, "timed out after 1s".to_string()));
}

#[tokio::test]
async fn a_failing_check_leaves_the_apply_non_compliant_not_failed() {
    let port = http_server().await;
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: app answers
    Become: !None
    Detail: !HttpCheck {{ Url: 'http://127.0.0.1:{port}/down', Status: [200] }}
  - Name: listens
    Become: !None
    Detail: !TcpCheck {{ Host: 127.0.0.1, Port: {port} }}
  - Name: runs
    Become: !None
    Detail: !CommandCheck {{ Cmd: 'true' }}
"#
    ))
    .unwrap();
    let mut host = host().await;

    let assessed = host.assess_compliance(&state, false).await.unwrap();
    assert!(assessed.is_non_compliant(), "{assessed:?}");

    let applied = host.apply_desired_state(&state).await.unwrap();
    assert!(applied.is_non_compliant(), "{applied:?}");
    let left: Vec<_> = applied
        .attributes()
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(left, ["app answers"], "{applied:?}");
    let output = applied.attributes()[0].check_output.as_deref().unwrap();
    assert!(output.contains("status 503"), "{output}");
}

#[tokio::test]
async fn passing_checks_are_compliant() {
    let port = http_server().await;
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: app answers
    Become: !None
    Detail: !HttpCheck {{ Url: 'http://127.0.0.1:{port}/ok', Body: all good }}
  - Name: runs
    Become: !None
    Detail: !CommandCheck {{ Cmd: 'test -d /' }}
"#
    ))
    .unwrap();
    let mut host = host().await;
    let status = host.apply_desired_state(&state).await.unwrap();
    assert!(status.is_compliant(), "{status:?}");
}

#[tokio::test]
async fn liveness_rules_count_successes() {
    let port = http_server().await;
    let ok = || Probe::Http(HttpProbe::new(&format!("http://127.0.0.1:{port}/ok")));
    let down = || Probe::Http(HttpProbe::new(&format!("http://127.0.0.1:{port}/down")));
    let mut transport = LocalTransport::from(WhichUser::CurrentUser);
    for (liveness, holds) in [
        (Liveness::any_of(vec![down(), ok()]), true),
        (Liveness::any_of(vec![down(), down()]), false),
        (Liveness::all_of(vec![ok(), down()]), false),
        (Liveness::min_success(2, vec![ok(), down(), ok()]), true),
        (Liveness::min_success(2, vec![ok(), down(), down()]), false),
    ] {
        let outcome = liveness
            .probe(&mut transport, &None, &Become::None, &None)
            .await
            .unwrap();
        assert_eq!(outcome.holds(), holds, "{}", outcome.summary());
    }
}

#[tokio::test]
async fn a_probe_check_holds_when_any_database_answers() {
    let port = http_server().await;
    let state = |second: &str| {
        DesiredState::from_raw_yaml(&format!(
            r#"---
Attributes:
  - Name: app answers on one database at least
    Become: !None
    Detail: !ProbeCheck
      AnyOf:
        - !Http {{ Url: 'http://127.0.0.1:{port}/down', Status: [200] }}
        - !Http {{ Url: 'http://127.0.0.1:{port}/{second}', Status: [200] }}
      Timeout: 5s
"#
        ))
        .unwrap()
    };
    let mut host = host().await;

    let one_answers = host.assess_compliance(&state("ok"), false).await.unwrap();
    assert!(one_answers.is_compliant(), "{one_answers:?}");

    let none_answers = host.assess_compliance(&state("down"), false).await.unwrap();
    assert!(none_answers.is_non_compliant(), "{none_answers:?}");
    let applied = host.apply_desired_state(&state("down")).await.unwrap();
    assert!(applied.is_non_compliant(), "{applied:?}");
}
