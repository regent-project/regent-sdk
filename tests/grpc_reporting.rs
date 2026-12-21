//! End-to-end test of the `Reporting` gRPC service (feature `grpc`): an
//! in-process server and client exchange a RegentTaskReport and a live view,
//! a desired state stream, and work on the agent channel.
#![cfg(feature = "grpc")]

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use regent_sdk::proto;
use regent_sdk::proto::grpc::reporting::reporting_client::ReportingClient;
use regent_sdk::proto::grpc::reporting::reporting_server::{Reporting, ReportingServer};
use regent_sdk::proto::grpc::tonic::{self, Request, Response, Status};
use regent_sdk::state::compliance::ManagedHostStatus;
use regent_sdk::task::{Mode, RegentTaskReport};
use regent_sdk::{Runbook, RunbookCall};

#[derive(Default, Clone)]
struct Collector {
    received: Arc<Mutex<Vec<proto::ReportRunRequest>>>,
    live: Arc<Mutex<Vec<proto::LiveUpdate>>>,
    answers: Arc<Mutex<Vec<proto::AgentMessage>>>,
}

type Stream<T> = Pin<Box<dyn tokio_stream::Stream<Item = Result<T, Status>> + Send>>;

const REVISION: &str = "rev-1";

#[tonic::async_trait]
impl Reporting for Collector {
    async fn report_run(
        &self,
        request: Request<proto::ReportRunRequest>,
    ) -> Result<Response<proto::ReportRunResponse>, Status> {
        self.received.lock().unwrap().push(request.into_inner());
        Ok(Response::new(proto::ReportRunResponse::new()))
    }

    async fn report_live(
        &self,
        request: Request<tonic::Streaming<proto::ReportLiveRequest>>,
    ) -> Result<Response<proto::ReportLiveResponse>, Status> {
        let mut stream = request.into_inner();
        let mut accepted = 0;
        while let Some(batch) = stream.message().await? {
            let mut live = self.live.lock().unwrap();
            for update in batch.updates() {
                live.push(update.to_owned());
                accepted += 1;
            }
        }
        let mut response = proto::ReportLiveResponse::new();
        response.set_accepted(accepted);
        Ok(Response::new(response))
    }

    async fn enroll(
        &self,
        _request: Request<proto::EnrollRequest>,
    ) -> Result<Response<proto::EnrollResponse>, Status> {
        Err(Status::unimplemented("no built-in CA in this test"))
    }

    async fn renew_certificate(
        &self,
        _request: Request<proto::RenewCertificateRequest>,
    ) -> Result<Response<proto::RenewCertificateResponse>, Status> {
        Err(Status::unimplemented("no built-in CA in this test"))
    }

    type WatchDesiredStateStream = Stream<proto::DesiredStateUpdate>;

    async fn watch_desired_state(
        &self,
        request: Request<proto::WatchDesiredStateRequest>,
    ) -> Result<Response<Self::WatchDesiredStateStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        if request.get_ref().effective_revision() != REVISION {
            let mut assignment = proto::AssignmentState::new();
            assignment.set_assignment("git/web");
            assignment.set_revision("a1");
            assignment.set_engine_state_json(r#"{"Embedded":{"Attributes":[]}}"#);
            assignment.set_runbooks_json(runbooks_json().as_str());
            let mut update = proto::DesiredStateUpdate::new();
            update.set_effective_revision(REVISION);
            update.assignments_mut().push(assignment);
            update.set_run_log_max_bytes(1024);
            tx.send(Ok(update)).await.unwrap();
        }
        // The stream stays open while the sender lives
        tokio::spawn(async move {
            tx.closed().await;
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    type ChannelStream = Stream<proto::GatewayMessage>;

    async fn channel(
        &self,
        request: Request<tonic::Streaming<proto::AgentMessage>>,
    ) -> Result<Response<Self::ChannelStream>, Status> {
        let mut incoming = request.into_inner();
        let hello = incoming
            .message()
            .await?
            .filter(|message| message.has_hello())
            .ok_or_else(|| Status::invalid_argument("the first message must be a Hello"))?;
        let mut message = proto::GatewayMessage::new();
        if hello.hello().accepts_tasks() {
            let mut task = proto::RunTask::new();
            task.set_key("run:c1:web-01:git/web");
            task.set_mode("Apply");
            task.set_runbooks_json(runbooks_json().as_str());
            task.set_runbook_json(
                serde_json::to_string(&RunbookCall::new("recycle"))
                    .unwrap()
                    .as_str(),
            );
            message.set_run_task(task);
        } else if hello.hello().accepts_raw() {
            let mut raw = proto::RunRaw::new();
            raw.set_key("repl:s1:c1:web-01");
            raw.set_command("uptime");
            raw.set_timeout_ms(60_000);
            message.set_run_raw(raw);
        } else {
            return Err(Status::failed_precondition("no work accepted"));
        }
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(message)).await.unwrap();
        let answers = self.answers.clone();
        tokio::spawn(async move {
            while let Ok(Some(message)) = incoming.message().await {
                let done = message.has_done() || message.has_raw_done();
                answers.lock().unwrap().push(message);
                if done {
                    break;
                }
            }
            drop(tx);
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }
}

fn runbooks_json() -> String {
    let runbook = Runbook::from_yaml(
        "Name: recycle\nFrom: Host\nActions:\n  - Detail: !Command { Cmd: 'true' }\n",
    )
    .unwrap();
    serde_json::to_string(&vec![runbook]).unwrap()
}

async fn serve() -> (Collector, std::net::SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let collector = Collector::default();
    let server = tonic::transport::Server::builder()
        .add_service(ReportingServer::new(collector.clone()))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener));
    tokio::spawn(server);
    (collector, address)
}

#[tokio::test]
async fn report_run_reaches_the_collector() {
    let (collector, address) = serve().await;

    let started_at = Utc::now();
    let result = RegentTaskReport::from(
        "key-1".to_string(),
        "web-01".to_string(),
        Mode::Assess,
        started_at,
        started_at,
        Ok(ManagedHostStatus::compliant()),
    );
    let mut reporter = proto::ReporterInfo::new();
    reporter.set_agent("test");
    reporter.labels_mut().insert("env", "prod");
    reporter.set_source_repo("https://git.example/infra.git");
    reporter.set_desired_state_json(r#"{"Attributes":[]}"#);
    let mut request = proto::ReportRunRequest::new();
    request.set_report(result.to_proto());
    request.set_reporter(reporter);

    let mut client = ReportingClient::connect(format!("http://{address}"))
        .await
        .unwrap();
    client.report_run(request).await.unwrap();

    let received = collector.received.lock().unwrap();
    assert_eq!(received.len(), 1);
    let back = RegentTaskReport::from_proto(&received[0].report().to_owned()).unwrap();
    assert_eq!(back.idempotency_key(), "key-1");
    assert_eq!(back.host_id(), "web-01");
    assert!(back.host_status().unwrap().is_compliant());
    assert_eq!(received[0].reporter().agent(), "test");
    let reporter = received[0].reporter();
    assert_eq!(
        reporter.labels().get("env").map(|v| v.to_string()),
        Some("prod".to_string())
    );
    assert_eq!(reporter.source_repo(), "https://git.example/infra.git");
    assert_eq!(reporter.desired_state_json(), r#"{"Attributes":[]}"#);
}

#[tokio::test]
async fn report_live_streams_batches_and_run_log_travels_with_the_outcome() {
    use regent_sdk::hosts::live::{LiveEvent, LiveUpdate, OutputStream, RunLog};
    let (collector, address) = serve().await;
    let update = |seq| LiveUpdate {
        run_id: "key-1".into(),
        host_id: "web-01".into(),
        mode: Mode::Apply,
        seq,
        at: Utc::now(),
        event: LiveEvent::Output {
            exec_id: 1,
            stream: OutputStream::Stdout,
            line: format!("line {seq}"),
        },
    };
    let batches: Vec<proto::ReportLiveRequest> = (0..3)
        .map(|batch| {
            let mut request = proto::ReportLiveRequest::new();
            for seq in 1..=2 {
                request
                    .updates_mut()
                    .push(update(batch * 2 + seq).to_proto());
            }
            request
        })
        .collect();
    let mut client = ReportingClient::connect(format!("http://{address}"))
        .await
        .unwrap();
    let response = client
        .report_live(tokio_stream::iter(batches))
        .await
        .unwrap();
    assert_eq!(response.get_ref().accepted(), 6);
    {
        let live = collector.live.lock().unwrap();
        let seqs: Vec<u64> = live
            .iter()
            .map(|u| LiveUpdate::from_proto(u).unwrap().seq)
            .collect();
        assert_eq!(seqs, (1..=6).collect::<Vec<_>>());
    }

    let mut log = RunLog::new(0);
    log.push(update(1));
    let started_at = Utc::now();
    let result = RegentTaskReport::from(
        "key-1".to_string(),
        "web-01".to_string(),
        Mode::Apply,
        started_at,
        started_at,
        Ok(ManagedHostStatus::compliant()),
    );
    let mut request = proto::ReportRunRequest::new();
    request.set_report(result.to_proto());
    request.set_run_log(log.to_proto());
    client.report_run(request).await.unwrap();
    let received = collector.received.lock().unwrap();
    let back = RunLog::from_proto(&received[0].run_log().to_owned()).unwrap();
    assert_eq!(back.updates().len(), 1);
}

#[tokio::test]
async fn the_desired_state_stream_resumes_from_a_revision() {
    let (_collector, address) = serve().await;
    let mut client = ReportingClient::connect(format!("http://{address}"))
        .await
        .unwrap();

    let mut stream = client
        .watch_desired_state(proto::WatchDesiredStateRequest::new())
        .await
        .unwrap()
        .into_inner();
    let update = stream.message().await.unwrap().unwrap();
    assert_eq!(update.effective_revision(), REVISION);
    assert_eq!(update.assignments().len(), 1);
    let assignment = update.assignments().get(0).unwrap();
    assert_eq!(assignment.assignment(), "git/web");
    let state: regent_sdk::EngineState =
        serde_json::from_str(&assignment.engine_state_json().to_string()).unwrap();
    assert!(matches!(state, regent_sdk::EngineState::Embedded(_)));
    let runbooks: Vec<Runbook> =
        serde_json::from_str(&assignment.runbooks_json().to_string()).unwrap();
    assert_eq!(runbooks[0].name, "recycle");
    assert!(!update.has_pause());

    // Up to date: nothing comes
    let mut request = proto::WatchDesiredStateRequest::new();
    request.set_effective_revision(REVISION);
    let mut stream = client
        .watch_desired_state(request)
        .await
        .unwrap()
        .into_inner();
    let nothing =
        tokio::time::timeout(std::time::Duration::from_millis(200), stream.message()).await;
    assert!(nothing.is_err(), "an update came for the current revision");
}

#[tokio::test]
async fn the_channel_carries_tasks_and_answers() {
    let (collector, address) = serve().await;
    let mut client = ReportingClient::connect(format!("http://{address}"))
        .await
        .unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let mut hello = proto::Hello::new();
    hello.set_accepts_tasks(true);
    hello.set_concurrency(4);
    let mut message = proto::AgentMessage::new();
    message.set_hello(hello);
    tx.send(message).await.unwrap();
    let mut incoming = client
        .channel(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();

    let work = incoming.message().await.unwrap().unwrap();
    assert!(work.has_run_task());
    let key = work.run_task().key().to_string();
    assert_eq!(work.run_task().mode(), "Apply");
    let call: RunbookCall =
        serde_json::from_str(&work.run_task().runbook_json().to_string()).unwrap();
    assert_eq!(call.name, "recycle");
    let runbooks: Vec<Runbook> =
        serde_json::from_str(&work.run_task().runbooks_json().to_string()).unwrap();
    assert_eq!(runbooks.len(), 1);

    let mut accepted = proto::Accepted::new();
    accepted.set_key(&key);
    let mut message = proto::AgentMessage::new();
    message.set_accepted(accepted);
    tx.send(message).await.unwrap();
    let mut done = proto::Done::new();
    done.set_key(&key);
    let mut message = proto::AgentMessage::new();
    message.set_done(done);
    tx.send(message).await.unwrap();

    // The collector ends its side once the work is done
    assert!(incoming.message().await.unwrap().is_none());
    let answers = collector.answers.lock().unwrap();
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0].accepted().key().to_string(), key);
    assert_eq!(answers[1].done().key().to_string(), key);
}

#[tokio::test]
async fn the_channel_carries_raw_commands_and_their_end() {
    use regent_sdk::hosts::raw::{RawExit, RawResult};

    let (collector, address) = serve().await;
    let mut client = ReportingClient::connect(format!("http://{address}"))
        .await
        .unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let mut hello = proto::Hello::new();
    hello.set_accepts_raw(true);
    let mut message = proto::AgentMessage::new();
    message.set_hello(hello);
    tx.send(message).await.unwrap();
    let mut incoming = client
        .channel(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();

    let work = incoming.message().await.unwrap().unwrap();
    assert!(work.has_run_raw());
    let key = work.run_raw().key().to_string();
    assert_eq!(work.run_raw().command().to_string(), "uptime");

    let mut accepted = proto::Accepted::new();
    accepted.set_key(&key);
    let mut message = proto::AgentMessage::new();
    message.set_accepted(accepted);
    tx.send(message).await.unwrap();
    let mut output = proto::RawOutput::new();
    output.set_key(&key);
    output.set_seq(1);
    output.set_data(b" 10:00:00 up 3 days\r\n".as_slice());
    let mut message = proto::AgentMessage::new();
    message.set_raw_output(output);
    tx.send(message).await.unwrap();
    let now = Utc::now();
    let result = RawResult {
        host_id: "web-01".to_string(),
        started_at: now,
        finished_at: now,
        outcome: Ok(RawExit::Status(0)),
        stopped: None,
        output_bytes: 21,
        terminal_refused: true,
    };
    let mut done = proto::RawDone::new();
    done.set_key(&key);
    done.set_result(result.to_proto());
    let mut message = proto::AgentMessage::new();
    message.set_raw_done(done);
    tx.send(message).await.unwrap();

    assert!(incoming.message().await.unwrap().is_none());
    let answers = collector.answers.lock().unwrap();
    assert_eq!(answers.len(), 3);
    assert_eq!(answers[1].raw_output().seq(), 1);
    let end = answers[2].raw_done();
    assert_eq!(end.key().to_string(), key);
    let back = RawResult::from_proto(&end.result().to_owned()).unwrap();
    assert_eq!(back.outcome.unwrap(), RawExit::Status(0));
    assert_eq!(back.output_bytes, 21);
    assert!(back.terminal_refused);
}
