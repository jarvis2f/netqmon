use std::{
    env,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use netqmon_classifier_client::{
    ClassifierClient, ClassifierClientConfig, ClassifierClientError, PROTOCOL_VERSION,
    QualityResult, QualityStream, QualityWindow,
};

const INSTALLATION_ID: &str = "12345678-9abc-def0-1234-56789abcdef0";
const GATEWAY_ID: &str = "11111111-2222-4333-8444-555555555555";
const WINDOW_STEP_SECONDS: i64 = 10;

#[test]
#[ignore = "requires NETQMON_TEST_QUALITY_SOCKET for the disposable classifier peer fixture"]
fn quality_peer() {
    let socket = env::var_os("NETQMON_TEST_QUALITY_SOCKET")
        .expect("NETQMON_TEST_QUALITY_SOCKET must name the disposable classifier peer socket");
    assert!(
        !socket.is_empty(),
        "NETQMON_TEST_QUALITY_SOCKET must not be empty"
    );
    let client = ClassifierClient::new(ClassifierClientConfig {
        socket_path: PathBuf::from(socket),
        ..ClassifierClientConfig::default()
    })
    .expect("create classifier client");

    let health = client.health().expect("health handshake with quality peer");
    assert!(
        health.ready,
        "quality peer is not ready: {:?}",
        health.detail
    );
    assert!(
        client.supports_quality_pro(),
        "quality peer must offer quality_pro_v1"
    );
    assert!(!client.v1_fallback(), "quality peer must negotiate IPC v1");
    assert_eq!(client.negotiated_protocol_version(), PROTOCOL_VERSION);

    let bucket_start = aligned_bucket_start();
    let results = client
        .evaluate_quality_congestion(
            INSTALLATION_ID.to_owned(),
            vec![quality_stream(None, bucket_start)],
        )
        .expect("initial quality evaluation");
    assert_eq!(results.len(), 1, "expected one quality result per stream");
    let checkpoint = results[0].checkpoint.clone();
    assert!(
        !checkpoint.is_empty(),
        "quality peer returned an empty checkpoint"
    );

    let replay = client
        .evaluate_quality_congestion(
            INSTALLATION_ID.to_owned(),
            vec![quality_stream(Some(checkpoint.clone()), bucket_start)],
        )
        .expect("replaying the same window with its checkpoint should succeed");
    assert_eq!(
        replay.len(),
        1,
        "expected one quality result for the replayed stream"
    );
    assert!(
        replay[0].events.is_empty(),
        "replayed window should not emit events: {:?}",
        replay[0].events
    );
    assert!(
        replay[0].removed_event_ids.is_empty(),
        "replayed window should not remove events: {:?}",
        replay[0].removed_event_ids
    );
    assert_eq!(
        replay[0].checkpoint, checkpoint,
        "replaying the same window should return the same checkpoint"
    );

    let tampered = tamper_checkpoint(&checkpoint);
    assert_ne!(tampered, checkpoint);
    let rejected = client.evaluate_quality_congestion(
        INSTALLATION_ID.to_owned(),
        vec![quality_stream(
            Some(tampered),
            bucket_start + WINDOW_STEP_SECONDS,
        )],
    );
    assert_invalid_checkpoint(rejected, "tampered checkpoint");
}

fn aligned_bucket_start() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_secs();
    let seconds = i64::try_from(seconds).expect("current Unix time fits in i64");
    seconds - seconds.rem_euclid(WINDOW_STEP_SECONDS)
}

fn quality_stream(checkpoint: Option<String>, bucket_start: i64) -> QualityStream {
    assert_eq!(
        bucket_start.rem_euclid(WINDOW_STEP_SECONDS),
        0,
        "quality windows must be 10-second aligned"
    );
    QualityStream {
        gateway_id: GATEWAY_ID.to_owned(),
        path_id: "wan".to_owned(),
        family: "ipv4".to_owned(),
        direction: "upload".to_owned(),
        checkpoint,
        windows: vec![QualityWindow {
            bucket_start,
            utilization_permille: Some(900),
            rtt_ms: Some(180),
            target_count: 2,
            elevated_targets: 1,
            target_rtts: vec![(0x0102_0304_0506_0708, 24), (0x1112_1314_1516_1718, 180)],
            qdisc_drops: 4,
            retransmits: 12,
            gap: false,
            route_changed: false,
        }],
    }
}

fn tamper_checkpoint(checkpoint: &str) -> String {
    let (index, character) = checkpoint
        .char_indices()
        .find(|(_, character)| character.is_ascii_alphanumeric())
        .expect("checkpoint token has an alphanumeric byte to tamper");
    let replacement = if character == 'A' { "B" } else { "A" };
    let mut tampered = checkpoint.to_owned();
    tampered.replace_range(index..=index, replacement);
    tampered
}

fn assert_invalid_checkpoint(
    result: Result<Vec<QualityResult>, ClassifierClientError>,
    context: &str,
) {
    match result {
        Err(ClassifierClientError::Server { code, message }) => {
            assert_eq!(
                code, "invalid_quality_checkpoint",
                "{context} was rejected with unexpected code {code}: {message}"
            );
        }
        Err(other) => panic!("{context}: expected invalid_quality_checkpoint, got {other:?}"),
        Ok(_) => panic!("{context}: quality peer accepted the request"),
    }
}
