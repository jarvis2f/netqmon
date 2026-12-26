use super::transport::Queue;
use netqmon_protocol::v1::QualitySettings;
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    time::Duration,
};

const PATH: &str = "/var/run/netqmon-quality.status";
pub(super) fn describe(s: &QualitySettings) -> String {
    let mut out = format!("enabled={} active={}", s.enabled, s.active_enabled);
    for t in &s.targets {
        out.push_str(&format!(
            "\nquality target={} family={} method={} path={} enabled={}",
            t.id,
            t.family,
            t.method,
            t.path,
            s.active_enabled && t.enabled
        ));
    }
    out
}
pub(super) fn read() -> Option<String> {
    let meta = fs::symlink_metadata(PATH).ok()?;
    if !meta.is_file()
        || meta.len() > 4096
        || meta.modified().ok()?.elapsed().ok()? > Duration::from_secs(35)
    {
        return None;
    }
    fs::read_to_string(PATH).ok()
}
fn publish(s: &QualitySettings, q: &Queue) -> io::Result<()> {
    let temp = format!("{PATH}.{}", std::process::id());
    let mut file = fs::OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(&temp)?;
    let result = writeln!(file, "queue_drops={} {}", q.drops(), describe(s))
        .and_then(|()| fs::rename(&temp, PATH));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
pub(super) async fn report(s: &QualitySettings, q: &Queue) {
    loop {
        let _ = publish(s, q);
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}
pub(super) fn clear() {
    let _ = fs::remove_file(PATH);
}

#[cfg(test)]
mod tests {
    use super::describe;
    use netqmon_protocol::v1::{QualitySettings, QualityTarget};

    #[test]
    fn describe_lists_targets_and_active_state() {
        let settings = QualitySettings {
            enabled: true,
            active_enabled: true,
            targets: vec![
                QualityTarget {
                    id: "t1".to_owned(),
                    family: "ipv4".to_owned(),
                    method: "tcp".to_owned(),
                    path: "wan".to_owned(),
                    enabled: true,
                    ..Default::default()
                },
                QualityTarget {
                    id: "t2".to_owned(),
                    family: "ipv6".to_owned(),
                    method: "icmp".to_owned(),
                    path: "lan".to_owned(),
                    enabled: false,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            describe(&settings),
            "enabled=true active=true\n\
quality target=t1 family=ipv4 method=tcp path=wan enabled=true\n\
quality target=t2 family=ipv6 method=icmp path=lan enabled=false"
        );

        let disabled = QualitySettings {
            enabled: false,
            active_enabled: false,
            targets: vec![QualityTarget {
                id: "t1".to_owned(),
                family: "ipv4".to_owned(),
                method: "tcp".to_owned(),
                path: "wan".to_owned(),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            describe(&disabled),
            "enabled=false active=false\n\
quality target=t1 family=ipv4 method=tcp path=wan enabled=false"
        );
    }
}
