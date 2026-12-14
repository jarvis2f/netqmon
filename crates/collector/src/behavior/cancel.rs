use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;

/// Cheap synchronous probes during CPU work, plus a wakeup for idle workers.
#[derive(Clone)]
pub(crate) struct CancellationToken(Arc<Signal>);

struct Signal {
    stopped: AtomicBool,
    wake: watch::Sender<()>,
}

impl CancellationToken {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Signal {
            stopped: AtomicBool::new(false),
            wake: watch::channel(()).0,
        }))
    }

    pub(crate) fn cancel(&self) {
        self.0.stopped.store(true, Ordering::Release);
        self.0.wake.send_replace(());
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.0.stopped.load(Ordering::Acquire)
    }

    pub(super) async fn cancelled(&self) {
        let mut wake = self.0.wake.subscribe();
        if !self.is_cancelled() {
            let _ = wake.changed().await;
        }
    }
}
