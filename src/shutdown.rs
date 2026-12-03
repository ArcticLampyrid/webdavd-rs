//! Graceful shutdown.
//!
//! - [`Signals`] receives the signals that stop the server.
//! - A [`ShutdownController`] makes one [`Shutdown`] handle for each task
//!   (accept loop or connection). [`ShutdownController::start`] tells all
//!   tasks that the shutdown has started.
//! - [`Draining`] then waits until all handles are dropped.
//!
//! One `watch` channel does both: its value tells the handles that the
//! shutdown has started, and each handle is a receiver, thus the channel
//! counts the handles.

use std::future::Future;
use std::io;

use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::watch;

/// Makes the [`Shutdown`] handles, then starts the shutdown.
///
/// Drop without [`start`](Self::start) also tells the tasks to stop, but
/// then nothing waits for them.
pub struct ShutdownController {
    started: watch::Sender<bool>,
}

impl ShutdownController {
    pub fn new() -> ShutdownController {
        ShutdownController {
            started: watch::Sender::new(false),
        }
    }

    /// Makes the handle of a new task.
    pub fn handle(&self) -> Shutdown {
        Shutdown {
            started: self.started.subscribe(),
        }
    }

    /// Tells all tasks that the shutdown has started.
    ///
    /// From now on, a new handle is always a clone of a handle that is not
    /// dropped yet. Thus, when all handles are dropped, no task is left and
    /// no new task can start.
    pub fn start(self) -> Draining {
        self.started.send_replace(true);
        Draining {
            started: self.started,
        }
    }
}

/// A shutdown that has started, and that waits for the [`Shutdown`] handles.
pub struct Draining {
    started: watch::Sender<bool>,
}

impl Draining {
    /// Number of handles that are not dropped yet.
    pub fn open_handles(&self) -> usize {
        self.started.receiver_count()
    }

    /// Waits until all handles are dropped. Cancel-safe.
    pub async fn drained(&self) {
        self.started.closed().await
    }
}

/// A task that the shutdown waits for. Clone it for each new task, and keep
/// it until the task ends.
#[derive(Clone)]
pub struct Shutdown {
    started: watch::Receiver<bool>,
}

impl Shutdown {
    /// Runs `task` until the shutdown starts. Returns `None` if the shutdown
    /// starts before `task` completes. Does not run `task` if the shutdown
    /// has already started.
    pub async fn until_started<T>(&mut self, task: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.started() => None,
            output = task => Some(output),
        }
    }

    async fn started(&mut self) {
        // An error means that the controller was dropped.
        let _ = self.started.wait_for(|&started| started).await;
    }
}

/// Receives SIGINT and SIGTERM.
pub struct Signals {
    interrupt: Signal,
    terminate: Signal,
}

impl Signals {
    /// Installs the signal handlers. From now on, the signals do not stop the
    /// process.
    pub fn new() -> io::Result<Signals> {
        Ok(Signals {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    /// Waits for the next signal, and returns its name.
    pub async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.interrupt.recv() => "SIGINT",
            _ = self.terminate.recv() => "SIGTERM",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::time::Duration;

    use super::*;
    use crate::testutil::within;

    #[tokio::test]
    async fn tasks_run_until_the_shutdown_starts() {
        let controller = ShutdownController::new();
        let mut task = controller.handle();
        assert_eq!(task.until_started(ready(1)).await, Some(1));

        let _draining = controller.start();
        assert_eq!(within(task.until_started(pending::<()>())).await, None);
        // Also a task that is ready, and a handle made after the start.
        assert_eq!(task.until_started(ready(1)).await, None);
        assert_eq!(task.clone().until_started(ready(1)).await, None);
    }

    #[tokio::test]
    async fn drains_when_all_handles_are_dropped() {
        let controller = ShutdownController::new();
        let accept_loop = controller.handle();
        let connection = accept_loop.clone();
        let draining = controller.start();
        assert_eq!(draining.open_handles(), 2);

        drop(accept_loop);
        assert_eq!(draining.open_handles(), 1);
        let drained = tokio::time::timeout(Duration::from_millis(50), draining.drained());
        assert!(drained.await.is_err());

        drop(connection);
        within(draining.drained()).await;
        assert_eq!(draining.open_handles(), 0);
    }

    #[tokio::test]
    async fn dropped_controller_stops_the_tasks() {
        let controller = ShutdownController::new();
        let mut task = controller.handle();
        drop(controller);
        assert_eq!(within(task.until_started(pending::<()>())).await, None);
    }
}
