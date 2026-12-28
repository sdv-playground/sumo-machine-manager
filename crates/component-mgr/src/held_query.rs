//! A question to a component that holds its content itself, asked with a time
//! limit: the component is behind a link, and a caller must not wait for it
//! without end.

use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use machine_mgr::{BankActivator, HeldContent, HeldContentError};

/// How long a component is waited for.
const DEFAULT_LIMIT: Duration = Duration::from_secs(10);

/// The one question a component is asked at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Free,
    /// Being asked; its caller waits.
    Asking,
    /// Still being asked; its caller has given up.
    Overrun,
}

/// Asks one component, on a thread of its own; never two at a time.
pub(crate) struct HeldQuery {
    slot: Arc<(Mutex<Slot>, Condvar)>,
    pub(crate) limit: Duration,
}

impl Default for HeldQuery {
    fn default() -> Self {
        Self {
            slot: Arc::new((Mutex::new(Slot::Free), Condvar::new())),
            limit: DEFAULT_LIMIT,
        }
    }
}

/// Frees the slot when the asking thread is done with it, a panic included.
struct Done(Arc<(Mutex<Slot>, Condvar)>);

impl Drop for Done {
    fn drop(&mut self) {
        *self.0 .0.lock().expect("held query poisoned") = Slot::Free;
        self.0 .1.notify_all();
    }
}

impl HeldQuery {
    /// Ask the held content of `activator`, waiting at most
    /// [`limit`](Self::limit), for another caller's question before it
    /// included. No answer by then is `Unavailable`, and so is every question
    /// until the component has answered the overdue one; what it then answers
    /// is dropped.
    pub(crate) fn ask<T: Send + 'static>(
        &self,
        activator: Arc<dyn BankActivator>,
        question: impl FnOnce(&dyn HeldContent) -> Result<T, HeldContentError> + Send + 'static,
    ) -> Result<T, HeldContentError> {
        let unavailable = |why: &str| Err(HeldContentError::Unavailable(why.into()));
        let deadline = Instant::now() + self.limit;
        let left = || deadline.saturating_duration_since(Instant::now());
        let (slot, changed) = &*self.slot;
        {
            let (mut slot, _) = changed
                .wait_timeout_while(slot.lock().expect("held query poisoned"), left(), |slot| {
                    *slot == Slot::Asking
                })
                .expect("held query poisoned");
            if *slot != Slot::Free {
                return unavailable("asked before, no answer yet");
            }
            *slot = Slot::Asking;
        }
        let (answer, answered) = mpsc::channel();
        let done = Done(self.slot.clone());
        let spawned = std::thread::Builder::new()
            .name("held-query".into())
            .spawn(move || {
                let _done = done;
                // Dropped before the slot is free: an empty channel means the
                // slot is still this question's.
                let answer = answer;
                let given = match activator.held_content() {
                    Some(content) => question(content),
                    None => Err(HeldContentError::Unavailable("no held content".into())),
                };
                let _ = answer.send(given);
            });
        if let Err(e) = spawned {
            return unavailable(&format!("not asked: {e}"));
        }
        match answered.recv_timeout(left()) {
            Ok(given) => given,
            Err(mpsc::RecvTimeoutError::Disconnected) => unavailable("asking it panicked"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut slot = slot.lock().expect("held query poisoned");
                match answered.try_recv() {
                    Ok(given) => given,
                    Err(mpsc::TryRecvError::Disconnected) => unavailable("asking it panicked"),
                    Err(mpsc::TryRecvError::Empty) => {
                        *slot = Slot::Overrun;
                        changed.notify_all();
                        unavailable(&format!("no answer within {:?}", self.limit))
                    }
                }
            }
        }
    }
}
