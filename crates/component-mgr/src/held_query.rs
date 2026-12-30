//! The engine's calls into a component that holds its content itself
//! ([`HeldContent`], [`OwnSwitch`]), each with a time limit: the component is
//! behind a link, and a caller must not wait for it without end.
//!
//! A call runs on a thread of its own, never on the caller's. One that is
//! given up goes on in the component until it returns; what it then returns is
//! dropped, and no other call is made meanwhile (see [`Calls::before`]).

use std::sync::{mpsc, Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use machine_mgr::{
    BankActivator, HeldCallContext, HeldContent, HeldContentError, HeldPart, HeldReport, OwnSwitch,
    HELD_HOLDS_LIMIT, HELD_OPERATION_LIMIT, HELD_STATUS_LIMIT, HELD_STORE_MANIFEST_LIMIT,
};
use nv_store::types::Bank;

/// A call into the component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    Running,
    /// `report`, with `running` in the same question.
    Report,
    Holds,
    StoreManifest,
    Switch,
    Commit,
    Rollback,
}

impl Call {
    fn name(self) -> &'static str {
        match self {
            Call::Running => "running",
            Call::Report => "report",
            Call::Holds => "holds",
            Call::StoreManifest => "store_manifest",
            Call::Switch => "switch",
            Call::Commit => "commit",
            Call::Rollback => "rollback",
        }
    }

    /// Whether it changes the component, rather than asks it something.
    fn is_operation(self) -> bool {
        !matches!(self, Call::Running | Call::Report | Call::Holds)
    }
}

/// How long each call is waited for: by default what the contract tells the
/// component, whose own bounds are taken from it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// `running` and `report`.
    pub(crate) status: Duration,
    /// `holds`, per part.
    pub(crate) holds: Duration,
    pub(crate) store_manifest: Duration,
    /// `switch`, `commit` and `rollback`.
    pub(crate) operation: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            status: HELD_STATUS_LIMIT,
            holds: HELD_HOLDS_LIMIT,
            store_manifest: HELD_STORE_MANIFEST_LIMIT,
            operation: HELD_OPERATION_LIMIT,
        }
    }
}

impl Limits {
    fn of(&self, call: Call) -> Duration {
        match call {
            Call::Running | Call::Report => self.status,
            Call::Holds => self.holds,
            Call::StoreManifest => self.store_manifest,
            Call::Switch | Call::Commit | Call::Rollback => self.operation,
        }
    }
}

/// A call the component has not returned from.
#[derive(Debug, Clone, Copy)]
struct Outstanding {
    call: Call,
    /// When it has had its whole limit in the component: nothing waits for it
    /// any longer. Its own caller may have given up before, having waited for
    /// its turn.
    until: Instant,
}

/// The calls one component has not returned from.
#[derive(Default)]
struct Calls {
    question: Option<Outstanding>,
    operation: Option<Outstanding>,
}

impl Calls {
    fn slot(&mut self, call: Call) -> &mut Option<Outstanding> {
        if call.is_operation() {
            &mut self.operation
        } else {
            &mut self.question
        }
    }

    /// The call that must return before `call` is made: any other one, except
    /// that an operation does not wait for `running` or `report`. Those only
    /// read the component's records, and a status poll that hangs must not
    /// hold up an update or its verdict.
    fn before(&self, call: Call) -> Option<Outstanding> {
        let question = self
            .question
            .filter(|q| !call.is_operation() || q.call == Call::Holds);
        self.operation.or(question)
    }

    /// Until when `call` waits its turn for `before`: until that has had its
    /// limit. `None` for a question behind an operation, which may take long.
    fn waits(call: Call, before: Outstanding) -> Option<Instant> {
        (call.is_operation() || !before.call.is_operation()).then_some(before.until)
    }
}

type Component = (Mutex<Calls>, Condvar);
type Known = (Weak<dyn BankActivator>, Arc<Component>);

/// The calls under way, per activator: every provider built with the same one
/// calls the same component.
static COMPONENTS: Mutex<Vec<Known>> = Mutex::new(Vec::new());

fn component_of(activator: &Arc<dyn BankActivator>) -> Arc<Component> {
    let mut all = COMPONENTS.lock().expect("held components poisoned");
    all.retain(|(known, _)| known.strong_count() > 0);
    let this = Arc::downgrade(activator);
    if let Some((_, component)) = all.iter().find(|(known, _)| known.ptr_eq(&this)) {
        return component.clone();
    }
    let component = Arc::<Component>::default();
    all.push((this, component.clone()));
    component
}

/// What a call returned, a panic included: dropped, it frees the call's slot
/// and gives the caller the answer, in one step under the lock. The caller
/// that has its answer finds the slot free, and one that finds no answer
/// finds the slot still its call's.
struct Returned<T> {
    component: Arc<Component>,
    call: Call,
    /// The error of a panic until the call has returned.
    given: Option<Result<T, HeldContentError>>,
    answer: mpsc::Sender<Result<T, HeldContentError>>,
}

impl<T> Drop for Returned<T> {
    fn drop(&mut self) {
        let mut calls = self.component.0.lock().expect("held calls poisoned");
        *calls.slot(self.call) = None;
        if let Some(given) = self.given.take() {
            let _ = self.answer.send(given);
        }
        drop(calls);
        self.component.1.notify_all();
    }
}

/// Run `wait`, which blocks, without holding up the other tasks of a tokio
/// worker it is called on. A current-thread runtime has no other worker to
/// hand them to: there it holds them up.
fn off_worker<T>(wait: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|rt| rt.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(wait),
        _ => wait(),
    }
}

/// The held content of one component as the engine calls it: the component's
/// own, every call through [`ask`](Self::ask).
pub(crate) struct HeldQuery {
    activator: Arc<dyn BankActivator>,
    component: Arc<Component>,
    pub(crate) limits: Limits,
}

impl HeldQuery {
    /// `None` for an activator without held content.
    pub(crate) fn new(activator: &Arc<dyn BankActivator>) -> Option<Self> {
        activator.held_content()?;
        Some(Self {
            activator: activator.clone(),
            component: component_of(activator),
            limits: Limits::default(),
        })
    }

    /// Make `call`, which is `question`, waiting at most its limit, its turn
    /// included; `question` passes on to the component the deadline this makes.
    /// Not returned by then is `NotInTime`. A call that has to
    /// come after it waits until it has returned or has had its whole limit in
    /// the component; from then on it is `NotInTime` at once. One whose turn
    /// comes after its own limit is not made.
    pub(crate) fn ask<T: Send + 'static>(
        &self,
        call: Call,
        question: impl FnOnce(&dyn HeldContent, HeldCallContext) -> Result<T, HeldContentError>
            + Send
            + 'static,
    ) -> Result<T, HeldContentError> {
        off_worker(|| self.ask_blocking(call, question))
    }

    fn ask_blocking<T: Send + 'static>(
        &self,
        call: Call,
        question: impl FnOnce(&dyn HeldContent, HeldCallContext) -> Result<T, HeldContentError>
            + Send
            + 'static,
    ) -> Result<T, HeldContentError> {
        let name = call.name();
        let limit = self.limits.of(call);
        let deadline = Instant::now() + limit;
        let left = || deadline.saturating_duration_since(Instant::now());
        let (calls, changed) = &*self.component;
        {
            let mut calls = calls.lock().expect("held calls poisoned");
            while let Some(before) = calls.before(call) {
                let wait = Calls::waits(call, before)
                    .map(|until| {
                        until
                            .min(deadline)
                            .saturating_duration_since(Instant::now())
                    })
                    .filter(|wait| !wait.is_zero());
                let Some(wait) = wait else {
                    return Err(HeldContentError::NotInTime(format!(
                        "`{name}` not called, the component has not returned from `{}`",
                        before.call.name()
                    )));
                };
                calls = changed
                    .wait_timeout(calls, wait)
                    .expect("held calls poisoned")
                    .0;
            }
            // The call before it can return just as this one's wait times out.
            if left().is_zero() {
                return Err(HeldContentError::NotInTime(format!(
                    "`{name}` not called, its turn came after {limit:?}"
                )));
            }
            *calls.slot(call) = Some(Outstanding {
                call,
                until: Instant::now() + limit,
            });
        }
        let (answer, answered) = mpsc::channel();
        let returned = Returned {
            component: self.component.clone(),
            call,
            given: Some(Err(HeldContentError::Unavailable(format!(
                "`{name}` panicked in the component"
            )))),
            answer,
        };
        let activator = self.activator.clone();
        let spawned = std::thread::Builder::new()
            .name("held-query".into())
            .spawn(move || {
                let mut returned = returned;
                let given = match activator.held_content() {
                    Some(content) => question(content, HeldCallContext::until(deadline)),
                    None => Err(HeldContentError::Unavailable("no held content".into())),
                };
                returned.given = Some(given);
            });
        if let Err(e) = spawned {
            return Err(HeldContentError::Unavailable(format!(
                "`{name}` not called: {e}"
            )));
        }
        if let Ok(given) = answered.recv_timeout(left()) {
            return given;
        }
        let _calls = calls.lock().expect("held calls poisoned");
        if let Ok(given) = answered.try_recv() {
            return given;
        }
        Err(HeldContentError::NotInTime(format!(
            "no answer to `{name}` within {limit:?}"
        )))
    }
}

/// The switch of `content`, on the asking thread.
fn switch_of(content: &dyn HeldContent) -> Result<&dyn OwnSwitch, HeldContentError> {
    content
        .switch()
        .ok_or_else(|| HeldContentError::Unavailable("no switch".into()))
}

/// The engine's own calls come in without a limit: each gets its limit here.
impl HeldContent for HeldQuery {
    fn holds(&self, part: &HeldPart, _: HeldCallContext) -> Result<bool, HeldContentError> {
        let part = part.clone();
        self.ask(Call::Holds, move |c, ctx| c.holds(&part, ctx))
    }

    fn report(&self, _: HeldCallContext) -> Result<HeldReport, HeldContentError> {
        self.ask(Call::Report, |c, ctx| c.report(ctx))
    }

    fn store_manifest(&self, manifest: &[u8], _: HeldCallContext) -> Result<(), HeldContentError> {
        let manifest = manifest.to_vec();
        self.ask(Call::StoreManifest, move |c, ctx| {
            c.store_manifest(&manifest, ctx)
        })
    }

    fn switch(&self) -> Option<&dyn OwnSwitch> {
        self.activator.held_content()?.switch()?;
        Some(self)
    }

    fn running(&self, _: HeldCallContext) -> Result<Option<Bank>, HeldContentError> {
        self.ask(Call::Running, |c, ctx| c.running(ctx.for_running()))
    }
}

/// As for [`HeldContent`].
impl OwnSwitch for HeldQuery {
    fn running(&self, _: HeldCallContext) -> Result<Bank, HeldContentError> {
        self.ask(Call::Running, |c, ctx| {
            switch_of(c)?.running(ctx.for_running())
        })
    }

    fn switch(&self, to: Bank, _: HeldCallContext) -> Result<(), HeldContentError> {
        self.ask(Call::Switch, move |c, ctx| switch_of(c)?.switch(to, ctx))
    }

    fn commit(&self, _: HeldCallContext) -> Result<(), HeldContentError> {
        self.ask(Call::Commit, |c, ctx| switch_of(c)?.commit(ctx))
    }

    fn rollback(&self, to: Bank, _: HeldCallContext) -> Result<(), HeldContentError> {
        self.ask(Call::Rollback, move |c, ctx| {
            switch_of(c)?.rollback(to, ctx)
        })
    }
}
