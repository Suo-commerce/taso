//! One owner per Vessel (D115, spec rev. 42).
//!
//! Before rev. 42 a Vessel was handled by whoever opened it: a run, the
//! decider, the verifiers' waiting list and the TTL pass, each with its own
//! steps, arbitrated by a map that a run waited on every 20 ms.  Here a
//! Vessel the Warden holds has exactly one **owner**: a thread that alone
//! touches it.  Every caller asks the owner, and the owner answers in the
//! order it was asked.
//!
//! The owner knows nothing of storage, the coordinator or runc: what it does
//! to its Vessel is a [`Hold`], so its rules are driven here by a stand-in,
//! as the supervisor's are by `RunVessel`'s.  The rules:
//!
//! - **One opening.**  The Vessel is opened by [`Hold::open`], the one
//!   opening and recovery step (D115 step 5), the first time anything needs
//!   it, and stays open (A-4 (a)) until it is closed.  The opening is told
//!   what needs it ([`Opening`]): a run, or the request itself, since one
//!   request opens differently (only the TTL pass may open a Vessel whose
//!   purge is committed, to finish it, §6.7).  An open that fails leaves it
//!   closed and is tried again by the next request.
//! - **States** ([`State`]): closed, open, running, fenced.
//! - **In order.**  Requests are answered one at a time, in the order they
//!   came.  While the agent runs they reach the run through [`Jobs`], which
//!   the run drains between the agent's own requests.
//! - **Still held** (S4-a, 2026-11-30).  A Vessel kept open between runs
//!   holds the epoch of its opening, and nothing watches it while no agent
//!   runs.  So before the owner serves a request, or starts a run, on a
//!   Vessel opened earlier, it asks [`Hold::holding`]: held elsewhere now,
//!   the owner closes the Vessel and it is fenced; the coordinator unable
//!   to say, that request is refused and the Vessel stays open.  Not asked
//!   right after an opening, which has just taken the holding.
//! - **A long request** (S4-b, 2026-11-30).  A request that takes long (a
//!   verifier attempt on a Vessel no agent runs) answers the requests that
//!   come meanwhile between its own steps, through
//!   [`Jobs::answer_within`], each after the same holding check.  A run
//!   asked for meanwhile is kept and started once the request is answered;
//!   a close asks the request to stop ([`Jobs::stop_requested`]) and is
//!   carried out once it has.
//! - **Kept or not** (2026-11-30).  After each request and each run the
//!   owner asks [`Hold::keep`] whether the Vessel stays open.  Not one
//!   whose log failed under the request or the run: it refuses everything
//!   after (the Chronicle's own rule once an operation's outcome is unknown),
//!   and kept open it would refuse for good.  And not
//!   one its Hold has no reason to keep (the Warden's: a Vessel its sources
//!   do not list, A-4 (a)).  The owner closes such a Vessel, and the next
//!   request or run opens it anew, with the full recovery, as every start
//!   did before the owner.
//! - **A wait with an end.**  [`Owner::ask_within`] gives up waiting after
//!   a time; the request stays in its place and is still answered, to
//!   nobody (D78: the same request, sent again, is answered the same).
//! - **Fenced** (D113).  A run that ends fenced, or a holding found lost,
//!   closes the Vessel; from then on every request is refused as fenced and
//!   no run starts.
//! - **Closed** by [`Owner::close`] (the Vessel is no longer listed, or the
//!   Warden stops): an open Vessel is closed once and the thread ends; a
//!   close that comes while the agent runs stops the run first.

use std::cell::{Cell, RefCell};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::daemon::Stop;

/// Where a Vessel's owner is (D115).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Not opened yet, closed, or its last open failed.
    Closed,
    /// Opened and recovered; no agent runs.
    Open,
    /// Its agent runs.
    Running,
    /// Another Warden holds it now (D113): closed, and stays so.
    Fenced,
}

/// What needs the Vessel opened.
#[derive(Debug)]
pub enum Opening<'a, Q> {
    /// A run of its agent.
    Run,
    /// This request.
    Ask(&'a Q),
}

/// Whether this Warden still holds an open Vessel at the epoch it opened
/// it at (S4-a).
#[derive(Debug)]
pub enum Holding<E> {
    /// It does.
    Current,
    /// Another Warden, or a newer holding, has it; the [`Hold`] has said
    /// why in the Warden's log.
    Lost,
    /// The coordinator could not say.
    Unknown(E),
}

/// Why the owner did not hand a request to its Vessel.
#[derive(Debug)]
pub enum Refusal<'a, E> {
    /// The Vessel could not be opened; the error of that open.
    OpenFailed(&'a E),
    /// The Vessel is fenced (D113).
    Fenced,
    /// Whether this Warden still holds the Vessel could not be learnt; the
    /// Vessel stays open, and the request may be sent again.
    HoldingUnknown(&'a E),
}

/// Why a run did not start.
#[derive(Debug, PartialEq, Eq)]
pub enum NotRun<E> {
    /// The Vessel could not be opened; the error of that open.
    OpenFailed(E),
    /// The Vessel is fenced (D113).
    Fenced,
    /// Whether this Warden still holds the Vessel could not be learnt; the
    /// error of asking.
    HoldingUnknown(E),
    /// Its agent runs already.
    Running,
    /// The owner has been closed.
    Closed,
}

/// The owner did not answer in the time [`Owner::ask_within`] was given.
#[derive(Debug, PartialEq, Eq)]
pub struct TimedOut;

/// What an owner does to its Vessel.  The Warden's implementation opens and
/// recovers it on the block log, serves its requests through its log and
/// ledger, and runs its agent under runc; a test's stands in.
pub trait Hold: Send + Sync + Sized + 'static {
    /// The opened Vessel.  It is made by the owner's thread and never
    /// leaves it.
    type Vessel: 'static;
    /// A request about the Vessel.
    type Req: Send + 'static;
    /// Its answer.
    type Reply: Send + 'static;
    /// How a run ended.
    type RunOut: Send + 'static;
    /// Why an open, or the holding check, failed.
    type Error: std::fmt::Display + Send + 'static;

    /// The one opening and recovery step (D115 step 5), for what needs it.
    fn open(&self, by: Opening<'_, Self::Req>) -> Result<Self::Vessel, Self::Error>;

    /// Whether this Warden still holds the open Vessel (S4-a).  Says why in
    /// the Warden's log when the answer is [`Holding::Lost`].
    fn holding(&self, vessel: &Self::Vessel) -> Holding<Self::Error>;

    /// Answer `req` on the open Vessel, no agent running.  A request that
    /// takes long answers those that come meanwhile with
    /// [`Jobs::answer_within`] between its steps, and stops early when
    /// [`Jobs::stop_requested`].
    fn serve(
        &self,
        vessel: &mut Self::Vessel,
        req: Self::Req,
        jobs: &Jobs<'_, Self>,
    ) -> Self::Reply;

    /// Run the agent until it exits or `stop` is requested.  Requests that
    /// come meanwhile are in `jobs`: the run answers them between the
    /// agent's own requests ([`Jobs::try_next`], [`Jobs::next_within`]).
    fn run(&self, vessel: &mut Self::Vessel, stop: &Stop, jobs: &Jobs<'_, Self>) -> Self::RunOut;

    /// Whether the run ended because another Warden holds the Vessel (D113).
    fn fenced(out: &Self::RunOut) -> bool;

    /// Whether the open Vessel stays open: false once its log has failed
    /// and it refuses everything, or when nothing asks for it to be
    /// kept.  Asked after each request and each run.
    fn keep(&self, vessel: &Self::Vessel) -> bool;

    /// Close the open Vessel.
    fn close(&self, vessel: Self::Vessel);

    /// The answer to a request the owner did not hand to the Vessel.
    fn refused(&self, why: Refusal<'_, Self::Error>) -> Self::Reply;
}

/// Where a request's answer goes.
pub struct Replier<R>(Sender<R>);

impl<R> Replier<R> {
    /// Answer.  A caller that has gone loses nothing: the work is done.
    pub fn send(self, reply: R) {
        let _ = self.0.send(reply);
    }
}

/// Where a run's outcome goes.
type RunReply<H> = Sender<Result<<H as Hold>::RunOut, NotRun<<H as Hold>::Error>>>;

enum Msg<H: Hold> {
    Ask(H::Req, Sender<H::Reply>),
    Run(Stop, RunReply<H>),
    Close,
}

/// What a request being served keeps for the owner.
struct Serving<'a, H: Hold> {
    hold: &'a H,
    /// A run asked for meanwhile, started once the request is answered.
    start: &'a RefCell<Option<(Stop, RunReply<H>)>>,
    /// The holding was found lost meanwhile: the Vessel is closed once the
    /// request is answered.
    lost: &'a Cell<bool>,
}

/// The requests that came while the agent runs, or while a long request is
/// served, for it to answer.
pub struct Jobs<'a, H: Hold> {
    rx: &'a Receiver<Msg<H>>,
    stop: &'a Stop,
    close: &'a Cell<bool>,
    /// `Some` while a request is served, `None` while the agent runs.
    serving: Option<Serving<'a, H>>,
}

impl<H: Hold> Jobs<'_, H> {
    /// The next request, if one has come; does not wait.
    pub fn try_next(&self) -> Option<(H::Req, Replier<H::Reply>)> {
        loop {
            match self.rx.try_recv() {
                Ok(m) => {
                    if let Some(job) = self.take(m) {
                        return Some(job);
                    }
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => return None,
            }
        }
    }

    /// The next request, waiting at most `wait` for one.
    pub fn next_within(&self, wait: Duration) -> Option<(H::Req, Replier<H::Reply>)> {
        match self.rx.recv_timeout(wait) {
            Ok(m) => self.take(m).or_else(|| self.try_next()),
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
        }
    }

    /// Whether a close has asked the run, or the long request, to stop.
    pub fn stop_requested(&self) -> bool {
        self.stop.requested()
    }

    /// While a long request is served: wait at most `wait` for the next
    /// request and answer it as the owner would (the holding checked
    /// first, S4-a).  Whether one was answered.  While the agent runs it
    /// answers nothing: the run answers through its own session.
    pub fn answer_within(&self, vessel: &mut H::Vessel, wait: Duration) -> bool {
        let Some(s) = &self.serving else {
            return false;
        };
        let Some((req, replier)) = self.next_within(wait) else {
            return false;
        };
        let reply = if s.lost.get() {
            s.hold.refused(Refusal::Fenced)
        } else {
            match s.hold.holding(vessel) {
                Holding::Current => s.hold.serve(vessel, req, self),
                Holding::Lost => {
                    s.lost.set(true);
                    s.hold.refused(Refusal::Fenced)
                }
                Holding::Unknown(e) => s.hold.refused(Refusal::HoldingUnknown(&e)),
            }
        };
        replier.send(reply);
        true
    }

    /// A request goes to the run or the request; a run asked for while a
    /// request is served is kept for after it, and while the agent runs is
    /// refused; a close asks for a stop and is carried out after.
    fn take(&self, m: Msg<H>) -> Option<(H::Req, Replier<H::Reply>)> {
        match m {
            Msg::Ask(q, tx) => Some((q, Replier(tx))),
            Msg::Run(stop, tx) => {
                match &self.serving {
                    Some(s) if s.start.borrow().is_none() => {
                        *s.start.borrow_mut() = Some((stop, tx));
                    }
                    _ => {
                        let _ = tx.send(Err(NotRun::Running));
                    }
                }
                None
            }
            Msg::Close => {
                self.close.set(true);
                self.stop.request();
                None
            }
        }
    }
}

/// The handle to one Vessel's owner.  Clones share the owner.
pub struct Owner<H: Hold> {
    tx: Sender<Msg<H>>,
    state: Arc<Mutex<State>>,
    thread: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl<H: Hold> Clone for Owner<H> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            state: self.state.clone(),
            thread: self.thread.clone(),
        }
    }
}

impl<H: Hold> Owner<H> {
    /// Start the owner of the Vessel `hold` acts on.  Nothing is opened
    /// until something needs it.
    pub fn spawn(name: &str, hold: H) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new(State::Closed));
        let st = state.clone();
        let handle = thread::Builder::new()
            .name(format!("owner-{name}"))
            .spawn(move || owner_loop(hold, rx, st))?;
        Ok(Self {
            tx,
            state,
            thread: Arc::new(Mutex::new(Some(handle))),
        })
    }

    /// Ask the owner; its answer, or `None` once the owner is closed.
    pub fn ask(&self, req: H::Req) -> Option<H::Reply> {
        let (tx, rx) = mpsc::channel();
        self.tx.send(Msg::Ask(req, tx)).ok()?;
        rx.recv().ok()
    }

    /// Ask the owner and wait at most `wait` for its answer: `Err` if that
    /// time passed.  The request keeps its place and is still answered, to
    /// nobody; the same request, sent again, is a second request.
    pub fn ask_within(&self, req: H::Req, wait: Duration) -> Result<Option<H::Reply>, TimedOut> {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Msg::Ask(req, tx)).is_err() {
            return Ok(None);
        }
        match rx.recv_timeout(wait) {
            Ok(r) => Ok(Some(r)),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
            Err(RecvTimeoutError::Timeout) => Err(TimedOut),
        }
    }

    /// Run the agent until it exits or `stop` is requested; how it ended.
    pub fn run(&self, stop: Stop) -> Result<H::RunOut, NotRun<H::Error>> {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Msg::Run(stop, tx)).is_err() {
            return Err(NotRun::Closed);
        }
        match rx.recv() {
            Ok(r) => r,
            Err(_) => Err(NotRun::Closed),
        }
    }

    /// Whether `other` is a handle to this same owner.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    /// Where the owner is now.
    pub fn state(&self) -> State {
        *self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Close the Vessel and end the owner; returns once it has ended.  A
    /// run in progress is stopped first.
    pub fn close(&self) {
        let _ = self.tx.send(Msg::Close);
        let handle = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

/// What the holding check before a request or a run says to do.
enum Check<E> {
    Go,
    Fenced,
    Unknown(E),
}

/// The owner's thread and what it has.
struct Inner<H: Hold> {
    hold: H,
    rx: Receiver<Msg<H>>,
    state: Arc<Mutex<State>>,
    vessel: Option<H::Vessel>,
    fenced: bool,
}

impl<H: Hold> Inner<H> {
    fn set(&self, s: State) {
        *self.state.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }

    /// Open the Vessel if it is not open: whether it was opened now, or the
    /// open's error.
    fn ensure(&mut self, by: Opening<'_, H::Req>) -> Result<bool, H::Error> {
        if self.vessel.is_some() {
            return Ok(false);
        }
        match self.hold.open(by) {
            Ok(v) => {
                self.vessel = Some(v);
                self.set(State::Open);
                Ok(true)
            }
            Err(e) => {
                self.set(State::Closed);
                Err(e)
            }
        }
    }

    /// Another Warden holds the Vessel: closed, and fenced from now on.
    fn fence(&mut self) {
        if let Some(v) = self.vessel.take() {
            self.hold.close(v);
        }
        self.fenced = true;
        self.set(State::Fenced);
    }

    /// The Vessel is not kept: closed, and opened anew by what needs it
    /// next.
    fn close_unless_kept(&mut self) {
        if self.vessel.as_ref().is_some_and(|v| !self.hold.keep(v)) {
            if let Some(v) = self.vessel.take() {
                self.hold.close(v);
            }
            self.set(State::Closed);
        }
    }

    /// The holding check (S4-a), on a Vessel opened before now.
    fn check(&mut self, opened_now: bool) -> Check<H::Error> {
        if opened_now {
            return Check::Go;
        }
        match self.hold.holding(self.vessel.as_ref().expect("opened")) {
            Holding::Current => Check::Go,
            Holding::Lost => {
                self.fence();
                Check::Fenced
            }
            Holding::Unknown(e) => Check::Unknown(e),
        }
    }

    /// Answer one request; whether the owner is to end.
    fn ask(&mut self, req: H::Req, tx: Sender<H::Reply>) -> bool {
        let refuse = |hold: &H, why| {
            let _ = tx.send(hold.refused(why));
        };
        if self.fenced {
            refuse(&self.hold, Refusal::Fenced);
            return false;
        }
        let now = match self.ensure(Opening::Ask(&req)) {
            Ok(now) => now,
            Err(e) => {
                refuse(&self.hold, Refusal::OpenFailed(&e));
                return false;
            }
        };
        match self.check(now) {
            Check::Go => {}
            Check::Fenced => {
                refuse(&self.hold, Refusal::Fenced);
                return false;
            }
            Check::Unknown(e) => {
                refuse(&self.hold, Refusal::HoldingUnknown(&e));
                return false;
            }
        }
        let (stop, close, start, lost) = (
            Stop::new(),
            Cell::new(false),
            RefCell::new(None),
            Cell::new(false),
        );
        let reply = {
            let jobs = Jobs {
                rx: &self.rx,
                stop: &stop,
                close: &close,
                serving: Some(Serving {
                    hold: &self.hold,
                    start: &start,
                    lost: &lost,
                }),
            };
            self.hold
                .serve(self.vessel.as_mut().expect("opened"), req, &jobs)
        };
        // Fenced, or closed as not kept, before the answer goes, so whoever
        // has the answer sees the owner as it is.
        if lost.get() {
            self.fence();
        } else {
            self.close_unless_kept();
        }
        let _ = tx.send(reply);
        let start = start.into_inner();
        if close.get() {
            if let Some((_, t)) = start {
                let _ = t.send(Err(NotRun::Closed));
            }
            return true;
        }
        match start {
            Some((stop, t)) => self.run(stop, t),
            None => false,
        }
    }

    /// Run the agent; whether the owner is to end.
    fn run(&mut self, stop: Stop, tx: RunReply<H>) -> bool {
        if self.fenced {
            let _ = tx.send(Err(NotRun::Fenced));
            return false;
        }
        let now = match self.ensure(Opening::Run) {
            Ok(now) => now,
            Err(e) => {
                let _ = tx.send(Err(NotRun::OpenFailed(e)));
                return false;
            }
        };
        match self.check(now) {
            Check::Go => {}
            Check::Fenced => {
                let _ = tx.send(Err(NotRun::Fenced));
                return false;
            }
            Check::Unknown(e) => {
                let _ = tx.send(Err(NotRun::HoldingUnknown(e)));
                return false;
            }
        }
        self.set(State::Running);
        let close = Cell::new(false);
        let out = {
            let jobs = Jobs {
                rx: &self.rx,
                stop: &stop,
                close: &close,
                serving: None,
            };
            self.hold
                .run(self.vessel.as_mut().expect("opened"), &stop, &jobs)
        };
        if H::fenced(&out) {
            self.fence();
        } else {
            self.set(State::Open);
            self.close_unless_kept();
        }
        let _ = tx.send(Ok(out));
        close.get()
    }
}

fn owner_loop<H: Hold>(hold: H, rx: Receiver<Msg<H>>, state: Arc<Mutex<State>>) {
    let mut inner = Inner {
        hold,
        rx,
        state,
        vessel: None,
        fenced: false,
    };
    while let Ok(msg) = inner.rx.recv() {
        let end = match msg {
            Msg::Ask(req, tx) => inner.ask(req, tx),
            Msg::Run(stop, tx) => inner.run(stop, tx),
            Msg::Close => true,
        };
        if end {
            break;
        }
    }
    if let Some(v) = inner.vessel.take() {
        inner.hold.close(v);
    }
    if !inner.fenced {
        inner.set(State::Closed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A request the stand-in serves until released: a verifier attempt.
    const LONG: u32 = 1000;
    /// One that answers nothing meanwhile: an opening, a rebuild.
    const SLOW: u32 = 1001;

    /// A request after which the stand-in's Vessel is not kept: its log
    /// failed.
    const BREAKS: u32 = 999;

    /// What the stand-in's holding check answers.
    const HELD: usize = 0;
    const LOST: usize = 1;
    const UNKNOWN: usize = 2;

    /// A Vessel that counts what is done to it.
    #[derive(Default)]
    struct Counts {
        opens: AtomicUsize,
        closes: AtomicUsize,
        fail_opens: AtomicUsize,
        /// [`HELD`], [`LOST`] or [`UNKNOWN`].
        holding: AtomicUsize,
        /// Holding checks asked.
        checks: AtomicUsize,
        /// Ends a [`LONG`] request.
        release: AtomicBool,
        /// What each opening was for.
        openings: Mutex<Vec<String>>,
    }

    /// What a stand-in run does.
    #[derive(Clone, Copy, PartialEq)]
    enum RunAs {
        /// Answer asks until stopped.
        UntilStopped,
        /// End at once, fenced.
        Fenced,
    }

    struct Stand {
        counts: Arc<Counts>,
        run_as: RunAs,
        /// Told when a run has started.
        started: Mutex<Option<Sender<()>>>,
        /// Told when a [`LONG`] request has started.
        long_started: Mutex<Option<Sender<()>>>,
    }

    impl Stand {
        fn new(counts: Arc<Counts>, run_as: RunAs) -> Self {
            Self {
                counts,
                run_as,
                started: Mutex::new(None),
                long_started: Mutex::new(None),
            }
        }
    }

    #[derive(Debug, PartialEq)]
    enum Rep {
        Served(u32, &'static str),
        OpenFailed(String),
        Fenced,
        HoldingUnknown(String),
    }

    impl Hold for Stand {
        type Vessel = Vec<u32>;
        type Req = u32;
        type Reply = Rep;
        type RunOut = bool;
        type Error = String;

        fn open(&self, by: Opening<'_, u32>) -> Result<Vec<u32>, String> {
            self.counts.openings.lock().unwrap().push(match by {
                Opening::Run => "run".to_string(),
                Opening::Ask(q) => format!("ask {q}"),
            });
            if self.counts.fail_opens.load(Ordering::SeqCst) > 0 {
                self.counts.fail_opens.fetch_sub(1, Ordering::SeqCst);
                return Err("store unreadable".into());
            }
            self.counts.opens.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        fn holding(&self, _v: &Vec<u32>) -> Holding<String> {
            self.counts.checks.fetch_add(1, Ordering::SeqCst);
            match self.counts.holding.load(Ordering::SeqCst) {
                HELD => Holding::Current,
                LOST => Holding::Lost,
                _ => Holding::Unknown("coordinator unreachable".into()),
            }
        }

        fn serve(&self, v: &mut Vec<u32>, req: u32, jobs: &Jobs<'_, Self>) -> Rep {
            if req == LONG || req == SLOW {
                if let Some(tx) = self.long_started.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                while !self.counts.release.load(Ordering::SeqCst) && !jobs.stop_requested() {
                    if req == LONG {
                        jobs.answer_within(v, Duration::from_millis(5));
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                v.push(req);
                return Rep::Served(req, "long");
            }
            v.push(req);
            Rep::Served(req, "open")
        }

        fn run(&self, v: &mut Vec<u32>, stop: &Stop, jobs: &Jobs<'_, Self>) -> bool {
            if let Some(tx) = self.started.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if self.run_as == RunAs::Fenced {
                return true;
            }
            while !stop.requested() {
                if let Some((q, r)) = jobs.next_within(Duration::from_millis(5)) {
                    v.push(q);
                    r.send(Rep::Served(q, "running"));
                }
            }
            false
        }

        fn fenced(out: &bool) -> bool {
            *out
        }

        fn keep(&self, v: &Vec<u32>) -> bool {
            !v.contains(&BREAKS)
        }

        fn close(&self, _v: Vec<u32>) {
            self.counts.closes.fetch_add(1, Ordering::SeqCst);
        }

        fn refused(&self, why: Refusal<'_, String>) -> Rep {
            match why {
                Refusal::OpenFailed(e) => Rep::OpenFailed(e.clone()),
                Refusal::Fenced => Rep::Fenced,
                Refusal::HoldingUnknown(e) => Rep::HoldingUnknown(e.clone()),
            }
        }
    }

    fn owner(run_as: RunAs) -> (Owner<Stand>, Arc<Counts>) {
        let counts = Arc::new(Counts::default());
        let o = Owner::spawn("t", Stand::new(counts.clone(), run_as)).unwrap();
        (o, counts)
    }

    /// A stop already asked for: a run a test expects refused returns at
    /// once if it is let through, so a broken rule fails the test instead
    /// of hanging it.
    fn stopped() -> Stop {
        let s = Stop::new();
        s.request();
        s
    }

    /// A thread that asked for a run, and what the run answered.
    type RunThread = thread::JoinHandle<Result<bool, NotRun<String>>>;

    /// Start a run on its own thread and return once the run has begun.
    fn start_run(counts: &Arc<Counts>, run_as: RunAs) -> (Owner<Stand>, Stop, RunThread) {
        let (tx, rx) = mpsc::channel();
        let stand = Stand::new(counts.clone(), run_as);
        *stand.started.lock().unwrap() = Some(tx);
        let o = Owner::spawn("t", stand).unwrap();
        let stop = Stop::new();
        let (o2, s2) = (o.clone(), stop.clone());
        let run = thread::spawn(move || o2.run(s2));
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the run started");
        (o, stop, run)
    }

    /// An owner serving a [`LONG`] request on its own thread, returned once
    /// the request has begun; and a receiver told when a run starts.
    fn start_long(
        counts: &Arc<Counts>,
    ) -> (Owner<Stand>, thread::JoinHandle<Option<Rep>>, Receiver<()>) {
        let (ltx, lrx) = mpsc::channel();
        let (rtx, rrx) = mpsc::channel();
        let stand = Stand::new(counts.clone(), RunAs::UntilStopped);
        *stand.long_started.lock().unwrap() = Some(ltx);
        *stand.started.lock().unwrap() = Some(rtx);
        let o = Owner::spawn("t", stand).unwrap();
        let o2 = o.clone();
        let long = thread::spawn(move || o2.ask(LONG));
        lrx.recv_timeout(Duration::from_secs(5))
            .expect("the long request started");
        (o, long, rrx)
    }

    #[test]
    fn requests_are_answered_in_order_and_the_vessel_is_opened_once() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(
            o.state(),
            State::Closed,
            "nothing opened before it is needed"
        );
        for i in 0..5 {
            assert_eq!(o.ask(i), Some(Rep::Served(i, "open")));
        }
        assert_eq!(o.state(), State::Open);
        assert_eq!(
            counts.opens.load(Ordering::SeqCst),
            1,
            "one opening, kept open"
        );
        o.close();
    }

    #[test]
    fn the_opening_is_told_what_needs_it() {
        let (o, counts) = owner(RunAs::Fenced);
        o.ask(3);
        o.close();
        let (o, c2) = owner(RunAs::Fenced);
        let _ = o.run(stopped());
        o.close();
        assert_eq!(*counts.openings.lock().unwrap(), vec!["ask 3".to_string()]);
        assert_eq!(*c2.openings.lock().unwrap(), vec!["run".to_string()]);
    }

    #[test]
    fn a_failed_open_refuses_and_is_tried_again_by_the_next_request() {
        let (o, counts) = owner(RunAs::UntilStopped);
        counts.fail_opens.store(1, Ordering::SeqCst);
        assert_eq!(o.ask(1), Some(Rep::OpenFailed("store unreadable".into())));
        assert_eq!(o.state(), State::Closed);
        assert_eq!(o.ask(2), Some(Rep::Served(2, "open")));
        assert_eq!(o.state(), State::Open);
        o.close();
    }

    #[test]
    fn a_run_that_cannot_open_says_why() {
        let (o, counts) = owner(RunAs::UntilStopped);
        counts.fail_opens.store(1, Ordering::SeqCst);
        assert_eq!(
            o.run(stopped()),
            Err(NotRun::OpenFailed("store unreadable".into()))
        );
        o.close();
    }

    #[test]
    fn the_holding_is_checked_before_each_request_but_not_right_after_the_opening() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        assert_eq!(
            counts.checks.load(Ordering::SeqCst),
            0,
            "the opening has just taken the holding"
        );
        assert_eq!(o.ask(2), Some(Rep::Served(2, "open")));
        assert_eq!(o.ask(3), Some(Rep::Served(3, "open")));
        assert_eq!(counts.checks.load(Ordering::SeqCst), 2);
        o.close();
    }

    #[test]
    fn a_vessel_held_elsewhere_is_closed_and_fenced_at_the_next_request() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        counts.holding.store(LOST, Ordering::SeqCst);
        assert_eq!(o.ask(2), Some(Rep::Fenced), "nothing served on it");
        assert_eq!(o.state(), State::Fenced);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        assert_eq!(o.run(stopped()), Err(NotRun::Fenced));
        assert_eq!(o.ask(3), Some(Rep::Fenced));
        assert_eq!(counts.opens.load(Ordering::SeqCst), 1, "never opened again");
        o.close();
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_holding_that_cannot_be_learnt_refuses_the_request_and_keeps_the_vessel_open() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        counts.holding.store(UNKNOWN, Ordering::SeqCst);
        assert_eq!(
            o.ask(2),
            Some(Rep::HoldingUnknown("coordinator unreachable".into()))
        );
        assert_eq!(o.state(), State::Open);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 0);
        counts.holding.store(HELD, Ordering::SeqCst);
        assert_eq!(o.ask(3), Some(Rep::Served(3, "open")));
        assert_eq!(counts.opens.load(Ordering::SeqCst), 1, "the same opening");
        o.close();
    }

    #[test]
    fn a_run_on_a_vessel_opened_before_checks_the_holding_too() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        counts.holding.store(UNKNOWN, Ordering::SeqCst);
        assert_eq!(
            o.run(stopped()),
            Err(NotRun::HoldingUnknown("coordinator unreachable".into()))
        );
        assert_eq!(o.state(), State::Open);
        counts.holding.store(LOST, Ordering::SeqCst);
        assert_eq!(o.run(stopped()), Err(NotRun::Fenced));
        assert_eq!(o.state(), State::Fenced);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        o.close();
    }

    #[test]
    fn requests_during_a_run_are_answered_by_the_run() {
        let counts = Arc::new(Counts::default());
        let (o, stop, run) = start_run(&counts, RunAs::UntilStopped);
        assert_eq!(o.state(), State::Running);
        assert_eq!(o.ask(7), Some(Rep::Served(7, "running")));
        assert_eq!(o.ask(8), Some(Rep::Served(8, "running")));
        stop.request();
        assert_eq!(run.join().unwrap(), Ok(false));
        assert_eq!(o.state(), State::Open, "kept open after the run (A-4 (a))");
        assert_eq!(o.ask(9), Some(Rep::Served(9, "open")));
        assert_eq!(counts.opens.load(Ordering::SeqCst), 1);
        o.close();
    }

    #[test]
    fn a_second_run_while_running_is_refused() {
        let counts = Arc::new(Counts::default());
        let (o, stop, run) = start_run(&counts, RunAs::UntilStopped);
        assert_eq!(o.run(stopped()), Err(NotRun::Running));
        stop.request();
        assert_eq!(run.join().unwrap(), Ok(false));
        o.close();
    }

    #[test]
    fn a_fenced_run_closes_the_vessel_and_refuses_everything_after() {
        let (o, counts) = owner(RunAs::Fenced);
        assert_eq!(o.run(stopped()), Ok(true));
        assert_eq!(o.state(), State::Fenced);
        assert_eq!(
            counts.closes.load(Ordering::SeqCst),
            1,
            "closed once, at the fence"
        );
        assert_eq!(o.ask(1), Some(Rep::Fenced));
        assert_eq!(o.run(stopped()), Err(NotRun::Fenced));
        assert_eq!(counts.opens.load(Ordering::SeqCst), 1, "never opened again");
        o.close();
        assert_eq!(o.state(), State::Fenced, "a close keeps saying fenced");
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn requests_during_a_long_request_are_answered_between_its_steps() {
        let counts = Arc::new(Counts::default());
        let (o, long, _runs) = start_long(&counts);
        assert_eq!(o.ask(7), Some(Rep::Served(7, "open")));
        assert_eq!(o.ask(8), Some(Rep::Served(8, "open")));
        assert_eq!(
            counts.checks.load(Ordering::SeqCst),
            2,
            "each checked the holding first"
        );
        counts.release.store(true, Ordering::SeqCst);
        assert_eq!(long.join().unwrap(), Some(Rep::Served(LONG, "long")));
        assert_eq!(o.state(), State::Open);
        assert_eq!(counts.opens.load(Ordering::SeqCst), 1);
        o.close();
    }

    #[test]
    fn a_run_asked_for_during_a_long_request_starts_after_it() {
        let counts = Arc::new(Counts::default());
        let (o, long, runs) = start_long(&counts);
        let stop = Stop::new();
        let (o2, s2) = (o.clone(), stop.clone());
        let run = thread::spawn(move || o2.run(s2));
        assert!(
            runs.recv_timeout(Duration::from_millis(100)).is_err(),
            "no run while the long request is served"
        );
        assert_eq!(o.state(), State::Open);
        counts.release.store(true, Ordering::SeqCst);
        assert_eq!(long.join().unwrap(), Some(Rep::Served(LONG, "long")));
        runs.recv_timeout(Duration::from_secs(5))
            .expect("the run started after it");
        assert_eq!(o.state(), State::Running);
        stop.request();
        assert_eq!(run.join().unwrap(), Ok(false));
        o.close();
    }

    #[test]
    fn a_close_during_a_long_request_stops_it_and_refuses_a_waiting_run() {
        let counts = Arc::new(Counts::default());
        let (o, long, runs) = start_long(&counts);
        let o2 = o.clone();
        let run = thread::spawn(move || o2.run(stopped()));
        thread::sleep(Duration::from_millis(30));
        o.close();
        assert_eq!(
            long.join().unwrap(),
            Some(Rep::Served(LONG, "long")),
            "the long request was asked to stop and answered"
        );
        assert_eq!(run.join().unwrap(), Err(NotRun::Closed));
        assert!(runs.try_recv().is_err(), "the run never started");
        assert_eq!(o.state(), State::Closed);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_holding_lost_during_a_long_request_fences_the_vessel_after_it() {
        let counts = Arc::new(Counts::default());
        let (o, long, _runs) = start_long(&counts);
        counts.holding.store(LOST, Ordering::SeqCst);
        assert_eq!(o.ask(7), Some(Rep::Fenced));
        assert_eq!(o.ask(8), Some(Rep::Fenced), "not asked again: lost");
        assert_eq!(counts.checks.load(Ordering::SeqCst), 1);
        counts.release.store(true, Ordering::SeqCst);
        assert_eq!(long.join().unwrap(), Some(Rep::Served(LONG, "long")));
        assert_eq!(o.state(), State::Fenced);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        assert_eq!(o.ask(9), Some(Rep::Fenced));
        o.close();
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_vessel_not_kept_after_a_request_is_closed_and_opened_anew() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        assert_eq!(o.ask(BREAKS), Some(Rep::Served(BREAKS, "open")));
        assert_eq!(o.state(), State::Closed, "not kept");
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        assert_eq!(o.ask(2), Some(Rep::Served(2, "open")));
        assert_eq!(o.state(), State::Open);
        assert_eq!(counts.opens.load(Ordering::SeqCst), 2, "opened anew");
        o.close();
    }

    #[test]
    fn a_vessel_not_kept_after_a_run_is_closed_and_opened_anew() {
        let counts = Arc::new(Counts::default());
        let (o, stop, run) = start_run(&counts, RunAs::UntilStopped);
        assert_eq!(o.ask(BREAKS), Some(Rep::Served(BREAKS, "running")));
        stop.request();
        assert_eq!(run.join().unwrap(), Ok(false));
        assert_eq!(o.state(), State::Closed, "not kept");
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        assert_eq!(o.ask(2), Some(Rep::Served(2, "open")));
        assert_eq!(counts.opens.load(Ordering::SeqCst), 2, "opened anew");
        o.close();
    }

    #[test]
    fn a_wait_with_an_end_gives_up_and_the_request_is_still_served() {
        let counts = Arc::new(Counts::default());
        let (o, stop, run) = start_run(&counts, RunAs::UntilStopped);
        // The run answers within its 5 ms step.
        assert_eq!(
            o.ask_within(7, Duration::from_secs(5)),
            Ok(Some(Rep::Served(7, "running")))
        );
        stop.request();
        assert_eq!(run.join().unwrap(), Ok(false));
        // A long request has the owner: the next one is not answered in
        // time, keeps its place, and is served after it.
        let (ltx, lrx) = mpsc::channel();
        let stand = Stand::new(counts.clone(), RunAs::UntilStopped);
        *stand.long_started.lock().unwrap() = Some(ltx);
        let o = Owner::spawn("t", stand).unwrap();
        let o2 = o.clone();
        let long = thread::spawn(move || o2.ask(SLOW));
        lrx.recv_timeout(Duration::from_secs(5)).expect("started");
        assert_eq!(o.ask_within(8, Duration::from_millis(30)), Err(TimedOut));
        counts.release.store(true, Ordering::SeqCst);
        assert_eq!(long.join().unwrap(), Some(Rep::Served(SLOW, "long")));
        assert_eq!(o.ask(9), Some(Rep::Served(9, "open")));
        o.close();
        assert_eq!(o.ask_within(1, Duration::from_millis(30)), Ok(None));
    }

    #[test]
    fn close_closes_an_open_vessel_once_and_ends_the_owner() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        o.close();
        assert_eq!(o.state(), State::Closed);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        assert_eq!(o.ask(2), None, "nobody answers after the close");
        assert_eq!(o.run(stopped()), Err(NotRun::Closed));
        o.close();
        assert_eq!(
            counts.closes.load(Ordering::SeqCst),
            1,
            "a second close does nothing"
        );
    }

    #[test]
    fn a_close_during_a_run_stops_it_and_closes_after() {
        let counts = Arc::new(Counts::default());
        let (o, _stop, run) = start_run(&counts, RunAs::UntilStopped);
        o.close();
        assert_eq!(
            run.join().unwrap(),
            Ok(false),
            "the run was stopped and returned"
        );
        assert_eq!(o.state(), State::Closed);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_handle_knows_its_own_owner() {
        let (a, _) = owner(RunAs::UntilStopped);
        let (b, _) = owner(RunAs::UntilStopped);
        assert!(a.is(&a.clone()));
        assert!(!a.is(&b));
        a.close();
        b.close();
    }

    #[test]
    fn a_vessel_never_needed_is_never_opened() {
        let (o, counts) = owner(RunAs::UntilStopped);
        o.close();
        assert_eq!(counts.opens.load(Ordering::SeqCst), 0);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 0);
    }
}
