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
//!   it, and stays open (A-4 (a)) until it is closed.  An open that fails
//!   leaves it closed and is tried again by the next request.
//! - **States** ([`State`]): closed, open, running, fenced.
//! - **In order.**  Requests are answered one at a time, in the order they
//!   came.  While the agent runs they reach the run through [`Jobs`], which
//!   the run drains between the agent's own requests.
//! - **Fenced** (D113).  A run that ends fenced closes the Vessel; from
//!   then on every request is refused as fenced and no run starts.
//! - **Closed** by [`Owner::close`] (the Vessel is no longer listed, or the
//!   Warden stops): an open Vessel is closed once and the thread ends; a
//!   close that comes while the agent runs stops the run first.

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

/// Why the owner did not hand a request to its Vessel.
#[derive(Debug)]
pub enum Refusal<'a, E> {
    /// The Vessel could not be opened; the error of that open.
    OpenFailed(&'a E),
    /// The Vessel is fenced (D113).
    Fenced,
}

/// Why a run did not start.
#[derive(Debug, PartialEq, Eq)]
pub enum NotRun {
    /// The Vessel could not be opened; the error, said.
    OpenFailed(String),
    /// The Vessel is fenced (D113).
    Fenced,
    /// Its agent runs already.
    Running,
    /// The owner has been closed.
    Closed,
}

/// What an owner does to its Vessel.  The Warden's implementation opens and
/// recovers it on the block log, serves its requests through its log and
/// ledger, and runs its agent under runc; a test's stands in.
pub trait Hold: Send + Sync + 'static {
    /// The opened Vessel.
    type Vessel: Send + 'static;
    /// A request about the Vessel.
    type Req: Send + 'static;
    /// Its answer.
    type Reply: Send + 'static;
    /// How a run ended.
    type RunOut: Send + 'static;
    /// Why an open failed.
    type Error: std::fmt::Display + Send + 'static;

    /// The one opening and recovery step (D115 step 5).
    fn open(&self) -> Result<Self::Vessel, Self::Error>;

    /// Answer `req` on the open Vessel, no agent running.
    fn serve(&self, vessel: &mut Self::Vessel, req: Self::Req) -> Self::Reply;

    /// Run the agent until it exits or `stop` is requested.  Requests that
    /// come meanwhile are in `jobs`: the run answers them between the
    /// agent's own requests.
    fn run(
        &self,
        vessel: &mut Self::Vessel,
        stop: &Stop,
        jobs: &Jobs<'_, Self::Req, Self::Reply, Self::RunOut>,
    ) -> Self::RunOut;

    /// Whether the run ended because another Warden holds the Vessel (D113).
    fn fenced(out: &Self::RunOut) -> bool;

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

enum Msg<Q, R, O> {
    Ask(Q, Sender<R>),
    Run(Stop, Sender<Result<O, NotRun>>),
    Close,
}

/// The requests that came while the agent runs, for the run to answer.
pub struct Jobs<'a, Q, R, O> {
    rx: &'a Receiver<Msg<Q, R, O>>,
    stop: &'a Stop,
    close: &'a std::cell::Cell<bool>,
}

impl<Q, R, O> Jobs<'_, Q, R, O> {
    /// The next request, if one has come; does not wait.
    pub fn try_next(&self) -> Option<(Q, Replier<R>)> {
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
    pub fn next_within(&self, wait: Duration) -> Option<(Q, Replier<R>)> {
        match self.rx.recv_timeout(wait) {
            Ok(m) => self.take(m).or_else(|| self.try_next()),
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
        }
    }

    /// A request goes to the run; a second run is refused; a close stops
    /// the run and is carried out after it.
    fn take(&self, m: Msg<Q, R, O>) -> Option<(Q, Replier<R>)> {
        match m {
            Msg::Ask(q, tx) => Some((q, Replier(tx))),
            Msg::Run(_, tx) => {
                let _ = tx.send(Err(NotRun::Running));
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
    tx: Sender<Msg<H::Req, H::Reply, H::RunOut>>,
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

    /// Run the agent until it exits or `stop` is requested; how it ended.
    pub fn run(&self, stop: Stop) -> Result<H::RunOut, NotRun> {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Msg::Run(stop, tx)).is_err() {
            return Err(NotRun::Closed);
        }
        match rx.recv() {
            Ok(r) => r,
            Err(_) => Err(NotRun::Closed),
        }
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

fn set(state: &Mutex<State>, s: State) {
    *state.lock().unwrap_or_else(|p| p.into_inner()) = s;
}

fn owner_loop<H: Hold>(
    hold: H,
    rx: Receiver<Msg<H::Req, H::Reply, H::RunOut>>,
    state: Arc<Mutex<State>>,
) {
    let mut vessel: Option<H::Vessel> = None;
    let mut fenced = false;

    // Open the Vessel if it is not open: `Ok` with it, or the open's error.
    let ensure = |vessel: &mut Option<H::Vessel>, state: &Mutex<State>| -> Result<(), H::Error> {
        if vessel.is_none() {
            match hold.open() {
                Ok(v) => {
                    *vessel = Some(v);
                    set(state, State::Open);
                }
                Err(e) => {
                    set(state, State::Closed);
                    return Err(e);
                }
            }
        }
        Ok(())
    };

    while let Ok(msg) = rx.recv() {
        match msg {
            Msg::Ask(req, tx) => {
                let reply = if fenced {
                    hold.refused(Refusal::Fenced)
                } else {
                    match ensure(&mut vessel, &state) {
                        Ok(()) => hold.serve(vessel.as_mut().expect("opened"), req),
                        Err(e) => hold.refused(Refusal::OpenFailed(&e)),
                    }
                };
                let _ = tx.send(reply);
            }
            Msg::Run(stop, tx) => {
                if fenced {
                    let _ = tx.send(Err(NotRun::Fenced));
                    continue;
                }
                if let Err(e) = ensure(&mut vessel, &state) {
                    let _ = tx.send(Err(NotRun::OpenFailed(e.to_string())));
                    continue;
                }
                set(&state, State::Running);
                let close = std::cell::Cell::new(false);
                let jobs = Jobs {
                    rx: &rx,
                    stop: &stop,
                    close: &close,
                };
                let out = hold.run(vessel.as_mut().expect("opened"), &stop, &jobs);
                if H::fenced(&out) {
                    if let Some(v) = vessel.take() {
                        hold.close(v);
                    }
                    fenced = true;
                    set(&state, State::Fenced);
                } else {
                    set(&state, State::Open);
                }
                let _ = tx.send(Ok(out));
                if close.get() {
                    break;
                }
            }
            Msg::Close => break,
        }
    }
    if let Some(v) = vessel.take() {
        hold.close(v);
    }
    if !fenced {
        set(&state, State::Closed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A Vessel that counts what is done to it.
    #[derive(Default)]
    struct Counts {
        opens: AtomicUsize,
        closes: AtomicUsize,
        fail_opens: AtomicUsize,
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
    }

    impl Stand {
        fn new(counts: Arc<Counts>, run_as: RunAs) -> Self {
            Self {
                counts,
                run_as,
                started: Mutex::new(None),
            }
        }
    }

    #[derive(Debug, PartialEq)]
    enum Rep {
        Served(u32, &'static str),
        OpenFailed(String),
        Fenced,
    }

    impl Hold for Stand {
        type Vessel = Vec<u32>;
        type Req = u32;
        type Reply = Rep;
        type RunOut = bool;
        type Error = String;

        fn open(&self) -> Result<Vec<u32>, String> {
            if self.counts.fail_opens.load(Ordering::SeqCst) > 0 {
                self.counts.fail_opens.fetch_sub(1, Ordering::SeqCst);
                return Err("store unreadable".into());
            }
            self.counts.opens.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        fn serve(&self, v: &mut Vec<u32>, req: u32) -> Rep {
            v.push(req);
            Rep::Served(req, "open")
        }

        fn run(&self, v: &mut Vec<u32>, stop: &Stop, jobs: &Jobs<'_, u32, Rep, bool>) -> bool {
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

        fn close(&self, _v: Vec<u32>) {
            self.counts.closes.fetch_add(1, Ordering::SeqCst);
        }

        fn refused(&self, why: Refusal<'_, String>) -> Rep {
            match why {
                Refusal::OpenFailed(e) => Rep::OpenFailed(e.clone()),
                Refusal::Fenced => Rep::Fenced,
            }
        }
    }

    fn owner(run_as: RunAs) -> (Owner<Stand>, Arc<Counts>) {
        let counts = Arc::new(Counts::default());
        let o = Owner::spawn("t", Stand::new(counts.clone(), run_as)).unwrap();
        (o, counts)
    }

    /// Start a run on its own thread and return once the run has begun.
    fn start_run(
        counts: &Arc<Counts>,
        run_as: RunAs,
    ) -> (Owner<Stand>, Stop, thread::JoinHandle<Result<bool, NotRun>>) {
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
            o.run(Stop::new()),
            Err(NotRun::OpenFailed("store unreadable".into()))
        );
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
        assert_eq!(o.run(Stop::new()), Err(NotRun::Running));
        stop.request();
        assert_eq!(run.join().unwrap(), Ok(false));
        o.close();
    }

    #[test]
    fn a_fenced_run_closes_the_vessel_and_refuses_everything_after() {
        let (o, counts) = owner(RunAs::Fenced);
        assert_eq!(o.run(Stop::new()), Ok(true));
        assert_eq!(o.state(), State::Fenced);
        assert_eq!(
            counts.closes.load(Ordering::SeqCst),
            1,
            "closed once, at the fence"
        );
        assert_eq!(o.ask(1), Some(Rep::Fenced));
        assert_eq!(o.run(Stop::new()), Err(NotRun::Fenced));
        assert_eq!(counts.opens.load(Ordering::SeqCst), 1, "never opened again");
        o.close();
        assert_eq!(o.state(), State::Fenced, "a close keeps saying fenced");
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn close_closes_an_open_vessel_once_and_ends_the_owner() {
        let (o, counts) = owner(RunAs::UntilStopped);
        assert_eq!(o.ask(1), Some(Rep::Served(1, "open")));
        o.close();
        assert_eq!(o.state(), State::Closed);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 1);
        assert_eq!(o.ask(2), None, "nobody answers after the close");
        assert_eq!(o.run(Stop::new()), Err(NotRun::Closed));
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
    fn a_vessel_never_needed_is_never_opened() {
        let (o, counts) = owner(RunAs::UntilStopped);
        o.close();
        assert_eq!(counts.opens.load(Ordering::SeqCst), 0);
        assert_eq!(counts.closes.load(Ordering::SeqCst), 0);
    }
}
