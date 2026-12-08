//! The Warden side of the Field: one Vessel's socket (v1.0 §3, v0.4 §7.1).
//!
//! [`Session`] is the request handler, free of I/O so it can be tested on
//! its own; [`serve`] runs it over any byte stream; [`FieldSocket`] binds
//! the per-Vessel Unix socket and serves one connection at a time (the
//! Vessel's Chronicle has one writer).
//!
//! # Rules
//!
//! - **Two sockets** (C5, review findings 2 and 4): the agent's, mounted
//!   into the Vessel, and the sender's, the Warden's own
//!   ([`Socket`]).  Only the sender lists (`Open`) and reports
//!   (`Outcome`); the agent declares and reads its effect's `Result`.  A
//!   request on the other socket is refused (`NotOnThisSocket`) and
//!   records nothing.
//! - **The agent's socket is the run's; the sender's is the open
//!   Vessel's** (step 5 of the Warden as a service, spec D115).
//!   [`serve_vessel`] serves the agent's while the agent runs, every
//!   connection on its own thread, every request handled by the one
//!   thread that owns the session.  A [`SenderService`] serves the
//!   sender's for the whole time its Vessel is open, agent or not: each
//!   request is handed to the Vessel's owner, which answers it with
//!   [`answer_sender`], at once on an idle Vessel and between the
//!   agent's requests on a running one.  A sender's connection that
//!   sends nothing for [`SENDER_IDLE`] is closed (S5-c (c1)); the socket
//!   stays and the sender connects again.
//! - **Hello first.**  Anything before a `Hello` with this crate's
//!   [`VERSION`], or a second `Hello`, is refused with `BadHello`.
//! - **Transcript** entries become `Transcript` records, durable (segment
//!   fsync + CAS) before `Recorded` is sent.
//! - **TurnEnd** seals when the harness reports the turn quiescent, and
//!   not otherwise.  Turns start at 1 and must increase: turn 0 is the
//!   Warden's birth Seal ([`crate::vessel::Vessel::seal_birth`]), which
//!   `Hello` reports as no turn sealed.  In Phase 1 file changes live in
//!   the dataset, not in records, so the Warden cannot tell an unchanged
//!   turn from a changed one cheaply; it seals every quiescent turn (a
//!   snapshot is metadata-only).  The Seal's cut records the highest
//!   `Transcript` lsn and its `ledger_pos` the highest `Effect` lsn.
//!   Trusting the harness's quiescence flag is Phase 1's contract; the
//!   `-wal` check that verifies it is a separate step.
//! - **Effect** requests go through the effect engine
//!   ([`Session::with_effects`]): intent before dispatch, outcomes
//!   recorded, authority withheld while anything is unresolved.  Without
//!   an engine they are refused before dispatch (v0.4 §7.1).  Taso
//!   never sends; the sender's contract is in `docs/relay.md`.
//! - **Quiescence is verified** when a [`Watch`] is given
//!   ([`Session::with_watch`]): sampled at `TurnEnd`, sampled again once
//!   the layer is frozen; if a database moved in between, the layer is
//!   destroyed, no Seal exists, and the reply is `sealed: None`.
//! - **After each Seal** an [`AfterSeal`] hook runs, if one is given
//!   ([`Session::with_after_seal`]): the daemon publishes the Seal there
//!   (ships it and advances the shipped anchor).  It runs **after the
//!   TurnEnd reply is sent** and before the next request is handled
//!   ([`Session::after_reply`]), so the agent's turn pause is the Seal
//!   alone (decision 3, 2026-10-16).  Until it lands the Seal is not
//!   anchored: a crash in that window rebirths from the Seal before it,
//!   one turn more lost, never a wrong state; effects are unaffected (they
//!   publish before sending, always).  Its failure does not undo the Seal,
//!   which is accepted and stays; it is counted
//!   ([`Session::after_seal_failures`]) and the next Seal's publish ships
//!   from the last one that was named, so nothing is skipped for good.
//! - **A failed publish is retried before an effect** (fencing review
//!   F4b).  The log is never shipped past a Seal whose `fs` section is not
//!   shipped (F4), so until that Seal is published every effect would be
//!   refused (`SealNotShipped`) — for the rest of the turn.  So an
//!   `Effect` request first runs the hook once more for that Seal; if it
//!   lands, the effect proceeds, and if not, the failure is counted and
//!   the effect is refused as before.  Once per request: no loop, no wait.
//!   A later Seal published replaces the retry (a named Seal covers every
//!   Seal before it).
//! - **Fork and Promote are requests, never authorities** (decision D1).
//!   The session hands them to the Warden's [`Branches`]
//!   ([`Session::with_branches`]), which keeps the mechanical limits:
//!   which slots a child may take (its quota), that a child always holds
//!   its effects, which Seal is proven.  A promotion goes through the
//!   effect engine ([`Effects::promote`]): refused if this Vessel sealed
//!   again since the fork (M7) or already promoted a child there.  Without
//!   `Branches` (or, for Promote, an engine) both are refused and nothing
//!   is recorded.
//! - A malformed body is answered with `Malformed` and the connection
//!   continues (the frame boundary is intact); a broken frame or a socket
//!   error ends the connection.
//!
//! Isolation of the socket itself (its own namespace per Vessel, mode
//! 0600) belongs to the runtime; [`FieldSocket::bind`] sets the mode.

use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use taso_core::envelope::{Lsn, Stream};
use taso_core::record::{OpId, Payload, StreamCut, TurnId, Verdict};
use taso_field::protocol::{
    recv_request, send_reply, EffectResult, ErrorCode, ForkResult, NominateResult, OpState,
    OpenEffect, Outcome, PromoteResult, ProtocolError, Reply, Request, VERSION,
};

use crate::chronicle::{ChronicleError, Layers};
use crate::effects::{Asked, Effects};
use crate::ledger::{Answer, Declared};
use crate::quiesce::{verify, Watch};
use crate::segment::Position;
use crate::vessel::{ReadLog, SealAt, Vessel, VesselError, BIRTH_TURN};

// ── Session ─────────────────────────────────────────────────────────

/// What runs after each Seal a session takes (the daemon: publish it).
pub trait AfterSeal<L: Layers> {
    /// `seal` was just accepted on `vessel`.  An error is reported, not
    /// fatal: the Seal stands.
    fn after_seal(&mut self, vessel: &mut Vessel<L>, seal: Position) -> Result<(), String>;
}

/// Which of a Vessel's two sockets a connection came in on (C5): the agent
/// socket, mounted into the Vessel, or the sender socket, the Warden's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socket {
    /// Hello, Effect, Transcript, TurnEnd, Fork, Promote, Result.
    Agent,
    /// Hello, Open, Outcome.
    Sender,
}

impl Socket {
    /// True if `req` may come in on this socket.
    pub fn allows(self, req: &Request) -> bool {
        match req {
            Request::Hello { .. } => true,
            Request::Open | Request::Outcome { .. } => self == Socket::Sender,
            Request::Effect { .. }
            | Request::Transcript { .. }
            | Request::TurnEnd { .. }
            | Request::Fork { .. }
            | Request::Promote { .. }
            | Request::Result { .. }
            | Request::Nominate { .. } => self == Socket::Agent,
        }
    }
}

/// One connection's own state; everything else is the Vessel's
/// ([`Session`]).
#[derive(Debug)]
pub struct Conn {
    greeted: bool,
}

impl Conn {
    /// A new connection on the agent's socket.
    pub fn new() -> Self {
        Self { greeted: false }
    }
}

impl Default for Conn {
    fn default() -> Self {
        Self::new()
    }
}

/// The longest child name a `Promote` request may carry, in bytes: the
/// longest name the Warden gives a fork.  A fork is named
/// `<subject>-fork-<uid slot>` ([`crate::daemon::ForksConf::child_name`]),
/// a subject is at most [`crate::daemon::MAX_SUBJECT`] bytes (in the
/// config file and in a Vessel resource's `spec.subject`), and a uid
/// slot has at most 10 digits.
pub const MAX_CHILD_NAME: usize = crate::daemon::MAX_SUBJECT + "-fork-".len() + 10;

/// How much transcript a Vessel may record between two Seals, in bytes:
/// 1 GiB.  Built in, not a setting.  A Seal is what lets the log behind
/// it be shipped and pruned, so this bounds what one agent can make the
/// node keep; an agent that ends its turns never meets it.
pub const MAX_UNSEALED_TRANSCRIPT: u64 = 1 << 30;

/// What the log keeps of a transcript entry beyond its bytes.
const RAW_RECORD_OVERHEAD: u64 = 9;

/// The largest effect an agent may declare, in bytes: its provider,
/// request, footprint, authority and retry key or probe together.  1 MiB.  The request is
/// data Taso records and hands to the sender; it is not a channel for
/// bulk.  Without a bound, one request could be as large as a Field
/// frame (16 MiB), and what carries every open request at once could
/// not be written: the sender's `Open` reply (one frame) and the
/// Checkpoint of a prune (one record).
pub const MAX_EFFECT_REQUEST: usize = 1 << 20;

/// How a session's Fork and Promote requests reach the Warden (the
/// daemon: [`crate::daemon`]).  A refusal is a reason for the agent;
/// nothing is made.
pub trait Branches<L: Layers> {
    /// Fork a child of `vessel` from its accepted Seal `at`.  Returns the
    /// child's name and the Seal lsn it was forked from.
    fn fork(&mut self, vessel: &Vessel<L>, at: SealAt) -> Result<(String, u64), String>;

    /// The local log of `vessel`'s child `child` (by the name `fork`
    /// gave), read without claiming it.
    fn child_log(&mut self, vessel: &Vessel<L>, child: &str) -> Result<ReadLog, String>;

    /// A promotion of `child` was answered `result` (for the Warden's log).
    fn promoted(&mut self, _child: &str, _result: &PromoteResult) {}

    /// A promotion of `child` was recorded in the Vessel's log but not
    /// finished (answered Refused): the Vessel takes no Seal until its
    /// next start finishes it, so the run should end.
    fn promotion_unfinished(&mut self, _child: &str) {}
}

/// How a session's `Nominate` requests reach the Warden (P4 file 6b;
/// the daemon: [`crate::daemon`]).  A request, never an authority.
pub trait Nominations<L: Layers> {
    /// Nominate `vessel`'s Seal `seal` (`None`: the newest) with the
    /// classes `exclude` dropped (spec §3.1).
    fn nominate(
        &mut self,
        vessel: &mut Vessel<L>,
        seal: Option<u64>,
        exclude: &[String],
    ) -> NominateResult;
}

/// Work the Warden does on the Vessel between requests, on the
/// session's thread (P4 file 7c: verification attempts' records, D68).
pub trait Tick<L: Layers> {
    /// Called between requests, at least every serving tick, with the
    /// session's effect engine if it has one: a reviewer's decision on a
    /// held action is taken through the engine the session answers
    /// from, so what the sender is listed stays true.
    fn tick(&mut self, vessel: &mut Vessel<L>, effects: Option<&mut Effects>);
}

/// One conversation with a Vessel's harness.
pub struct Session<'v, L: Layers> {
    vessel: &'v mut Vessel<L>,
    /// The connection [`Session::handle`] answers for (an agent's).
    agent: Conn,
    last_sealed_turn: Option<u64>,
    /// Highest `Transcript` lsn so far (the Seal cut).
    transcript: Lsn,
    /// Bytes of transcript recorded since the last Seal, those of
    /// earlier runs included ([`MAX_UNSEALED_TRANSCRIPT`]).
    unsealed_transcript: u64,
    /// The bound on it: [`MAX_UNSEALED_TRANSCRIPT`], smaller in a test.
    transcript_budget: u64,
    /// The Warden's log line about the bound was written since the last
    /// Seal: one line per time it is met, not one per refused entry.
    transcript_full_said: bool,
    /// Highest `Effect` lsn so far (the Seal's `ledger_pos`).
    ledger: Lsn,
    /// Verdict for the next Seal; `Clean` after the first.
    next_verdict: Verdict,
    /// The effect engine, if effects may be dispatched.
    effects: Option<&'v mut Effects>,
    /// The databases whose quiescence is verified at each Seal.
    watch: Option<Watch>,
    /// Runs after each Seal.
    after_seal: Option<&'v mut dyn AfterSeal<L>>,
    /// Forks and promotions, if this Vessel may ask for them.
    branches: Option<&'v mut dyn Branches<L>>,
    /// Nominations, if this Vessel may ask for them.
    nominations: Option<&'v mut dyn Nominations<L>>,
    /// Work between requests.
    ticker: Option<&'v mut dyn Tick<L>>,
    /// A promotion is done and its files are adopted at the next start
    /// (C7): until then this Vessel takes no Seal (it would move), and the
    /// agent may only record transcript and read results.
    adopting: bool,
    /// How many times it failed, and the last reason.
    after_seal_failures: u64,
    last_after_seal_error: Option<String>,
    /// A Seal taken whose hook has not run yet (it runs after the reply).
    pending_seal: Option<Position>,
    /// The newest Seal whose hook ran and failed: retried before the next
    /// effect (F4b).  Cleared when a hook succeeds.
    unpublished: Option<Position>,
}

impl<'v, L: Layers> Session<'v, L> {
    /// Start a session on `vessel`.  `first_verdict` is the verdict of the
    /// first Seal this session takes: `Clean` normally, `Unverified` with
    /// a reason after a recovery dropped records (v0.4 §8.5).
    pub fn new(vessel: &'v mut Vessel<L>, first_verdict: Verdict) -> Result<Self, VesselError> {
        let frames = vessel
            .chronicle()
            .frames()
            .map_err(|e| VesselError::Chronicle(ChronicleError::Segment(e)))?;
        // From the newest Checkpoint on: older segments may be gone.
        let summary = crate::summary::Summary::of(&frames)
            .map_err(|(lsn, error)| VesselError::Decode { lsn, error })?;
        let (transcript, ledger) = (summary.transcript, summary.effect);
        let last_sealed_turn = summary.seal.map(|s| s.turn.get());
        // What an earlier run recorded after the last Seal is still in
        // the log and still unsealed: a restart is no way round the bound.
        let sealed = vessel.last_seal().map_or(Lsn::new(0), |p| p.lsn);
        let unsealed_transcript = frames
            .iter()
            .filter(|f| f.envelope.stream == Stream::Transcript && f.envelope.lsn > sealed)
            .map(|f| f.payload.len() as u64)
            .sum();
        Ok(Self {
            vessel,
            agent: Conn::new(),
            last_sealed_turn,
            transcript,
            unsealed_transcript,
            transcript_budget: MAX_UNSEALED_TRANSCRIPT,
            transcript_full_said: false,
            ledger,
            next_verdict: first_verdict,
            effects: None,
            watch: None,
            after_seal: None,
            branches: None,
            nominations: None,
            ticker: None,
            adopting: false,
            after_seal_failures: 0,
            last_after_seal_error: None,
            pending_seal: None,
            unpublished: None,
        })
    }

    /// Dispatch effects through `effects` (reconciled when it was opened).
    pub fn with_effects(mut self, effects: &'v mut Effects) -> Self {
        self.effects = Some(effects);
        self
    }

    /// Verify quiescence of `watch`'s databases at every Seal.
    pub fn with_watch(mut self, watch: Watch) -> Self {
        self.watch = Some(watch);
        self
    }

    /// Run `hook` after each Seal.
    pub fn with_after_seal(mut self, hook: &'v mut dyn AfterSeal<L>) -> Self {
        self.after_seal = Some(hook);
        self
    }

    /// Call `t` between requests ([`Tick`]).
    pub fn with_tick(mut self, t: &'v mut dyn Tick<L>) -> Self {
        self.ticker = Some(t);
        self
    }

    /// A sender's request answered on this session's Vessel and engine,
    /// as its owner answers one between the agent's requests
    /// ([`answer_sender`] from the run's [`Tick`]): the tests' way to be
    /// agent and sender of one Vessel in turn.
    #[cfg(test)]
    fn as_sender(&mut self, conn: &mut SenderConn, req: Request) -> Reply {
        self.after_reply();
        let before = self.vessel.tail();
        let reply = match conn.route(req) {
            Err(reply) => reply,
            Ok(req) => answer_sender(self.vessel, self.effects.as_deref_mut(), req),
        };
        conn.replied(&reply);
        if self.vessel.tail() != before {
            self.ledger = crate::effects::ledger_pos(self.vessel).unwrap();
        }
        reply
    }

    /// Run the work between requests ([`Tick`]), if any.
    ///
    /// That work may record effects: a reviewer's approval or denial, a
    /// sender's report ([`answer_sender`]).  The next Seal's `ledger_pos`
    /// is the highest `Effect` lsn, so if the log grew it is read again
    /// from the log (found 2026-12-02: it was moved only after the
    /// agent's own requests, and a Seal after a reviewer's decision
    /// recorded the position before it).  If the log cannot be read the
    /// position stays; the next request that writes fails by name.
    pub fn tick(&mut self) {
        let Some(t) = self.ticker.as_deref_mut() else {
            return;
        };
        let before = self.vessel.tail();
        t.tick(self.vessel, self.effects.as_deref_mut());
        if self.vessel.tail() != before {
            if let Ok(pos) = crate::effects::ledger_pos(self.vessel) {
                self.ledger = pos;
            }
        }
    }

    /// A Seal whose publish failed before this session started (the
    /// Warden's start, or an adoption): counted as a failed publish and
    /// retried before the next effect, as a turn's Seal is (review fix,
    /// 2026-11-07).  A later Seal's publish covers it.
    pub fn with_unpublished(mut self, seal: Position, error: String) -> Self {
        self.after_seal_failures += 1;
        self.last_after_seal_error = Some(error);
        self.unpublished = Some(seal);
        self
    }

    /// Hand Nominate requests to `n`.
    pub fn with_nominations(mut self, n: &'v mut dyn Nominations<L>) -> Self {
        self.nominations = Some(n);
        self
    }

    /// Hand Fork and Promote requests to `branches`.
    pub fn with_branches(mut self, branches: &'v mut dyn Branches<L>) -> Self {
        self.branches = Some(branches);
        self
    }

    /// How many times the after-Seal hook failed, and the last reason.
    pub fn after_seal_failures(&self) -> (u64, Option<&str>) {
        (
            self.after_seal_failures,
            self.last_after_seal_error.as_deref(),
        )
    }

    /// The last turn sealed, if any, counting the birth Seal (turn 0,
    /// [`BIRTH_TURN`], for a Vessel born from the void; a fork's or
    /// succession's birth Seal carries its parent's turn).  `Hello`
    /// reports a turn-0 birth Seal as no turn, and a fork's as its parent's
    /// last turn, so the agent continues the count.
    pub fn last_sealed_turn(&self) -> Option<u64> {
        self.last_sealed_turn
    }

    /// Run the after-Seal hook for a Seal taken by the last request, if
    /// any.  [`serve`] calls it right after sending each reply; [`Session::handle`]
    /// calls it first, so a pending publish always runs before the next
    /// request is handled.
    pub fn after_reply(&mut self) {
        let Some(seal) = self.pending_seal.take() else {
            return;
        };
        self.run_hook(seal);
    }

    /// Run the after-Seal hook for `seal`.  A success clears the retry
    /// (this Seal covers any earlier unpublished one); a failure is
    /// counted and leaves `seal` to be retried before the next effect.
    fn run_hook(&mut self, seal: Position) {
        let Some(hook) = self.after_seal.as_deref_mut() else {
            return;
        };
        match hook.after_seal(self.vessel, seal) {
            Ok(()) => self.unpublished = None,
            Err(e) => {
                self.after_seal_failures += 1;
                self.last_after_seal_error = Some(e);
                self.unpublished = Some(seal);
            }
        }
    }

    /// Answer one request from the agent's connection.
    pub fn handle(&mut self, req: Request) -> Reply {
        let mut conn = std::mem::take(&mut self.agent);
        let reply = self.handle_as(&mut conn, req);
        self.agent = conn;
        reply
    }

    /// Answer one request from `conn`, a connection on the agent's
    /// socket.  A request that socket does not allow ([`Socket::allows`])
    /// is refused (`NotOnThisSocket`) and records nothing.
    pub fn handle_as(&mut self, conn: &mut Conn, req: Request) -> Reply {
        self.after_reply();
        if conn.greeted && !Socket::Agent.allows(&req) {
            return not_on_this_socket(Socket::Agent, &req);
        }
        if self.adopting
            && conn.greeted
            && matches!(
                req,
                Request::Effect { .. }
                    | Request::TurnEnd { .. }
                    | Request::Fork { .. }
                    | Request::Promote { .. }
            )
        {
            return error(
                ErrorCode::Closed,
                format!(
                    "{}: this vessel was promoted; it adopts its child's files at its next start, and the Warden starts its agent again on them",
                    request_name(&req)
                ),
            );
        }
        match (conn.greeted, req) {
            (false, Request::Hello { version }) if version == VERSION => {
                conn.greeted = true;
                // The birth Seal is the Warden's, not a harness turn.
                let last = self.last_sealed_turn.filter(|&t| t != BIRTH_TURN.get());
                Reply::Hello {
                    version: VERSION,
                    last_sealed_turn: last,
                }
            }
            (false, Request::Hello { version }) => error(
                ErrorCode::BadHello,
                format!(
                    "protocol version {version} is not supported; this Warden speaks {VERSION}"
                ),
            ),
            (false, _) => error(
                ErrorCode::BadHello,
                "the first request must be Hello".into(),
            ),
            (true, Request::Hello { .. }) => error(ErrorCode::BadHello, "already greeted".into()),
            (true, Request::Transcript { entry }) => {
                // The transcript since the last Seal is bounded: the log
                // is pruned only behind a Seal, so an agent that wrote on
                // without ever ending a turn grew the node's disk without
                // limit, for every Vessel on it (audit 2026-11-09,
                // transcript without a turn end; D&D L1).  Refused, not
                // ended: what is recorded stays, and the agent's next
                // Seal makes room again.
                // Counted as the log keeps it (the record's 9 bytes of
                // framing with it), so that a session started later, which
                // counts from the log, agrees.
                let size = entry.len() as u64 + RAW_RECORD_OVERHEAD;
                if self.unsealed_transcript + size > self.transcript_budget {
                    if !self.transcript_full_said {
                        self.transcript_full_said = true;
                        eprintln!(
                            "taso-wardend: vessel {:?}: its transcript since the last Seal is {} bytes, at the limit of {}; entries are refused until it ends a turn with a Seal",
                            self.vessel.id(),
                            self.unsealed_transcript,
                            self.transcript_budget
                        );
                    }
                    return error(
                        ErrorCode::Malformed,
                        format!(
                            "the transcript since the last Seal is {} bytes and this entry is {size}; at most {} are kept between two Seals: end the turn, then record again",
                            self.unsealed_transcript, self.transcript_budget
                        ),
                    );
                }
                match self.vessel.append(Stream::Transcript, Payload::Raw(entry)) {
                    Ok(head) => {
                        self.unsealed_transcript += size;
                        self.transcript = head.lsn;
                        Reply::Recorded {
                            lsn: head.lsn.get(),
                        }
                    }
                    Err(e) => vessel_error(e),
                }
            }
            (
                true,
                Request::Effect {
                    call,
                    provider,
                    request,
                    footprint,
                    retry,
                    consequence,
                    authority,
                },
            ) => {
                // An effect's request is kept whole in the ledger, in
                // every Checkpoint while it is open, and in every `Open`
                // reply to the sender until its outcome is reported: its
                // size is bounded here, before anything is recorded
                // (audit 2026-11-09, large effect requests; D&D L2 (a)).
                let size = crate::effects::effect_weight(
                    &provider, &request, &footprint, &authority, &retry,
                ) - 128;
                if size > MAX_EFFECT_REQUEST {
                    return Reply::Effect {
                        call,
                        result: EffectResult::Refused {
                            reason: format!(
                                "the effect's request is {size} bytes (provider, request, footprint, authority and retry key together); at most {MAX_EFFECT_REQUEST} are recorded: keep the body elsewhere and name it in the request"
                            ),
                        },
                    };
                }
                if self.effects.is_none() {
                    return Reply::Effect {
                        call,
                        result: EffectResult::Refused {
                            reason: format!("no effect engine for provider {provider:?}"),
                        },
                    };
                }
                // F4b: the log cannot ship past an unpublished Seal, so
                // without this the effect would be refused until the next
                // Seal.  One more try; a failure is refused below as before.
                if let Some(seal) = self.unpublished {
                    self.run_hook(seal);
                }
                let Some(fx) = self.effects.as_deref_mut() else {
                    unreachable!("checked above")
                };
                let d = Declared {
                    provider,
                    request,
                    footprint,
                    dispatch: taso_core::record::Dispatch::Immediate,
                    retry,
                    consequence,
                    authority,
                };
                let before = self.vessel.tail();
                let asked = fx.ask(self.vessel, &d);
                if self.vessel.tail() != before {
                    self.ledger = self.vessel.tail().lsn;
                }
                match asked {
                    Ok(Asked::Released { op }) => Reply::Effect {
                        call,
                        result: EffectResult::Released { op: op.get() },
                    },
                    Ok(Asked::Held { op }) => Reply::Effect {
                        call,
                        result: EffectResult::Held { op: op.get() },
                    },
                    Ok(Asked::Refused { reason }) => Reply::Effect {
                        call,
                        result: EffectResult::Refused { reason },
                    },
                    Err(e) => vessel_error(e),
                }
            }
            // Refused above: the sender's two requests.
            (true, req @ (Request::Outcome { .. } | Request::Open)) => {
                not_on_this_socket(Socket::Agent, &req)
            }
            (true, Request::TurnEnd { turn, quiescent }) => self.turn_end(turn, quiescent),
            (true, Request::Fork { seal }) => Reply::Fork {
                result: self.fork(seal),
            },
            (true, Request::Result { op }) => self.result(op),
            (true, Request::Nominate { seal, exclude }) => Reply::Nominate {
                result: self.nominate(seal, &exclude),
            },
            (true, Request::Promote { child, seal }) => {
                // A name no fork of the Warden's could have is refused
                // here, before the Warden's hooks see it, and the refusal
                // does not repeat it (audit 2026-11-09, huge child name:
                // the Warden's log line for the refusal held the name
                // twice, 10 MiB for a 1 MiB name).
                if child.len() > MAX_CHILD_NAME {
                    return error(
                        ErrorCode::Malformed,
                        format!(
                            "Promote: the child's name is {} bytes; the Warden gives no fork a name longer than {MAX_CHILD_NAME}",
                            child.len()
                        ),
                    );
                }
                let result = self.promote(&child, seal);
                let unfinished = self.adopting && matches!(result, PromoteResult::Refused { .. });
                if let Some(b) = self.branches.as_deref_mut() {
                    b.promoted(&child, &result);
                    if unfinished {
                        b.promotion_unfinished(&child);
                    }
                }
                Reply::Promote { child, result }
            }
        }
    }

    fn result(&mut self, op: u64) -> Reply {
        let Some(fx) = self.effects.as_deref() else {
            return Reply::Result {
                op,
                state: OpState::NotFound,
            };
        };
        let state = match fx.result(self.vessel, OpId::new(op)) {
            Ok(None) => OpState::NotFound,
            Ok(Some(crate::effects::OpRecord { state, evidence })) => {
                use taso_core::record::OutcomeState as S;
                let text = |e: Option<Vec<u8>>| {
                    e.map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default()
                };
                match state {
                    Some(S::DispatchAuthorized) => OpState::Pending,
                    Some(S::Proposed) => OpState::Held,
                    Some(S::OutcomeUnknown) => OpState::Unknown,
                    Some(S::AcceptedUnknown) => OpState::AcceptedUnknown,
                    Some(S::ConfirmedApplied) => OpState::Applied {
                        receipt: evidence.unwrap_or_default(),
                    },
                    Some(S::ConfirmedNotApplied) => OpState::NotApplied {
                        reason: text(evidence),
                    },
                    // An intent never released: nothing could act on it.
                    Some(S::Prepared) | None => OpState::NotApplied {
                        reason: "never released".into(),
                    },
                }
            }
            Err(e) => return vessel_error(e),
        };
        Reply::Result { op, state }
    }

    fn nominate(&mut self, seal: Option<u64>, exclude: &[String]) -> NominateResult {
        if self.nominations.is_none() {
            return NominateResult::NoVerifier;
        }
        // Only a shipped Seal is nominated (D60): one whose publish failed
        // gets one more try first (as before a fork, F4b).
        if let Some(seal) = self.unpublished {
            self.run_hook(seal);
        }
        let Some(n) = self.nominations.as_deref_mut() else {
            unreachable!("checked above")
        };
        n.nominate(self.vessel, seal, exclude)
    }

    fn fork(&mut self, seal: Option<u64>) -> ForkResult {
        let refused = |reason: String| ForkResult::Refused { reason };
        if self.branches.is_none() {
            return refused("this Warden makes no forks for this vessel".into());
        }
        // The Seal must be anchored to be proven; one whose publish failed
        // gets one more try first (as before an effect, F4b).
        if let Some(seal) = self.unpublished {
            self.run_hook(seal);
        }
        let Some(b) = self.branches.as_deref_mut() else {
            unreachable!("checked above")
        };
        match b.fork(self.vessel, at(seal)) {
            Ok((child, seal)) => ForkResult::Forked { child, seal },
            Err(reason) => refused(reason),
        }
    }

    fn promote(&mut self, child: &str, seal: Option<u64>) -> PromoteResult {
        let refused = |reason: String| PromoteResult::Refused { reason };
        if self.branches.is_none() || self.effects.is_none() {
            return refused("this Warden promotes no forks for this vessel".into());
        }
        // The Promotion is shipped before anything is adopted, and the log
        // cannot ship past an unpublished Seal: one more try first (F4b).
        if let Some(seal) = self.unpublished {
            self.run_hook(seal);
        }
        let (Some(b), Some(fx)) = (self.branches.as_deref_mut(), self.effects.as_deref_mut())
        else {
            return refused("this Warden promotes no forks for this vessel".into());
        };
        let log = match b.child_log(self.vessel, child) {
            Ok(l) => l,
            Err(reason) => return refused(reason),
        };
        let before = self.vessel.tail();
        let (result, adopting) = promote_fork(self.vessel, fx, &log, child, seal);
        if self.vessel.tail() != before {
            self.ledger = self.vessel.tail().lsn;
        }
        self.adopting = adopting;
        result
    }

    fn turn_end(&mut self, turn: u64, quiescent: bool) -> Reply {
        if turn == BIRTH_TURN.get() {
            return error(
                ErrorCode::Malformed,
                format!("turn {turn} is the Warden's birth Seal; turns start at 1"),
            );
        }
        // The last number can have no successor: sealed, it would leave
        // this Vessel, and every fork and successor that continues its
        // count, with no turn to seal ever again (audit 2026-11-09, last
        // turn number).
        if turn == u64::MAX {
            return error(
                ErrorCode::Malformed,
                format!("turn {turn} is the last number there is; no turn could follow it"),
            );
        }
        if self.last_sealed_turn.is_some_and(|last| turn <= last) {
            return error(
                ErrorCode::Malformed,
                format!("turn {turn} is not after the last sealed turn"),
            );
        }
        if !quiescent {
            return Reply::TurnEnd { turn, sealed: None };
        }
        let before = match self.watch.as_ref().map(Watch::sample).transpose() {
            Ok(b) => b,
            Err(e) => return error(ErrorCode::Internal, format!("quiescence sample: {e}")),
        };
        let watch = &self.watch;
        let check = move || -> Result<(), String> {
            match (watch, before) {
                (Some(w), Some(b)) => {
                    let after = w.sample().map_err(|e| format!("quiescence sample: {e}"))?;
                    verify(&b, &after).map_err(|e| e.to_string())
                }
                _ => Ok(()),
            }
        };
        let cut = StreamCut {
            fs: Lsn::new(0),
            db: Lsn::new(0),
            transcript: self.transcript,
        };
        let verdict = std::mem::replace(&mut self.next_verdict, Verdict::Clean);
        match self
            .vessel
            .seal_checked(cut, verdict.clone(), self.ledger, TurnId::new(turn), check)
        {
            Ok(sealed) => {
                self.last_sealed_turn = Some(turn);
                // The cut took every transcript entry so far.
                self.unsealed_transcript = 0;
                self.transcript_full_said = false;
                // Published after the reply: Session::after_reply.
                self.pending_seal = Some(sealed.seal);
                Reply::TurnEnd {
                    turn,
                    sealed: Some(sealed.seal.lsn.get()),
                }
            }
            Err(VesselError::Chronicle(ChronicleError::CheckFailed(_))) => {
                // Not actually quiescent: no Seal, try again next turn.
                self.next_verdict = verdict;
                Reply::TurnEnd { turn, sealed: None }
            }
            Err(e) => {
                self.next_verdict = verdict;
                vessel_error(e)
            }
        }
    }
}

fn error(code: ErrorCode, message: String) -> Reply {
    Reply::Error { code, message }
}

/// The refusal of `req`, which came in on `socket` and belongs on the
/// other one.
fn not_on_this_socket(socket: Socket, req: &Request) -> Reply {
    let other = match socket {
        Socket::Agent => "the Warden's sender socket",
        Socket::Sender => "the agent's socket",
    };
    error(
        ErrorCode::NotOnThisSocket,
        format!("{} belongs on {other}", request_name(req)),
    )
}

fn vessel_error(e: VesselError) -> Reply {
    let code = match &e {
        VesselError::Closed { .. } => ErrorCode::Closed,
        VesselError::Chronicle(ChronicleError::Fenced | ChronicleError::Refused(_)) => {
            ErrorCode::Fenced
        }
        _ => ErrorCode::Internal,
    };
    error(code, e.to_string())
}

/// A request's name, for refusals.
fn request_name(req: &Request) -> &'static str {
    match req {
        Request::Hello { .. } => "Hello",
        Request::Effect { .. } => "Effect",
        Request::Transcript { .. } => "Transcript",
        Request::TurnEnd { .. } => "TurnEnd",
        Request::Outcome { .. } => "Outcome",
        Request::Open => "Open",
        Request::Fork { .. } => "Fork",
        Request::Promote { .. } => "Promote",
        Request::Result { .. } => "Result",
        Request::Nominate { .. } => "Nominate",
    }
}

/// The wire's Seal choice: `None` is the newest.
/// Promote `child`, a fork of `vessel` whose log is `log`, at its Seal
/// `seal` (`None`: its newest): the steps a promotion takes whoever asked
/// for it, the Vessel's agent over the Field ([`Session`]) or an operator
/// on the Warden's control socket, when no agent runs (D116, S6-c (c);
/// the daemon: [`crate::daemon`]).
///
/// Returns the answer, and whether a Promotion record now stands in the
/// Vessel's log whose files are adopted at the Vessel's next start (C7):
/// if so the Vessel takes no Seal until then.  The caller has made sure
/// that no Seal of the Vessel waits unpublished: the Promotion is shipped
/// before anything is adopted, and the log does not ship past one (F4b).
pub(crate) fn promote_fork<L: Layers>(
    vessel: &mut Vessel<L>,
    fx: &mut Effects,
    log: &ReadLog,
    child: &str,
    seal: Option<u64>,
) -> (PromoteResult, bool) {
    let refused = |reason: String| PromoteResult::Refused { reason };
    // A fork whose sender has not answered a released action is not
    // finished: its result is not in (design §1f).  The fork stays
    // open for its sender; its parent waits, or goes on without it.
    match log.unanswered() {
        Ok(ops) if ops.is_empty() => {}
        Ok(ops) => {
            let list: Vec<String> = ops.iter().map(|o| o.get().to_string()).collect();
            return (refused(format!(
                "{child:?} still waits for its sender's answer to {} released action(s) (op {}): promote it once they are answered, or go on without it",
                ops.len(),
                list.join(", ")
            )), false);
        }
        Err(e) => {
            return (
                refused(format!("the log of {child:?} cannot be read: {e}")),
                false,
            )
        }
    }
    let r = fx.promote(vessel, log, at(seal));
    // Whether a Promotion record stands unfinished in the log now.
    let recorded = fx.pending_promotion().is_some();
    let adopting: bool;
    let result = match r {
        Ok((record, adopted)) => {
            adopting = true;
            PromoteResult::Promoted {
                seal: record.seal.get(),
                adopted: adopted.iter().map(|a| a.op.get()).collect(),
            }
        }
        // Done; Open lists the adopted ops once a ship succeeds (it
        // retries before each Open).
        Err(crate::effects::PromoteError::AdoptionNotShipped {
            promotion, adopted, ..
        }) => {
            adopting = true;
            PromoteResult::Promoted {
                seal: promotion.seal.get(),
                adopted: adopted.iter().map(|a| a.op.get()).collect(),
            }
        }
        // Refused, but the Promotion record may be in the log (the
        // ship failed, or the adoption did): then this Vessel takes
        // no Seal until its next start finishes the promotion, as
        // after one that succeeded (audit 2026-11-09, A4: it sealed
        // on, and the child's effects were adopted without its files).
        Err(crate::effects::PromoteError::Vessel(e)) => {
            adopting = recorded;
            refused(if recorded {
                format!("the Promotion is recorded but was not finished ({e}); it is finished at this vessel's next start")
            } else {
                e.to_string()
            })
        }
        // Nothing recorded: the same Promote goes through once the
        // sender has reported outcomes.
        Err(crate::effects::PromoteError::OutboxFull { waiting, incoming }) => {
            adopting = recorded;
            refused(format!(
                "this vessel's outbox is full: {waiting} bytes of effects wait for their outcome, and the child's {incoming} bytes of proposals would pass {}; promote again once outcomes are reported",
                crate::effects::MAX_OUTBOX
            ))
        }
        Err(crate::effects::PromoteError::NotShipped(e)) => {
            adopting = true;
            refused(format!(
                "the Promotion is recorded but the ledger could not be shipped ({e}); nothing is adopted until it is finished at this vessel's next start"
            ))
        }
    };
    (result, adopting)
}

fn at(seal: Option<u64>) -> SealAt {
    match seal {
        None => SealAt::Last,
        Some(l) => SealAt::At(Lsn::new(l)),
    }
}

// ── The sender's requests ───────────────────────────────────────────

/// What a sender asks its Vessel's owner: the sender socket's three
/// requests, once its connection has found them in order
/// ([`SenderConn::route`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderRequest {
    /// The greeting: answered with the last sealed turn.
    Hello,
    /// List the released actions that wait for an outcome.
    Open,
    /// Report what became of one.
    Outcome {
        /// The action's op id.
        op: u64,
        /// What the sender saw.
        result: Outcome,
    },
}

impl SenderRequest {
    /// Its name on the wire, for a refusal or a log line.
    pub fn name(&self) -> &'static str {
        match self {
            SenderRequest::Hello => "Hello",
            SenderRequest::Open => "Open",
            SenderRequest::Outcome { .. } => "Outcome",
        }
    }
}

/// One connection on the sender's socket: what is its own (whether it
/// has greeted), as [`Conn`] is for the agent's.
#[derive(Debug, Default)]
pub struct SenderConn {
    greeted: bool,
}

impl SenderConn {
    /// A new connection.
    pub fn new() -> Self {
        Self::default()
    }

    /// What `req` asks of the Vessel's owner, or the reply this
    /// connection gives itself: the rules that need no Vessel (Hello
    /// first, with this crate's [`VERSION`], and once; an agent's request
    /// belongs on the agent's socket).  A `Hello` handed on is not yet a
    /// greeting: [`SenderConn::replied`] makes it one.
    pub fn route(&self, req: Request) -> Result<SenderRequest, Reply> {
        if self.greeted && !Socket::Sender.allows(&req) {
            return Err(not_on_this_socket(Socket::Sender, &req));
        }
        match (self.greeted, req) {
            (false, Request::Hello { version }) if version == VERSION => Ok(SenderRequest::Hello),
            (false, Request::Hello { version }) => Err(error(
                ErrorCode::BadHello,
                format!(
                    "protocol version {version} is not supported; this Warden speaks {VERSION}"
                ),
            )),
            (false, _) => Err(error(
                ErrorCode::BadHello,
                "the first request must be Hello".into(),
            )),
            (true, Request::Hello { .. }) => {
                Err(error(ErrorCode::BadHello, "already greeted".into()))
            }
            (true, Request::Open) => Ok(SenderRequest::Open),
            (true, Request::Outcome { op, result }) => Ok(SenderRequest::Outcome { op, result }),
            (true, req) => Err(not_on_this_socket(Socket::Sender, &req)),
        }
    }

    /// The owner answered a request this connection handed on: a `Hello`
    /// answered with a `Hello` is the greeting.  A refused one (a fenced
    /// Warden, a Vessel that could not be opened) is not: the sender's
    /// next request must be a `Hello` again.
    pub fn replied(&mut self, reply: &Reply) {
        if matches!(reply, Reply::Hello { .. }) {
            self.greeted = true;
        }
    }
}

/// Answer one request of a sender, on the thread that owns `vessel`: its
/// owner's, whether the Vessel is idle or its agent runs (step 5 of the
/// Warden as a service; before it, the run's [`Session`] answered these
/// and nobody did between runs).
///
/// - `Hello` says the last turn sealed, as the agent's does (the birth
///   Seal is no turn).
/// - `Open` first gives anything released and not yet shipped (an
///   adoption whose ship failed) one more try, since until it lands it
///   is not listed; then lists what waits, each with whether it may have
///   been acted on already ([`Effects::hand_out`]).
/// - `Outcome` settles the action ([`Effects::report`]), or is refused
///   by name if `op` is not a released, unsettled action of this Vessel.
///
/// Without an engine nothing is listed and a report is refused.
pub fn answer_sender<L: Layers>(
    vessel: &mut Vessel<L>,
    effects: Option<&mut Effects>,
    req: SenderRequest,
) -> Reply {
    match req {
        SenderRequest::Hello => {
            let frames = match vessel.chronicle().frames() {
                Ok(f) => f,
                Err(e) => return vessel_error(VesselError::Chronicle(ChronicleError::Segment(e))),
            };
            let summary = match crate::summary::Summary::of(&frames) {
                Ok(s) => s,
                Err((lsn, error)) => return vessel_error(VesselError::Decode { lsn, error }),
            };
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: summary
                    .seal
                    .map(|s| s.turn.get())
                    .filter(|&t| t != BIRTH_TURN.get()),
            }
        }
        SenderRequest::Outcome { op, result } => {
            let Some(fx) = effects else {
                return Reply::Outcome {
                    op,
                    refused: Some("no effect engine".into()),
                };
            };
            let answer = match result {
                Outcome::Applied { receipt } => Answer::Applied { receipt },
                Outcome::NotApplied { reason } => Answer::NotApplied { reason },
                Outcome::Unknown => Answer::Unknown,
            };
            match fx.report(vessel, OpId::new(op), &answer) {
                Ok(()) => Reply::Outcome { op, refused: None },
                Err(crate::effects::ReportError::NotReleased(_)) => Reply::Outcome {
                    op,
                    refused: Some(format!(
                        "op {op} is not a released, unsettled effect of this vessel"
                    )),
                },
                Err(crate::effects::ReportError::Vessel(e)) => vessel_error(e),
            }
        }
        SenderRequest::Open => {
            let Some(fx) = effects else {
                return Reply::Open {
                    effects: Vec::new(),
                };
            };
            let _ = fx.ship_unlisted(vessel);
            match fx.hand_out(vessel) {
                Ok(released) => Reply::Open {
                    effects: released
                        .into_iter()
                        .map(|(r, before)| OpenEffect {
                            op: r.intent.op.get(),
                            provider: r.intent.provider,
                            request: r.intent.request,
                            retry: r.intent.retry,
                            consequence: r.intent.consequence,
                            authority: r.intent.authority,
                            // Reconciled unknown, or listed before
                            // (a sender that crashed, the Warden up).
                            unknown: before,
                        })
                        .collect(),
                },
                Err(e) => vessel_error(e),
            }
        }
    }
}

// ── Serving ─────────────────────────────────────────────────────────

/// Why a connection ended.
#[derive(Debug)]
pub enum Ended {
    /// The harness closed the socket between frames.
    Closed,
    /// A broken frame or a socket error.
    Broken(ProtocolError),
    /// A sender's connection that sent nothing for [`SENDER_IDLE`]: the
    /// Warden closed it (S5-c (c1)).
    Idle,
}

/// Serve one connection until it ends.  Every request gets exactly one
/// reply; a malformed body gets `Malformed` and the connection continues.
pub fn serve<S: Read + Write, L: Layers>(stream: &mut S, session: &mut Session<'_, L>) -> Ended {
    let ended = loop {
        let reply = match recv_request(stream) {
            Ok(None) => break Ended::Closed,
            Ok(Some(req)) => session.handle(req),
            Err(ProtocolError::Malformed { at, why }) => {
                error(ErrorCode::Malformed, format!("byte {at}: {why}"))
            }
            Err(e) => break Ended::Broken(e),
        };
        if let Err(e) = send_reply(stream, &reply) {
            break Ended::Broken(e);
        }
        // The reply is on its way: now publish the Seal it announced.
        session.after_reply();
    };
    session.after_reply();
    ended
}

/// What one connection of [`serve_vessel`] or a [`SenderService`] came to.
#[derive(Debug)]
pub struct ConnEnded {
    /// Which socket it came in on.
    pub socket: Socket,
    /// How it ended.
    pub ended: Ended,
}

/// What happens on a Vessel's sockets that its Warden reports in its own
/// log ([`serve_vessel`], [`SenderService`]).
#[derive(Debug)]
pub enum ServeEvent<'a> {
    /// A connection ended.
    Ended(ConnEnded),
    /// A request was refused because this Warden no longer holds the
    /// Vessel: another Warden took it over and the coordinator fenced this
    /// one's epoch.  The agent is told in the reply; the operator learns it
    /// from the Warden's own log (E3-4, the test VM 2026-10-29: a fenced
    /// Warden told its agent and logged nothing).
    Fenced {
        /// The request refused.
        request: &'static str,
        /// The refusal, as the agent was told it.
        message: &'a str,
    },
    /// A connection was refused: its socket already had
    /// [`MAX_CONNECTIONS_PER_SOCKET`] open, or no thread could be started
    /// for it (review fix, 2026-11-07).  Reported at the 1st, 2nd, 4th,
    /// 8th … refusal of a serve (of a sender's service: of its whole
    /// life), so a flood does not flood the log.
    Refused {
        /// The socket it came to.
        socket: Socket,
        /// Its connections open when it came.
        open: usize,
        /// Refusals so far in this serve.
        refused: u64,
    },
}

/// The most connections one of a Vessel's sockets holds at once (review
/// fix, 2026-11-07).  Each costs the Warden a thread outside the
/// agent's own limits, so an agent opening connections without end would
/// exhaust the Warden's threads and memory (and a failed thread start
/// panicked the serve).  The protocol needs one agent connection and the
/// sender's; 16 leaves room for an agent's tools.  One beyond it is
/// accepted and closed at once: the agent sees the connection end.
pub const MAX_CONNECTIONS_PER_SOCKET: usize = 16;

/// The most bytes of requests one of a Vessel's sockets holds at once,
/// over all its connections: frames still arriving, and requests read but
/// not yet answered (audit 2026-11-16, S5, D&D S5-a a).  Before it, each
/// connection could announce a full frame (16 MiB) and send part of it,
/// 256 MiB a socket outside the agent's memory limit.  Two full frames;
/// the agent's socket and the sender's have one each, so an agent cannot
/// take the sender's.  A frame that would go over it closes its connection.
pub const FRAME_BUDGET: usize = 2 * taso_core::frame::MAX_FRAME as usize;

/// How long a frame may take from its length to its last byte (audit
/// 2026-11-16, S5).  On the agent's socket, waiting for the next frame
/// has no limit: an idle connection is fine there, it ends with its run.
/// A stalled frame held its connection's thread and its memory without
/// end; now it closes its connection.  Far above what a Seal's filesystem
/// freeze or a slow agent takes.
pub const FRAME_TIME: Duration = Duration::from_secs(60);

/// How long a sender's connection may send nothing before the Warden
/// closes it (S5-c (c1), 2026-12-02).  The sender's socket is served for
/// the whole time its Vessel is open, so the end of a run no longer cuts
/// its connections: without this, sixteen forgotten ones
/// ([`MAX_CONNECTIONS_PER_SOCKET`]) would keep the real sender out until
/// the Warden restarted.  Only the connection is closed; the socket
/// stays, and a sender connects again at once.  Nothing is lost by it:
/// the Vessel's engine still knows what it handed out, and an outcome is
/// taken on any connection.
pub const SENDER_IDLE: Duration = Duration::from_secs(600);

/// A socket's [`FRAME_BUDGET`], shared by its connections.
#[derive(Default)]
struct Budget(Mutex<usize>);

/// Bytes taken from a [`Budget`], given back when dropped.
struct Taken<'a>(&'a Budget, usize);

impl Budget {
    fn take(&self, n: usize) -> Option<Taken<'_>> {
        let mut used = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if *used + n > FRAME_BUDGET {
            return None;
        }
        *used += n;
        Some(Taken(self, n))
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        *self.0 .0.lock().unwrap_or_else(|p| p.into_inner()) -= self.1;
    }
}

/// What [`recv_bounded`] found on a connection.
enum Next<'b> {
    /// A request (or why its body is not one), and its bytes, taken from
    /// the socket's budget.
    Frame(Result<Request, ProtocolError>, Taken<'b>),
    /// The peer closed the connection between frames.
    Closed,
    /// No frame began within the idle limit.
    Idle,
}

/// The next request on `stream` as [`recv_request`] reads it, within
/// `budget` and `frame_time`.  The bytes stay taken until the returned
/// [`Taken`] is dropped (after the reply).  A frame must begin within
/// `idle` of the call, if a limit is given ([`SENDER_IDLE`]); once its
/// first byte is here it has `frame_time` for the rest, its length
/// included.
fn recv_bounded<'b>(
    stream: &mut UnixStream,
    budget: &'b Budget,
    frame_time: Duration,
    idle: Option<Duration>,
) -> Result<Next<'b>, ProtocolError> {
    let timed_out = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    };
    let mut len = [0u8; 4];
    let mut got = 0;
    stream.set_read_timeout(idle)?;
    while got < 4 {
        match stream.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(Next::Closed),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => {
                if got == 0 {
                    // The frame has begun: the rest of its length is
                    // held to the frame's time, not the idle limit.
                    stream.set_read_timeout(Some(frame_time))?;
                }
                got += n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if got == 0 && idle.is_some() && timed_out(&e) => return Ok(Next::Idle),
            Err(e) if timed_out(&e) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "a frame's length not whole within {}s ({got} of 4 bytes arrived)",
                        frame_time.as_secs()
                    ),
                )
                .into())
            }
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_be_bytes(len);
    if len > taso_core::frame::MAX_FRAME {
        return Err(ProtocolError::TooLarge(len));
    }
    let len = len as usize;
    let taken = budget.take(len).ok_or_else(|| {
        io::Error::other(format!(
            "a frame of {len} bytes would take its socket past {} MiB of requests at once",
            FRAME_BUDGET >> 20
        ))
    })?;
    // The body grows as it arrives, never ahead of what was sent.
    let deadline = Instant::now() + frame_time;
    let mut body = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    let result = (|| {
        while body.len() < len {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "a frame of {len} bytes not whole within {}s ({} arrived)",
                        frame_time.as_secs(),
                        body.len()
                    ),
                ));
            }
            stream.set_read_timeout(Some(left))?;
            let want = (len - body.len()).min(chunk.len());
            match stream.read(&mut chunk[..want]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {} // the deadline is checked above
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })();
    // The next call sets the wait for the next frame.
    stream.set_read_timeout(None)?;
    result?;
    Ok(Next::Frame(Request::decode(&body), taken))
}

enum Msg {
    Request {
        id: u64,
        req: Request,
        reply: std::sync::mpsc::Sender<Reply>,
    },
    End {
        id: u64,
        ended: Ended,
    },
}

/// Serve a Vessel's agent socket (C5) until `stop` says so and the
/// agent's connections have ended.
///
/// The sender's socket is not served here: its Vessel's owner serves it
/// for the whole time the Vessel is open ([`SenderService`]), and its
/// requests reach a running Vessel as work between the agent's
/// ([`Session::tick`]).  So this returns when the agent is done, whether
/// or not a released action still waits for its outcome (before step 5
/// of the Warden as a service it could go on for the sender alone).
///
/// Each connection has its own thread, which only reads and writes
/// frames; every request is handled here, by the one thread that owns
/// `session`, one at a time, so the Vessel's Chronicle keeps one writer.
/// Each reply is handed to its connection before the after-Seal hook
/// runs ([`Session::after_reply`]), as in [`serve`].  A malformed body is
/// answered by its connection's thread and the connection goes on.
/// `on_event` is told of every connection that ended, and of every
/// request refused because this Warden was fenced ([`ServeEvent`]).
pub fn serve_vessel<L: Layers>(
    session: &mut Session<'_, L>,
    agent: &FieldSocket,
    stop: &dyn Fn() -> bool,
    tick: Duration,
    on_event: &mut dyn FnMut(ServeEvent<'_>),
) -> io::Result<()> {
    use std::collections::BTreeMap;
    use std::sync::mpsc;
    agent.listener.set_nonblocking(true)?;
    let (tx, rx) = mpsc::channel::<Msg>();
    let budget = Budget::default();
    let budget = &budget;
    std::thread::scope(|scope| -> io::Result<()> {
        let mut conns: BTreeMap<u64, (Conn, UnixStream)> = BTreeMap::new();
        let mut next_id = 0u64;
        let mut refused = 0u64;
        let mut failed: Option<io::Error> = None;
        loop {
            // New connections, unless stopping (or accepting failed).
            if !stop() && failed.is_none() {
                loop {
                    match agent.listener.accept() {
                        Ok((stream, _)) => {
                            let open = conns.len();
                            let started = if open >= MAX_CONNECTIONS_PER_SOCKET {
                                None
                            } else {
                                stream.set_nonblocking(false)?;
                                let id = next_id;
                                let kept = stream.try_clone()?;
                                let tx = tx.clone();
                                std::thread::Builder::new()
                                    .name(format!("field-{id}"))
                                    .spawn_scoped(scope, move || {
                                        connection(id, stream, tx, budget, FRAME_TIME)
                                    })
                                    .ok()
                                    .map(|_| (id, kept))
                            };
                            match started {
                                Some((id, kept)) => {
                                    next_id += 1;
                                    conns.insert(id, (Conn::new(), kept));
                                }
                                None => {
                                    // Closed now: the agent sees it end.
                                    refused += 1;
                                    if refused.is_power_of_two() {
                                        on_event(ServeEvent::Refused {
                                            socket: Socket::Agent,
                                            open,
                                            refused,
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => {
                            // Every connection's thread must end before
                            // the scope can: close them all.
                            for (_, stream) in conns.values() {
                                let _ = stream.shutdown(std::net::Shutdown::Both);
                            }
                            failed = Some(e);
                            break;
                        }
                    }
                }
            } else if conns.is_empty() {
                // The agent is done.
                return failed.map_or(Ok(()), Err);
            }
            match rx.recv_timeout(tick) {
                Ok(Msg::Request { id, req, reply }) => {
                    let Some((conn, _)) = conns.get_mut(&id) else {
                        continue;
                    };
                    let name = request_name(&req);
                    let r = session.handle_as(conn, req);
                    if let Reply::Error {
                        code: ErrorCode::Fenced,
                        message,
                    } = &r
                    {
                        on_event(ServeEvent::Fenced {
                            request: name,
                            message,
                        });
                    }
                    let _ = reply.send(r);
                    // The reply is on its way: now publish the Seal it
                    // announced.
                    session.after_reply();
                }
                Ok(Msg::End { id, ended }) => {
                    if conns.remove(&id).is_some() {
                        on_event(ServeEvent::Ended(ConnEnded {
                            socket: Socket::Agent,
                            ended,
                        }));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => unreachable!("tx is held here"),
            }
            session.tick();
        }
    })?;
    session.after_reply();
    Ok(())
}

/// One agent connection's thread: frames in, requests to the session's
/// thread, replies out, within its socket's `budget` and `frame_time`
/// ([`recv_bounded`]).
fn connection(
    id: u64,
    mut stream: UnixStream,
    tx: std::sync::mpsc::Sender<Msg>,
    budget: &Budget,
    frame_time: Duration,
) {
    let ended = loop {
        let (req, _taken) = match recv_bounded(&mut stream, budget, frame_time, None) {
            Ok(Next::Closed | Next::Idle) => break Ended::Closed,
            Ok(Next::Frame(req, taken)) => (req, taken),
            Err(e) => break Ended::Broken(e),
        };
        let reply = match req {
            Ok(req) => {
                let (rtx, rrx) = std::sync::mpsc::channel();
                if tx
                    .send(Msg::Request {
                        id,
                        req,
                        reply: rtx,
                    })
                    .is_err()
                {
                    break Ended::Closed;
                }
                match rrx.recv() {
                    Ok(r) => r,
                    Err(_) => break Ended::Closed,
                }
            }
            Err(ProtocolError::Malformed { at, why }) => {
                error(ErrorCode::Malformed, format!("byte {at}: {why}"))
            }
            Err(e) => break Ended::Broken(e),
        };
        if let Err(e) = send_reply(&mut stream, &reply) {
            break Ended::Broken(e);
        }
    };
    let _ = tx.send(Msg::End { id, ended });
}

// ── The sender's socket ─────────────────────────────────────────────

/// How a [`SenderService`] hands a request to its Vessel's owner and gets
/// the reply.  It blocks until the owner has answered.  `None`: the owner
/// is gone (the Vessel is being closed); the connection ends.
pub type AskOwner = dyn Fn(SenderRequest) -> Option<Reply> + Send + Sync;

/// How a [`SenderService`] reports what happens on its socket
/// ([`ServeEvent`]), from its own threads.
pub type OnSenderEvent = dyn for<'a> Fn(ServeEvent<'a>) + Send + Sync;

/// What a [`SenderService`]'s threads share.
struct SenderShared {
    listener: UnixListener,
    ask: Box<AskOwner>,
    on_event: Box<OnSenderEvent>,
    idle: Duration,
    frame_time: Duration,
    budget: Budget,
    closing: std::sync::atomic::AtomicBool,
    /// Each open connection's stream, to cut it at the close.
    conns: Mutex<std::collections::BTreeMap<u64, UnixStream>>,
}

impl SenderShared {
    fn conns(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<u64, UnixStream>> {
        self.conns.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn closing(&self) -> bool {
        self.closing.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The sender's socket of one open Vessel (step 5 of the Warden as a
/// service): bound when the Vessel's owner opens it and served until the
/// owner closes it, whether or not the agent runs.
///
/// One thread accepts; each connection has its own, which reads and
/// writes frames and answers by itself what needs no Vessel
/// ([`SenderConn::route`], a malformed body).  Every other request is
/// handed to the owner ([`AskOwner`]), so the Vessel's Chronicle keeps
/// one writer; the owner answers it with [`answer_sender`].
///
/// The socket's limits: [`MAX_CONNECTIONS_PER_SOCKET`] connections (one
/// more is accepted and closed at once), [`FRAME_BUDGET`] bytes of
/// requests at once, [`FRAME_TIME`] for a frame, and [`SENDER_IDLE`]
/// between frames.
pub struct SenderService {
    path: PathBuf,
    shared: std::sync::Arc<SenderShared>,
    acceptor: Option<std::thread::JoinHandle<()>>,
}

impl SenderService {
    /// Bind the sender's socket at `path` (mode 0600; a stale socket is
    /// replaced, as [`FieldSocket::bind`] does) and serve it.
    pub fn start(
        path: impl AsRef<Path>,
        ask: Box<AskOwner>,
        on_event: Box<OnSenderEvent>,
    ) -> io::Result<Self> {
        Self::start_with(path, ask, on_event, SENDER_IDLE, FRAME_TIME)
    }

    /// [`SenderService::start`] with its two times given (a test's are
    /// short).
    pub fn start_with(
        path: impl AsRef<Path>,
        ask: Box<AskOwner>,
        on_event: Box<OnSenderEvent>,
        idle: Duration,
        frame_time: Duration,
    ) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let listener = bind_listener(&path)?;
        let shared = std::sync::Arc::new(SenderShared {
            listener,
            ask,
            on_event,
            idle,
            frame_time,
            budget: Budget::default(),
            closing: std::sync::atomic::AtomicBool::new(false),
            conns: Mutex::new(Default::default()),
        });
        let theirs = shared.clone();
        let acceptor = std::thread::Builder::new()
            .name("sender-accept".into())
            .spawn(move || accept_senders(&theirs));
        match acceptor {
            Ok(acceptor) => Ok(Self {
                path,
                shared,
                acceptor: Some(acceptor),
            }),
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                Err(e)
            }
        }
    }

    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// How many connections are open now.
    pub fn connections(&self) -> usize {
        self.shared.conns().len()
    }

    /// Stop serving: nothing more is accepted, every connection is
    /// closed, and the socket's file is removed.  Returns when the
    /// accepting thread has ended.  A connection's thread ends by itself:
    /// at once if it was waiting for a request; if its request is with
    /// the owner, when the owner has answered or is gone (it is not
    /// waited for, since the owner may be the one closing).  Only the
    /// reading side is shut here, so a reply already on its way still
    /// arrives: an owner that closes its Vessel right after the report
    /// that left nothing waiting has answered that report.  A peer that
    /// does not take its reply holds its thread for the frame's time at
    /// most.
    pub fn close(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let Some(acceptor) = self.acceptor.take() else {
            return;
        };
        self.shared
            .closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Wakes the accept: a listening socket shut down refuses it.
        let _ = rustix::net::shutdown(&self.shared.listener, rustix::net::Shutdown::Both);
        let _ = acceptor.join();
        for (_, stream) in std::mem::take(&mut *self.shared.conns()) {
            let _ = stream.shutdown(std::net::Shutdown::Read);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for SenderService {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A [`SenderService`]'s accepting thread.
fn accept_senders(shared: &std::sync::Arc<SenderShared>) {
    let mut next_id = 0u64;
    let mut refused = 0u64;
    loop {
        let stream = match shared.listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // The close, or a listener that failed: either way nothing
            // more is accepted.  What is open stays served until the
            // close.
            Err(_) => return,
        };
        if shared.closing() {
            return;
        }
        // A reply its peer does not take is given up after the frame's
        // time: its thread is not held without end.
        let _ = stream.set_write_timeout(Some(shared.frame_time));
        let open = shared.conns().len();
        let started = (open < MAX_CONNECTIONS_PER_SOCKET)
            .then(|| stream.try_clone().ok())
            .flatten()
            .and_then(|kept| {
                let id = next_id;
                // Listed before its thread runs, so the thread's own
                // removal at its end always finds it.
                shared.conns().insert(id, kept);
                let theirs = shared.clone();
                let spawned = std::thread::Builder::new()
                    .name(format!("sender-{id}"))
                    .spawn(move || sender_connection(id, stream, &theirs));
                if spawned.is_err() {
                    shared.conns().remove(&id);
                }
                spawned.ok()
            });
        match started {
            Some(_) => next_id += 1,
            None => {
                // Closed now: the sender sees it end.
                refused += 1;
                if refused.is_power_of_two() {
                    (shared.on_event)(ServeEvent::Refused {
                        socket: Socket::Sender,
                        open,
                        refused,
                    });
                }
            }
        }
    }
}

/// One sender connection's thread: frames in, requests to the Vessel's
/// owner, replies out, within the socket's limits.
fn sender_connection(id: u64, mut stream: UnixStream, shared: &SenderShared) {
    let mut conn = SenderConn::new();
    let ended = loop {
        let next = recv_bounded(
            &mut stream,
            &shared.budget,
            shared.frame_time,
            Some(shared.idle),
        );
        let (req, _taken) = match next {
            Ok(Next::Closed) => break Ended::Closed,
            Ok(Next::Idle) => break Ended::Idle,
            Ok(Next::Frame(req, taken)) => (req, taken),
            Err(e) => break Ended::Broken(e),
        };
        let reply = match req {
            Ok(req) => match conn.route(req) {
                Err(reply) => reply,
                Ok(req) => {
                    let name = req.name();
                    let Some(reply) = (shared.ask)(req) else {
                        break Ended::Closed;
                    };
                    conn.replied(&reply);
                    if let Reply::Error {
                        code: ErrorCode::Fenced,
                        message,
                    } = &reply
                    {
                        (shared.on_event)(ServeEvent::Fenced {
                            request: name,
                            message,
                        });
                    }
                    reply
                }
            },
            Err(ProtocolError::Malformed { at, why }) => {
                error(ErrorCode::Malformed, format!("byte {at}: {why}"))
            }
            Err(e) => break Ended::Broken(e),
        };
        if let Err(e) = send_reply(&mut stream, &reply) {
            break Ended::Broken(e);
        }
    };
    // Closed, whoever ended it: the peer of an idle connection sees it.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    // At the close the list is already empty and the close is not
    // reported connection by connection.
    if shared.conns().remove(&id).is_some() {
        (shared.on_event)(ServeEvent::Ended(ConnEnded {
            socket: Socket::Sender,
            ended,
        }));
    }
}

/// Bind a Unix socket at `path`, mode 0600.  A stale socket left by a
/// crashed Warden is replaced; any other file at `path` is an error.
fn bind_listener(path: &Path) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// A Vessel's Field socket.
pub struct FieldSocket {
    path: PathBuf,
    listener: UnixListener,
}

impl FieldSocket {
    /// Bind the socket at `path`, mode 0600.  A stale socket left by a
    /// crashed Warden is replaced; any other file at `path` is an error.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let listener = bind_listener(&path)?;
        Ok(Self { path, listener })
    }

    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accept one connection and serve it to the end with a fresh session.
    pub fn serve_one<L: Layers>(
        &self,
        vessel: &mut Vessel<L>,
        first_verdict: Verdict,
    ) -> io::Result<(Ended, Option<u64>)> {
        let mut session =
            Session::new(vessel, first_verdict).map_err(|e| io::Error::other(e.to_string()))?;
        let ended = self.serve_session(&mut session)?;
        Ok((ended, session.last_sealed_turn()))
    }

    /// Accept one connection and serve it with a prepared session (with
    /// its effect engine and quiescence watch).
    pub fn serve_session<L: Layers>(&self, session: &mut Session<'_, L>) -> io::Result<Ended> {
        let (mut stream, _) = self.listener.accept()?;
        Ok(serve(&mut stream, session))
    }

    /// Wait for a connection, checking `stop` every `poll`.  `None` once
    /// `stop` says so with nobody connecting.  The connection is blocking.
    pub fn accept_until(
        &self,
        stop: &dyn Fn() -> bool,
        poll: Duration,
    ) -> io::Result<Option<UnixStream>> {
        self.listener.set_nonblocking(true)?;
        let got = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break Ok(Some(stream)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if stop() {
                        break Ok(None);
                    }
                    std::thread::sleep(poll);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        self.listener.set_nonblocking(false)?;
        let stream = got?;
        if let Some(s) = &stream {
            s.set_nonblocking(false)?;
        }
        Ok(stream)
    }
}

impl Drop for FieldSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effects::Mode;
    use crate::vessel::tests::{env, ns};
    use std::os::unix::net::UnixStream;
    use taso_field::protocol::{recv_reply, send_request, write_frame};

    fn hello() -> Request {
        Request::Hello { version: VERSION }
    }

    /// A greeted connection on the sender socket.
    fn sender() -> SenderConn {
        SenderConn { greeted: true }
    }

    fn is_error(r: &Reply, code: ErrorCode) -> bool {
        matches!(r, Reply::Error { code: c, .. } if *c == code)
    }

    #[test]
    fn hello_first_and_only_once() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        assert!(is_error(
            &s.handle(Request::Transcript { entry: vec![1] }),
            ErrorCode::BadHello
        ));
        assert!(is_error(
            &s.handle(Request::Hello {
                version: VERSION + 1
            }),
            ErrorCode::BadHello
        ));
        assert_eq!(
            s.handle(hello()),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: None
            }
        );
        assert!(is_error(&s.handle(hello()), ErrorCode::BadHello));
    }

    /// A fork whose birth Seal carries its parent's turn (5): Hello says
    /// the agent resumes after 5, and its next turn must be after it.
    #[test]
    fn a_fork_continues_its_parents_turns() {
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"parent").unwrap();
        let s = p
            .seal(
                taso_core::record::StreamCut::EMPTY,
                Verdict::Clean,
                taso_core::envelope::Lsn::new(0),
                taso_core::record::TurnId::new(5),
            )
            .unwrap()
            .seal;
        crate::vessel::tests::ship_all(&e.host, p.id());
        let mut c = e.host.fork(&p, s, b"child").unwrap();
        let t = e.host.birth_turn(&c).unwrap();
        c.seal_birth_at(t).unwrap();
        let mut session = Session::new(&mut c, Verdict::Clean).unwrap();
        assert_eq!(
            session.handle(hello()),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: Some(5)
            }
        );
        for turn in [1, 5] {
            assert!(
                is_error(
                    &session.handle(Request::TurnEnd {
                        turn,
                        quiescent: true
                    }),
                    ErrorCode::Malformed
                ),
                "turn {turn} is not after the parent's 5"
            );
        }
        assert!(matches!(
            session.handle(Request::TurnEnd {
                turn: 6,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 6,
                sealed: Some(_)
            }
        ));
    }

    #[test]
    fn transcript_is_recorded_durably_and_turns_seal_when_quiescent() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.handle(hello());
        let Reply::Recorded { lsn } = s.handle(Request::Transcript {
            entry: b"user: hi".to_vec(),
        }) else {
            panic!("not recorded")
        };
        assert_eq!(lsn, 2, "lsn 1 is the Lineage record");

        // Not quiescent: no Seal.
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: false
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: None
            }
        );
        // Quiescent: sealed right after the transcript entry.
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: Some(3)
            }
        );
        // Turns must increase.
        assert!(is_error(
            &s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            ErrorCode::Malformed
        ));
        assert_eq!(s.last_sealed_turn(), Some(1));
        drop(s);

        // The Seal's cut and turn are in the record.
        let seal = v.last_seal().unwrap();
        let frames = v.chronicle().frames().unwrap();
        let f = frames.iter().find(|f| f.envelope.lsn == seal.lsn).unwrap();
        let Payload::Seal(rec) = Payload::decode(&f.payload).unwrap() else {
            panic!()
        };
        assert_eq!(rec.cut.transcript, Lsn::new(2));
        assert_eq!(rec.turn, TurnId::new(1));
        assert_eq!(rec.verdict, Verdict::Clean);
    }

    /// After the birth Seal (turn 0) the harness still hears "nothing
    /// sealed yet" and starts at turn 1; turn 0 is never the harness's.
    #[test]
    fn the_birth_seal_is_not_a_harness_turn() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let birth = v.seal_birth().unwrap().seal;
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        assert_eq!(
            s.last_sealed_turn(),
            Some(0),
            "the session knows the birth Seal"
        );
        assert_eq!(
            s.handle(hello()),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: None
            }
        );
        assert!(is_error(
            &s.handle(Request::TurnEnd {
                turn: 0,
                quiescent: true
            }),
            ErrorCode::Malformed
        ));
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: Some(birth.lsn.get() + 1)
            }
        );
        drop(s);
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        assert_eq!(
            s.handle(hello()),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: Some(1)
            }
        );
    }

    /// Turn 0 is refused even before any Seal: a harness Seal at turn 0
    /// would look like a birth Seal.
    #[test]
    fn turn_zero_is_refused_without_a_birth_seal_too() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.handle(hello());
        let r = s.handle(Request::TurnEnd {
            turn: 0,
            quiescent: true,
        });
        assert!(is_error(&r, ErrorCode::Malformed), "{r:?}");
        assert_eq!(s.last_sealed_turn(), None);
        drop(s);
        assert_eq!(v.last_seal(), None, "nothing sealed");
    }

    #[test]
    fn a_resumed_session_reports_the_last_sealed_turn() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.handle(hello());
        s.handle(Request::TurnEnd {
            turn: 7,
            quiescent: true,
        });
        drop(s);
        drop(v);
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        assert_eq!(
            s.handle(hello()),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: Some(7)
            }
        );
        assert!(is_error(
            &s.handle(Request::TurnEnd {
                turn: 7,
                quiescent: true
            }),
            ErrorCode::Malformed
        ));
    }

    #[test]
    fn first_seal_takes_the_given_verdict_then_clean() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(
            &mut v,
            Verdict::Unverified("recovered: 1 group dropped".into()),
        )
        .unwrap();
        s.handle(hello());
        s.handle(Request::TurnEnd {
            turn: 1,
            quiescent: true,
        });
        s.handle(Request::TurnEnd {
            turn: 2,
            quiescent: true,
        });
        drop(s);
        let verdicts: Vec<Verdict> = v
            .chronicle()
            .frames()
            .unwrap()
            .iter()
            .filter_map(|f| match Payload::decode(&f.payload).unwrap() {
                Payload::Seal(s) => Some(s.verdict),
                _ => None,
            })
            .collect();
        assert_eq!(
            verdicts,
            vec![
                Verdict::Unverified("recovered: 1 group dropped".into()),
                Verdict::Clean
            ]
        );
    }

    /// Records the Seals it was called for; fails when told to.
    struct Hook {
        seen: Vec<Position>,
        fail: bool,
    }

    impl<L: Layers> AfterSeal<L> for Hook {
        fn after_seal(&mut self, vessel: &mut Vessel<L>, seal: Position) -> Result<(), String> {
            assert_eq!(
                vessel.last_seal(),
                Some(seal),
                "called with the Seal just taken"
            );
            self.seen.push(seal);
            if self.fail {
                Err("store down".into())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn the_hook_runs_after_each_seal_and_its_failure_does_not_undo_it() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut hook = Hook {
            seen: Vec::new(),
            fail: false,
        };
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_after_seal(&mut hook);
        s.handle(hello());
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: false
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: None
            }
        );
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: Some(2)
            }
        );
        assert_eq!(
            s.pending_seal.map(|p| p.lsn.get()),
            Some(2),
            "not yet: after the reply"
        );
        s.after_reply();
        s.after_reply();
        assert_eq!(s.after_seal_failures(), (0, None));
        drop(s);
        assert_eq!(
            hook.seen.iter().map(|p| p.lsn.get()).collect::<Vec<_>>(),
            vec![2],
            "not for the unsealed turn"
        );

        hook.fail = true;
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_after_seal(&mut hook);
        s.handle(hello());
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 2,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 2,
                sealed: Some(3)
            }
        );
        // The next request runs the pending hook first.
        s.handle(Request::Transcript {
            entry: b"next".to_vec(),
        });
        assert_eq!(s.after_seal_failures(), (1, Some("store down")));
        drop(s);
        assert_eq!(v.last_seal().unwrap().lsn, Lsn::new(3), "the Seal stands");
    }

    /// F4b.  A publish that failed is retried before the next effect, and
    /// the effect goes out if the retry lands.  The publisher refuses
    /// while the Seal is unpublished, as `ship_log` does (F4).
    #[test]
    fn a_failed_publish_is_retried_before_an_effect() {
        use std::cell::Cell;
        use std::rc::Rc;
        /// Fails the first `fails` calls; marks the Seal published after.
        struct Flaky {
            seen: Vec<Position>,
            fails: u32,
            published: Rc<Cell<bool>>,
        }
        impl<L: Layers> AfterSeal<L> for Flaky {
            fn after_seal(&mut self, _: &mut Vessel<L>, seal: Position) -> Result<(), String> {
                self.seen.push(seal);
                if self.fails > 0 {
                    self.fails -= 1;
                    self.published.set(false);
                    return Err("store down".into());
                }
                self.published.set(true);
                Ok(())
            }
        }
        /// Refuses to ship the log while the Seal is unpublished.
        struct Strict(Rc<Cell<bool>>);
        impl crate::effects::Publish for Strict {
            fn publish(
                &mut self,
                _: taso_core::envelope::ChronicleId,
                _: taso_core::envelope::Epoch,
                _: &[&crate::segment::Segment],
                _: Position,
            ) -> Result<(), crate::effects::PublishError> {
                if self.0.get() {
                    Ok(())
                } else {
                    Err(crate::effects::PublishError(
                        "pack: Seal not shipped".into(),
                    ))
                }
            }
        }
        let mail = |call| declare(call, "mail", b"send bob");

        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let published = Rc::new(Cell::new(true));
        let (mut fx, _) =
            Effects::open(Mode::Dispatch, Box::new(Strict(published.clone())), &mut v).unwrap();
        // Two failures: the publish after the reply, and the first retry.
        let mut hook = Flaky {
            seen: Vec::new(),
            fails: 2,
            published: published.clone(),
        };
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_after_seal(&mut hook);
        s.handle(hello());
        let Reply::TurnEnd {
            sealed: Some(seal), ..
        } = s.handle(Request::TurnEnd {
            turn: 1,
            quiescent: true,
        })
        else {
            panic!("turn 1 not sealed")
        };
        s.after_reply();
        assert_eq!(s.after_seal_failures().0, 1);

        // Retry fails: the effect is refused, as before F4b.
        assert!(matches!(
            s.handle(mail(1)),
            Reply::Effect {
                result: EffectResult::Refused { .. },
                ..
            }
        ));
        assert_eq!(s.after_seal_failures().0, 2);
        // Retry lands: the effect is released, in the same turn.
        assert!(matches!(
            s.handle(mail(2)),
            Reply::Effect {
                result: EffectResult::Released { .. },
                ..
            }
        ));
        // Published: no more retries.
        s.handle(mail(3));
        assert_eq!(s.after_seal_failures().0, 2);
        drop(s);
        assert_eq!(
            hook.seen.iter().map(|p| p.lsn.get()).collect::<Vec<_>>(),
            vec![seal; 3],
            "the same Seal each time, retried once per effect until it landed"
        );
    }

    /// Review fix, 2026-11-07: a Seal whose publish failed before the
    /// session (the Warden's start: the birth Seal, the last Seal, an
    /// adoption Seal) is retried before the first effect and counted, as a
    /// turn's.  Without it the effect was refused for good although the
    /// store was back, and the report said no publish failed.
    #[test]
    fn a_seal_unpublished_at_start_is_retried_before_the_first_effect() {
        use std::cell::Cell;
        use std::rc::Rc;
        struct Hook(Vec<Position>, Rc<Cell<bool>>);
        impl<L: Layers> AfterSeal<L> for Hook {
            fn after_seal(&mut self, _: &mut Vessel<L>, seal: Position) -> Result<(), String> {
                self.0.push(seal);
                self.1.set(true);
                Ok(())
            }
        }
        struct Strict(Rc<Cell<bool>>);
        impl crate::effects::Publish for Strict {
            fn publish(
                &mut self,
                _: taso_core::envelope::ChronicleId,
                _: taso_core::envelope::Epoch,
                _: &[&crate::segment::Segment],
                _: Position,
            ) -> Result<(), crate::effects::PublishError> {
                if self.0.get() {
                    Ok(())
                } else {
                    Err(crate::effects::PublishError(
                        "pack: Seal not shipped".into(),
                    ))
                }
            }
        }
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        // A Seal taken in an earlier run, then a restart with the store
        // down: its publish at start failed.
        let birth = {
            let mut s0 = Session::new(&mut v, Verdict::Clean).unwrap();
            s0.handle(hello());
            let Reply::TurnEnd {
                sealed: Some(_), ..
            } = s0.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true,
            })
            else {
                panic!("turn 1 not sealed")
            };
            drop(s0);
            v.last_seal().expect("turn 1's Seal")
        };
        let published = Rc::new(Cell::new(false));
        let (mut fx, _) =
            Effects::open(Mode::Dispatch, Box::new(Strict(published.clone())), &mut v).unwrap();
        let mut hook = Hook(Vec::new(), published.clone());
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_after_seal(&mut hook)
            .with_unpublished(birth, "store down".into());
        assert_eq!(s.after_seal_failures(), (1, Some("store down")));
        s.handle(hello());
        // The store is back: the first effect retries the Seal, then goes.
        assert!(matches!(
            s.handle(declare(1, "mail", b"send bob")),
            Reply::Effect {
                result: EffectResult::Released { .. },
                ..
            }
        ));
        assert_eq!(s.after_seal_failures().0, 1, "counted once");
        drop(s);
        assert_eq!(hook.0, vec![birth], "the start's Seal, retried");
    }

    /// A later Seal published replaces the retry: an earlier Seal is never
    /// published after a newer one.
    #[test]
    fn a_later_seal_replaces_the_retry() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut hook = Hook {
            seen: Vec::new(),
            fail: true,
        };
        {
            let mut s = Session::new(&mut v, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_after_seal(&mut hook);
            s.handle(hello());
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true,
            });
            s.after_reply();
            assert!(s.unpublished.is_some(), "turn 1's Seal awaits a retry");
        }
        hook.fail = false;
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_after_seal(&mut hook);
        s.handle(hello());
        s.handle(Request::TurnEnd {
            turn: 2,
            quiescent: true,
        });
        s.after_reply();
        assert_eq!(s.unpublished, None);
        s.handle(declare(1, "mail", b"send bob"));
        drop(s);
        let seen: Vec<u64> = hook.seen.iter().map(|p| p.lsn.get()).collect();
        assert_eq!(seen.len(), 2, "turn 1 once (failed), turn 2 once: {seen:?}");
        assert!(seen[1] > seen[0], "never back to the older Seal: {seen:?}");
    }

    /// Over a connection: the TurnEnd reply is written before the hook
    /// runs, and a hook still pending when the agent hangs up runs anyway.
    #[test]
    fn the_reply_goes_out_before_the_publish() {
        use std::cell::RefCell;
        use std::rc::Rc;
        /// Sealed TurnEnd replies already written.
        fn sealed_replies(out: &[u8]) -> usize {
            let mut r = out;
            let mut n = 0;
            while let Some(reply) = recv_reply(&mut r).unwrap() {
                n += usize::from(matches!(
                    reply,
                    Reply::TurnEnd {
                        sealed: Some(_),
                        ..
                    }
                ));
            }
            n
        }
        struct Duplex {
            input: std::io::Cursor<Vec<u8>>,
            output: Rc<RefCell<Vec<u8>>>,
            published: Rc<RefCell<usize>>,
        }
        impl Read for Duplex {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                // The Warden must not wait for the agent's next request
                // to publish a Seal it already announced.
                assert_eq!(
                    *self.published.borrow(),
                    sealed_replies(&self.output.borrow()),
                    "reading the next request with a Seal still unpublished"
                );
                self.input.read(b)
            }
        }
        impl Write for Duplex {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.output.borrow_mut().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        struct Watching(Rc<RefCell<Vec<u8>>>, Vec<usize>, Rc<RefCell<usize>>);
        impl<L: Layers> AfterSeal<L> for Watching {
            fn after_seal(&mut self, _: &mut Vessel<L>, _: Position) -> Result<(), String> {
                // How many replies the agent already has.
                let out = self.0.borrow().clone();
                let mut r = &out[..];
                let mut n = 0;
                while recv_reply(&mut r).unwrap().is_some() {
                    n += 1;
                }
                self.1.push(n);
                *self.2.borrow_mut() += 1;
                Ok(())
            }
        }
        let mut input = Vec::new();
        for req in [
            hello(),
            Request::TurnEnd {
                turn: 1,
                quiescent: true,
            },
            Request::TurnEnd {
                turn: 2,
                quiescent: true,
            },
        ] {
            taso_field::protocol::send_request(&mut input, &req).unwrap();
        }
        let output = Rc::new(RefCell::new(Vec::new()));
        let published = Rc::new(RefCell::new(0));
        let mut stream = Duplex {
            input: std::io::Cursor::new(input),
            output: output.clone(),
            published: published.clone(),
        };
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut hook = Watching(output.clone(), Vec::new(), published.clone());
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_after_seal(&mut hook);
        assert!(matches!(serve(&mut stream, &mut s), Ended::Closed));
        drop(s);
        assert_eq!(
            hook.1,
            vec![2, 3],
            "each publish ran after its TurnEnd reply was written"
        );
    }

    #[test]
    fn accept_until_stops_and_accepts() {
        let dir = tempfile::tempdir().unwrap();
        let sock = FieldSocket::bind(dir.path().join("f.sock")).unwrap();
        let polls = std::cell::Cell::new(0);
        let none = sock
            .accept_until(
                &|| {
                    polls.set(polls.get() + 1);
                    polls.get() > 2
                },
                Duration::from_millis(1),
            )
            .unwrap();
        assert!(none.is_none());
        assert_eq!(polls.get(), 3);
        let _client = UnixStream::connect(sock.path()).unwrap();
        let mut got = sock
            .accept_until(&|| false, Duration::from_millis(1))
            .unwrap()
            .unwrap();
        // The connection serves a session as from serve_session.
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        let mut client = _client;
        taso_field::protocol::send_request(&mut client, &hello()).unwrap();
        drop(client.shutdown(std::net::Shutdown::Write));
        assert!(matches!(serve(&mut got, &mut s), Ended::Closed));
        assert_eq!(
            recv_reply(&mut client).unwrap(),
            Some(Reply::Hello {
                version: VERSION,
                last_sealed_turn: None
            })
        );
    }

    /// A declared effect: an irreversible, deduplicated request.
    fn declare(call: u64, provider: &str, request: &[u8]) -> Request {
        Request::Effect {
            call,
            provider: provider.into(),
            request: request.to_vec(),
            footprint: Vec::new(),
            retry: taso_core::record::RetryPolicy::ProviderDeduplicated {
                key: request.to_vec(),
            },
            consequence: taso_core::record::Consequence::Irreversible,
            authority: b"user".to_vec(),
        }
    }

    #[test]
    fn effects_are_refused_without_an_engine_and_record_nothing() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let tail = v.tail();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.handle(hello());
        let r = s.handle(declare(3, "mail", b"send bob"));
        assert!(matches!(
            r,
            Reply::Effect {
                call: 3,
                result: EffectResult::Refused { .. }
            }
        ));
        assert!(matches!(
            s.as_sender(
                &mut sender(),
                Request::Outcome {
                    op: 1,
                    result: Outcome::Unknown
                }
            ),
            Reply::Outcome {
                op: 1,
                refused: Some(_)
            }
        ));
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open {
                effects: Vec::new()
            }
        );
        drop(s);
        assert_eq!(v.tail(), tail);
    }

    /// A dispatcher over the Field: a declared effect is released, listed
    /// as open with its exact request bytes and key, reported by the
    /// sender and then gone from the list; a report on an op that is not
    /// open is refused and records nothing; the Seal's ledger_pos covers
    /// the effect records.
    #[test]
    fn effects_are_released_listed_and_reported_over_the_field() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(hello());
        assert_eq!(
            s.handle(declare(1, "mail", b"send bob")),
            Reply::Effect {
                call: 1,
                result: EffectResult::Released { op: 1 }
            }
        );
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open {
                effects: vec![OpenEffect {
                    op: 1,
                    provider: "mail".into(),
                    request: b"send bob".to_vec(),
                    retry: taso_core::record::RetryPolicy::ProviderDeduplicated {
                        key: b"send bob".to_vec()
                    },
                    // As declared: the sender needs both to decide how to act.
                    consequence: taso_core::record::Consequence::Irreversible,
                    authority: b"user".to_vec(),
                    unknown: false,
                }]
            }
        );
        let tail = s.vessel.tail();
        assert!(matches!(
            s.as_sender(
                &mut sender(),
                Request::Outcome {
                    op: 7,
                    result: Outcome::Unknown
                }
            ),
            Reply::Outcome {
                op: 7,
                refused: Some(_)
            }
        ));
        assert_eq!(s.vessel.tail(), tail, "a refused report records nothing");
        assert_eq!(
            s.as_sender(
                &mut sender(),
                Request::Outcome {
                    op: 1,
                    result: Outcome::Applied {
                        receipt: b"ok".to_vec()
                    }
                }
            ),
            Reply::Outcome {
                op: 1,
                refused: None
            }
        );
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open {
                effects: Vec::new()
            }
        );
        // The Seal's ledger_pos covers the effect records.
        s.handle(Request::TurnEnd {
            turn: 1,
            quiescent: true,
        });
        drop(s);
        let frames = v.chronicle().frames().unwrap();
        let last_effect = frames
            .iter()
            .rfind(|f| f.envelope.stream == Stream::Effect)
            .unwrap();
        let seal = frames.last().unwrap();
        let Payload::Seal(rec) = Payload::decode(&seal.payload).unwrap() else {
            panic!()
        };
        assert_eq!(rec.ledger_pos, last_effect.envelope.lsn);
    }

    /// A holder over the Field: the same declaration is held, never
    /// listed as open, and a report on it is refused.
    #[test]
    fn a_holders_effects_are_held_over_the_field() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let (mut fx, _) =
            Effects::open(Mode::Hold, Box::new(crate::effects::AlwaysPublish), &mut v).unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(hello());
        assert_eq!(
            s.handle(declare(1, "pay", b"pay 10")),
            Reply::Effect {
                call: 1,
                result: EffectResult::Held { op: 1 }
            }
        );
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open {
                effects: Vec::new()
            }
        );
        assert!(matches!(
            s.as_sender(
                &mut sender(),
                Request::Outcome {
                    op: 1,
                    result: Outcome::Applied { receipt: vec![] }
                }
            ),
            Reply::Outcome {
                op: 1,
                refused: Some(_)
            }
        ));
    }

    /// The daemon's part, on the test host: a child per request, named
    /// `c1`, `c2`, …, kept open for the test to run; at most `quota`.
    struct FakeBranches<'h> {
        host: &'h crate::vessel::Host<crate::vessel::tests::FakePool>,
        quota: usize,
        children: Vec<Vessel<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>>,
        promoted: Vec<(String, PromoteResult)>,
        unfinished: usize,
    }

    impl Branches<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>
        for FakeBranches<'_>
    {
        fn fork(
            &mut self,
            vessel: &Vessel<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>,
            at: SealAt,
        ) -> Result<(String, u64), String> {
            if self.children.len() == self.quota {
                return Err("no fork slot left".into());
            }
            let name = format!("c{}", self.children.len() + 1);
            crate::vessel::tests::ship_all(self.host, vessel.id());
            let c = self
                .host
                .fork_from_log(vessel.id(), at, name.as_bytes())
                .map_err(|e| e.to_string())?;
            let seal = c.lineage().origin.parent().unwrap().seal.get();
            self.children.push(c);
            Ok((name, seal))
        }

        fn child_log(
            &mut self,
            vessel: &Vessel<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>,
            child: &str,
        ) -> Result<ReadLog, String> {
            self.host
                .read_log_of(taso_core::record::vessel_id(
                    vessel.namespace(),
                    child.as_bytes(),
                ))
                .map_err(|e| e.to_string())
        }

        fn promoted(&mut self, child: &str, result: &PromoteResult) {
            self.promoted.push((child.into(), result.clone()));
        }

        fn promotion_unfinished(&mut self, _child: &str) {
            self.unfinished += 1;
        }
    }

    /// A child (always held) records `n` proposals and seals one turn.
    fn propose<L: Layers>(c: &mut Vessel<L>, n: u64) {
        let (mut fx, _) =
            Effects::open(Mode::Hold, Box::new(crate::effects::AlwaysPublish), c).unwrap();
        let mut s = Session::new(c, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        let Reply::Hello {
            last_sealed_turn, ..
        } = s.handle(hello())
        else {
            panic!("no hello")
        };
        for k in 0..n {
            let req = format!("child-{k}").into_bytes();
            assert!(matches!(
                s.handle(declare(k, "pay", &req)),
                Reply::Effect {
                    result: EffectResult::Held { .. },
                    ..
                }
            ));
        }
        let turn = last_sealed_turn.unwrap_or(0) + 1;
        assert!(matches!(
            s.handle(Request::TurnEnd {
                turn,
                quiescent: true
            }),
            Reply::TurnEnd {
                sealed: Some(_),
                ..
            }
        ));
    }

    /// A turn that was lost takes its held proposals with it (finding
    /// 2026-11-09, SP (a)).  A child declares an action and its Warden
    /// dies before TurnEnd; at the next start the child's files are back
    /// at its last Seal, so its agent runs the turn again and declares
    /// the same action again.  A promotion adopts that action once.
    #[test]
    fn a_lost_turns_proposal_is_not_adopted_with_its_rerun() {
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"prime").unwrap();
        p.seal_birth().unwrap();
        let mut b = FakeBranches {
            host: &e.host,
            quota: 1,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut p,
        )
        .unwrap();
        {
            let mut s = Session::new(&mut p, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_branches(&mut b);
            s.handle(hello());
            assert!(matches!(
                s.handle(Request::TurnEnd {
                    turn: 1,
                    quiescent: true,
                }),
                Reply::TurnEnd {
                    sealed: Some(_),
                    ..
                }
            ));
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Forked { .. }
                }
            ));
        }
        let mut children = std::mem::take(&mut b.children);
        let c = &mut children[0];
        // As at every real start: the birth Seal, before the agent runs.
        c.seal_birth().unwrap();
        // The lost turn: one action declared and held, no TurnEnd; the
        // session and its ledger end with the Warden.
        {
            let (mut cfx, _) =
                Effects::open(Mode::Hold, Box::new(crate::effects::AlwaysPublish), c).unwrap();
            let mut s = Session::new(c, Verdict::Clean)
                .unwrap()
                .with_effects(&mut cfx);
            s.handle(hello());
            assert!(matches!(
                s.handle(declare(0, "pay", b"child-0")),
                Reply::Effect {
                    result: EffectResult::Held { .. },
                    ..
                }
            ));
        }
        // The next start: the same turn again, the same action, a TurnEnd.
        propose(c, 1);
        drop(children);

        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        let Reply::Promote {
            result: PromoteResult::Promoted { adopted, .. },
            ..
        } = s.handle(Request::Promote {
            child: "c1".into(),
            seal: None,
        })
        else {
            panic!("c1 not promoted")
        };
        assert_eq!(adopted.len(), 1, "the action is adopted once, not twice");
        let Reply::Open { effects } = s.as_sender(&mut sender(), Request::Open) else {
            panic!()
        };
        assert_eq!(effects.len(), 1, "and the sender is offered it once");
        assert_eq!(effects[0].request, b"child-0");
    }

    /// D1 over the Field: the agent asks, the Warden's `Branches` makes
    /// the child (its quota refuses the rest); a promotion adopts that
    /// child's held proposals as this Vessel's released effects, and a
    /// second promotion at the same fork point — the sibling — is refused
    /// with nothing adopted (C1: the unchosen future touched nothing).
    /// Audit 2026-11-09, A4: a Promotion that is recorded but could not be
    /// finished (the ledger's ship failed) is answered Refused.  The
    /// Vessel must still take no Seal until the promotion is finished at
    /// its next start: a Seal would move it, the child's effects would be
    /// adopted later all the same, and its files never.
    #[test]
    fn a_promotion_recorded_but_not_shipped_stops_the_seals() {
        struct StoreDown;
        impl crate::ledger::Publish for StoreDown {
            fn publish(
                &mut self,
                _: taso_core::envelope::ChronicleId,
                _: taso_core::envelope::Epoch,
                _: &[&crate::segment::Segment],
                _: Position,
            ) -> Result<(), crate::ledger::PublishError> {
                Err(crate::ledger::PublishError("store down".into()))
            }
        }
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"prime").unwrap();
        let fork_seal = p.seal_birth().unwrap().seal;
        let mut b = FakeBranches {
            host: &e.host,
            quota: 1,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        let (mut fx, _) = Effects::open(Mode::Dispatch, Box::new(StoreDown), &mut p).unwrap();
        {
            let mut s = Session::new(&mut p, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_branches(&mut b);
            s.handle(hello());
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Forked { .. }
                }
            ));
        }
        let mut children = std::mem::take(&mut b.children);
        propose(&mut children[0], 1);
        drop(children);

        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        let Reply::Promote {
            result: PromoteResult::Refused { reason },
            ..
        } = s.handle(Request::Promote {
            child: "c1".into(),
            seal: None,
        })
        else {
            panic!("the ship failed: not promoted")
        };
        assert!(reason.contains("recorded"), "{reason}");
        // The Promotion is in the log: no Seal, no effect, no fork.
        for req in [
            Request::TurnEnd {
                turn: 1,
                quiescent: true,
            },
            Request::Fork { seal: None },
        ] {
            assert!(is_error(&s.handle(req), ErrorCode::Closed));
        }
        drop(s);
        assert_eq!(p.last_seal().unwrap(), fork_seal, "no Seal taken");
        assert!(p.adoption_pending().unwrap().is_some());
        assert_eq!(b.unfinished, 1, "the Warden is told, to end the run");
    }

    #[test]
    fn forks_and_promotions_are_asked_for_over_the_field() {
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"prime").unwrap();
        p.seal_birth().unwrap();
        let mut b = FakeBranches {
            host: &e.host,
            quota: 2,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut p,
        )
        .unwrap();
        let fork_seal = {
            let mut s = Session::new(&mut p, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_branches(&mut b);
            s.handle(hello());
            let Reply::TurnEnd {
                sealed: Some(seal), ..
            } = s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true,
            })
            else {
                panic!("turn 1 not sealed")
            };
            for want in ["c1", "c2"] {
                assert_eq!(
                    s.handle(Request::Fork { seal: None }),
                    Reply::Fork {
                        result: ForkResult::Forked {
                            child: want.into(),
                            seal
                        }
                    }
                );
            }
            // The quota is the Warden's, not the agent's.
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Refused { .. }
                }
            ));
            seal
        };
        let mut children = std::mem::take(&mut b.children);
        propose(&mut children[0], 2);
        propose(&mut children[1], 1);
        let c1_seal = children[0].last_seal().unwrap().lsn.get();
        drop(children);

        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open { effects: vec![] }
        );
        let Reply::Promote {
            child,
            result: PromoteResult::Promoted { seal, adopted },
        } = s.handle(Request::Promote {
            child: "c1".into(),
            seal: None,
        })
        else {
            panic!("c1 not promoted")
        };
        assert_eq!((child.as_str(), seal, adopted.len()), ("c1", c1_seal, 2));
        let Reply::Open { effects } = s.as_sender(&mut sender(), Request::Open) else {
            panic!()
        };
        assert_eq!(effects.iter().map(|e| e.op).collect::<Vec<_>>(), adopted);
        assert!(effects
            .iter()
            .all(|e| e.request.starts_with(b"child-") && !e.unknown));
        // The sibling, c1 again, and a turn: the Vessel is promoted, its
        // files are adopted at the next start (C7), so nothing more is taken
        // until then; one choice per fork point holds below that too.
        for req in [
            Request::Promote {
                child: "c2".into(),
                seal: None,
            },
            Request::Promote {
                child: "c1".into(),
                seal: None,
            },
            Request::TurnEnd {
                turn: 9,
                quiescent: true,
            },
            Request::Fork { seal: None },
        ] {
            assert!(is_error(&s.handle(req), ErrorCode::Closed));
        }
        let Reply::Open { effects: after } = s.as_sender(&mut sender(), Request::Open) else {
            panic!()
        };
        let ops = |l: &[OpenEffect]| l.iter().map(|e| e.op).collect::<Vec<_>>();
        assert_eq!(
            ops(&after),
            ops(&effects),
            "nothing of the sibling's was adopted"
        );
        assert!(
            after.iter().all(|e| e.unknown),
            "listed before: may have been acted on"
        );
        // Results stay readable.
        assert!(matches!(
            s.handle(Request::Result { op: adopted[0] }),
            Reply::Result {
                state: OpState::Pending,
                ..
            }
        ));
        drop(s);
        assert_eq!(b.promoted.len(), 1);
        assert!(
            p.last_seal().unwrap().lsn.get() == fork_seal,
            "no Seal taken"
        );
        assert!(
            p.adoption_pending().unwrap().is_some(),
            "the files are still to come"
        );
    }

    /// A store that is down from the `from`-th ship on, until `up` is set.
    struct Down {
        calls: std::rc::Rc<std::cell::Cell<u32>>,
        from: u32,
        up: std::rc::Rc<std::cell::Cell<bool>>,
    }

    impl crate::effects::Publish for Down {
        fn publish(
            &mut self,
            _: taso_core::envelope::ChronicleId,
            _: taso_core::envelope::Epoch,
            _: &[&crate::segment::Segment],
            _: Position,
        ) -> Result<(), crate::effects::PublishError> {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() >= self.from && !self.up.get() {
                return Err(crate::effects::PublishError("store unavailable".into()));
            }
            Ok(())
        }
    }

    /// The adoption's ship fails: the agent is told it is promoted (it
    /// is: recorded, never undone), but Open lists none of it until a ship
    /// succeeds; Open retries, and lists them once the store is back.
    #[test]
    fn an_adoption_not_yet_shipped_is_not_listed_until_it_is() {
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"prime").unwrap();
        p.seal_birth().unwrap();
        let mut b = FakeBranches {
            host: &e.host,
            quota: 1,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        let up = std::rc::Rc::new(std::cell::Cell::new(false));
        // Ship 1: the Promotion; ship 2: the adoption (down from there).
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(Down {
                calls: Default::default(),
                from: 2,
                up: up.clone(),
            }),
            &mut p,
        )
        .unwrap();
        {
            let mut s = Session::new(&mut p, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_branches(&mut b);
            s.handle(hello());
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Forked { .. }
                }
            ));
        }
        let mut children = std::mem::take(&mut b.children);
        propose(&mut children[0], 2);
        drop(children);

        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        let Reply::Promote {
            result: PromoteResult::Promoted { adopted, .. },
            ..
        } = s.handle(Request::Promote {
            child: "c1".into(),
            seal: None,
        })
        else {
            panic!("not promoted")
        };
        assert_eq!(adopted.len(), 2);
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open { effects: vec![] }
        );
        up.set(true);
        let Reply::Open { effects } = s.as_sender(&mut sender(), Request::Open) else {
            panic!()
        };
        assert_eq!(effects.iter().map(|e| e.op).collect::<Vec<_>>(), adopted);
    }

    /// Review finding 3: a sender that crashed while the Warden stayed up
    /// left no `OutcomeUnknown`; the next listing tells whoever reads it
    /// that the op was handed out before — also on a new connection, the
    /// engine (not the session) remembers.  A new op is not marked.
    #[test]
    fn an_op_listed_before_is_listed_as_unknown() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let unknown = |r: Reply| match r {
            Reply::Open { effects } => effects
                .iter()
                .map(|e| (e.op, e.unknown))
                .collect::<Vec<_>>(),
            r => panic!("{r:?}"),
        };
        {
            let mut s = Session::new(&mut v, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx);
            s.handle(hello());
            s.handle(declare(1, "mail", b"send bob"));
            assert_eq!(
                unknown(s.as_sender(&mut sender(), Request::Open)),
                [(1, false)]
            );
            // The sender polls again, or crashed and a new one reads.
            assert_eq!(
                unknown(s.as_sender(&mut sender(), Request::Open)),
                [(1, true)]
            );
        }
        // A new connection (the sender restarted), the same engine.
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(hello());
        s.handle(declare(2, "mail", b"send eve"));
        assert_eq!(
            unknown(s.as_sender(&mut sender(), Request::Open)),
            [(1, true), (2, false)],
            "the old op is marked, the new one is not"
        );
    }

    // ── the sender's socket (step 5 of the Warden as a service) ──────

    /// A request a [`SenderService`] handed to its owner, and where the
    /// reply goes.
    type Handed = (SenderRequest, std::sync::mpsc::Sender<Reply>);

    /// A sender's service at `path` whose owner is whoever drains the
    /// returned channel; what it reports is written to `events`.
    fn service(
        path: &Path,
        idle: Duration,
        events: &std::sync::Arc<Mutex<Vec<String>>>,
    ) -> (SenderService, std::sync::mpsc::Receiver<Handed>) {
        let (tx, rx) = std::sync::mpsc::channel::<Handed>();
        let events = events.clone();
        let svc = SenderService::start_with(
            path,
            Box::new(move |req| {
                let (rtx, rrx) = std::sync::mpsc::channel();
                tx.send((req, rtx)).ok()?;
                rrx.recv().ok()
            }),
            Box::new(move |e| events.lock().unwrap().push(format!("{e:?}"))),
            idle,
            Duration::from_secs(5),
        )
        .unwrap();
        (svc, rx)
    }

    /// The run's side of an owner: the sender's requests answered between
    /// the agent's, as the daemon's tick does.
    struct OwnerTick(std::sync::mpsc::Receiver<Handed>);

    impl<L: Layers> Tick<L> for OwnerTick {
        fn tick(&mut self, vessel: &mut Vessel<L>, mut effects: Option<&mut Effects>) {
            while let Ok((req, reply)) = self.0.try_recv() {
                let _ = reply.send(answer_sender(vessel, effects.as_deref_mut(), req));
            }
        }
    }

    fn ask(c: &mut UnixStream, r: Request) -> Reply {
        send_request(c, &r).unwrap();
        recv_reply(c).unwrap().unwrap()
    }

    /// Review finding 4 (C5), under step 5: the agent and a sender are
    /// connected together.  The agent declares, the sender lists and
    /// reports, the agent reads the result, while both connections stay
    /// open: the sender's requests are answered between the agent's.
    /// When the agent is gone the run's serve returns and the sender's
    /// connection stays: its next request is answered by the owner with
    /// no agent (here: this thread).  The owner's close ends it.
    #[test]
    fn the_agent_and_a_sender_are_served_together() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let agent = FieldSocket::bind(dir.path().join("agent.sock")).unwrap();
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (svc, rx) = service(
            &dir.path().join("sender.sock"),
            Duration::from_secs(30),
            &events,
        );
        let (done, run_over, idle_asked, closed) = (
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicBool::new(false),
        );
        let mut ends = Vec::new();
        std::thread::scope(|scope| {
            let (a, snd) = (agent.path().to_path_buf(), svc.path().to_path_buf());
            let (done, run_over, idle_asked, closed) = (&done, &run_over, &idle_asked, &closed);
            scope.spawn(move || {
                let mut ag = UnixStream::connect(&a).unwrap();
                let mut se = UnixStream::connect(&snd).unwrap();
                assert!(matches!(ask(&mut ag, hello()), Reply::Hello { .. }));
                assert!(matches!(ask(&mut se, hello()), Reply::Hello { .. }));
                assert!(matches!(
                    ask(&mut ag, declare(1, "mail", b"send bob")),
                    Reply::Effect {
                        result: EffectResult::Released { op: 1 },
                        ..
                    }
                ));
                let Reply::Open { effects } = ask(&mut se, Request::Open) else {
                    panic!()
                };
                assert_eq!(effects.len(), 1);
                assert!(matches!(
                    ask(
                        &mut se,
                        Request::Outcome {
                            op: 1,
                            result: Outcome::Applied {
                                receipt: b"r1".to_vec()
                            }
                        }
                    ),
                    Reply::Outcome { refused: None, .. }
                ));
                assert_eq!(
                    ask(&mut ag, Request::Result { op: 1 }),
                    Reply::Result {
                        op: 1,
                        state: OpState::Applied {
                            receipt: b"r1".to_vec()
                        }
                    }
                );
                // The agent asks on the sender's behalf: refused.
                assert!(is_error(
                    &ask(&mut ag, Request::Open),
                    ErrorCode::NotOnThisSocket
                ));
                // A second action, released and not yet reported.
                assert!(matches!(
                    ask(&mut ag, declare(2, "mail", b"send eve")),
                    Reply::Effect {
                        result: EffectResult::Released { op: 2 },
                        ..
                    }
                ));
                drop(ag);
                done.store(true, Ordering::SeqCst);
                // The agent is gone and its run is over; the same
                // connection goes on.
                while !run_over.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let Reply::Open { effects } = ask(&mut se, Request::Open) else {
                    panic!()
                };
                assert_eq!(effects.len(), 1);
                assert_eq!(effects[0].op, 2);
                assert!(matches!(
                    ask(
                        &mut se,
                        Request::Outcome {
                            op: 2,
                            result: Outcome::NotApplied {
                                reason: "timed out".into()
                            }
                        }
                    ),
                    Reply::Outcome { refused: None, .. }
                ));
                idle_asked.store(true, Ordering::SeqCst);
                // The owner closes the Vessel: the connection ends.
                assert!(matches!(recv_reply(&mut se), Ok(None) | Err(_)));
                assert!(closed.load(Ordering::SeqCst), "not before the close");
            });
            let mut tick = OwnerTick(rx);
            {
                let mut session = Session::new(&mut v, Verdict::Clean)
                    .unwrap()
                    .with_effects(&mut fx)
                    .with_tick(&mut tick);
                serve_vessel(
                    &mut session,
                    &agent,
                    &|| done.load(Ordering::SeqCst),
                    Duration::from_millis(5),
                    &mut |e| {
                        if let ServeEvent::Ended(c) = e {
                            ends.push(c.socket)
                        }
                    },
                )
                .unwrap();
            }
            assert_eq!(ends, [Socket::Agent], "the run ends with its agent");
            assert_eq!(fx.unanswered(), 1, "an action still waits");
            run_over.store(true, Ordering::SeqCst);
            // No agent: the owner answers as it is asked.
            while !idle_asked.load(Ordering::SeqCst) {
                if let Ok((req, reply)) = tick.0.recv_timeout(Duration::from_millis(5)) {
                    let _ = reply.send(answer_sender(&mut v, Some(&mut fx), req));
                }
            }
            assert_eq!(fx.unanswered(), 0);
            closed.store(true, Ordering::SeqCst);
            svc.close();
        });
        assert!(
            events.lock().unwrap().is_empty(),
            "a close is not reported connection by connection: {events:?}"
        );
        assert!(!dir.path().join("sender.sock").exists());
    }

    /// What a sender's connection answers by itself never reaches the
    /// owner: a request before `Hello`, a `Hello` of another version, a
    /// second `Hello`, an agent's request, a malformed body.  A `Hello`
    /// the owner refused (a fenced Warden) is no greeting: the next
    /// request must be a `Hello` again; the refusal is reported.
    #[test]
    fn a_senders_connection_answers_what_needs_no_owner() {
        let dir = tempfile::tempdir().unwrap();
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (svc, rx) = service(&dir.path().join("s.sock"), Duration::from_secs(30), &events);
        let owner = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut first = true;
            while let Ok((req, reply)) = rx.recv() {
                seen.push(req.clone());
                let r = match req {
                    SenderRequest::Hello if std::mem::take(&mut first) => {
                        error(ErrorCode::Fenced, "another Warden holds it now".into())
                    }
                    SenderRequest::Hello => Reply::Hello {
                        version: VERSION,
                        last_sealed_turn: Some(7),
                    },
                    _ => Reply::Open {
                        effects: Vec::new(),
                    },
                };
                let _ = reply.send(r);
            }
            seen
        });
        let mut c = UnixStream::connect(svc.path()).unwrap();
        assert!(is_error(&ask(&mut c, Request::Open), ErrorCode::BadHello));
        assert!(is_error(
            &ask(
                &mut c,
                Request::Hello {
                    version: VERSION + 1
                }
            ),
            ErrorCode::BadHello
        ));
        assert!(is_error(&ask(&mut c, hello()), ErrorCode::Fenced));
        assert!(
            is_error(&ask(&mut c, Request::Open), ErrorCode::BadHello),
            "a refused Hello is no greeting"
        );
        assert_eq!(
            ask(&mut c, hello()),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: Some(7)
            }
        );
        assert!(is_error(&ask(&mut c, hello()), ErrorCode::BadHello));
        assert!(is_error(
            &ask(&mut c, Request::Result { op: 1 }),
            ErrorCode::NotOnThisSocket
        ));
        write_frame(&mut c, &[0xff, 0xff]).unwrap();
        assert!(is_error(
            &recv_reply(&mut c).unwrap().unwrap(),
            ErrorCode::Malformed
        ));
        assert!(matches!(ask(&mut c, Request::Open), Reply::Open { .. }));
        drop(c);
        svc.close();
        assert_eq!(
            owner.join().unwrap(),
            [
                SenderRequest::Hello,
                SenderRequest::Hello,
                SenderRequest::Open
            ]
        );
        let events = events.lock().unwrap();
        assert_eq!(
            events.iter().filter(|e| e.starts_with("Fenced")).count(),
            1,
            "{events:?}"
        );
        assert!(events[0].contains("request: \"Hello\""), "{events:?}");
    }

    /// S5-c (c1): a sender's connection that sends nothing for the idle
    /// time is closed by the Warden and reported as `Idle`; one that keeps
    /// asking is not; the socket stays, and a new connection is taken at
    /// once.
    #[test]
    fn an_idle_senders_connection_is_closed_and_the_socket_stays() {
        let dir = tempfile::tempdir().unwrap();
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let idle = Duration::from_millis(300);
        let (svc, rx) = service(&dir.path().join("s.sock"), idle, &events);
        let owner = std::thread::spawn(move || {
            while let Ok((_, reply)) = rx.recv() {
                let _ = reply.send(Reply::Hello {
                    version: VERSION,
                    last_sealed_turn: None,
                });
            }
        });
        let mut quiet = UnixStream::connect(svc.path()).unwrap();
        let mut busy = UnixStream::connect(svc.path()).unwrap();
        assert!(matches!(ask(&mut quiet, hello()), Reply::Hello { .. }));
        let t = Instant::now();
        // `busy` asks every 100 ms for three idle times.
        for _ in 0..9 {
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                is_error(
                    &ask(&mut busy, Request::Result { op: 1 }),
                    ErrorCode::BadHello
                ),
                "a connection in use stays"
            );
        }
        quiet
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert!(
            matches!(recv_reply(&mut quiet), Ok(None)),
            "the idle one was closed"
        );
        assert!(t.elapsed() >= idle);
        assert_eq!(svc.connections(), 1);
        let mut again = UnixStream::connect(svc.path()).unwrap();
        assert!(matches!(ask(&mut again, hello()), Reply::Hello { .. }));
        drop((busy, again));
        svc.close();
        owner.join().unwrap();
        let events = events.lock().unwrap();
        assert_eq!(
            events.iter().filter(|e| e.contains("Idle")).count(),
            1,
            "{events:?}"
        );
    }

    /// The sender's socket takes at most MAX_CONNECTIONS_PER_SOCKET at
    /// once, for its whole life: one more is closed at once and reported
    /// (at the 1st, 2nd, 4th … refusal); when one ends, the next is taken.
    #[test]
    fn the_senders_socket_bounds_its_connections() {
        let dir = tempfile::tempdir().unwrap();
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (svc, rx) = service(&dir.path().join("s.sock"), Duration::from_secs(30), &events);
        let owner = std::thread::spawn(move || {
            while let Ok((_, reply)) = rx.recv() {
                let _ = reply.send(Reply::Hello {
                    version: VERSION,
                    last_sealed_turn: None,
                });
            }
        });
        let wait = Some(Duration::from_secs(5));
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_SOCKET {
            let mut c = UnixStream::connect(svc.path()).unwrap();
            c.set_read_timeout(wait).unwrap();
            assert!(matches!(ask(&mut c, hello()), Reply::Hello { .. }));
            held.push(c);
        }
        for _ in 0..3 {
            let mut extra = UnixStream::connect(svc.path()).unwrap();
            extra.set_read_timeout(wait).unwrap();
            let _ = send_request(&mut extra, &hello());
            assert!(
                matches!(recv_reply(&mut extra), Ok(None) | Err(_)),
                "one beyond the cap is closed unanswered"
            );
        }
        assert_eq!(svc.connections(), MAX_CONNECTIONS_PER_SOCKET);
        // One ends: there is room for one more.
        drop(held.pop());
        let t = Instant::now();
        while svc.connections() == MAX_CONNECTIONS_PER_SOCKET {
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut c = UnixStream::connect(svc.path()).unwrap();
        c.set_read_timeout(wait).unwrap();
        assert!(matches!(ask(&mut c, hello()), Reply::Hello { .. }));
        drop((held, c));
        svc.close();
        owner.join().unwrap();
        let events = events.lock().unwrap();
        let refused: Vec<&String> = events.iter().filter(|e| e.starts_with("Refused")).collect();
        assert_eq!(refused.len(), 2, "{events:?}");
        assert!(refused[0].contains("socket: Sender"), "{events:?}");
        assert!(refused[1].contains("refused: 2"), "{events:?}");
    }

    /// The owner's close while a request is with it: the close returns
    /// (it does not wait for that connection), every connection is cut,
    /// the socket's file is gone, and a request whose owner is gone ends
    /// its connection.  A new service binds the same path.
    #[test]
    fn a_close_does_not_wait_for_a_request_with_the_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (svc, rx) = service(&path, Duration::from_secs(30), &events);
        let mut asking = UnixStream::connect(svc.path()).unwrap();
        let mut reading = UnixStream::connect(svc.path()).unwrap();
        send_request(&mut asking, &hello()).unwrap();
        // The request is with the owner, which does not answer.
        let (_req, reply) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let t = Instant::now();
        svc.close();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(!path.exists());
        reading
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert!(matches!(recv_reply(&mut reading), Ok(None) | Err(_)));
        assert!(UnixStream::connect(&path).is_err());
        // The owner is gone: the asking connection's thread ends.
        drop((reply, rx));
        asking
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert!(matches!(recv_reply(&mut asking), Ok(None) | Err(_)));
        let (again, _rx) = service(&path, Duration::from_secs(30), &events);
        assert!(UnixStream::connect(again.path()).is_ok());
    }

    /// The owner answers a report and closes its Vessel at once (nothing
    /// waits any more, and no source lists it): the sender still gets
    /// that answer, and then its connection ends.
    #[test]
    fn a_reply_on_its_way_arrives_though_the_owner_closes() {
        for _ in 0..50 {
            let dir = tempfile::tempdir().unwrap();
            let events = std::sync::Arc::new(Mutex::new(Vec::new()));
            let (svc, rx) = service(&dir.path().join("s.sock"), Duration::from_secs(30), &events);
            let mut c = UnixStream::connect(svc.path()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            send_request(&mut c, &hello()).unwrap();
            let (_, reply) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            reply
                .send(Reply::Hello {
                    version: VERSION,
                    last_sealed_turn: Some(1),
                })
                .unwrap();
            svc.close();
            assert!(matches!(recv_reply(&mut c), Ok(Some(Reply::Hello { .. }))));
            assert!(matches!(recv_reply(&mut c), Ok(None) | Err(_)));
        }
    }

    /// `answer_sender` on a Vessel with no agent: `Hello` says the last
    /// sealed turn (the birth Seal is none), `Open` lists what waits and
    /// marks what was listed before, `Outcome` settles one and refuses by
    /// name an op that is not released; without an engine nothing is
    /// listed and a report is refused.
    #[test]
    fn the_owner_answers_a_sender_with_no_agent() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        assert_eq!(
            answer_sender(&mut v, Some(&mut fx), SenderRequest::Hello),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: None
            }
        );
        {
            let mut s = Session::new(&mut v, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx);
            s.handle(hello());
            s.handle(declare(1, "mail", b"send bob"));
            assert!(matches!(
                s.handle(Request::TurnEnd {
                    turn: 3,
                    quiescent: true
                }),
                Reply::TurnEnd {
                    sealed: Some(_),
                    ..
                }
            ));
        }
        assert_eq!(
            answer_sender(&mut v, Some(&mut fx), SenderRequest::Hello),
            Reply::Hello {
                version: VERSION,
                last_sealed_turn: Some(3)
            }
        );
        let listed = |r: Reply| match r {
            Reply::Open { effects } => effects
                .into_iter()
                .map(|e| (e.op, e.unknown))
                .collect::<Vec<_>>(),
            r => panic!("{r:?}"),
        };
        assert_eq!(
            listed(answer_sender(&mut v, Some(&mut fx), SenderRequest::Open)),
            [(1, false)]
        );
        assert_eq!(
            listed(answer_sender(&mut v, Some(&mut fx), SenderRequest::Open)),
            [(1, true)],
            "listed before"
        );
        let report = |op| SenderRequest::Outcome {
            op,
            result: Outcome::Applied {
                receipt: b"r".to_vec(),
            },
        };
        assert!(matches!(
            answer_sender(&mut v, Some(&mut fx), report(9)),
            Reply::Outcome { op: 9, refused: Some(why) } if why.contains("op 9 is not a released")
        ));
        assert_eq!(
            answer_sender(&mut v, Some(&mut fx), report(1)),
            Reply::Outcome {
                op: 1,
                refused: None
            }
        );
        assert_eq!(fx.unanswered(), 0);
        assert!(listed(answer_sender(&mut v, Some(&mut fx), SenderRequest::Open)).is_empty());
        // No engine.
        assert!(listed(answer_sender(&mut v, None, SenderRequest::Open)).is_empty());
        assert!(matches!(
            answer_sender(&mut v, None, report(1)),
            Reply::Outcome { refused: Some(why), .. } if why == "no effect engine"
        ));
    }

    /// Found 2026-12-02: work between the agent's requests that records
    /// an effect (a reviewer's decision, a sender's report) moves the
    /// ledger position the next Seal records.  Before, the Seal after it
    /// recorded the position of the agent's own last effect request.
    #[test]
    fn a_seal_records_the_ledger_after_work_between_requests() {
        struct Report(bool);
        impl<L: Layers> Tick<L> for Report {
            fn tick(&mut self, vessel: &mut Vessel<L>, effects: Option<&mut Effects>) {
                if std::mem::take(&mut self.0) {
                    let r = answer_sender(
                        vessel,
                        effects,
                        SenderRequest::Outcome {
                            op: 1,
                            result: Outcome::Applied {
                                receipt: b"r".to_vec(),
                            },
                        },
                    );
                    assert!(matches!(r, Reply::Outcome { refused: None, .. }), "{r:?}");
                }
            }
        }
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut report = Report(true);
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_tick(&mut report);
        s.handle(hello());
        s.handle(declare(1, "mail", b"send bob"));
        let declared = s.ledger;
        s.tick();
        assert!(matches!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                sealed: Some(_),
                ..
            }
        ));
        drop(s);
        let frames = v.chronicle().frames().unwrap();
        let summary = crate::summary::Summary::of(&frames).unwrap();
        let sealed = summary.seal.unwrap().ledger_pos;
        assert_eq!(sealed, summary.effect, "the report's record is covered");
        assert!(sealed > declared);
    }

    /// E3-4 (the test VM 2026-10-29): a Warden whose Vessel another Warden
    /// took over refuses the agent's request `Fenced`, and `serve_vessel`
    /// reports it as a `Fenced` event, so the Warden's own log says so too.
    #[test]
    fn a_request_refused_as_fenced_is_reported() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        // Another Warden takes the Vessel over: this one's epoch is fenced.
        e.host
            .coord
            .transfer(v.id(), taso_core::model::WardenId::new(2))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let agent = FieldSocket::bind(dir.path().join("agent.sock")).unwrap();
        let done = AtomicBool::new(false);
        let mut fenced = Vec::new();
        std::thread::scope(|scope| {
            let a = agent.path().to_path_buf();
            let done = &done;
            scope.spawn(move || {
                let mut ag = UnixStream::connect(&a).unwrap();
                send_request(&mut ag, &hello()).unwrap();
                assert!(matches!(
                    recv_reply(&mut ag).unwrap().unwrap(),
                    Reply::Hello { .. }
                ));
                send_request(
                    &mut ag,
                    &Request::TurnEnd {
                        turn: 1,
                        quiescent: true,
                    },
                )
                .unwrap();
                let r = recv_reply(&mut ag).unwrap().unwrap();
                assert!(is_error(&r, ErrorCode::Fenced), "{r:?}");
                drop(ag);
                done.store(true, Ordering::SeqCst);
            });
            let mut session = Session::new(&mut v, Verdict::Clean).unwrap();
            serve_vessel(
                &mut session,
                &agent,
                &|| done.load(Ordering::SeqCst),
                Duration::from_millis(5),
                &mut |ev| {
                    if let ServeEvent::Fenced { request, message } = ev {
                        fenced.push(format!("{request}: {message}"));
                    }
                },
            )
            .unwrap();
        });
        assert_eq!(fenced.len(), 1, "{fenced:?}");
        assert!(fenced[0].starts_with("TurnEnd: "), "{fenced:?}");
    }

    /// Review fix, 2026-11-07: an agent opening connections without end
    /// gets at most MAX_CONNECTIONS_PER_SOCKET; the next is closed at once
    /// and reported, and the Warden's threads stay bounded.
    fn used(b: &Budget) -> usize {
        *b.0.lock().unwrap()
    }

    /// Audit 2026-11-16, S5: a request reads back whole, its bytes stay
    /// taken from the socket's budget until it is answered (dropped), and
    /// a connection idle between frames waits without limit.
    #[test]
    fn a_request_is_read_within_the_budget_and_gives_it_back() {
        let budget = Budget::default();
        let (mut agent, mut warden) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300)); // idle, longer than the frame time
            send_request(&mut agent, &hello()).unwrap();
            agent
        });
        let Next::Frame(req, taken) =
            recv_bounded(&mut warden, &budget, Duration::from_millis(100), None).unwrap()
        else {
            panic!("no frame")
        };
        assert!(matches!(req, Ok(Request::Hello { .. })));
        assert!(used(&budget) > 0);
        drop(taken);
        assert_eq!(used(&budget), 0);
        drop(t.join().unwrap());
        assert!(matches!(
            recv_bounded(&mut warden, &budget, Duration::from_millis(100), None).unwrap(),
            Next::Closed
        ));
    }

    /// S5-c (c1): with an idle limit, a connection on which no frame
    /// begins within it is `Idle`, not broken; a frame that begins within
    /// it is read, and once begun it has the frame's time, also for its
    /// length (a length that stalls halfway ends the connection).
    #[test]
    fn a_frame_must_begin_within_the_idle_limit() {
        let budget = Budget::default();
        let (mut sender, mut warden) = UnixStream::pair().unwrap();
        let idle = Some(Duration::from_millis(150));
        let t = Instant::now();
        assert!(matches!(
            recv_bounded(&mut warden, &budget, Duration::from_secs(5), idle).unwrap(),
            Next::Idle
        ));
        assert!(t.elapsed() >= Duration::from_millis(150));
        send_request(&mut sender, &hello()).unwrap();
        assert!(matches!(
            recv_bounded(&mut warden, &budget, Duration::from_secs(5), idle).unwrap(),
            Next::Frame(Ok(Request::Hello { .. }), _)
        ));
        // Two of a length's four bytes, then nothing.
        sender.write_all(&[0, 0]).unwrap();
        let t = Instant::now();
        let e = match recv_bounded(&mut warden, &budget, Duration::from_millis(200), idle) {
            Err(e) => e,
            Ok(_) => panic!("a stalled length was read"),
        };
        assert!(t.elapsed() >= Duration::from_millis(200));
        assert!(
            matches!(&e, ProtocolError::Io(io) if io.kind() == io::ErrorKind::TimedOut),
            "{e}"
        );
        assert!(e.to_string().contains("2 of 4 bytes"), "{e}");
    }

    /// Audit 2026-11-16, S5: a frame that stops halfway closes its
    /// connection once its time is up (it held a thread and its memory
    /// without end), and gives its bytes back.
    #[test]
    fn a_frame_that_stalls_halfway_ends_its_connection() {
        let budget = Budget::default();
        let (mut agent, mut warden) = UnixStream::pair().unwrap();
        agent.write_all(&1_000u32.to_be_bytes()).unwrap();
        agent.write_all(&[0u8; 10]).unwrap();
        let t = Instant::now();
        let e = match recv_bounded(&mut warden, &budget, Duration::from_millis(200), None) {
            Err(e) => e,
            Ok(_) => panic!("a stalled frame was read"),
        };
        assert!(t.elapsed() >= Duration::from_millis(200));
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(
            matches!(&e, ProtocolError::Io(io) if io.kind() == io::ErrorKind::TimedOut),
            "{e}"
        );
        assert!(e.to_string().contains("10 arrived"), "{e}");
        assert_eq!(used(&budget), 0);
    }

    /// Audit 2026-11-16, S5: half-sent full-size frames on a socket's
    /// connections hold at most its budget; one more is refused at once
    /// (its connection ends) before anything is allocated, and once the
    /// stalled ones time out the socket takes requests again.
    #[test]
    fn half_sent_frames_hold_no_more_than_the_budget() {
        let budget = Budget::default();
        let max = taso_core::frame::MAX_FRAME;
        let mut agents = Vec::new();
        let stalled = std::thread::scope(|scope| {
            let mut threads = Vec::new();
            for _ in 0..FRAME_BUDGET / max as usize {
                let (mut agent, mut warden) = UnixStream::pair().unwrap();
                agent.write_all(&max.to_be_bytes()).unwrap();
                agent.write_all(&[1u8; 4096]).unwrap();
                agents.push(agent);
                let budget = &budget;
                threads.push(scope.spawn(move || {
                    recv_bounded(&mut warden, budget, Duration::from_millis(500), None).is_err()
                }));
            }
            // Wait until both have taken their share.
            let t = Instant::now();
            while used(&budget) < FRAME_BUDGET && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(used(&budget), FRAME_BUDGET);
            let (mut agent, mut warden) = UnixStream::pair().unwrap();
            agent.write_all(&1u32.to_be_bytes()).unwrap();
            let t = Instant::now();
            let e = match recv_bounded(&mut warden, &budget, Duration::from_millis(500), None) {
                Err(e) => e,
                Ok(_) => panic!("a frame past the budget was taken"),
            };
            assert!(t.elapsed() < Duration::from_millis(100), "refused at once");
            assert!(e.to_string().contains("MiB of requests at once"), "{e}");
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(stalled, [true, true], "both stalled frames timed out");
        assert_eq!(used(&budget), 0);
        let (mut agent, mut warden) = UnixStream::pair().unwrap();
        send_request(&mut agent, &hello()).unwrap();
        let got = recv_bounded(&mut warden, &budget, Duration::from_millis(500), None).unwrap();
        assert!(matches!(got, Next::Frame(Ok(Request::Hello { .. }), _)));
    }

    #[test]
    fn connections_beyond_the_cap_are_refused_and_reported() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let agent = FieldSocket::bind(dir.path().join("agent.sock")).unwrap();
        let done = AtomicBool::new(false);
        let mut refusals = Vec::new();
        let mut ended = 0usize;
        // What the agent saw: whether each extra connection ended
        // unanswered, and whether a held one still worked.  Recorded, not
        // asserted, so `done` is always set and a wrong Warden fails the
        // test instead of hanging it.
        let seen = std::thread::scope(|scope| {
            let a = agent.path().to_path_buf();
            let done = &done;
            let client = scope.spawn(move || {
                let wait = Some(Duration::from_secs(5));
                let mut held = Vec::new();
                for _ in 0..MAX_CONNECTIONS_PER_SOCKET {
                    let mut c = UnixStream::connect(&a).unwrap();
                    c.set_read_timeout(wait).unwrap();
                    let _ = send_request(&mut c, &hello());
                    let _ = recv_reply(&mut c);
                    held.push(c);
                }
                let mut extras_closed = Vec::new();
                for _ in 0..3 {
                    let mut extra = UnixStream::connect(&a).unwrap();
                    extra.set_read_timeout(wait).unwrap();
                    let _ = send_request(&mut extra, &hello());
                    extras_closed.push(matches!(recv_reply(&mut extra), Ok(None) | Err(_)));
                    held.push(extra);
                }
                let _ = send_request(&mut held[0], &hello());
                let held_works = matches!(recv_reply(&mut held[0]), Ok(Some(_)));
                held.clear();
                done.store(true, Ordering::SeqCst);
                (extras_closed, held_works)
            });
            let mut session = Session::new(&mut v, Verdict::Clean).unwrap();
            serve_vessel(
                &mut session,
                &agent,
                &|| done.load(Ordering::SeqCst),
                Duration::from_millis(5),
                &mut |ev| match ev {
                    ServeEvent::Refused {
                        socket,
                        open,
                        refused,
                    } => refusals.push((socket, open, refused)),
                    ServeEvent::Ended(_) => ended += 1,
                    ServeEvent::Fenced { .. } => {}
                },
            )
            .unwrap();
            client.join().unwrap()
        });
        assert_eq!(
            seen.0,
            [true, true, true],
            "each connection beyond the cap is closed unanswered"
        );
        assert!(seen.1, "the connections within the cap still work");
        // Three refused, reported at the 1st and 2nd (powers of two).
        assert_eq!(
            refusals,
            [
                (Socket::Agent, MAX_CONNECTIONS_PER_SOCKET, 1),
                (Socket::Agent, MAX_CONNECTIONS_PER_SOCKET, 2)
            ]
        );
        assert_eq!(
            ended, MAX_CONNECTIONS_PER_SOCKET,
            "only the accepted ones ran"
        );
    }

    /// Review finding 2: who may write an outcome is a trust boundary.  The
    /// agent's socket refuses Open and Outcome, the sender's refuses
    /// everything an agent does; a refusal records nothing.  Both need
    /// Hello first.
    #[test]
    fn each_socket_takes_only_its_own_requests() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(hello());
        assert!(matches!(
            s.handle(declare(1, "mail", b"send bob")),
            Reply::Effect {
                result: EffectResult::Released { op: 1 },
                ..
            }
        ));
        let tail = s.vessel.tail();
        // The agent may neither list nor report.
        for req in [
            Request::Open,
            Request::Outcome {
                op: 1,
                result: Outcome::Applied { receipt: vec![] },
            },
        ] {
            assert!(is_error(&s.handle(req), ErrorCode::NotOnThisSocket));
        }
        assert_eq!(s.vessel.tail(), tail, "nothing recorded");
        // The sender: Hello first, then only Open and Outcome.
        let mut snd = SenderConn::new();
        assert!(is_error(
            &s.as_sender(&mut snd, Request::Open),
            ErrorCode::BadHello
        ));
        assert!(matches!(
            s.as_sender(&mut snd, hello()),
            Reply::Hello { .. }
        ));
        for req in [
            declare(2, "mail", b"send eve"),
            Request::Transcript { entry: vec![1] },
            Request::TurnEnd {
                turn: 1,
                quiescent: true,
            },
            Request::Fork { seal: None },
            Request::Promote {
                child: "c".into(),
                seal: None,
            },
            Request::Result { op: 1 },
        ] {
            assert!(
                is_error(
                    &s.as_sender(&mut snd, req.clone()),
                    ErrorCode::NotOnThisSocket
                ),
                "{req:?}"
            );
        }
        assert_eq!(s.vessel.tail(), tail, "nothing recorded");
        assert!(matches!(
            s.as_sender(&mut snd, Request::Open),
            Reply::Open { effects } if effects.len() == 1
        ));
    }

    /// The agent reads what became of its own effect (C5), never writes
    /// it: pending until the sender reports, then applied with the receipt
    /// or not applied with the reason; held in a fork; not found for an op
    /// that is not its.  Reading marks nothing for the sender.
    #[test]
    fn the_agent_reads_its_effects_result() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(hello());
        s.handle(declare(1, "mail", b"send bob"));
        s.handle(declare(2, "mail", b"send eve"));
        let result = |s: &mut Session<'_, _>, op| match s.handle(Request::Result { op }) {
            Reply::Result { op: o, state } if o == op => state,
            r => panic!("{r:?}"),
        };
        assert_eq!(result(&mut s, 1), OpState::Pending);
        // Asking marks nothing: the sender's first listing is fresh.
        let Reply::Open { effects } = s.as_sender(&mut sender(), Request::Open) else {
            panic!()
        };
        assert!(effects.iter().all(|e| !e.unknown));
        let mut snd = sender();
        s.as_sender(
            &mut snd,
            Request::Outcome {
                op: 1,
                result: Outcome::Applied {
                    receipt: b"msg-1".to_vec(),
                },
            },
        );
        s.as_sender(
            &mut snd,
            Request::Outcome {
                op: 2,
                result: Outcome::NotApplied {
                    reason: "bounced".into(),
                },
            },
        );
        assert_eq!(
            result(&mut s, 1),
            OpState::Applied {
                receipt: b"msg-1".to_vec()
            }
        );
        assert_eq!(
            result(&mut s, 2),
            OpState::NotApplied {
                reason: "bounced".into()
            }
        );
        assert_eq!(result(&mut s, 99), OpState::NotFound);
        drop(s);

        // In a fork, a proposal is held.
        let (mut h, _) = e.host.ensure(ns(1), b"h").unwrap();
        h.seal_birth().unwrap();
        let (mut hfx, _) =
            Effects::open(Mode::Hold, Box::new(crate::effects::AlwaysPublish), &mut h).unwrap();
        let mut s = Session::new(&mut h, Verdict::Clean)
            .unwrap()
            .with_effects(&mut hfx);
        s.handle(hello());
        s.handle(declare(1, "mail", b"send bob"));
        assert_eq!(result(&mut s, 1), OpState::Held);
    }

    /// Design §1f: a fork with a released action its sender has not
    /// answered is not promoted (the refusal names the op and what to
    /// do), and nothing is recorded in the parent; once the sender has
    /// answered, it is, with what is still held.
    #[test]
    fn a_fork_that_waits_for_its_sender_is_not_promoted() {
        use crate::effects::Decided;
        use crate::ledger::Answer;
        use taso_core::record::OpId;
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"prime").unwrap();
        p.seal_birth().unwrap();
        let mut b = FakeBranches {
            host: &e.host,
            quota: 1,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut p,
        )
        .unwrap();
        {
            let mut s = Session::new(&mut p, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_branches(&mut b);
            s.handle(hello());
            assert!(matches!(
                s.handle(Request::TurnEnd {
                    turn: 1,
                    quiescent: true
                }),
                Reply::TurnEnd {
                    sealed: Some(_),
                    ..
                }
            ));
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Forked { .. }
                }
            ));
        }
        // The fork holds two actions; a reviewer approves the first.
        let mut children = std::mem::take(&mut b.children);
        propose(&mut children[0], 2);
        let c = &mut children[0];
        let (mut cfx, _) =
            Effects::open(Mode::Hold, Box::new(crate::effects::AlwaysPublish), c).unwrap();
        let op = c.held_proposals().unwrap().0[0].intent.op;
        assert_eq!(cfx.approve(c, op).unwrap(), Decided::Now);

        let promote = |s: &mut Session<'_, _>| {
            let Reply::Promote { result, .. } = s.handle(Request::Promote {
                child: "c1".into(),
                seal: None,
            }) else {
                panic!("no reply to the promotion")
            };
            result
        };
        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        let PromoteResult::Refused { reason } = promote(&mut s) else {
            panic!("a waiting fork was promoted")
        };
        assert!(
            reason.contains("still waits for its sender's answer to 1 released action(s)")
                && reason.contains(&format!("(op {})", op.get())),
            "{reason}"
        );
        drop(s);
        assert!(fx.pending_promotion().is_none(), "nothing recorded");
        assert_eq!(b.unfinished, 0);
        // What a later life of the Warden reads, from the fork's log on
        // this node alone: the op, and the parent's Seal it was forked at.
        let (cid, forked_at) = (c.id(), c.lineage().origin.parent().unwrap().seal);
        assert_eq!(
            e.host.waiting_fork(cid).unwrap(),
            Some((vec![op], forked_at))
        );

        // Its sender answers: now it is promoted, with the held action.
        cfx.report(
            c,
            OpId::new(op.get()),
            &Answer::Applied {
                receipt: b"page".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(e.host.waiting_fork(cid).unwrap(), Some((vec![], forked_at)));
        let (pid, nobody) = (p.id(), taso_core::record::vessel_id(ns(1), b"nobody"));
        assert_eq!(e.host.waiting_fork(pid).unwrap(), None, "no fork");
        assert_eq!(e.host.waiting_fork(nobody).unwrap(), None, "no log");
        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        let PromoteResult::Promoted { adopted, .. } = promote(&mut s) else {
            panic!("an answered fork was not promoted")
        };
        assert_eq!(adopted.len(), 1, "what it still held");
    }

    /// M7 over the Field (C8): a parent that sealed again since the fork
    /// has moved on; promoting the child is refused, names both Seals,
    /// and adopts and lists nothing.
    #[test]
    fn a_promotion_after_the_parent_moved_is_refused() {
        let e = env();
        let (mut p, _) = e.host.ensure(ns(1), b"prime").unwrap();
        p.seal_birth().unwrap();
        let mut b = FakeBranches {
            host: &e.host,
            quota: 1,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut p,
        )
        .unwrap();
        {
            let mut s = Session::new(&mut p, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx)
                .with_branches(&mut b);
            s.handle(hello());
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Forked { .. }
                }
            ));
        }
        let mut children = std::mem::take(&mut b.children);
        propose(&mut children[0], 2);
        drop(children);

        let mut s = Session::new(&mut p, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        // The parent moves: one more sealed turn.
        assert!(matches!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                sealed: Some(_),
                ..
            }
        ));
        let tail = s.vessel.tail();
        let Reply::Promote {
            result: PromoteResult::Refused { reason },
            ..
        } = s.handle(Request::Promote {
            child: "c1".into(),
            seal: None,
        })
        else {
            panic!("promoted after the parent moved")
        };
        assert!(reason.contains("sealed again"), "{reason}");
        assert_eq!(s.vessel.tail(), tail, "nothing recorded");
        assert_eq!(
            s.as_sender(&mut sender(), Request::Open),
            Reply::Open { effects: vec![] }
        );
    }

    /// Without the Warden's `Branches` (or, for Promote, an engine),
    /// P4 file 6b: a `Nominate` reaches the Warden's nominations as asked
    /// and its answer goes back; without nominations it is `NoVerifier`;
    /// it belongs on the agent's socket only.
    #[test]
    fn nominations_are_asked_for_over_the_field() {
        struct Echo(Vec<(Option<u64>, Vec<String>)>);
        impl Nominations<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers> for Echo {
            fn nominate(
                &mut self,
                _: &mut Vessel<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>,
                seal: Option<u64>,
                exclude: &[String],
            ) -> NominateResult {
                self.0.push((seal, exclude.to_vec()));
                NominateResult::Retry {
                    why: "asked".into(),
                }
            }
        }
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let ask = || Request::Nominate {
            seal: Some(2),
            exclude: vec!["Scratch".into()],
        };
        {
            let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
            s.handle(hello());
            assert_eq!(
                s.handle(ask()),
                Reply::Nominate {
                    result: NominateResult::NoVerifier
                }
            );
        }
        let mut echo = Echo(Vec::new());
        {
            let mut s = Session::new(&mut v, Verdict::Clean)
                .unwrap()
                .with_nominations(&mut echo);
            s.handle(hello());
            assert_eq!(
                s.handle(ask()),
                Reply::Nominate {
                    result: NominateResult::Retry {
                        why: "asked".into()
                    }
                }
            );
            let mut conn = sender();
            assert!(is_error(
                &s.as_sender(&mut conn, ask()),
                ErrorCode::NotOnThisSocket
            ));
        }
        assert_eq!(echo.0, vec![(Some(2), vec!["Scratch".to_string()])]);
    }

    /// Fork and Promote are refused and nothing is recorded.
    #[test]
    fn forks_and_promotions_without_branches_are_refused() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut b = FakeBranches {
            host: &e.host,
            quota: 1,
            children: Vec::new(),
            promoted: Vec::new(),
            unfinished: 0,
        };
        {
            let mut s = Session::new(&mut v, Verdict::Clean)
                .unwrap()
                .with_effects(&mut fx);
            assert!(is_error(
                &s.handle(Request::Fork { seal: None }),
                ErrorCode::BadHello
            ));
            s.handle(hello());
            let tail = s.vessel.tail();
            assert!(matches!(
                s.handle(Request::Fork { seal: None }),
                Reply::Fork {
                    result: ForkResult::Refused { .. }
                }
            ));
            assert!(matches!(
                s.handle(Request::Promote {
                    child: "c1".into(),
                    seal: None
                }),
                Reply::Promote {
                    result: PromoteResult::Refused { .. },
                    ..
                }
            ));
            assert_eq!(s.vessel.tail(), tail);
        }
        // Branches without an engine: Promote is refused before the child
        // is even looked at.
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_branches(&mut b);
        s.handle(hello());
        assert!(matches!(
            s.handle(Request::Promote {
                child: "c1".into(),
                seal: None
            }),
            Reply::Promote {
                result: PromoteResult::Refused { .. },
                ..
            }
        ));
        drop(s);
        assert!(b.promoted.len() == 1 && b.children.is_empty());
    }

    #[test]
    fn a_turn_that_is_not_really_quiescent_is_not_sealed() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mount = tempfile::tempdir().unwrap();
        std::fs::write(mount.path().join("state.db-journal"), [0u8; 512]).unwrap();
        let watch = Watch::new(mount.path(), &["state.db"]).unwrap();
        let tail = v.tail();
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_watch(watch);
        s.handle(hello());
        // The harness says quiescent; the journal says otherwise.
        assert_eq!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: None
            }
        );
        assert_eq!(s.last_sealed_turn(), None);
        // Once the transaction is done, the same turn seals.
        std::fs::remove_file(mount.path().join("state.db-journal")).unwrap();
        assert!(matches!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                turn: 1,
                sealed: Some(_)
            }
        ));
        drop(s);
        assert_eq!(v.tail().lsn, tail.lsn.next(), "exactly one Seal record");
        assert_eq!(v.chronicle().layers().list().unwrap().len(), 1, "one layer");
    }

    #[test]
    fn a_closed_vessel_answers_closed() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let auth = taso_core::record::Authority {
            actor: "op".into(),
            reason: "merge".into(),
        };
        let mut old = e
            .host
            .succeed(v, ns(1), b"n", auth, false)
            .unwrap()
            .predecessor;
        let mut s = Session::new(&mut old, Verdict::Clean).unwrap();
        s.handle(hello());
        assert!(is_error(
            &s.handle(Request::Transcript { entry: vec![1] }),
            ErrorCode::Closed
        ));
        assert!(is_error(
            &s.handle(Request::TurnEnd {
                turn: 2,
                quiescent: true
            }),
            ErrorCode::Closed
        ));
    }

    // ── over a real socket ──────────────────────────────────────────

    #[test]
    fn serve_over_a_socket_pair_survives_malformed_bodies() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            send_request(&mut client, &hello()).unwrap();
            let r1 = recv_reply(&mut client).unwrap().unwrap();
            write_frame(&mut client, &[42]).unwrap(); // not a request
            let r2 = recv_reply(&mut client).unwrap().unwrap();
            send_request(
                &mut client,
                &Request::Transcript {
                    entry: b"x".to_vec(),
                },
            )
            .unwrap();
            let r3 = recv_reply(&mut client).unwrap().unwrap();
            (r1, r2, r3)
        });
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        let ended = serve(&mut server, &mut s);
        let (r1, r2, r3) = t.join().unwrap();
        assert!(matches!(ended, Ended::Closed));
        assert!(matches!(r1, Reply::Hello { .. }));
        assert!(is_error(&r2, ErrorCode::Malformed));
        assert!(matches!(r3, Reply::Recorded { .. }));
    }

    #[test]
    fn bind_sets_mode_replaces_stale_socket_and_refuses_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("field.sock");
        let sock = FieldSocket::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Simulate a crash: leak the listener so the socket file stays.
        std::mem::forget(sock);
        let sock = FieldSocket::bind(&path).unwrap();
        drop(sock);
        assert!(!path.exists(), "removed on drop");

        std::fs::write(&path, b"not a socket").unwrap();
        assert!(FieldSocket::bind(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
    }

    #[test]
    fn serve_one_over_the_bound_socket() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sock = FieldSocket::bind(dir.path().join("field.sock")).unwrap();
        let path = sock.path().to_path_buf();
        let t = std::thread::spawn(move || {
            let mut c = UnixStream::connect(&path).unwrap();
            send_request(&mut c, &hello()).unwrap();
            recv_reply(&mut c).unwrap();
            send_request(
                &mut c,
                &Request::TurnEnd {
                    turn: 1,
                    quiescent: true,
                },
            )
            .unwrap();
            recv_reply(&mut c).unwrap().unwrap()
        });
        let (ended, last) = sock.serve_one(&mut v, Verdict::Clean).unwrap();
        let reply = t.join().unwrap();
        assert!(matches!(ended, Ended::Closed));
        assert_eq!(last, Some(1));
        assert!(matches!(
            reply,
            Reply::TurnEnd {
                turn: 1,
                sealed: Some(_)
            }
        ));
        assert!(v.last_seal().is_some());
    }

    /// Audit 2026-11-09, an agent that recorded transcript without ever
    /// ending a turn grew the log without limit.  With the bound set to
    /// 1 MiB for the test: three entries of 300 KiB are recorded, the
    /// fourth is refused and not recorded; a session started anew on the
    /// same Vessel still counts the three; a Seal makes room again.
    #[test]
    fn transcript_between_two_seals_is_bounded_and_a_seal_makes_room() {
        assert_eq!(MAX_UNSEALED_TRANSCRIPT, 1 << 30);
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let entry = |k: u8| Request::Transcript {
            entry: vec![k; 300 << 10],
        };
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.transcript_budget = 1 << 20;
        s.handle(hello());
        for k in 0..3 {
            assert!(matches!(s.handle(entry(k)), Reply::Recorded { .. }));
        }
        let before = s.vessel.tail();
        let Reply::Error { code, message } = s.handle(entry(3)) else {
            panic!("a fourth entry was recorded: 1200 KiB of transcript since the last Seal, the bound being 1024")
        };
        assert_eq!(code, ErrorCode::Malformed);
        assert!(
            message.contains("921627 bytes") && message.contains("end the turn"),
            "{message}"
        );
        assert_eq!(s.vessel.tail(), before, "the refused entry is not recorded");
        // A small entry still fits.
        assert!(matches!(
            s.handle(Request::Transcript {
                entry: vec![9; 1024]
            }),
            Reply::Recorded { .. }
        ));
        // A new run of the same Vessel: what is unsealed still counts.
        drop(s);
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.transcript_budget = 1 << 20;
        assert_eq!(s.unsealed_transcript, 3 * (300 << 10) + 1024 + 4 * 9);
        s.handle(hello());
        assert!(matches!(s.handle(entry(4)), Reply::Error { .. }));
        // The agent ends its turn; the Seal makes room.
        assert!(matches!(
            s.handle(Request::TurnEnd {
                turn: 1,
                quiescent: true
            }),
            Reply::TurnEnd {
                sealed: Some(_),
                ..
            }
        ));
        assert_eq!(s.unsealed_transcript, 0);
        assert!(matches!(s.handle(entry(5)), Reply::Recorded { .. }));
        // And a session after that Seal counts only what came after it.
        drop(s);
        let s = Session::new(&mut v, Verdict::Clean).unwrap();
        assert_eq!(s.unsealed_transcript, (300 << 10) + 9);
    }

    fn declare_of(call: u64, n: usize) -> Request {
        Request::Effect {
            call,
            provider: "mail".into(),
            request: vec![call as u8; n - "mail".len() - "user".len()],
            footprint: Vec::new(),
            retry: taso_core::record::RetryPolicy::UnsafeToRetry,
            consequence: taso_core::record::Consequence::Irreversible,
            authority: b"user".to_vec(),
        }
    }

    /// Audit 2026-11-09, an agent could declare an effect whose request
    /// was as large as a Field frame, 16 MiB, and the Warden recorded it
    /// whole.  A request over 1 MiB is refused with the reason and
    /// nothing is recorded; one of exactly 1 MiB is taken.
    #[test]
    fn an_effect_request_over_the_limit_is_refused_and_not_recorded() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(hello());
        let before = s.vessel.tail();
        let r = s.handle(declare_of(1, MAX_EFFECT_REQUEST + 1));
        let Reply::Effect {
            call: 1,
            result: EffectResult::Refused { reason },
        } = &r
        else {
            panic!(
                "an effect of {} bytes was not refused",
                MAX_EFFECT_REQUEST + 1
            )
        };
        assert!(
            reason.contains("1048577 bytes") && reason.contains("at most 1048576"),
            "{reason}"
        );
        assert!(
            reason.len() < 300,
            "the refusal does not repeat the request"
        );
        assert_eq!(s.vessel.tail(), before, "nothing was recorded");
        // Exactly the limit is an effect like any other.
        assert!(matches!(
            s.handle(declare_of(2, MAX_EFFECT_REQUEST)),
            Reply::Effect {
                result: EffectResult::Released { .. },
                ..
            }
        ));
    }

    /// Audit 2026-11-09, a `Promote` request's child name had no length
    /// limit: the session handed it whole to the Warden's hooks, and the
    /// Warden's log line for the refusal held it twice, each control byte
    /// written as five (a 1 MiB name made a 10 MiB log line).
    #[test]
    fn a_child_name_no_fork_could_have_is_refused_before_the_hooks() {
        struct Seen {
            child_log: usize,
            promoted: usize,
            line: usize,
        }
        impl Branches<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers> for Seen {
            fn fork(
                &mut self,
                _: &Vessel<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>,
                _: SealAt,
            ) -> Result<(String, u64), String> {
                Err("no".into())
            }
            // The Warden's own `child_log` and `promoted` (daemon.rs), their
            // formatting copied.
            fn child_log(
                &mut self,
                _: &Vessel<<crate::vessel::tests::FakePool as crate::vessel::Pool>::Layers>,
                child: &str,
            ) -> Result<ReadLog, String> {
                self.child_log = child.len();
                Err(format!(
                    "the log of {child:?} cannot be read here: no such vessel"
                ))
            }
            fn promoted(&mut self, child: &str, result: &PromoteResult) {
                self.promoted = child.len();
                if let PromoteResult::Refused { reason } = result {
                    self.line = format!("promotion of {child:?} refused: {reason}").len();
                }
            }
        }
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let mut b = Seen {
            child_log: 0,
            promoted: 0,
            line: 0,
        };
        let mut s = Session::new(&mut v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx)
            .with_branches(&mut b);
        s.handle(hello());
        // 1 MiB here; the frame allows 16 MiB.
        let child = "\u{1}".repeat(1 << 20);
        let req = Request::Promote {
            child: child.clone(),
            seal: None,
        };
        // It comes through the wire's decoder unchanged.
        let req = Request::decode(&req.encode()).unwrap();
        let reply = s.handle(req);
        drop(s);
        assert!(
            b.child_log == 0 && b.promoted == 0,
            "a child name of {} bytes reached child_log ({} bytes) and promoted ({} bytes); \
             the Warden's log line for it is {} bytes",
            child.len(),
            b.child_log,
            b.promoted,
            b.line
        );
        // The refusal is short: it does not repeat the name.
        let Reply::Error { code, message } = reply else {
            panic!("the reply is not an error");
        };
        assert_eq!(code, ErrorCode::Malformed);
        assert!(message.len() < 200, "{} bytes", message.len());
    }

    /// Audit 2026-11-09, the session sealed turn u64::MAX when asked.  No
    /// turn comes after it, so the Vessel, and every fork and successor
    /// that continues its count, could never be sealed by its agent again.
    #[test]
    fn the_last_turn_number_is_refused_and_later_turns_still_seal() {
        let e = env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let mut s = Session::new(&mut v, Verdict::Clean).unwrap();
        s.handle(hello());
        let first = s.handle(Request::TurnEnd {
            turn: u64::MAX,
            quiescent: true,
        });
        assert!(
            matches!(
                first,
                Reply::Error {
                    code: ErrorCode::Malformed,
                    ..
                }
            ),
            "{first:?}"
        );
        // Not quiescent: nothing would be sealed, but the number is no turn.
        assert!(matches!(
            s.handle(Request::TurnEnd {
                turn: u64::MAX,
                quiescent: false,
            }),
            Reply::Error {
                code: ErrorCode::Malformed,
                ..
            }
        ));
        // A later ordinary turn still seals.
        let later = s.handle(Request::TurnEnd {
            turn: 2,
            quiescent: true,
        });
        assert!(
            matches!(
                later,
                Reply::TurnEnd {
                    sealed: Some(_),
                    ..
                }
            ),
            "{later:?}"
        );
        assert_eq!(s.last_sealed_turn(), Some(2));
    }
}
