//! The effect engine of the reference runner: the outbox over the ledger
//! (v0.4 §7.2–7.4; P3, 2026-10-22).
//!
//! Taso never sends.  The record of every effect, and every rule about it
//! that is storage, lives in [`crate::ledger`]; this module is what one
//! Vessel's Field session and daemon drive: it answers an effect request
//! with *released*, *held* or *refused*, takes the sender's report of what
//! happened, and promotes a fork.  Whoever sends reads what was released
//! and reports back; `docs/relay.md` is that contract.
//!
//! # Asking ([`Effects::ask`])
//!
//! For one declared effect:
//!
//! 1. No effect authority (a released effect is unresolved) → refused.
//!    Nothing is recorded for a refusal.
//! 2. A Vessel that **dispatches** ([`Mode::Dispatch`]): the ledger
//!    releases it ([`Ledger::release`]: `Intent` and `DispatchAuthorized`,
//!    durable together), then ships the ledger
//!    ([`Ledger::ship_before_send`]).  If the ship fails, the release is
//!    withdrawn (`ConfirmedNotApplied`, "ledger not shipped") and the
//!    answer is refused: nothing a sender may act on exists only on this
//!    node.  Otherwise *released*: from here on a sender may act on it.
//! 3. A Vessel that **holds** ([`Mode::Hold`], a fork by default): the
//!    ledger records it as a proposal ([`Ledger::propose`]: `Intent` and
//!    `Proposed`, durable together) and answers *held*.  Nothing is ever
//!    released from this Chronicle; only its parent may adopt it.
//!
//! # Deciding from outside ([`Effects::approve`], [`Effects::deny`])
//!
//! A reviewer on the decider socket may release one held proposal or
//! close it (the proposals inbox design §1b, §1c).  An approval
//! is refused unless the proposal is held and its Vessel's last Seal
//! covers it (an unsealed one belongs to a turn that may be run again,
//! and would then be declared and sent twice), and while effect authority
//! is withheld.  It is a release from then on: recorded
//! (`DispatchAuthorized` on the same op), shipped before it is answered,
//! listed for the sender; a failed ship closes it as not applied, as for
//! a release.  A denial closes a held proposal, sealed or not, as not
//! applied with the reviewer's reason; nothing is sent, and it makes
//! room in the outbox.  Each is answered the same when asked again.
//!
//! # Reporting ([`Effects::report`])
//!
//! The sender reports `Applied`, `NotApplied` or `Unknown` for a released
//! op; the ledger records it ([`Ledger::record`]).  An unknown outcome on
//! a barrier intent withdraws effect authority until an operator resolves
//! it ([`Effects::resolve`]).
//!
//! # Reopening ([`Effects::open`])
//!
//! Reconciliation lists; it settles nothing itself.  A released intent
//! with no terminal outcome is recorded `OutcomeUnknown` (that is the
//! truth after a crash: one of two worlds) and is an open obligation
//! until a sender reports or an operator resolves.  Held proposals are
//! not visited.  A Promotion whose adoption did not happen is reported
//! ([`Effects::pending_promotion`]) for the daemon to finish
//! ([`Effects::finish_promotion`]).
//!
//! # Promoting ([`Effects::promote`])
//!
//! [`Vessel::promote`] writes the Promotion (refused if the parent moved
//! or the child's Seal is not proven); the ledger is shipped; then every
//! proposal the Promotion names is adopted in **one** batch
//! ([`Ledger::adopt`]): all of them or none, so a crash leaves either the
//! Promotion without its adoption (finished on reopen) or the whole
//! adoption.  The adoption is shipped too before any of it is listed.  A
//! sibling that was not promoted has no Promotion and no adopted intent:
//! nothing of it was ever released.  The child's files follow as the
//! parent's next Seal, its adoption Seal ([`crate::vessel::Host::adopt_files`],
//! C7): the Promotion record is the commit for both.
//!
//! # Listing ([`Effects::released`]): only what is off the node
//!
//! A sender only ever sees a released effect whose record is shipped, so
//! whoever takes the Vessel over knows of everything a sender may have
//! acted on (review finding 1, 2026-10-23: an adoption listed before it
//! was shipped could be adopted again, as fresh, after a rebirth).  A
//! release is shipped before it is answered; an adoption is shipped after
//! it is recorded, and until that ship succeeds its ops are *unlisted*
//! ([`Effects::ship_unlisted`] retries); on reopen the released, unsettled
//! ops are listed once a ship covering them succeeds.  Unlisted ops are
//! recorded and stay so: a promotion is never undone, only its listing
//! waits.

use taso_core::envelope::Lsn;
use taso_core::record::{
    Authority, IntentRecord, OpId, Origin, OutcomeState, PromotionRecord, RetryPolicy,
};

use crate::chronicle::Layers;
use crate::ledger::{Answer, Authorized, Declared, Ledger};
use crate::segment::Position;
use crate::vessel::{ReadLog, SealAt, Vessel, VesselError};

pub use crate::ledger::{Publish, PublishError, Reconciled, Resolution, ResolveError};

#[cfg(test)]
pub(crate) use crate::ledger::AlwaysPublish;

/// Whether this Vessel may release effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Its effects are released: a sender may act on them.
    Dispatch,
    /// Its effects are held as proposals: only its parent may release
    /// them, by promotion.
    Hold,
}

impl Mode {
    /// The default by origin (D4): a fork holds, a Vessel born from the
    /// void, by succession or from a Template dispatches (a Template-born
    /// Vessel is a new start, not a sub-agent: no parent can promote its
    /// proposals, P4 spec rev. 16 D54).  A config entry may override it;
    /// an agent never can.
    pub fn of(origin: &Origin) -> Self {
        match origin {
            Origin::Fork { .. } => Mode::Hold,
            Origin::Void | Origin::Succession { .. } | Origin::Template { .. } => Mode::Dispatch,
        }
    }
}

/// The answer to an effect request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// Recorded and released: a sender may act on it.
    Released {
        /// Its op id, which the sender reports against.
        op: OpId,
    },
    /// Recorded and held: nothing may act on it until a parent promotes.
    Held {
        /// Its op id in this Chronicle.
        op: OpId,
    },
    /// Not recorded (or, after a failed ship, recorded as not applied).
    Refused {
        /// Why.
        reason: String,
    },
}

/// How much may wait in a Vessel's outbox, in bytes: the effects it has
/// released or holds whose outcome is not final, each counted as
/// [`effect_weight`].  8 MiB.  Everything waiting is carried at once in
/// two places: the sender's `Open` reply (one frame, 16 MiB) and the
/// Checkpoint a prune writes (one record, 64 MiB).  With no bound, a
/// Vessel whose sender was down, or whose agent meant it, filled the
/// outbox past them: the sender could then fetch nothing at any later
/// `Open`, so nothing was ever reported and the outbox never emptied,
/// and every prune of the log failed (audit 2026-11-09, large effect
/// requests; D&D L2b (a)).
pub const MAX_OUTBOX: usize = 8 << 20;

/// What one effect counts for in the outbox, in bytes: its provider,
/// request, footprint, authority and retry key or probe, and 128 for
/// the rest of its record, so that effects of no size are bounded in
/// number too.
pub fn effect_weight(
    provider: &str,
    request: &[u8],
    footprint: &[u8],
    authority: &[u8],
    retry: &RetryPolicy,
) -> usize {
    let retry = match retry {
        RetryPolicy::ProviderDeduplicated { key } => key.len(),
        RetryPolicy::Queryable { probe } => probe.len(),
        RetryPolicy::UnsafeToRetry => 0,
    };
    128 + provider.len() + request.len() + footprint.len() + authority.len() + retry
}

fn weight_of(i: &IntentRecord) -> usize {
    effect_weight(
        &i.provider,
        &i.request,
        &i.footprint,
        &i.authority,
        &i.retry,
    )
}

/// A reviewer's decision on a held proposal, done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decided {
    /// Recorded now.
    Now,
    /// The same decision was recorded before: nothing was written.
    Before,
}

/// Why a reviewer's decision on a held proposal was refused.
#[derive(Debug)]
pub enum DecideError {
    /// The op is not a held proposal of this Vessel; what it is instead.
    NotHeld {
        /// The op.
        op: OpId,
        /// "no such action", "released", "closed as not applied: …".
        is: String,
    },
    /// Held, but past the Vessel's last Seal: it can be approved once a
    /// Seal covers it.
    NotSealed(OpId),
    /// Effect authority is withheld: an earlier effect is unresolved.
    NoAuthority(usize),
    /// Approved and recorded, but the ledger could not be shipped: the
    /// action is closed as not applied (with this reason) and nothing may
    /// be sent.  The agent may ask for it again.
    NotShipped(String),
    /// Recording it failed.
    Vessel(VesselError),
}

impl std::fmt::Display for DecideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotHeld { op, is } => write!(f, "op {} is not a held action: {is}", op.get()),
            Self::NotSealed(op) => write!(
                f,
                "op {} is held but not sealed yet: it can be approved once its turn has ended",
                op.get()
            ),
            Self::NoAuthority(n) => write!(
                f,
                "no effect authority: {n} unresolved effect(s) of this Vessel wait for their outcome"
            ),
            Self::NotShipped(why) => write!(
                f,
                "not released, and closed as not applied: {why}; the agent may ask for it again"
            ),
            Self::Vessel(e) => write!(f, "{e}"),
        }
    }
}

impl From<VesselError> for DecideError {
    fn from(e: VesselError) -> Self {
        Self::Vessel(e)
    }
}

/// Why a sender's report was refused.
#[derive(Debug)]
pub enum ReportError {
    /// The op is not a released, unsettled effect of this Vessel.
    NotReleased(OpId),
    /// Recording it failed.
    Vessel(VesselError),
}

/// Why a promotion was refused or left unfinished.
#[derive(Debug)]
pub enum PromoteError {
    /// [`Vessel::promote`] refused it (not my fork, parent moved, Seal
    /// not proven) or recording failed; nothing was adopted.
    Vessel(VesselError),
    /// The child's proposals do not fit this Vessel's outbox beside what
    /// waits in it ([`MAX_OUTBOX`]).  Nothing was recorded: the same
    /// promotion goes through once outcomes have made room.
    OutboxFull {
        /// What waits in this Vessel's outbox, in bytes.
        waiting: usize,
        /// What the promotion would add.
        incoming: usize,
    },
    /// The Promotion is recorded but the ledger could not be shipped, so
    /// nothing was adopted yet.  Calling [`Effects::finish_promotion`]
    /// later finishes it.
    NotShipped(PublishError),
    /// Adopted and recorded (the promotion is done), but the adoption
    /// could not be shipped: its ops are not listed until a ship succeeds
    /// ([`Effects::ship_unlisted`]).
    AdoptionNotShipped {
        /// The Promotion, done.
        promotion: PromotionRecord,
        /// The adopted ops.
        adopted: Vec<Authorized>,
        /// Why the ship failed.
        error: PublishError,
    },
}

impl From<VesselError> for PromoteError {
    fn from(e: VesselError) -> Self {
        PromoteError::Vessel(e)
    }
}

/// What the local log says of one op ([`Effects::result`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpRecord {
    /// Its latest outcome state; `None`: an intent with no outcome yet.
    pub state: Option<OutcomeState>,
    /// That outcome's evidence (a receipt, a reason), if any.
    pub evidence: Option<Vec<u8>>,
}

/// A released, unsettled effect: what a sender reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Released {
    /// The intent, with the exact request bytes and the retry policy.
    pub intent: IntentRecord,
    /// `DispatchAuthorized` (never acted on, as far as the ledger knows)
    /// or `OutcomeUnknown` (acted on, outcome lost).
    pub state: OutcomeState,
}

/// The effect engine of one Vessel.
pub struct Effects {
    mode: Mode,
    ledger: Ledger,
    /// Released ops a sender may still report on, with their barrier:
    /// shipped, so listed.
    released: std::collections::BTreeMap<OpId, Option<taso_core::record::BarrierId>>,
    /// Released ops recorded but not yet known shipped: not listed until a
    /// ship succeeds.
    unlisted: std::collections::BTreeMap<OpId, Option<taso_core::record::BarrierId>>,
    /// Ops a listing ([`Effects::hand_out`]) has already given to a
    /// sender in this engine's life.  Not durable on purpose: after a
    /// Warden restart reconcile records them `OutcomeUnknown` anyway.
    handed_out: std::collections::BTreeSet<OpId>,
    pending: Option<PromotionRecord>,
    /// What waits in the outbox, in bytes ([`MAX_OUTBOX`]), counted from
    /// above: every effect recorded adds to it and nothing takes away,
    /// until it would pass the bound.  Then it is counted again from the
    /// log ([`Effects::room`]), which is where an outcome shows.
    waiting: usize,
}

impl Effects {
    /// Start the engine on an opened Vessel: reconcile its ledger (every
    /// released intent without a terminal outcome becomes an open
    /// obligation, recorded `OutcomeUnknown` if it was not already), then
    /// grant effect authority if nothing is open.  `publisher` ships the
    /// ledger before every release and promotion.
    pub fn open<L: Layers>(
        mode: Mode,
        publisher: Box<dyn Publish>,
        vessel: &mut Vessel<L>,
    ) -> Result<(Self, Reconciled), VesselError> {
        let (ledger, r) = Ledger::open(publisher, vessel, |l, v, i, s| l.mark_unknown(v, i.op, s))?;
        let summary = summary(vessel)?;
        let unlisted = summary
            .obligations()
            .filter(|e| unsettled(e.state))
            .map(|e| (e.intent.op, e.intent.barrier))
            .collect();
        let mut fx = Self {
            mode,
            ledger,
            released: Default::default(),
            unlisted,
            handed_out: Default::default(),
            pending: summary.promotion,
            waiting: summary.open.values().map(|e| weight_of(&e.intent)).sum(),
        };
        // Listed once a ship covers them (a failure leaves them unlisted
        // until one does: [`Effects::ship_unlisted`]).
        let _ = fx.ship_unlisted(vessel);
        Ok((fx, r))
    }

    /// A later start of this Vessel's agent, on an engine that stayed
    /// open (S5-a (a), 2026-12-02; [`Ledger::agent_start`]): the held
    /// proposals of the turn that did not end are withdrawn, and `mode` is
    /// what the Vessel's entry says now, as a new opening would have read
    /// it.  Nothing else changes: released actions keep their state, what
    /// was listed for the sender stays listed, and what it was handed
    /// stays handed, so a second listing still says it may have been acted
    /// on.  Called when the Vessel's files are back at its last Seal,
    /// before the agent runs.  Returns the ops withdrawn.
    pub fn agent_start<L: Layers>(
        &mut self,
        mode: Mode,
        vessel: &mut Vessel<L>,
    ) -> Result<Vec<OpId>, VesselError> {
        self.mode = mode;
        self.ledger.agent_start(vessel)
    }

    /// Ship the ledger if any released op is unlisted, and list them.
    /// `Ok(false)`: nothing was unlisted.
    pub fn ship_unlisted<L: Layers>(&mut self, vessel: &Vessel<L>) -> Result<bool, PublishError> {
        if self.unlisted.is_empty() {
            return Ok(false);
        }
        self.ledger.ship(vessel)?;
        self.released.append(&mut self.unlisted);
        Ok(true)
    }

    /// Released ops not yet listed (their ship has not succeeded).
    pub fn unlisted(&self) -> Vec<OpId> {
        self.unlisted.keys().copied().collect()
    }

    /// Whether this Vessel releases or holds.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// True if effects may be released: no open obligation.
    pub fn authorized(&self) -> bool {
        self.ledger.authorized()
    }

    /// Open obligations.
    pub fn open_obligations(&self) -> Vec<OpId> {
        self.ledger.open_obligations()
    }

    /// A Promotion recorded whose adoption has not happened.
    pub fn pending_promotion(&self) -> Option<PromotionRecord> {
        self.pending
    }

    /// Answer one declared effect: released, held or refused.
    pub fn ask<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        d: &Declared,
    ) -> Result<Asked, VesselError> {
        if !self.ledger.authorized() {
            return Ok(Asked::Refused {
                reason: format!(
                    "no effect authority: {} unresolved effect(s)",
                    self.ledger.open_obligations().len()
                ),
            });
        }
        let weight = effect_weight(
            &d.provider,
            &d.request,
            &d.footprint,
            &d.authority,
            &d.retry,
        );
        if let Err(waiting) = self.room(vessel, weight)? {
            return Ok(Asked::Refused {
                reason: format!(
                    "the outbox is full: {waiting} bytes of effects wait for their outcome, and with this one ({weight} bytes) that would pass {MAX_OUTBOX}; ask again once outcomes are reported"
                ),
            });
        }
        let _total = crate::timing::span("effect.total");
        // Counted before it is recorded: if recording fails after the
        // record was written, the count is not below the truth.
        self.waiting += weight;
        match self.mode {
            Mode::Hold => {
                let a = self.ledger.propose(vessel, d)?;
                Ok(Asked::Held { op: a.op })
            }
            Mode::Dispatch => {
                let a = self.ledger.release(vessel, d)?;
                // The release goes off the node before anyone may act on it.
                match self.ledger.ship_before_send(vessel, &a)? {
                    Ok(()) => {
                        // The ship covered the whole log: anything
                        // unlisted is off the node too.
                        self.released.append(&mut self.unlisted);
                        self.released.insert(a.op, a.barrier);
                        Ok(Asked::Released { op: a.op })
                    }
                    Err(reason) => Ok(Asked::Refused { reason }),
                }
            }
        }
    }

    /// Whether `incoming` more bytes fit the outbox ([`MAX_OUTBOX`]);
    /// `Err` with what waits in it if not.  The running count is from
    /// above, so only when it says no is the outbox counted from the log,
    /// where every outcome since shows: one read of the local log then,
    /// none otherwise.  An empty outbox takes anything: one effect is
    /// bounded by the session, one promotion by the child's own outbox.
    fn room<L: Layers>(
        &mut self,
        vessel: &Vessel<L>,
        incoming: usize,
    ) -> Result<Result<(), usize>, VesselError> {
        if self.waiting + incoming > MAX_OUTBOX {
            self.waiting = summary(vessel)?
                .open
                .values()
                .map(|e| weight_of(&e.intent))
                .sum();
        }
        Ok(
            if self.waiting == 0 || self.waiting + incoming <= MAX_OUTBOX {
                Ok(())
            } else {
                Err(self.waiting)
            },
        )
    }

    /// The released, unsettled effects whose records are shipped, in op
    /// order: what a sender reads and acts on.  Unlisted ones are not
    /// among them ([`Effects::ship_unlisted`]).
    pub fn released<L: Layers>(&self, vessel: &Vessel<L>) -> Result<Vec<Released>, VesselError> {
        Ok(summary(vessel)?
            .obligations()
            .filter(|e| unsettled(e.state) && self.released.contains_key(&e.intent.op))
            .map(|e| Released {
                intent: e.intent.clone(),
                state: e.state.expect("unsettled has a state"),
            })
            .collect())
    }

    /// What a sender reads ([`Effects::released`]), each with whether it
    /// may have been acted on already: `OutcomeUnknown` (reconciled after a
    /// restart), or handed out by an earlier listing of this engine — a
    /// sender that crashed while the Warden stayed up (review finding 3).
    /// Marks every listed op as handed out.
    pub fn hand_out<L: Layers>(
        &mut self,
        vessel: &Vessel<L>,
    ) -> Result<Vec<(Released, bool)>, VesselError> {
        let listed = self.released(vessel)?;
        Ok(listed
            .into_iter()
            .map(|r| {
                let before =
                    r.state == OutcomeState::OutcomeUnknown || !self.handed_out.insert(r.intent.op);
                (r, before)
            })
            .collect())
    }

    /// What became of `op`, as this Vessel's local log says: its latest
    /// outcome state and evidence (`None` state: an intent with no outcome
    /// yet), or `None` if the op is not in the local log (never declared
    /// here, or settled and pruned behind a Checkpoint).  Read-only: what
    /// an agent asks about its own effect (C5), never a listing.
    pub fn result<L: Layers>(
        &self,
        vessel: &Vessel<L>,
        op: OpId,
    ) -> Result<Option<OpRecord>, VesselError> {
        let frames = vessel
            .chronicle()
            .frames()
            .map_err(|e| VesselError::Chronicle(crate::chronicle::ChronicleError::Segment(e)))?;
        let mut found = None;
        for f in &frames {
            if f.envelope.stream != taso_core::envelope::Stream::Effect {
                continue;
            }
            let p = taso_core::record::Payload::decode(&f.payload).map_err(|error| {
                VesselError::Decode {
                    lsn: f.envelope.lsn,
                    error,
                }
            })?;
            match p {
                taso_core::record::Payload::Intent(i) if i.op == op => {
                    found = Some(OpRecord {
                        state: None,
                        evidence: None,
                    })
                }
                taso_core::record::Payload::Outcome(o) if o.op == op && found.is_some() => {
                    found = Some(OpRecord {
                        state: Some(o.state),
                        evidence: o.evidence,
                    })
                }
                _ => {}
            }
        }
        // A Checkpoint carries the ops still open: one of those whose
        // intent was pruned is still known, as open.
        if found.is_none() {
            let s = summary(vessel)?;
            if let Some(e) = s.open.get(&op) {
                found = Some(OpRecord {
                    state: e.state,
                    evidence: None,
                });
            }
        }
        Ok(found)
    }

    /// The sender's report on a released effect.  Refused for an op that
    /// is not released and unsettled.
    pub fn report<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        op: OpId,
        answer: &Answer,
    ) -> Result<(), ReportError> {
        let Some(&barrier) = self.released.get(&op) else {
            return Err(ReportError::NotReleased(op));
        };
        let _t = crate::timing::span("effect.outcome");
        self.ledger
            .record(vessel, op, barrier, answer)
            .map_err(ReportError::Vessel)?;
        if *answer != Answer::Unknown {
            self.released.remove(&op);
        }
        Ok(())
    }

    /// Every outcome of `op` in the local log, oldest first; `None` if
    /// its intent is not there.
    fn outcomes<L: Layers>(
        &self,
        vessel: &Vessel<L>,
        op: OpId,
    ) -> Result<Option<Vec<taso_core::record::OutcomeRecord>>, VesselError> {
        let frames = vessel
            .chronicle()
            .frames()
            .map_err(|e| VesselError::Chronicle(crate::chronicle::ChronicleError::Segment(e)))?;
        let mut found = None;
        for f in &frames {
            if f.envelope.stream != taso_core::envelope::Stream::Effect {
                continue;
            }
            let p = taso_core::record::Payload::decode(&f.payload).map_err(|error| {
                VesselError::Decode {
                    lsn: f.envelope.lsn,
                    error,
                }
            })?;
            match p {
                taso_core::record::Payload::Intent(i) if i.op == op => found = Some(Vec::new()),
                taso_core::record::Payload::Outcome(o) if o.op == op => {
                    if let Some(v) = found.as_mut() {
                        v.push(o);
                    }
                }
                _ => {}
            }
        }
        Ok(found)
    }

    /// What `op` is, for a reviewer whose decision found it not held; and
    /// whether that same decision (`approval`, or a denial) was recorded
    /// for it before.
    fn not_held<L: Layers>(
        &self,
        vessel: &Vessel<L>,
        op: OpId,
        approval: bool,
    ) -> Result<Result<Decided, DecideError>, VesselError> {
        use OutcomeState as S;
        let not = |is: String| Ok(Err(DecideError::NotHeld { op, is }));
        let Some(outcomes) = self.outcomes(vessel, op)? else {
            return not(match self.result(vessel, op)? {
                // Its intent is behind a Checkpoint: open, but not held.
                Some(_) => "released, waiting for its outcome".into(),
                None => "no such action in this Vessel's log".into(),
            });
        };
        // Approved before: held, then released.
        let approved = outcomes
            .windows(2)
            .any(|w| w[0].state == S::Proposed && w[1].state == S::DispatchAuthorized);
        let last = outcomes.last();
        let text = |o: &taso_core::record::OutcomeRecord| {
            String::from_utf8_lossy(o.evidence.as_deref().unwrap_or_default()).into_owned()
        };
        match last {
            Some(o) if o.state == S::ConfirmedNotApplied => {
                let why = text(o);
                if !approval && !approved && why.starts_with(crate::ledger::DENIED) {
                    return Ok(Ok(Decided::Before));
                }
                not(format!("closed as not applied: {why}"))
            }
            Some(_) if approved && approval => Ok(Ok(Decided::Before)),
            Some(_) if approved => not("approved before, and released".into()),
            Some(o) if o.state == S::ConfirmedApplied => not("applied".into()),
            Some(_) => not("released by its own Vessel, not held".into()),
            None => not("recorded but never released or held".into()),
        }
    }

    /// How many released effects of this session still wait for a
    /// terminal outcome from the sender (an `Unknown` report leaves one
    /// waiting).  What a run that will not be started again waits for
    /// before it closes the sender's socket.
    pub fn unanswered(&self) -> usize {
        self.released.len() + self.unlisted.len()
    }

    /// A reviewer releases the held proposal `op` (module docs).
    pub fn approve<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        op: OpId,
    ) -> Result<Decided, DecideError> {
        let (held, _) = vessel.held_proposals()?;
        let Some(item) = held.into_iter().find(|i| i.intent.op == op) else {
            return self.not_held(vessel, op, true)?;
        };
        if !item.sealed {
            return Err(DecideError::NotSealed(op));
        }
        if !self.ledger.authorized() {
            return Err(DecideError::NoAuthority(
                self.ledger.open_obligations().len(),
            ));
        }
        self.ledger.approve(vessel, op)?;
        // E3-3c: recorded here, not yet off the node (p3-review.sh, D).
        taso_core::hold("effect.approved");
        let a = Authorized {
            op,
            barrier: item.intent.barrier,
        };
        // Off the node before anyone may act on it, as a release.
        match self.ledger.ship_before_send(vessel, &a)? {
            Ok(()) => {
                self.released.append(&mut self.unlisted);
                self.released.insert(op, a.barrier);
                Ok(Decided::Now)
            }
            Err(reason) => {
                self.waiting = self.waiting.saturating_sub(weight_of(&item.intent));
                Err(DecideError::NotShipped(reason))
            }
        }
    }

    /// A reviewer closes the held proposal `op` as not applied, with its
    /// `reason` (module docs).
    pub fn deny<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        op: OpId,
        reason: &str,
    ) -> Result<Decided, DecideError> {
        let (held, _) = vessel.held_proposals()?;
        let Some(item) = held.into_iter().find(|i| i.intent.op == op) else {
            return self.not_held(vessel, op, false)?;
        };
        self.ledger.deny(vessel, op, reason)?;
        taso_core::hold("effect.denied");
        self.waiting = self.waiting.saturating_sub(weight_of(&item.intent));
        Ok(Decided::Now)
    }

    /// Operator resolution of an open effect: record what really happened.
    /// Refused without an actor and a reason, or for an effect that is not
    /// open.  The same resolution asked again (same answer, same
    /// authority) of an effect it closed is [`Decided::Before`] and
    /// writes nothing, so a lost answer is answered by asking again.
    pub fn resolve<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        op: OpId,
        resolution: Resolution,
        authority: Authority,
    ) -> Result<Decided, ResolveError> {
        let bytes = taso_core::canon::Canonical::canon_bytes(&authority);
        match self.ledger.resolve(vessel, op, resolution, authority) {
            Err(ResolveError::NotOpen(_)) => {
                let last = self
                    .outcomes(vessel, op)
                    .map_err(ResolveError::Vessel)?
                    .and_then(|o| o.last().cloned());
                match last {
                    Some(o) if o.state == resolution.state() && o.evidence == Some(bytes) => {
                        Ok(Decided::Before)
                    }
                    _ => Err(ResolveError::NotOpen(op)),
                }
            }
            Err(e) => Err(e),
            Ok(()) => {
                self.released.remove(&op);
                self.unlisted.remove(&op);
                Ok(Decided::Now)
            }
        }
    }

    /// Promote a fork: record the Promotion ([`Vessel::promote`]), ship
    /// the ledger, adopt every proposal it names in one batch.  Returns
    /// the Promotion and the adopted ops.
    pub fn promote<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        child: &ReadLog,
        at: SealAt,
    ) -> Result<(PromotionRecord, Vec<Authorized>), PromoteError> {
        let _total = crate::timing::span("promote.total");
        // Room for what the promotion adopts, asked before the Promotion
        // is recorded: a recorded one must be finished, whatever it adds.
        let (_, ledger_pos) = child.prove(at)?;
        let incoming: usize = child
            .proposals(ledger_pos)?
            .iter()
            .map(|e| weight_of(&e.intent))
            .sum();
        if let Err(waiting) = self.room(vessel, incoming)? {
            return Err(PromoteError::OutboxFull { waiting, incoming });
        }
        let t = crate::timing::span("promote.record");
        let (record, _) = vessel.promote(child, at)?;
        drop(t);
        self.pending = Some(record);
        let adopted = self.finish_promotion(vessel, child)?;
        Ok((record, adopted))
    }

    /// Finish a promotion whose adoption did not happen (a crash after the
    /// Promotion was recorded, or a ship that failed): ship the ledger,
    /// then adopt the proposals the pending Promotion names, in one
    /// batch.  Nothing to do if no promotion is pending.  `child` is the
    /// log the Promotion names, read again.
    pub fn finish_promotion<L: Layers>(
        &mut self,
        vessel: &mut Vessel<L>,
        child: &ReadLog,
    ) -> Result<Vec<Authorized>, PromoteError> {
        let Some(p) = self.pending else {
            return Ok(Vec::new());
        };
        if child.chronicle != p.child {
            return Err(PromoteError::Vessel(VesselError::NotMyFork(
                child.chronicle,
            )));
        }
        // The Promotion goes off the node before anything is adopted from
        // it: an adoption only this node knew of could not be reconciled
        // by whoever takes the Vessel over.
        let t = crate::timing::span("promote.ship_promotion");
        self.ledger.ship(vessel).map_err(PromoteError::NotShipped)?;
        drop(t);
        let seal = Position {
            lsn: p.seal,
            hash: p.seal_hash,
        };
        // The Seal must still be the one promoted: proven again from the
        // child's log as it is now.
        let (proven, ledger_pos) = child.prove(SealAt::At(seal.lsn))?;
        if proven != seal || ledger_pos != p.ledger_pos {
            return Err(PromoteError::Vessel(VesselError::NotASeal(seal)));
        }
        let proposals: Vec<IntentRecord> = child
            .proposals(ledger_pos)?
            .into_iter()
            .map(|e| e.intent)
            .collect();
        let held = self.mode == Mode::Hold;
        self.waiting += proposals.iter().map(weight_of).sum::<usize>();
        let adopted = self
            .ledger
            .adopt(vessel, p.child, p.seal, &proposals, held)?;
        // Recorded: the promotion is done (the summary agrees).
        self.pending = None;
        if held {
            // Proposals again: nothing a sender sees, nothing to list.
            return Ok(adopted);
        }
        // Listed only once shipped: a rebirth must know of anything a
        // sender may act on.
        for a in &adopted {
            self.unlisted.insert(a.op, a.barrier);
        }
        let t = crate::timing::span("promote.ship_adoption");
        let shipped = self.ship_unlisted(vessel);
        drop(t);
        match shipped {
            Ok(_) => Ok(adopted),
            Err(error) => Err(PromoteError::AdoptionNotShipped {
                promotion: p,
                adopted,
                error,
            }),
        }
    }
}

fn unsettled(state: Option<OutcomeState>) -> bool {
    matches!(
        state,
        Some(OutcomeState::DispatchAuthorized | OutcomeState::OutcomeUnknown)
    )
}

fn summary<L: Layers>(vessel: &Vessel<L>) -> Result<crate::summary::Summary, VesselError> {
    let frames = vessel
        .chronicle()
        .frames()
        .map_err(|e| VesselError::Chronicle(crate::chronicle::ChronicleError::Segment(e)))?;
    crate::summary::Summary::of(&frames).map_err(|(lsn, error)| VesselError::Decode { lsn, error })
}

/// The highest ledger lsn, for a Seal's `ledger_pos`.
pub fn ledger_pos<L: Layers>(vessel: &Vessel<L>) -> Result<Lsn, VesselError> {
    Ok(summary(vessel)?.effect)
}

// ── Tests ───────────────────────────────────────────────────────────
//
// The engine with no sender: what the store promises whoever sends, and
// the no-trace property of forks.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::Segment;
    use crate::vessel::tests::{env, ns, Env, FakeLayers};
    use std::cell::Cell;
    use std::rc::Rc;
    use taso_core::canon::Canonical;
    use taso_core::envelope::{ChronicleId, Epoch, Stream};
    use taso_core::record::{
        BarrierId, Consequence, Dispatch, Payload, RetryPolicy, StreamCut, TurnId, Verdict,
    };

    /// A publisher that counts, and fails the next `fails` times.
    struct Counting {
        published: Rc<Cell<u32>>,
        fails: Rc<Cell<u32>>,
    }

    impl Publish for Counting {
        fn publish(
            &mut self,
            _: ChronicleId,
            _: Epoch,
            _: &[&Segment],
            _: Position,
        ) -> Result<(), PublishError> {
            if self.fails.get() > 0 {
                self.fails.set(self.fails.get() - 1);
                return Err(PublishError("store unavailable".into()));
            }
            self.published.set(self.published.get() + 1);
            Ok(())
        }
    }

    fn counting(published: &Rc<Cell<u32>>, fails: &Rc<Cell<u32>>) -> Box<dyn Publish> {
        Box::new(Counting {
            published: published.clone(),
            fails: fails.clone(),
        })
    }

    fn vessel(e: &Env) -> Vessel<FakeLayers> {
        e.host.ensure(ns(1), b"u").unwrap().0
    }

    fn declared(request: &str, consequence: Consequence) -> Declared {
        Declared {
            provider: "pay".into(),
            request: request.as_bytes().to_vec(),
            footprint: Vec::new(),
            dispatch: Dispatch::Immediate,
            retry: RetryPolicy::ProviderDeduplicated {
                key: request.as_bytes().to_vec(),
            },
            consequence,
            authority: b"user".to_vec(),
        }
    }

    fn pay(k: &str) -> Declared {
        declared(k, Consequence::Irreversible)
    }

    /// Effect records, decoded, in order.
    fn ledger(v: &Vessel<FakeLayers>) -> Vec<Payload> {
        v.chronicle()
            .frames()
            .unwrap()
            .iter()
            .filter(|f| f.envelope.stream == Stream::Effect)
            .map(|f| Payload::decode(&f.payload).unwrap())
            .collect()
    }

    fn states(v: &Vessel<FakeLayers>) -> Vec<(u64, OutcomeState)> {
        ledger(v)
            .into_iter()
            .filter_map(|p| match p {
                Payload::Outcome(o) => Some((o.op.get(), o.state)),
                _ => None,
            })
            .collect()
    }

    fn intents(v: &Vessel<FakeLayers>) -> Vec<IntentRecord> {
        ledger(v)
            .into_iter()
            .filter_map(|p| match p {
                Payload::Intent(i) => Some(i),
                _ => None,
            })
            .collect()
    }

    fn open_dispatch(v: &mut Vessel<FakeLayers>) -> (Effects, Reconciled) {
        Effects::open(Mode::Dispatch, Box::new(AlwaysPublish), v).unwrap()
    }

    fn auth() -> Authority {
        Authority {
            actor: "operator".into(),
            reason: "checked the provider by hand".into(),
        }
    }

    // ── asking and reporting ────────────────────────────────────────

    #[test]
    fn a_release_is_recorded_and_shipped_before_it_is_answered() {
        let e = env();
        let mut v = vessel(&e);
        let published = Rc::new(Cell::new(0));
        let fails = Rc::new(Cell::new(0));
        let (mut fx, r) =
            Effects::open(Mode::Dispatch, counting(&published, &fails), &mut v).unwrap();
        assert_eq!(r, Reconciled::default());
        let intent_lsn = v.tail().lsn.next();
        assert_eq!(
            fx.ask(&mut v, &pay("pay 1")).unwrap(),
            Asked::Released { op: OpId::new(1) }
        );
        assert_eq!(published.get(), 1, "shipped before the answer");
        let [i] = &intents(&v)[..] else { panic!() };
        assert_eq!(i.request, b"pay 1");
        assert_eq!(i.barrier, Some(BarrierId::new(intent_lsn.get())));
        assert_eq!(states(&v), vec![(1, OutcomeState::DispatchAuthorized)]);
        assert_eq!(
            fx.released(&v).unwrap(),
            vec![Released {
                intent: i.clone(),
                state: OutcomeState::DispatchAuthorized
            }]
        );
        assert!(
            fx.authorized(),
            "released is not an obligation until unknown"
        );

        // The sender reports.
        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::Applied {
                receipt: b"ok".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(
            states(&v).last(),
            Some(&(1, OutcomeState::ConfirmedApplied))
        );
        assert!(fx.released(&v).unwrap().is_empty());
        assert!(matches!(
            fx.report(&mut v, OpId::new(1), &Answer::Unknown),
            Err(ReportError::NotReleased(_))
        ));
        assert!(matches!(
            fx.report(&mut v, OpId::new(9), &Answer::Unknown),
            Err(ReportError::NotReleased(_))
        ));
    }

    #[test]
    fn a_failed_ship_withdraws_the_release_and_refuses() {
        let e = env();
        let mut v = vessel(&e);
        let published = Rc::new(Cell::new(0));
        let fails = Rc::new(Cell::new(1));
        let (mut fx, _) =
            Effects::open(Mode::Dispatch, counting(&published, &fails), &mut v).unwrap();
        assert!(matches!(
            fx.ask(&mut v, &pay("pay 1")).unwrap(),
            Asked::Refused { reason } if reason.contains("not shipped")
        ));
        assert_eq!(
            states(&v),
            vec![
                (1, OutcomeState::DispatchAuthorized),
                (1, OutcomeState::ConfirmedNotApplied)
            ]
        );
        assert!(
            fx.released(&v).unwrap().is_empty(),
            "nothing a sender may act on"
        );
        assert!(fx.authorized());
        assert_eq!(
            fx.ask(&mut v, &pay("pay 2")).unwrap(),
            Asked::Released { op: OpId::new(2) }
        );
    }

    #[test]
    fn an_unknown_report_withdraws_authority_until_an_operator_resolves() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &pay("pay 1")).unwrap();
        fx.report(&mut v, OpId::new(1), &Answer::Unknown).unwrap();
        assert!(!fx.authorized());
        assert_eq!(fx.open_obligations(), vec![OpId::new(1)]);
        assert!(matches!(
            fx.ask(&mut v, &pay("pay 2")).unwrap(),
            Asked::Refused { reason } if reason.contains("no effect authority")
        ));
        // Still released: the sender may yet find out and report.
        assert_eq!(
            fx.released(&v).unwrap()[0].state,
            OutcomeState::OutcomeUnknown
        );
        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::NotApplied {
                reason: "provider says never seen".into(),
            },
        )
        .unwrap();
        assert!(fx.authorized());

        // Or an operator does.
        fx.ask(&mut v, &pay("pay 3")).unwrap();
        fx.report(&mut v, OpId::new(2), &Answer::Unknown).unwrap();
        assert!(!fx.authorized());
        assert_eq!(
            fx.resolve(&mut v, OpId::new(2), Resolution::Applied, auth())
                .unwrap(),
            Decided::Now
        );
        assert!(fx.authorized());
        assert!(fx.released(&v).unwrap().is_empty());
    }

    /// R (a): an operator's resolution asked again, with the same answer
    /// and authority, is answered "before" and writes nothing; another
    /// answer or another reason for the closed effect is refused.
    #[test]
    fn a_resolution_asked_again_is_answered_before_and_writes_nothing() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &pay("pay 1")).unwrap();
        fx.report(&mut v, OpId::new(1), &Answer::Unknown).unwrap();
        let op = OpId::new(1);
        assert_eq!(
            fx.resolve(&mut v, op, Resolution::NotApplied, auth())
                .unwrap(),
            Decided::Now
        );
        let written = states(&v);
        assert_eq!(
            fx.resolve(&mut v, op, Resolution::NotApplied, auth())
                .unwrap(),
            Decided::Before
        );
        assert_eq!(states(&v), written, "nothing written");
        assert!(matches!(
            fx.resolve(&mut v, op, Resolution::Applied, auth()),
            Err(ResolveError::NotOpen(_))
        ));
        let other = Authority {
            reason: "another reason".into(),
            ..auth()
        };
        assert!(matches!(
            fx.resolve(&mut v, op, Resolution::NotApplied, other),
            Err(ResolveError::NotOpen(_))
        ));
        assert!(matches!(
            fx.resolve(&mut v, OpId::new(9), Resolution::NotApplied, auth()),
            Err(ResolveError::NotOpen(_))
        ));
        assert_eq!(states(&v), written);
    }

    #[test]
    fn no_external_mutation_is_released_without_a_barrier() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &declared("read", Consequence::NoExternalMutation))
            .unwrap();
        assert_eq!(intents(&v)[0].barrier, None);
        fx.report(&mut v, OpId::new(1), &Answer::Unknown).unwrap();
        assert!(fx.authorized(), "no barrier, no obligation");
    }

    // ── reopening ───────────────────────────────────────────────────

    /// Released, then the Warden died before any report: on reopen the
    /// effect is an open obligation recorded unknown, nothing is settled
    /// for it, and the sender's report still settles it.
    #[test]
    fn a_released_effect_without_a_report_is_an_obligation_after_a_crash() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &pay("pay 1")).unwrap();
        drop((fx, v));

        let mut v = vessel(&e);
        let (mut fx, r) = open_dispatch(&mut v);
        assert_eq!(r.settled, vec![]);
        assert_eq!(r.open, vec![OpId::new(1)]);
        assert!(!fx.authorized());
        assert_eq!(
            states(&v),
            vec![
                (1, OutcomeState::DispatchAuthorized),
                (1, OutcomeState::OutcomeUnknown)
            ],
            "the truth after a crash: unknown"
        );
        let [r] = &fx.released(&v).unwrap()[..] else {
            panic!()
        };
        assert_eq!(r.intent.request, b"pay 1");
        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::Applied {
                receipt: b"k".to_vec(),
            },
        )
        .unwrap();
        assert!(fx.authorized());
        // Op ids continue.
        assert_eq!(
            fx.ask(&mut v, &pay("pay 2")).unwrap(),
            Asked::Released { op: OpId::new(2) }
        );
    }

    /// S5-a (a): the agent of an open Vessel is started again while its
    /// sender works on a released action.  The action is not marked
    /// unknown (an opening would), it is still listed, and the listing
    /// says it was handed out before; the sender's report settles it as
    /// ever.  The lost turn's held action is withdrawn, and the mode is
    /// the one given.
    #[test]
    fn an_agent_start_leaves_the_senders_work_as_it_is() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &pay("pay 1")).unwrap();
        let [(_, before)] = &fx.hand_out(&v).unwrap()[..] else {
            panic!()
        };
        assert!(!before, "handed out for the first time");
        seal(&mut v, 1);

        assert!(fx.agent_start(Mode::Hold, &mut v).unwrap().is_empty());
        assert_eq!(
            states(&v),
            vec![(1, OutcomeState::DispatchAuthorized)],
            "not marked unknown"
        );
        assert_eq!(fx.unanswered(), 1);
        let [(r, before)] = &fx.hand_out(&v).unwrap()[..] else {
            panic!()
        };
        assert_eq!(r.state, OutcomeState::DispatchAuthorized);
        assert!(before, "still known as handed out");

        // The mode given: the agent's next action is held; its turn is
        // lost, and the next start withdraws it.
        assert_eq!(fx.mode(), Mode::Hold);
        assert!(matches!(
            fx.ask(&mut v, &pay("pay 2")).unwrap(),
            Asked::Held { .. }
        ));
        assert_eq!(
            fx.agent_start(Mode::Dispatch, &mut v).unwrap(),
            vec![OpId::new(2)]
        );
        assert_eq!(fx.mode(), Mode::Dispatch);

        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::Applied {
                receipt: b"k".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(fx.unanswered(), 0);
        assert!(fx.authorized());
    }

    /// P4 spec D34: an unknown effect closed by an operator as
    /// `AcceptedUnknown` is no longer listed to the sender, a late report
    /// for it is refused, and a reopen neither lists nor settles it.
    #[test]
    fn accepted_unknown_is_closed_for_the_sender_and_for_reopen() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &pay("pay 1")).unwrap();
        fx.report(&mut v, OpId::new(1), &Answer::Unknown).unwrap();
        assert!(!fx.authorized());
        fx.resolve(&mut v, OpId::new(1), Resolution::AcceptedUnknown, auth())
            .unwrap();
        assert!(fx.authorized());
        assert!(fx.released(&v).unwrap().is_empty());
        assert!(matches!(
            fx.report(&mut v, OpId::new(1), &Answer::Unknown),
            Err(ReportError::NotReleased(_))
        ));
        assert_eq!(
            fx.result(&v, OpId::new(1)).unwrap().map(|r| r.state),
            Some(Some(OutcomeState::AcceptedUnknown))
        );
        drop((fx, v));
        let mut v = vessel(&e);
        let (fx, r) = open_dispatch(&mut v);
        assert_eq!(r, Reconciled::default());
        assert!(fx.authorized());
        assert!(fx.released(&v).unwrap().is_empty());
    }

    #[test]
    fn a_crash_after_the_intent_alone_never_happened() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ledger
            .append_intent_alone(&mut v, &pay("pay 1"))
            .unwrap();
        drop((fx, v));
        let mut v = vessel(&e);
        let (fx, r) = open_dispatch(&mut v);
        assert_eq!(r.settled, vec![OpId::new(1)]);
        assert!(fx.authorized());
        assert_eq!(states(&v), vec![(1, OutcomeState::ConfirmedNotApplied)]);
    }

    // ── holding and promotion: the no-trace property ────────────────

    /// A fork of `parent`'s last Seal, with `n` held proposals, sealed.
    fn child(e: &Env, parent: &Vessel<FakeLayers>, subject: &[u8], n: u64) -> ChronicleId {
        crate::vessel::tests::ship_all(&e.host, parent.id());
        let mut c = e
            .host
            .fork_from_log(parent.id(), SealAt::Last, subject)
            .unwrap();
        c.seal_birth().unwrap();
        let (mut fx, _) = Effects::open(Mode::Hold, Box::new(AlwaysPublish), &mut c).unwrap();
        for k in 1..=n {
            let name = String::from_utf8_lossy(subject).to_string();
            assert_eq!(
                fx.ask(&mut c, &pay(&format!("{name}: pay {k}"))).unwrap(),
                Asked::Held { op: OpId::new(k) }
            );
        }
        assert!(
            fx.released(&c).unwrap().is_empty(),
            "a holder releases nothing"
        );
        assert!(fx.authorized());
        let pos = ledger_pos(&c).unwrap();
        c.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(1))
            .unwrap();
        c.id()
    }

    // ── a reviewer's decisions (Approve, Deny) ──────────────────────

    fn open_hold(
        v: &mut Vessel<FakeLayers>,
        published: &Rc<Cell<u32>>,
        fails: &Rc<Cell<u32>>,
    ) -> Effects {
        Effects::open(Mode::Hold, counting(published, fails), v)
            .unwrap()
            .0
    }

    fn seal(v: &mut Vessel<FakeLayers>, turn: u64) {
        let pos = ledger_pos(v).unwrap();
        v.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(turn))
            .unwrap();
    }

    fn held(v: &Vessel<FakeLayers>) -> Vec<(u64, bool)> {
        v.held_proposals()
            .unwrap()
            .0
            .iter()
            .map(|i| (i.intent.op.get(), i.sealed))
            .collect()
    }

    fn text(fx: &Effects, v: &Vessel<FakeLayers>, op: u64) -> (Option<OutcomeState>, String) {
        let r = fx.result(v, OpId::new(op)).unwrap().unwrap();
        (
            r.state,
            String::from_utf8_lossy(&r.evidence.unwrap_or_default()).into_owned(),
        )
    }

    /// Approve (design §1b): a held action can be released only once its
    /// Vessel's Seal covers it; then it is recorded on its own op,
    /// shipped before it is answered, listed for the sender, and no
    /// longer held; the sender's report settles it as any release.
    /// Approving it again answers the same and writes nothing.
    #[test]
    fn a_sealed_held_action_is_released_by_an_approval() {
        let e = env();
        let mut v = vessel(&e);
        let (published, fails) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let mut fx = open_hold(&mut v, &published, &fails);
        assert_eq!(
            fx.ask(&mut v, &pay("a")).unwrap(),
            Asked::Held { op: OpId::new(1) }
        );
        assert_eq!(held(&v), [(1, false)]);
        assert!(matches!(
            fx.approve(&mut v, OpId::new(1)),
            Err(DecideError::NotSealed(op)) if op == OpId::new(1)
        ));
        assert_eq!(states(&v), [(1, OutcomeState::Proposed)], "nothing written");
        seal(&mut v, 1);
        assert_eq!(held(&v), [(1, true)]);
        assert_eq!(published.get(), 0, "a holder has shipped nothing yet");

        assert_eq!(fx.approve(&mut v, OpId::new(1)).unwrap(), Decided::Now);
        assert_eq!(published.get(), 1, "shipped before it is answered");
        assert_eq!(
            states(&v),
            [
                (1, OutcomeState::Proposed),
                (1, OutcomeState::DispatchAuthorized)
            ]
        );
        assert!(held(&v).is_empty(), "no longer held");
        let listed = fx.released(&v).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].intent.request, b"a");
        assert_eq!(listed[0].state, OutcomeState::DispatchAuthorized);
        assert_eq!(text(&fx, &v, 1).0, Some(OutcomeState::DispatchAuthorized));

        let before = v.tail();
        assert_eq!(fx.approve(&mut v, OpId::new(1)).unwrap(), Decided::Before);
        assert_eq!(v.tail(), before, "nothing written");
        assert!(matches!(
            fx.deny(&mut v, OpId::new(1), "late"),
            Err(DecideError::NotHeld { .. })
        ));

        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::Applied {
                receipt: b"page".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(
            text(&fx, &v, 1),
            (Some(OutcomeState::ConfirmedApplied), "page".into())
        );
        assert!(fx.released(&v).unwrap().is_empty());
        assert_eq!(fx.approve(&mut v, OpId::new(1)).unwrap(), Decided::Before);
    }

    /// Approve: what is not a held action is refused by name and nothing
    /// is written: an op the Vessel never had, one its own Vessel
    /// released, one withdrawn with its lost turn, one denied.
    #[test]
    fn an_approval_of_what_is_not_held_is_refused_by_name() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        fx.ask(&mut v, &pay("own")).unwrap();
        let is = |r: Result<Decided, DecideError>| match r {
            Err(DecideError::NotHeld { is, .. }) => is,
            other => panic!("{other:?}"),
        };
        assert!(is(fx.approve(&mut v, OpId::new(9))).contains("no such action"));
        assert!(is(fx.approve(&mut v, OpId::new(1))).contains("released by its own Vessel"));
        assert!(is(fx.deny(&mut v, OpId::new(1), "no")).contains("released by its own Vessel"));
        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::Applied {
                receipt: Vec::new(),
            },
        )
        .unwrap();
        assert!(is(fx.approve(&mut v, OpId::new(1))).contains("applied"));
        drop(fx);

        // A holder: op 2 sealed, op 3 of a turn that is lost.
        let (published, fails) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let mut fx = open_hold(&mut v, &published, &fails);
        fx.ask(&mut v, &pay("kept")).unwrap();
        seal(&mut v, 1);
        fx.ask(&mut v, &pay("lost")).unwrap();
        drop(fx);
        let mut fx = open_hold(&mut v, &published, &fails);
        assert_eq!(held(&v), [(2, true)]);
        assert!(is(fx.approve(&mut v, OpId::new(3))).contains(crate::ledger::WITHDRAWN));
        assert_eq!(
            fx.deny(&mut v, OpId::new(2), "not this").unwrap(),
            Decided::Now
        );
        let before = v.tail();
        assert!(is(fx.approve(&mut v, OpId::new(2))).contains("denied: not this"));
        assert_eq!(v.tail(), before, "nothing written");
    }

    /// Approve: a ship that fails releases nothing.  The action is closed
    /// as not applied with the reason, never listed, and the reviewer is
    /// told; the agent may ask again.
    #[test]
    fn an_approval_that_cannot_be_shipped_releases_nothing() {
        let e = env();
        let mut v = vessel(&e);
        let (published, fails) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let mut fx = open_hold(&mut v, &published, &fails);
        fx.ask(&mut v, &pay("a")).unwrap();
        seal(&mut v, 1);
        fails.set(1);
        let err = fx.approve(&mut v, OpId::new(1)).unwrap_err();
        assert!(
            matches!(&err, DecideError::NotShipped(why) if why.contains("ledger not shipped")),
            "{err}"
        );
        assert!(fx.released(&v).unwrap().is_empty());
        assert!(held(&v).is_empty());
        let (state, why) = text(&fx, &v, 1);
        assert_eq!(state, Some(OutcomeState::ConfirmedNotApplied));
        assert!(why.contains("ledger not shipped"), "{why}");
        // Asked again by the agent, sealed, approved: released.
        assert_eq!(
            fx.ask(&mut v, &pay("a")).unwrap(),
            Asked::Held { op: OpId::new(2) }
        );
        seal(&mut v, 2);
        assert_eq!(fx.approve(&mut v, OpId::new(2)).unwrap(), Decided::Now);
        assert_eq!(fx.released(&v).unwrap().len(), 1);
    }

    /// Approve: an approved action is a release from then on.  After a
    /// restart it is not withdrawn with a lost turn; it is listed again
    /// for the sender as possibly acted on, and it withholds effect
    /// authority (an approval too) until the sender reports.
    #[test]
    fn an_approved_action_survives_a_restart_as_a_release() {
        let e = env();
        let mut v = vessel(&e);
        let (published, fails) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let mut fx = open_hold(&mut v, &published, &fails);
        fx.ask(&mut v, &pay("a")).unwrap();
        fx.ask(&mut v, &pay("b")).unwrap();
        seal(&mut v, 1);
        assert_eq!(fx.approve(&mut v, OpId::new(1)).unwrap(), Decided::Now);
        drop(fx);
        let mut fx = open_hold(&mut v, &published, &fails);
        let listed = fx.hand_out(&v).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0.intent.op, OpId::new(1));
        assert!(listed[0].1, "may have been acted on");
        assert_eq!(held(&v), [(2, true)], "the other is still held");
        assert!(matches!(
            fx.approve(&mut v, OpId::new(2)),
            Err(DecideError::NoAuthority(1))
        ));
        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::NotApplied {
                reason: "timed out".into(),
            },
        )
        .unwrap();
        assert_eq!(fx.approve(&mut v, OpId::new(2)).unwrap(), Decided::Now);
    }

    /// Deny (design §1c): a held action, sealed or not, is closed as not
    /// applied with the reviewer's reason: the agent reads it, it is no
    /// longer held, nothing is listed or shipped for it, and denying it
    /// again answers the same and writes nothing.
    #[test]
    fn a_denied_action_is_closed_with_its_reason() {
        let e = env();
        let mut v = vessel(&e);
        let (published, fails) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let mut fx = open_hold(&mut v, &published, &fails);
        fx.ask(&mut v, &pay("a")).unwrap();
        seal(&mut v, 1);
        fx.ask(&mut v, &pay("b")).unwrap();
        assert_eq!(held(&v), [(1, true), (2, false)]);
        for op in [1, 2] {
            assert_eq!(
                fx.deny(&mut v, OpId::new(op), "not allowed").unwrap(),
                Decided::Now
            );
            assert_eq!(
                text(&fx, &v, op),
                (
                    Some(OutcomeState::ConfirmedNotApplied),
                    "denied: not allowed".into()
                )
            );
        }
        assert!(held(&v).is_empty());
        assert!(fx.released(&v).unwrap().is_empty());
        assert_eq!(published.get(), 0, "nothing became sendable");
        let before = v.tail();
        assert_eq!(
            fx.deny(&mut v, OpId::new(1), "again").unwrap(),
            Decided::Before
        );
        assert_eq!(v.tail(), before, "nothing written");
        assert!(fx.authorized(), "a denial is no obligation");
    }

    /// Deny: held actions fill the outbox (nothing else closes them in a
    /// root that holds); a denial makes room for the next.
    #[test]
    fn a_denial_makes_room_in_a_full_outbox() {
        let e = env();
        let mut v = vessel(&e);
        let (published, fails) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let mut fx = open_hold(&mut v, &published, &fails);
        for k in 1..=7 {
            assert_eq!(
                fx.ask(&mut v, &big(k)).unwrap(),
                Asked::Held { op: OpId::new(k) }
            );
        }
        assert!(matches!(
            fx.ask(&mut v, &big(8)).unwrap(),
            Asked::Refused { .. }
        ));
        assert_eq!(
            fx.deny(&mut v, OpId::new(3), "too many").unwrap(),
            Decided::Now
        );
        assert_eq!(
            fx.ask(&mut v, &big(8)).unwrap(),
            Asked::Held { op: OpId::new(8) }
        );
    }

    /// A-4 (b): a fork's sealed held action can be approved on the fork's
    /// own ledger; its parent's promotion then adopts only what the fork
    /// still holds, so the approved (and a denied) action is never sent
    /// by that road too.
    #[test]
    fn a_promotion_adopts_only_what_the_fork_still_holds() {
        let e = env();
        let mut p = vessel(&e);
        p.append(Stream::Fs, Payload::Raw(vec![1])).unwrap();
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let kid = child(&e, &p, b"c1", 3);
        {
            let (mut c, _) = e.host.open(kid).unwrap();
            let (mut cfx, _) = Effects::open(Mode::Hold, Box::new(AlwaysPublish), &mut c).unwrap();
            assert_eq!(cfx.approve(&mut c, OpId::new(1)).unwrap(), Decided::Now);
            assert_eq!(cfx.deny(&mut c, OpId::new(2), "no").unwrap(), Decided::Now);
            assert_eq!(
                cfx.released(&c).unwrap().len(),
                1,
                "the fork's own sender's"
            );
        }
        let (mut fx, _) = Effects::open(Mode::Dispatch, Box::new(AlwaysPublish), &mut p).unwrap();
        let log = e.host.read_log_of(kid).unwrap();
        let (_, adopted) = fx.promote(&mut p, &log, SealAt::Last).unwrap();
        assert_eq!(adopted.len(), 1);
        let released = fx.released(&p).unwrap();
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].intent.request, b"c1: pay 3");
    }

    /// N children fork, each proposes; one is promoted: the parent's
    /// released set is exactly that child's proposals, and the other
    /// children's Chronicles hold only `Proposed`.  Reopening every
    /// Chronicle changes nothing.
    #[test]
    fn only_the_promoted_childs_proposals_are_released() {
        let e = env();
        let mut p = vessel(&e);
        p.append(Stream::Fs, Payload::Raw(vec![1])).unwrap();
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let kids: Vec<ChronicleId> = (1..=3u64)
            .map(|k| child(&e, &p, format!("c{k}").as_bytes(), k))
            .collect();

        let published = Rc::new(Cell::new(0));
        let fails = Rc::new(Cell::new(0));
        let (mut fx, _) =
            Effects::open(Mode::Dispatch, counting(&published, &fails), &mut p).unwrap();
        let chosen = kids[1];
        let log = e.host.read_log_of(chosen).unwrap();
        let (record, adopted) = fx.promote(&mut p, &log, SealAt::Last).unwrap();
        assert_eq!(record.child, chosen);
        assert_eq!(adopted.len(), 2);
        assert_eq!(
            published.get(),
            2,
            "the Promotion shipped before the adoption, the adoption before it is listed"
        );
        assert_eq!(fx.pending_promotion(), None);

        let released = fx.released(&p).unwrap();
        let requests: Vec<&[u8]> = released
            .iter()
            .map(|r| r.intent.request.as_slice())
            .collect();
        assert_eq!(requests, [&b"c2: pay 1"[..], &b"c2: pay 2"[..]]);
        for (r, k) in released.iter().zip(1u64..) {
            assert_eq!(
                r.intent.authority,
                crate::ledger::AdoptedFrom {
                    child: chosen,
                    seal: record.seal,
                    op: OpId::new(k)
                }
                .canon_bytes()
            );
            assert_eq!(r.state, OutcomeState::DispatchAuthorized);
        }
        // The adopted intents are this Vessel's: new op ids after the
        // parent's own, each with its own barrier.
        assert_eq!(adopted[0].op, OpId::new(1));
        assert!(adopted.iter().all(|a| a.barrier.is_some()));

        // The siblings: only Proposed, nothing released, nothing changed.
        for (i, k) in kids.iter().enumerate() {
            let (mut c, _) = e.host.open(*k).unwrap();
            let (cfx, r) = Effects::open(Mode::Hold, Box::new(AlwaysPublish), &mut c).unwrap();
            assert_eq!(r, Reconciled::default());
            assert!(cfx.released(&c).unwrap().is_empty());
            let s = states(&c);
            assert_eq!(s.len(), i + 1);
            assert!(s.iter().all(|(_, st)| *st == OutcomeState::Proposed));
        }
        // Nothing of the siblings is in the parent.
        assert!(intents(&p).iter().all(|i| i.request.starts_with(b"c2: ")));
        // The parent, reopened: the same released set, no pending promotion.
        drop((fx, p));
        let mut p = vessel(&e);
        let (fx, _) = open_dispatch(&mut p);
        assert_eq!(fx.pending_promotion(), None);
        assert_eq!(fx.released(&p).unwrap().len(), 2);
    }

    /// Audit 2026-11-09, the adopted-effects count (a Candidate fact)
    /// counted every intent whose authority began with a promoted child's
    /// id and Seal.  `authority` is the agent's own bytes in a declared
    /// effect, so after the adoption Seal an agent could raise the count
    /// at will.  Only the adoption itself counts.
    #[test]
    fn an_agents_declared_authority_is_not_an_adoption() {
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let c = child(&e, &p, b"c", 2);
        let log = e.host.read_log_of(c).unwrap();
        let (mut fx, _) = open_dispatch(&mut p);
        let (record, adopted) = fx.promote(&mut p, &log, SealAt::Last).unwrap();
        assert_eq!(adopted.len(), 2);
        // The adoption Seal; then the agent runs again and declares
        // effects of its own that name the child and its Seal.
        let pos = ledger_pos(&p).unwrap();
        p.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(2))
            .unwrap();
        for k in 0..3 {
            let mut d = pay(&format!("the agent's own {k}"));
            d.authority = crate::ledger::AdoptedFrom {
                child: record.child,
                seal: record.seal,
                op: OpId::new(1000 + k),
            }
            .canon_bytes();
            assert_eq!(d.authority.len(), 32);
            assert!(matches!(
                fx.ask(&mut p, &d).unwrap(),
                Asked::Released { .. }
            ));
        }
        let all = p.chronicle().frames().unwrap();
        assert_eq!(
            crate::summary::Summary::of(&all).unwrap().adoption.adopted,
            2,
            "two effects were adopted; three more were declared by the agent"
        );
    }

    /// Each Seal record carries the effects adopted up to it (format
    /// generation 3, G1): a nomination reads the count from the Seal it
    /// names, never by counting a log pruning may have cut.  Only an
    /// adoption counts, not an intent the agent declares naming the child
    /// (2.7); the count goes on across a reopen.
    #[test]
    fn each_seal_carries_the_effects_adopted_up_to_it() {
        let seal_counts = |v: &Vessel<FakeLayers>| -> Vec<u64> {
            v.chronicle()
                .frames()
                .unwrap()
                .iter()
                .filter_map(|f| match Payload::decode(&f.payload) {
                    Ok(Payload::Seal(s)) => Some(s.adopted),
                    _ => None,
                })
                .collect()
        };
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let c = child(&e, &p, b"c", 2);
        let log = e.host.read_log_of(c).unwrap();
        let (mut fx, _) = open_dispatch(&mut p);
        let (record, adopted) = fx.promote(&mut p, &log, SealAt::Last).unwrap();
        assert_eq!(adopted.len(), 2);
        let pos = ledger_pos(&p).unwrap();
        p.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(2))
            .unwrap();
        // The agent declares effects naming the child: not adoptions.
        let mut d = pay("the agent's own");
        d.authority = crate::ledger::AdoptedFrom {
            child: record.child,
            seal: record.seal,
            op: OpId::new(1000),
        }
        .canon_bytes();
        fx.ask(&mut p, &d).unwrap();
        let pos = ledger_pos(&p).unwrap();
        p.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(3))
            .unwrap();
        assert_eq!(seal_counts(&p), vec![0, 2, 2]);
        // Reopened, a second promotion adds to the count.
        drop((fx, p));
        let mut p = vessel(&e);
        let c2 = child(&e, &p, b"d", 3);
        let log2 = e.host.read_log_of(c2).unwrap();
        let (mut fx, _) = open_dispatch(&mut p);
        fx.promote(&mut p, &log2, SealAt::Last).unwrap();
        let pos = ledger_pos(&p).unwrap();
        p.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(4))
            .unwrap();
        assert_eq!(seal_counts(&p), vec![0, 2, 2, 5]);
        // A Checkpoint anywhere carries the count on: inside a promotion's
        // adoptions too (between its first and its last), where pruning
        // up to it would cut the earlier ones from the local log.
        use crate::summary::Summary;
        let all = p.chronicle().frames().unwrap();
        let full = Summary::of(&all).unwrap().adoption;
        assert_eq!(full.adopted, 5);
        for k in 1..all.len() {
            let cp = Summary::of(&all[..k]).unwrap().checkpoint().unwrap();
            let mut envelope = all[k - 1].envelope;
            envelope.stream = taso_core::envelope::Stream::Ctl;
            let checkpoint = crate::segment::Frame {
                envelope,
                payload: Payload::Checkpoint(Box::new(cp)).canon_bytes(),
            };
            let pruned: Vec<_> = std::iter::once(checkpoint)
                .chain(all[k..].iter().cloned())
                .collect();
            assert_eq!(
                Summary::of(&pruned).unwrap().adoption,
                full,
                "pruned up to a Checkpoint after lsn {}",
                all[k - 1].envelope.lsn.get()
            );
        }
    }

    /// A crash after the Promotion, before the adoption: on reopen the
    /// Promotion is pending, nothing is released, and finishing adopts
    /// everything at once.  A second finish adopts nothing more.
    #[test]
    fn a_promotion_cut_before_its_adoption_is_finished_on_reopen() {
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let c = child(&e, &p, b"c", 3);
        let log = e.host.read_log_of(c).unwrap();
        // The crash: the Promotion is recorded, the ship fails, nothing
        // adopted.
        let published = Rc::new(Cell::new(0));
        let fails = Rc::new(Cell::new(1));
        let (mut fx, _) =
            Effects::open(Mode::Dispatch, counting(&published, &fails), &mut p).unwrap();
        assert!(matches!(
            fx.promote(&mut p, &log, SealAt::Last),
            Err(PromoteError::NotShipped(_))
        ));
        assert!(intents(&p).is_empty(), "nothing adopted");
        assert!(fx.pending_promotion().is_some());
        drop((fx, p));

        let mut p = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut p);
        let pending = fx.pending_promotion().expect("the Promotion survived");
        assert_eq!(pending.child, c);
        assert!(fx.released(&p).unwrap().is_empty());
        let adopted = fx.finish_promotion(&mut p, &log).unwrap();
        assert_eq!(adopted.len(), 3);
        assert_eq!(fx.pending_promotion(), None);
        assert_eq!(fx.released(&p).unwrap().len(), 3);
        assert!(fx.finish_promotion(&mut p, &log).unwrap().is_empty());
        // The Candidate fact "effects adopted" is carried by the log
        // (generation 3, G1): the next Seal records the three.
        let all = p.chronicle().frames().unwrap();
        assert_eq!(
            crate::summary::Summary::of(&all).unwrap().adoption.adopted,
            3
        );
        let cut = all.len() - 1;
        // Whether the child was promoted before is read the same way: a
        // configured promotion whose record was pruned is found in the
        // shipped records after the Seal the child was forked at, and the
        // search stops at the next Seal.
        let fork = log.lineage.origin.parent().map(|s| s.seal);
        let none = |_, _| -> Result<Vec<crate::segment::Frame>, String> { Ok(Vec::new()) };
        let before = |local: &[crate::segment::Frame], id| {
            crate::daemon::promoted_before(local, id, fork, |from: Lsn, to: Lsn| {
                Ok::<_, String>(
                    all.iter()
                        .filter(|f| from <= f.envelope.lsn && f.envelope.lsn <= to)
                        .cloned()
                        .collect(),
                )
            })
            .unwrap()
        };
        assert!(crate::daemon::promoted_before(&all, c, fork, none).unwrap());
        assert!(
            !crate::daemon::promoted_before(&all[cut..], c, fork, none).unwrap(),
            "the local log alone no longer says so"
        );
        assert!(before(&all[cut..], c));
        let other = ChronicleId::from_bytes([9; 16]);
        assert!(!before(&all[cut..], other), "another child was not");
        // Reopened: nothing pending, still three, not six.
        drop((fx, p));
        let mut p = vessel(&e);
        let (fx, _) = open_dispatch(&mut p);
        assert_eq!(fx.pending_promotion(), None);
        assert_eq!(fx.released(&p).unwrap().len(), 3);
        assert_eq!(intents(&p).len(), 3);
    }

    /// Audit 2026-11-09, A3: a promotion of a fork that proposed no
    /// effects adopts nothing, so no adopted intent ever marked it done:
    /// it stayed pending across every restart, and each start needed the
    /// child's log again and was refused without it.  The parent's next
    /// Seal (its adoption Seal) finishes a promotion: after it nothing is
    /// pending, and the child's log is not asked for.
    #[test]
    fn a_promotion_of_no_effects_is_finished_by_the_adoption_seal() {
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let c = child(&e, &p, b"c", 0);
        let log = e.host.read_log_of(c).unwrap();
        let (mut fx, _) = open_dispatch(&mut p);
        let (record, adopted) = fx.promote(&mut p, &log, SealAt::Last).unwrap();
        assert!(adopted.is_empty() && intents(&p).is_empty());
        assert_eq!(fx.pending_promotion(), None);
        drop((fx, p));
        // Before the adoption Seal a restart still sees the Promotion:
        // finishing it again adopts nothing.
        let mut p = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut p);
        assert_eq!(fx.pending_promotion(), Some(record));
        assert!(fx.finish_promotion(&mut p, &log).unwrap().is_empty());
        // The adoption Seal, then a restart: done, for good.
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(2),
        )
        .unwrap();
        drop((fx, p));
        let mut p = vessel(&e);
        let (fx, _) = open_dispatch(&mut p);
        assert_eq!(fx.pending_promotion(), None);
    }

    /// The adoption's ship fails: the promotion is done (recorded, nothing
    /// pending, never adopted twice), but nothing is listed until a ship
    /// succeeds — also across a reopen while the store is still down.
    #[test]
    fn an_adoption_is_listed_only_once_shipped() {
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let c = child(&e, &p, b"c", 2);
        let log = e.host.read_log_of(c).unwrap();
        // The Promotion's ship (call 1) succeeds, the adoption's (call 2)
        // fails.
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(FailsAt {
                calls: Rc::new(Cell::new(0)),
                at: 2,
            }),
            &mut p,
        )
        .unwrap();
        let fx_promote = fx.promote(&mut p, &log, SealAt::Last).unwrap_err();
        let PromoteError::AdoptionNotShipped { adopted, .. } = fx_promote else {
            panic!("{fx_promote:?}")
        };
        assert_eq!(adopted.len(), 2);
        assert_eq!(fx.pending_promotion(), None, "the promotion is done");
        assert_eq!(intents(&p).len(), 2, "recorded");
        assert!(fx.released(&p).unwrap().is_empty(), "not listed");
        assert_eq!(fx.unlisted().len(), 2);
        // A sender cannot report on what it was never shown.
        assert!(matches!(
            fx.report(&mut p, adopted[0].op, &Answer::Unknown),
            Err(ReportError::NotReleased(_))
        ));

        // Reopened while the store is still down: still unlisted.
        drop(fx);
        let published = Rc::new(Cell::new(0));
        let fails = Rc::new(Cell::new(1));
        let (mut fx, _) =
            Effects::open(Mode::Dispatch, counting(&published, &fails), &mut p).unwrap();
        assert_eq!(fx.pending_promotion(), None);
        assert!(fx.released(&p).unwrap().is_empty());
        assert_eq!(fx.unlisted().len(), 2);
        // The store is back: listed, and adopted once.
        assert!(fx.ship_unlisted(&p).unwrap());
        assert!(fx.unlisted().is_empty());
        assert_eq!(fx.released(&p).unwrap().len(), 2);
        assert!(!fx.ship_unlisted(&p).unwrap(), "nothing left to ship");
        assert_eq!(intents(&p).len(), 2, "never adopted twice");
    }

    /// A publisher whose `at`-th call fails, every other succeeds.
    struct FailsAt {
        calls: Rc<Cell<u32>>,
        at: u32,
    }

    impl Publish for FailsAt {
        fn publish(
            &mut self,
            _: ChronicleId,
            _: Epoch,
            _: &[&Segment],
            _: Position,
        ) -> Result<(), PublishError> {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() == self.at {
                return Err(PublishError("store unavailable".into()));
            }
            Ok(())
        }
    }

    /// A holder that promotes its own fork adopts the grandchild's
    /// proposals as proposals again: they travel up, never out.
    #[test]
    fn a_holder_adopts_as_held() {
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let mid = child(&e, &p, b"mid", 0);
        let (mut m, _) = e.host.open(mid).unwrap();
        let grand = child(&e, &m, b"grand", 2);
        let (mut mfx, _) = Effects::open(Mode::Hold, Box::new(AlwaysPublish), &mut m).unwrap();
        let log = e.host.read_log_of(grand).unwrap();
        let (_, adopted) = mfx.promote(&mut m, &log, SealAt::Last).unwrap();
        assert_eq!(adopted.len(), 2);
        assert!(mfx.released(&m).unwrap().is_empty());
        assert!(states(&m).iter().all(|(_, s)| *s == OutcomeState::Proposed));
        assert!(mfx.authorized());
    }

    // ── the outbox's bound ──────────────────────────────────────────

    /// An effect of 1 MiB, the largest the session lets an agent declare.
    fn big(k: u64) -> Declared {
        Declared {
            provider: "mail".into(),
            request: vec![k as u8; (1 << 20) - 8],
            footprint: Vec::new(),
            dispatch: Dispatch::Immediate,
            retry: RetryPolicy::UnsafeToRetry,
            consequence: Consequence::Irreversible,
            authority: b"user".to_vec(),
        }
    }

    /// Audit 2026-11-09, nothing bounded what waited in a Vessel's outbox:
    /// past 16 MiB the sender's `Open` reply could not be sent, so no
    /// outcome was ever reported, and past 64 MiB no prune could write
    /// its Checkpoint.  Seven effects of 1 MiB are released; the eighth
    /// would pass 8 MiB and is refused with nothing recorded.  Once the
    /// sender reports an outcome there is room again.
    #[test]
    fn a_full_outbox_refuses_a_new_effect_until_an_outcome_is_reported() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        for k in 1..=7 {
            assert_eq!(
                fx.ask(&mut v, &big(k)).unwrap(),
                Asked::Released { op: OpId::new(k) }
            );
        }
        let before = v.tail();
        let Asked::Refused { reason } = fx.ask(&mut v, &big(8)).unwrap() else {
            panic!("an eighth MiB-sized effect was taken into an outbox of 8 MiB")
        };
        assert!(reason.contains("the outbox is full"), "{reason}");
        assert_eq!(v.tail(), before, "nothing was recorded");
        // What the sender is handed fits one frame, with room to spare.
        let listed: usize = fx
            .released(&v)
            .unwrap()
            .iter()
            .map(|r| weight_of(&r.intent))
            .sum();
        assert!(listed <= MAX_OUTBOX, "{listed}");
        // A small effect still fits beside them.
        assert!(matches!(
            fx.ask(&mut v, &pay("small")).unwrap(),
            Asked::Released { .. }
        ));
        // The sender reports one: the next large effect is taken.
        fx.report(
            &mut v,
            OpId::new(1),
            &Answer::Applied {
                receipt: b"sent".to_vec(),
            },
        )
        .unwrap();
        assert!(matches!(
            fx.ask(&mut v, &big(9)).unwrap(),
            Asked::Released { .. }
        ));
        // And after a restart of the engine the outbox is counted from
        // the log: still full.
        drop(fx);
        let (mut fx, _) = open_dispatch(&mut v);
        assert!(matches!(
            fx.ask(&mut v, &big(10)).unwrap(),
            Asked::Refused { .. }
        ));
    }

    /// A promotion that would fill the parent's outbox past its bound is
    /// refused before the Promotion is recorded, so nothing is left half
    /// done; once the sender has reported outcomes the same promotion
    /// goes through.
    #[test]
    fn a_promotion_that_would_overfill_the_outbox_is_refused_before_it_is_recorded() {
        let e = env();
        let mut p = vessel(&e);
        p.append(Stream::Fs, Payload::Raw(vec![1])).unwrap();
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        // A child holding two proposals of 1 MiB.
        let kid = {
            crate::vessel::tests::ship_all(&e.host, p.id());
            let mut c = e.host.fork_from_log(p.id(), SealAt::Last, b"c1").unwrap();
            c.seal_birth().unwrap();
            let (mut fx, _) = Effects::open(Mode::Hold, Box::new(AlwaysPublish), &mut c).unwrap();
            for k in 1..=2 {
                assert!(matches!(
                    fx.ask(&mut c, &big(k)).unwrap(),
                    Asked::Held { .. }
                ));
            }
            let pos = ledger_pos(&c).unwrap();
            c.seal(StreamCut::EMPTY, Verdict::Clean, pos, TurnId::new(1))
                .unwrap();
            c.id()
        };
        let (mut fx, _) = open_dispatch(&mut p);
        for k in 1..=7 {
            assert!(matches!(
                fx.ask(&mut p, &big(k)).unwrap(),
                Asked::Released { .. }
            ));
        }
        let log = e.host.read_log_of(kid).unwrap();
        let before = p.tail();
        let r = fx.promote(&mut p, &log, SealAt::Last);
        assert!(
            matches!(r, Err(PromoteError::OutboxFull { .. })),
            "two more MiB were adopted into an outbox holding seven: {r:?}"
        );
        assert_eq!(p.tail(), before, "no Promotion was recorded");
        assert_eq!(fx.pending_promotion(), None);
        // Two outcomes reported: there is room for the child's two.
        for op in [1, 2] {
            fx.report(
                &mut p,
                OpId::new(op),
                &Answer::Applied {
                    receipt: b"sent".to_vec(),
                },
            )
            .unwrap();
        }
        let (_, adopted) = fx.promote(&mut p, &log, SealAt::Last).unwrap();
        assert_eq!(adopted.len(), 2);
        assert_eq!(fx.released(&p).unwrap().len(), 7);
    }

    /// An empty outbox takes a promotion whatever its size: a child's
    /// proposals are bounded by the child's own outbox.
    #[test]
    fn an_empty_outbox_takes_any_promotion() {
        let e = env();
        let mut v = vessel(&e);
        let (mut fx, _) = open_dispatch(&mut v);
        assert_eq!(fx.room(&v, MAX_OUTBOX * 2).unwrap(), Ok(()));
        assert!(matches!(
            fx.ask(&mut v, &pay("one")).unwrap(),
            Asked::Released { .. }
        ));
        assert!(fx.room(&v, MAX_OUTBOX).unwrap().is_err());
    }

    #[test]
    fn a_promotion_refused_adopts_nothing() {
        let e = env();
        let mut p = vessel(&e);
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(1),
        )
        .unwrap();
        let c = child(&e, &p, b"c", 1);
        // The parent moves on.
        p.append(Stream::Fs, Payload::Raw(vec![1])).unwrap();
        p.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(2),
        )
        .unwrap();
        let (mut fx, _) = open_dispatch(&mut p);
        let log = e.host.read_log_of(c).unwrap();
        assert!(matches!(
            fx.promote(&mut p, &log, SealAt::Last),
            Err(PromoteError::Vessel(VesselError::ParentMoved { .. }))
        ));
        assert!(intents(&p).is_empty());
        assert_eq!(fx.pending_promotion(), None);
    }

    #[test]
    fn mode_by_origin() {
        assert_eq!(Mode::of(&Origin::Void), Mode::Dispatch);
        let ps = taso_core::record::ParentSeal {
            chronicle: ChronicleId::from_bytes([1; 16]),
            seal: Lsn::new(1),
            seal_hash: taso_core::envelope::HashVal::GENESIS,
        };
        assert_eq!(Mode::of(&Origin::Fork { parent: ps }), Mode::Hold);
        assert_eq!(
            Mode::of(&Origin::Succession {
                parent: ps,
                authority: auth()
            }),
            Mode::Dispatch
        );
    }
}
