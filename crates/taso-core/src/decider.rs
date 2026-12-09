//! The decider socket's messages (P4 spec rev. 30 §5.1, D72, D73, D77, D78, D86).
//!
//! Framed as the Field's (`crate::frame`). A body is a tag and its fields
//! in the canonical encoding (§9); decoding is strict: unknown tags,
//! truncation and trailing bytes are refused, so every accepted body
//! re-encodes to itself.
//!
//! | Request | tag | Reply | tag |
//! | --- | --- | --- | --- |
//! | `Hello { version }` | 0 | `Hello { version }` | 0 |
//! | `Pending { after }` | 1 | `Pending { items, more }` | 1 |
//! | `Verdict { request }` | 2 | `Verdict { answer }` | 2 |
//! | | | `Error { message }` | 3 |
//! | `Proposals { vessel, after }` | 3 | `Proposals { items, more, last_seal }` | 4 |
//! | `Approve { vessel, op }` | 4 | `Approved { op, before }` | 5 |
//! | `Deny { vessel, op, reason }` | 5 | `Denied { op, before }` | 6 |
//! | | | `Refused { op, why }` | 7 |
//! | `Resolve { vessel, op, resolution, reason }` | 6 | `Resolved { op, before }` | 8 |
//! | `Status { vessel, after }` | 7 | `Status { items, more }` | 9 |
//! | `Fork { parent, at }` | 8 | `Done { before }` | 10 |
//! | `Promote { parent, child, at }` | 9 | `NotDone { why }` | 11 |
//! | `Takeover { vessel, holder, epoch }` | 10 | `Forked { child, subject, slot, seal }` | 12 |
//! | `Nominate { vessel, seal, exclude }` | 11 | | |
//! | `Purge { vessel }` | 12 | | |
//!
//! A [`Resolution`]: `Applied` 0, `NotApplied` 1, `AcceptedUnknown` 2.
//!
//! Answers (D77, D86): `Committed { template_id }` 0, `Held` 1,
//! `ClosedNever` 2, `Refused { rule }` 3, `Retry { reason }` 4.  A Retry's
//! reason: `NotHere { why }` 0, `Pending { why }` 1, `Rule { rule }` 2.  A
//! rule is the `Refusal` tag of §5.1.
//!
//! `Pending` is read in pages (version 2, review fix N3b-a): the pending
//! Candidates in `candidate_id` order after `after` (from the first when
//! `None`), at most [`PENDING_PAGE`] of them and about
//! [`PENDING_PAGE_BYTES`], and `more` while any remain.  A caller reads
//! until `more` is false, passing the last item's id as `after`, so every
//! pending Candidate is seen whatever their number.
//!
//! `Proposals` (version 3) is a read: the held proposals of one Vessel,
//! in op order after `after`, in pages cut the same way.  It records
//! nothing and changes nothing; it never releases, adopts or refuses.
//! A proposal is what an agent asked for on a branch that may never be
//! promoted: only the sender socket's `Open` list says what may be sent.
//!
//! `Approve` and `Deny` (version 3 too: no version 3 was released without
//! them) decide one held proposal, by its op.  `Approve` releases it: the
//! Warden records the release on the same op and ships it before it
//! answers `Approved`, and from then on the Vessel's sender finds it on
//! `Open`.  Only a proposal the Vessel's last Seal covers can be
//! approved.  `Deny` closes it as not applied with `reason` (at most
//! [`MAX_DENY_REASON`] bytes), sealed or not; nothing is sent.  Either,
//! asked again, answers the same with `before` set and writes nothing, so
//! a lost reply is answered by asking again.  `Refused` is the Warden's
//! answer that the decision cannot be taken (not a held action, not
//! sealed yet, an earlier effect unresolved, not shipped): for good or
//! until the state it names changes.  `Error` is not an answer about the
//! action: the request was malformed, or the Warden could not reach the
//! Vessel now ("ask again").
//!
//! `Resolve` (version 4) is an operator's answer for one open effect of
//! a running Vessel: one released to its sender whose outcome is not
//! final (`OutcomeUnknown`, say).  The Warden records it as the effect's
//! outcome with the authority `{ actor: "uid <the peer's uid>", reason }`
//! (`reason` non-empty, at most [`MAX_DENY_REASON`] bytes), which closes
//! the obligation and gives the Vessel back its effect authority.  Asked
//! again with the same answer and reason, it answers `Resolved` with
//! `before` set and writes nothing.
//!
//! **The control requests** (version 5; spec D116: the decider socket is
//! the node's one control socket).  An operator's acts on one Vessel,
//! named by its id, that are not "which Vessels should run" (the
//! sources say that): `Fork`, `Promote`, `Takeover`, `Nominate`,
//! `Purge`.  Each is handed to the Vessel's owner and checked there by
//! the rules the act has always had.  Each is answered `Done { before }`
//! (taken; or with `before` set, the same act was recorded before and
//! nothing was written, so a lost reply is answered by asking again),
//! `NotDone { why }` (not taken, nothing changed: for good, or until
//! the state `why` names changes), or `Error` (the Warden could not
//! answer now; the same request may be sent again).  `Fork` alone
//! answers `Forked`: the Warden chooses the child's uid slot, as for a
//! fork an agent asks for, so its reply says which child was made; a
//! `Fork` sent again makes another child (S6-a (a), 2026-12-04).
//!
//! `Status` (D115 item 6, D116; step 7, 2026-12-08) reads the Warden's
//! status records: the one of `vessel`, or, with no `vessel`, every
//! record in Vessel id order after `after`, in pages of at most
//! [`STATUS_PAGE`] with `more` while any remain.  A read: it asks no
//! Vessel's owner and waits for none (S7-a (a)); a record is what its
//! owner last wrote.  A [`StatusItem`]'s state: `Closed` 0, `Open` 1,
//! `Running` 2, `Fenced` 3, `Refused` 4, `Failed` 5.  A [`LastRun`]'s
//! start: `Birth` 0, `Open` 1, `Rebirth` 2.

use crate::canon::{Canon, Canonical};
use crate::contract::{
    Candidate, PathClass, Refusal, VerdictRequest, VerificationFinished, VerificationStarted,
};
use crate::decode::{DecodeError, Reader};
use crate::envelope::{ChronicleId, HashVal, Lsn};
use crate::record::{IntentRecord, OutcomeState};
use std::collections::BTreeSet;

/// The protocol version.  2: `Pending` in pages (review fix N3b-a).  3:
/// `Proposals`.  4: `Resolve`.  5: the control requests (D116).  A peer
/// speaking another version is refused at `Hello`.
pub const VERSION: u32 = 5;

/// The most bytes of a `Deny`'s or a `Resolve`'s reason: it is recorded
/// with the action and read by the agent.
pub const MAX_DENY_REASON: usize = 1024;

/// The most items in one `Pending` page.
pub const PENDING_PAGE: usize = 64;

/// A `Pending` page ends early once its items' encoding passes this, so a
/// reply stays well under the 16 MiB frame whatever an item holds (64
/// items are about 4.3 MiB today).  A page always holds at least one item.
pub const PENDING_PAGE_BYTES: usize = 8 << 20;

/// The most records in one `Status` page (a record is a few hundred
/// bytes: a page is far under a frame).
pub const STATUS_PAGE: usize = 64;

/// Where a Vessel is on a Warden, as its status record says.  The first
/// four are its owner's states (D115); the last two are of a Vessel that
/// has no open owner here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VesselState {
    /// Not opened yet, or closed.
    Closed,
    /// Opened and recovered: its sender and reviewer are served; no
    /// agent runs.
    Open,
    /// Its agent runs.
    Running,
    /// Another Warden holds it now (D113).
    Fenced,
    /// Its entry was refused, by the source or the guard: nothing was
    /// opened.
    Refused,
    /// Its opening or its start failed.
    Failed,
}

impl VesselState {
    fn tag(self) -> u8 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::Running => 2,
            Self::Fenced => 3,
            Self::Refused => 4,
            Self::Failed => 5,
        }
    }

    /// Its name, as `taso-ctl status` prints it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::Running => "running",
            Self::Fenced => "fenced",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// How a run's opening found the Vessel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HowStarted {
    /// Born here.
    Birth,
    /// Its state was on this node: opened.
    Open,
    /// Rebuilt from the store.
    Rebirth,
}

impl HowStarted {
    fn tag(self) -> u8 {
        match self {
            Self::Birth => 0,
            Self::Open => 1,
            Self::Rebirth => 2,
        }
    }

    /// Its name, as `taso-ctl status` prints it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Birth => "birth",
            Self::Open => "open",
            Self::Rebirth => "rebirth",
        }
    }
}

/// The last run of a Vessel's agent on this Warden, as its report had it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastRun {
    /// How its opening found the Vessel.
    pub start: HowStarted,
    /// Whether the agent exited well; `None`: no agent ran.
    pub agent_ok: Option<bool>,
    /// The run ended on a stop.
    pub stopped: bool,
    /// The run ended because another Warden holds the Vessel.
    pub fenced: bool,
    /// The birth Seal, if this run's start took it.
    pub birth_seal: Option<Lsn>,
    /// The Seal the state was reset to at the start, if it was.
    pub reset_to: Option<Lsn>,
    /// Blocks of the Vessel's filesystem the reset discarded, where the
    /// store counts them.
    pub discarded_blocks: Option<u64>,
}

/// One Vessel's status record (D115 item 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusItem {
    /// The Vessel's Chronicle id.
    pub vessel: ChronicleId,
    /// Its subject in the source; `None`: no source lists it (the Warden
    /// opened it by id).
    pub subject: Option<String>,
    /// Its uid slot; `None`: no source lists it.
    pub uid_slot: Option<u32>,
    /// Where it is.
    pub state: VesselState,
    /// Why, for `Fenced`, `Refused` and `Failed`; empty otherwise.
    pub why: String,
    /// The Warden that holds it and the epoch, as this Warden last read
    /// or wrote them; `None`: never opened here.
    pub holding: Option<(u64, u64)>,
    /// Its newest Seal: lsn and turn.
    pub last_seal: Option<(Lsn, u64)>,
    /// Its shipped anchor.
    pub shipped: Option<Lsn>,
    /// The last run of its agent since this Warden started.
    pub last_run: Option<LastRun>,
    /// Its fork slots, in the entry's order, and the child born in each.
    pub forks: Vec<(u32, Option<ChronicleId>)>,
    /// Actions held for a reviewer, as counted from the Vessel's log
    /// while no agent ran: at its opening, at a run's end and after each
    /// request on the idle Vessel.  During a run it is the count from the
    /// run's start (S7-c (b), 2026-12-09): `Proposals` has them as they
    /// are.
    pub held: u64,
    /// Released actions whose sender has reported no outcome yet.
    pub unanswered: u64,
    /// Open obligations: released actions whose outcome is unknown.  The
    /// Vessel releases nothing more until each is resolved.
    pub obligations: u64,
}

fn opt_u64(out: &mut Canon, v: Option<u64>) {
    match v {
        None => out.tag(0),
        Some(n) => out.tag(1).u64(n),
    };
}

impl Canonical for LastRun {
    fn canon(&self, out: &mut Canon) {
        out.tag(self.start.tag());
        match self.agent_ok {
            None => out.tag(0),
            Some(ok) => out.tag(1).bool(ok),
        };
        out.bool(self.stopped)
            .bool(self.fenced)
            .option(self.birth_seal.as_ref())
            .option(self.reset_to.as_ref());
        opt_u64(out, self.discarded_blocks);
    }
}

impl Canonical for StatusItem {
    fn canon(&self, out: &mut Canon) {
        self.vessel.canon(out);
        match &self.subject {
            None => out.tag(0),
            Some(s) => out.tag(1).str(s),
        };
        match self.uid_slot {
            None => out.tag(0),
            Some(n) => out.tag(1).u32(n),
        };
        out.tag(self.state.tag()).str(&self.why);
        match self.holding {
            None => out.tag(0),
            Some((holder, epoch)) => out.tag(1).u64(holder).u64(epoch),
        };
        match &self.last_seal {
            None => out.tag(0),
            Some((lsn, turn)) => {
                out.tag(1);
                lsn.canon(out);
                out.u64(*turn)
            }
        };
        out.option(self.shipped.as_ref())
            .option(self.last_run.as_ref());
        out.u64(self.forks.len() as u64);
        for (slot, child) in &self.forks {
            out.u32(*slot).option(child.as_ref());
        }
        out.u64(self.held)
            .u64(self.unanswered)
            .u64(self.obligations);
    }
}

fn status_item(r: &mut Reader<'_>) -> Result<StatusItem, DecodeError> {
    Ok(StatusItem {
        vessel: r.chronicle()?,
        subject: r.option(Reader::string)?,
        uid_slot: r.option(Reader::u32)?,
        state: match r.tag()? {
            (_, 0) => VesselState::Closed,
            (_, 1) => VesselState::Open,
            (_, 2) => VesselState::Running,
            (_, 3) => VesselState::Fenced,
            (_, 4) => VesselState::Refused,
            (_, 5) => VesselState::Failed,
            (at, t) => return Reader::bad(at, "vessel state", t),
        },
        why: r.string()?,
        holding: r.option(|r| Ok((r.u64()?, r.u64()?)))?,
        last_seal: r.option(|r| Ok((r.lsn()?, r.u64()?)))?,
        shipped: r.option(Reader::lsn)?,
        last_run: r.option(|r| {
            Ok(LastRun {
                start: match r.tag()? {
                    (_, 0) => HowStarted::Birth,
                    (_, 1) => HowStarted::Open,
                    (_, 2) => HowStarted::Rebirth,
                    (at, t) => return Reader::bad(at, "how a run started", t),
                },
                agent_ok: r.option(Reader::bool)?,
                stopped: r.bool()?,
                fenced: r.bool()?,
                birth_seal: r.option(Reader::lsn)?,
                reset_to: r.option(Reader::lsn)?,
                discarded_blocks: r.option(Reader::u64)?,
            })
        })?,
        forks: r.seq(|r| Ok((r.u32()?, r.option(Reader::chronicle)?)))?,
        held: r.u64()?,
        unanswered: r.u64()?,
        obligations: r.u64()?,
    })
}

/// One page of `items` (every status record, any order) after `after`:
/// sorted by Vessel id, at most [`STATUS_PAGE`], and whether more remain.
/// What a Warden answers `Status` of every Vessel with.
pub fn status_page(
    mut items: Vec<StatusItem>,
    after: Option<ChronicleId>,
) -> (Vec<StatusItem>, bool) {
    let id = |i: &StatusItem| *i.vessel.as_bytes();
    items.retain(|i| after.is_none_or(|a| id(i) > *a.as_bytes()));
    items.sort_by_key(id);
    items.dedup_by(|a, b| a.vessel == b.vessel);
    let more = items.len() > STATUS_PAGE;
    items.truncate(STATUS_PAGE);
    (items, more)
}

/// One pending Candidate (D73): the accepted record and its finished
/// attempts, in the order they started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingItem {
    /// The accepted Candidate.
    pub candidate: Candidate,
    /// Its finished attempts.
    pub attempts: Vec<(VerificationStarted, VerificationFinished)>,
}

/// One held proposal of a Vessel: an intent its agent declared that no
/// Vessel has released.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalItem {
    /// The Intent record's lsn in the Vessel's Chronicle.
    pub lsn: Lsn,
    /// The intent, with the exact request bytes.
    pub intent: IntentRecord,
    /// Whether the Vessel's last Seal covers it (the intent is at or
    /// before that Seal's ledger position): what a promotion at that Seal
    /// would adopt, and what can be approved.  One that is not is of a
    /// turn that has not ended: if that turn is lost (a Warden restart),
    /// the proposal is withdrawn with it and its agent asks again.
    pub sealed: bool,
}

impl Canonical for ProposalItem {
    fn canon(&self, out: &mut Canon) {
        self.lsn.canon(out);
        self.intent.canon(out);
        out.bool(self.sealed);
    }
}

/// One page of `items` (every held proposal of one Vessel, any order)
/// after the op `after`: in op order, at most [`PENDING_PAGE`] items and
/// about [`PENDING_PAGE_BYTES`] (at least one), and whether more remain.
/// What a Warden answers `Proposals { after }` with.
pub fn proposal_page(
    mut items: Vec<ProposalItem>,
    after: Option<u64>,
) -> (Vec<ProposalItem>, bool) {
    let op = |i: &ProposalItem| i.intent.op.get();
    items.retain(|i| after.is_none_or(|a| op(i) > a));
    items.sort_by_key(op);
    items.dedup_by_key(|i| op(i));
    let mut bytes = 0;
    let mut n = 0;
    for i in &items {
        if n == PENDING_PAGE || (n > 0 && bytes >= PENDING_PAGE_BYTES) {
            break;
        }
        let mut c = Canon::new();
        i.canon(&mut c);
        bytes += c.as_bytes().len();
        n += 1;
    }
    let more = items.len() > n;
    items.truncate(n);
    (items, more)
}

/// Why the Warden answers [`VerdictAnswer::Retry`] (D86): for a person
/// reading it.  The caller does the same for each: it sends the same
/// request again later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetryReason {
    /// The Warden did not handle it here (D74): nothing recorded
    /// (tag 0).  Ask again, or ask the Vessel's Warden.
    NotHere(String),
    /// An accept's outcome is unknown, or a running session did not take
    /// it in time; it may be recorded (tag 1).
    Pending(String),
    /// Recorded, not done: a rule that can still change (steps 2–3), or
    /// the coordinator refused this commit (step 4) (tag 2).
    Rule(Refusal),
}

impl Canonical for RetryReason {
    fn canon(&self, out: &mut Canon) {
        match self {
            Self::NotHere(why) => {
                out.tag(0).str(why);
            }
            Self::Pending(why) => {
                out.tag(1).str(why);
            }
            Self::Rule(r) => {
                out.tag(2);
                r.canon(out);
            }
        }
    }
}

/// The answer to a verdict (D77, D86).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerdictAnswer {
    /// A `SanctionCommitted` is accepted for the Candidate.
    Committed {
        /// The Template it commits to.
        template_id: ChronicleId,
    },
    /// Recorded; a human decides later.
    Held,
    /// The Candidate is closed by this `Never`.
    ClosedNever,
    /// For good: an accepted `Refused`, or `Closed` when another verdict
    /// closed the Candidate after this one was recorded (D86).
    Refused(Refusal),
    /// Send the same request again later (D86).
    Retry(RetryReason),
}

/// An operator's answer for an open effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// It happened: `ConfirmedApplied`.
    Applied,
    /// It did not happen: `ConfirmedNotApplied`.
    NotApplied,
    /// Nobody knows, and the operator closes it anyway:
    /// `AcceptedUnknown` (P4 spec D34).  Never re-issued or probed.
    AcceptedUnknown,
}

impl Resolution {
    /// The outcome state it records.
    pub fn state(self) -> OutcomeState {
        match self {
            Self::Applied => OutcomeState::ConfirmedApplied,
            Self::NotApplied => OutcomeState::ConfirmedNotApplied,
            Self::AcceptedUnknown => OutcomeState::AcceptedUnknown,
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Applied => 0,
            Self::NotApplied => 1,
            Self::AcceptedUnknown => 2,
        }
    }
}

/// A request to the decider socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// First, once.
    Hello {
        /// [`VERSION`].
        version: u32,
    },
    /// A page of the pending Candidates (D73): those after `after`.
    Pending {
        /// The last `candidate_id` of the page before; `None`: from the
        /// first.
        after: Option<HashVal>,
    },
    /// A verdict.
    Verdict {
        /// The request; its `request_id` is checked against the peer.
        request: Box<VerdictRequest>,
    },
    /// A page of one Vessel's held proposals: those after the op `after`.
    /// A read; nothing is recorded.
    Proposals {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
        /// The last op of the page before; `None`: from the first.
        after: Option<u64>,
    },
    /// Release one held proposal of a Vessel.
    Approve {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
        /// The proposal's op, as `Proposals` listed it.
        op: u64,
    },
    /// Close one held proposal of a Vessel as not applied.
    Deny {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
        /// The proposal's op.
        op: u64,
        /// Why, for the agent and the history ([`MAX_DENY_REASON`]).
        reason: String,
    },
    /// An operator's answer for one open effect of a running Vessel.
    Resolve {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
        /// The effect's op.
        op: u64,
        /// What became of it.
        resolution: Resolution,
        /// Why, for the history ([`MAX_DENY_REASON`]); not empty.
        reason: String,
    },
    /// The Warden's status records (D115 item 6): a read.
    Status {
        /// The Vessel whose record is asked; `None`: every record.
        vessel: Option<ChronicleId>,
        /// With no `vessel`: the last Vessel id of the page before;
        /// `None`: from the first.  With a `vessel` it is `None`.
        after: Option<ChronicleId>,
    },
    /// Fork a child of `parent` from one of its shipped Seals (D101), in
    /// the first free of the uid slots its entry gives for forks.  The
    /// child is made, and holds its effects; its agent runs when a source
    /// lists it (S6-b (a)).
    Fork {
        /// The parent's Chronicle id.
        parent: ChronicleId,
        /// The Seal; `None`: its newest shipped one.
        at: Option<Lsn>,
    },
    /// Promote `child`, a fork of `parent` on this node, at one of the
    /// child's Seals (§1.4).
    Promote {
        /// The parent's Chronicle id.
        parent: ChronicleId,
        /// The child's.
        child: ChronicleId,
        /// The child's Seal; `None`: its newest.
        at: Option<Lsn>,
    },
    /// Take `vessel` over for this Warden from exactly the holding the
    /// operator read (D107): one that is no longer current refuses
    /// itself.
    Takeover {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
        /// The Warden that holds it.
        holder: u64,
        /// Its epoch.
        epoch: u64,
    },
    /// Nominate one of `vessel`'s Seals as a Candidate (§3.1).
    Nominate {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
        /// The Seal; `None`: its newest.
        seal: Option<Lsn>,
        /// The classes dropped.
        exclude: BTreeSet<PathClass>,
    },
    /// Purge `vessel` now, by the TTL pass's steps and blockers (D81,
    /// D85), whatever its TTL.
    Purge {
        /// The Vessel's Chronicle id.
        vessel: ChronicleId,
    },
}

/// A reply from the decider socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The Warden's version.
    Hello {
        /// [`VERSION`].
        version: u32,
    },
    /// A page of the pending Candidates, in `candidate_id` order.
    Pending {
        /// Each one.
        items: Vec<PendingItem>,
        /// Whether more remain after the last of `items`.
        more: bool,
    },
    /// The answer to a verdict.
    Verdict {
        /// It.
        answer: VerdictAnswer,
    },
    /// A malformed or out-of-order request: nothing recorded.
    Error {
        /// Why.
        message: String,
    },
    /// A page of a Vessel's held proposals, in op order.
    Proposals {
        /// Each one.
        items: Vec<ProposalItem>,
        /// Whether more remain after the last of `items`.
        more: bool,
        /// The Vessel's last Seal, by which `sealed` was decided; `None`:
        /// it has none.
        last_seal: Option<Lsn>,
    },
    /// The proposal is released: recorded and shipped.
    Approved {
        /// Its op.
        op: u64,
        /// It was approved before this request: nothing was written.
        before: bool,
    },
    /// The proposal is closed as not applied.
    Denied {
        /// Its op.
        op: u64,
        /// It was denied before this request: nothing was written.
        before: bool,
    },
    /// The decision cannot be taken; the action is as it was, unless
    /// `why` says it was closed.
    Refused {
        /// The op.
        op: u64,
        /// Why, for a person.
        why: String,
    },
    /// The effect's outcome is recorded as the operator answered.
    Resolved {
        /// Its op.
        op: u64,
        /// The same answer was recorded before this request: nothing was
        /// written.
        before: bool,
    },
    /// The status records asked for.
    Status {
        /// One record (none: the Warden has no record of that Vessel), or
        /// a page of all, in Vessel id order.
        items: Vec<StatusItem>,
        /// More remain after this page.
        more: bool,
    },
    /// A control request's act is done.
    Done {
        /// The same act was recorded before this request: nothing was
        /// written.
        before: bool,
    },
    /// A control request's act was not taken; nothing changed.
    NotDone {
        /// Why, for a person: for good, or until the state it names
        /// changes.
        why: String,
    },
    /// A `Fork` is done: the child it made.
    Forked {
        /// The child's Chronicle id.
        child: ChronicleId,
        /// Its subject, in its parent's namespace: what a source's entry
        /// names to run it.
        subject: String,
        /// Its uid slot, for that entry.
        slot: u32,
        /// The parent's Seal it was forked from.
        seal: Lsn,
    },
}

/// One page of `items` (every pending Candidate, any order) after
/// `after`: sorted by `candidate_id`, at most [`PENDING_PAGE`] items and
/// about [`PENDING_PAGE_BYTES`] (at least one), and whether more remain.
/// What a Warden answers `Pending { after }` with.
pub fn page(mut items: Vec<PendingItem>, after: Option<HashVal>) -> (Vec<PendingItem>, bool) {
    let id = |i: &PendingItem| *i.candidate.candidate_id.as_bytes();
    items.retain(|i| after.is_none_or(|a| id(i) > *a.as_bytes()));
    items.sort_by_key(id);
    items.dedup_by(|a, b| a.candidate.candidate_id == b.candidate.candidate_id);
    let mut bytes = 0;
    let mut n = 0;
    for i in &items {
        if n == PENDING_PAGE || (n > 0 && bytes >= PENDING_PAGE_BYTES) {
            break;
        }
        let mut c = Canon::new();
        i.canon(&mut c);
        bytes += c.as_bytes().len();
        n += 1;
    }
    let more = items.len() > n;
    items.truncate(n);
    (items, more)
}

impl PendingItem {
    /// A verdict request by `uid` bound to this item's Candidate and its
    /// attempt `attempt` (an index into `attempts`): everything a caller
    /// binds a verdict to (§5.1), its `request_id` derived.
    pub fn request(
        &self,
        attempt: usize,
        decision: crate::contract::Decision,
        authority: crate::record::Authority,
        policy_digest: Option<crate::envelope::HashVal>,
        uid: u32,
    ) -> VerdictRequest {
        let k = &self.candidate;
        let (s, f) = &self.attempts[attempt];
        let mut r = VerdictRequest {
            request_id: crate::envelope::HashVal::from_bytes([0; 32]),
            candidate_id: k.candidate_id,
            facts_hash: k.facts_hash,
            artifact_key: k.artifact_key,
            requirement: k.requirement,
            exclude: k.exclude.clone(),
            attempt_id: s.attempt_id,
            result_digest: f.result_digest,
            decision,
            authority,
            policy_digest,
        };
        r.request_id =
            crate::contract::request_id(uid, crate::contract::OpKind::Verdict, &r.body());
        r
    }
}

impl Canonical for PendingItem {
    fn canon(&self, out: &mut Canon) {
        self.candidate.canon(out);
        out.u64(self.attempts.len() as u64);
        for (s, f) in &self.attempts {
            s.canon(out);
            f.canon(out);
        }
    }
}

impl Canonical for VerdictAnswer {
    fn canon(&self, out: &mut Canon) {
        match self {
            Self::Committed { template_id } => {
                out.tag(0);
                template_id.canon(out);
            }
            Self::Held => {
                out.tag(1);
            }
            Self::ClosedNever => {
                out.tag(2);
            }
            Self::Refused(r) => {
                out.tag(3);
                r.canon(out);
            }
            Self::Retry(r) => {
                out.tag(4);
                r.canon(out);
            }
        }
    }
}

impl Request {
    /// The canonical body.
    pub fn encode(&self) -> Vec<u8> {
        let mut c = Canon::new();
        match self {
            Self::Hello { version } => {
                c.tag(0).u32(*version);
            }
            Self::Pending { after } => {
                c.tag(1).option(after.as_ref());
            }
            Self::Verdict { request } => {
                c.tag(2);
                request.canon(&mut c);
            }
            Self::Proposals { vessel, after } => {
                c.tag(3);
                vessel.canon(&mut c);
                match after {
                    None => c.tag(0),
                    Some(op) => c.tag(1).u64(*op),
                };
            }
            Self::Approve { vessel, op } => {
                c.tag(4);
                vessel.canon(&mut c);
                c.u64(*op);
            }
            Self::Deny { vessel, op, reason } => {
                c.tag(5);
                vessel.canon(&mut c);
                c.u64(*op).str(reason);
            }
            Self::Resolve {
                vessel,
                op,
                resolution,
                reason,
            } => {
                c.tag(6);
                vessel.canon(&mut c);
                c.u64(*op).tag(resolution.tag()).str(reason);
            }
            Self::Status { vessel, after } => {
                c.tag(7).option(vessel.as_ref()).option(after.as_ref());
            }
            Self::Fork { parent, at } => {
                c.tag(8);
                parent.canon(&mut c);
                c.option(at.as_ref());
            }
            Self::Promote { parent, child, at } => {
                c.tag(9);
                parent.canon(&mut c);
                child.canon(&mut c);
                c.option(at.as_ref());
            }
            Self::Takeover {
                vessel,
                holder,
                epoch,
            } => {
                c.tag(10);
                vessel.canon(&mut c);
                c.u64(*holder).u64(*epoch);
            }
            Self::Nominate {
                vessel,
                seal,
                exclude,
            } => {
                c.tag(11);
                vessel.canon(&mut c);
                c.option(seal.as_ref()).set(exclude.iter());
            }
            Self::Purge { vessel } => {
                c.tag(12);
                vessel.canon(&mut c);
            }
        }
        c.into_bytes()
    }

    /// Strict decoding.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let v = match r.tag()? {
            (_, 0) => Self::Hello { version: r.u32()? },
            (_, 1) => Self::Pending {
                after: r.option(Reader::hash)?,
            },
            (_, 2) => Self::Verdict {
                request: Box::new(r.verdict_request()?),
            },
            (_, 3) => Self::Proposals {
                vessel: r.chronicle()?,
                after: r.option(Reader::u64)?,
            },
            (_, 4) => Self::Approve {
                vessel: r.chronicle()?,
                op: r.u64()?,
            },
            (_, 5) => Self::Deny {
                vessel: r.chronicle()?,
                op: r.u64()?,
                reason: r.string()?,
            },
            (_, 6) => Self::Resolve {
                vessel: r.chronicle()?,
                op: r.u64()?,
                resolution: match r.tag()? {
                    (_, 0) => Resolution::Applied,
                    (_, 1) => Resolution::NotApplied,
                    (_, 2) => Resolution::AcceptedUnknown,
                    (at, t) => return Reader::bad(at, "resolution", t),
                },
                reason: r.string()?,
            },
            (_, 7) => Self::Status {
                vessel: r.option(Reader::chronicle)?,
                after: r.option(Reader::chronicle)?,
            },
            (_, 8) => Self::Fork {
                parent: r.chronicle()?,
                at: r.option(Reader::lsn)?,
            },
            (_, 9) => Self::Promote {
                parent: r.chronicle()?,
                child: r.chronicle()?,
                at: r.option(Reader::lsn)?,
            },
            (_, 10) => Self::Takeover {
                vessel: r.chronicle()?,
                holder: r.u64()?,
                epoch: r.u64()?,
            },
            (_, 11) => Self::Nominate {
                vessel: r.chronicle()?,
                seal: r.option(Reader::lsn)?,
                exclude: r.class_set()?,
            },
            (_, 12) => Self::Purge {
                vessel: r.chronicle()?,
            },
            (at, t) => return Reader::bad(at, "decider request", t),
        };
        r.finish()?;
        Ok(v)
    }
}

impl Reply {
    /// The canonical body.
    pub fn encode(&self) -> Vec<u8> {
        let mut c = Canon::new();
        match self {
            Self::Hello { version } => {
                c.tag(0).u32(*version);
            }
            Self::Pending { items, more } => {
                c.tag(1).seq(items.iter()).bool(*more);
            }
            Self::Verdict { answer } => {
                c.tag(2);
                answer.canon(&mut c);
            }
            Self::Error { message } => {
                c.tag(3).str(message);
            }
            Self::Proposals {
                items,
                more,
                last_seal,
            } => {
                c.tag(4)
                    .seq(items.iter())
                    .bool(*more)
                    .option(last_seal.as_ref());
            }
            Self::Approved { op, before } => {
                c.tag(5).u64(*op).bool(*before);
            }
            Self::Denied { op, before } => {
                c.tag(6).u64(*op).bool(*before);
            }
            Self::Refused { op, why } => {
                c.tag(7).u64(*op).str(why);
            }
            Self::Resolved { op, before } => {
                c.tag(8).u64(*op).bool(*before);
            }
            Self::Done { before } => {
                c.tag(10).bool(*before);
            }
            Self::Status { items, more } => {
                c.tag(9).seq(items.iter()).bool(*more);
            }
            Self::NotDone { why } => {
                c.tag(11).str(why);
            }
            Self::Forked {
                child,
                subject,
                slot,
                seal,
            } => {
                c.tag(12);
                child.canon(&mut c);
                c.str(subject).u32(*slot);
                seal.canon(&mut c);
            }
        }
        c.into_bytes()
    }

    /// Strict decoding.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let v = match r.tag()? {
            (_, 0) => Self::Hello { version: r.u32()? },
            (_, 1) => Self::Pending {
                items: r.seq(|r| {
                    Ok(PendingItem {
                        candidate: r.candidate()?,
                        attempts: r.seq(|r| Ok((r.started()?, r.finished()?)))?,
                    })
                })?,
                more: r.bool()?,
            },
            (_, 2) => Self::Verdict {
                answer: answer(&mut r)?,
            },
            (_, 3) => Self::Error {
                message: r.string()?,
            },
            (_, 4) => Self::Proposals {
                items: r.seq(|r| {
                    Ok(ProposalItem {
                        lsn: r.lsn()?,
                        intent: r.intent()?,
                        sealed: r.bool()?,
                    })
                })?,
                more: r.bool()?,
                last_seal: r.option(Reader::lsn)?,
            },
            (_, 5) => Self::Approved {
                op: r.u64()?,
                before: r.bool()?,
            },
            (_, 6) => Self::Denied {
                op: r.u64()?,
                before: r.bool()?,
            },
            (_, 7) => Self::Refused {
                op: r.u64()?,
                why: r.string()?,
            },
            (_, 8) => Self::Resolved {
                op: r.u64()?,
                before: r.bool()?,
            },
            (_, 10) => Self::Done { before: r.bool()? },
            (_, 9) => Self::Status {
                items: r.seq(status_item)?,
                more: r.bool()?,
            },
            (_, 11) => Self::NotDone { why: r.string()? },
            (_, 12) => Self::Forked {
                child: r.chronicle()?,
                subject: r.string()?,
                slot: r.u32()?,
                seal: r.lsn()?,
            },
            (at, t) => return Reader::bad(at, "decider reply", t),
        };
        r.finish()?;
        Ok(v)
    }
}

fn answer(r: &mut Reader<'_>) -> Result<VerdictAnswer, DecodeError> {
    Ok(match r.tag()? {
        (_, 0) => VerdictAnswer::Committed {
            template_id: r.chronicle()?,
        },
        (_, 1) => VerdictAnswer::Held,
        (_, 2) => VerdictAnswer::ClosedNever,
        (_, 3) => VerdictAnswer::Refused(r.refusal()?),
        (_, 4) => VerdictAnswer::Retry(match r.tag()? {
            (_, 0) => RetryReason::NotHere(r.string()?),
            (_, 1) => RetryReason::Pending(r.string()?),
            (_, 2) => RetryReason::Rule(r.refusal()?),
            (at, t) => return Reader::bad(at, "retry reason", t),
        }),
        (at, t) => return Reader::bad(at, "verdict answer", t),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::tests::{candidate, finished, started, verdict_request};
    use crate::envelope::Lsn;
    use crate::record::{BarrierId, Consequence, Dispatch, IntentRecord, OpId, RetryPolicy};

    fn every_reply() -> Vec<Reply> {
        let mut v = vec![
            Reply::Hello { version: VERSION },
            Reply::Pending {
                items: vec![],
                more: false,
            },
            Reply::Pending {
                items: vec![PendingItem {
                    candidate: candidate(),
                    attempts: vec![(started(), finished()), (started(), finished())],
                }],
                more: true,
            },
            Reply::Error {
                message: "out of order".into(),
            },
        ];
        for answer in [
            VerdictAnswer::Committed {
                template_id: ChronicleId::from_bytes([7; 16]),
            },
            VerdictAnswer::Held,
            VerdictAnswer::ClosedNever,
            VerdictAnswer::Refused(Refusal::StaleFacts),
            VerdictAnswer::Retry(RetryReason::NotHere("held elsewhere".into())),
            VerdictAnswer::Retry(RetryReason::Pending("unknown".into())),
            VerdictAnswer::Retry(RetryReason::Rule(Refusal::LaterAttemptFailed)),
            VerdictAnswer::Retry(RetryReason::Rule(Refusal::OpenAttempt)),
        ] {
            v.push(Reply::Verdict { answer });
        }
        v
    }

    #[test]
    fn every_message_round_trips_and_decoding_is_strict() {
        let reqs = [
            Request::Hello { version: VERSION },
            Request::Pending { after: None },
            Request::Pending {
                after: Some(HashVal::from_bytes([9; 32])),
            },
            Request::Verdict {
                request: Box::new(verdict_request()),
            },
        ];
        for (q, tag) in reqs.iter().zip([0, 1, 1, 2]) {
            let b = q.encode();
            assert_eq!(b[0], tag);
            assert_eq!(&Request::decode(&b).unwrap(), q);
            let mut t = b.clone();
            t.push(0);
            assert!(matches!(
                Request::decode(&t),
                Err(DecodeError::Trailing { .. })
            ));
            if b.len() > 1 {
                assert!(Request::decode(&b[..b.len() - 1]).is_err());
            }
        }
        assert!(matches!(
            Request::decode(&[13]),
            Err(DecodeError::BadTag { .. })
        ));
        for p in every_reply() {
            let b = p.encode();
            assert_eq!(&Reply::decode(&b).unwrap(), &p);
            let mut t = b.clone();
            t.push(0);
            assert!(Reply::decode(&t).is_err());
            assert!(Reply::decode(&b[..b.len() - 1]).is_err());
        }
        assert!(matches!(
            Reply::decode(&[13]),
            Err(DecodeError::BadTag { .. })
        ));
        assert!(Reply::decode(&[2, 5]).is_err(), "no answer tag 5 (D86)");
        assert!(Reply::decode(&[2, 3, 12]).is_err(), "no refusal tag 12");
        assert!(Reply::decode(&[2, 4, 3]).is_err(), "no retry reason tag 3");
        assert!(Reply::decode(&[2, 4, 2, 12]).is_err(), "no refusal tag 12");
        // Version 1's Pending (no `after`, no `more`) is not version 2's.
        assert!(Request::decode(&[1]).is_err(), "a v1 Pending request");
        assert!(
            Reply::decode(&[1, 0, 0, 0, 0, 0, 0, 0, 0]).is_err(),
            "a v1 Pending reply"
        );
    }

    fn item(id: u8) -> PendingItem {
        let mut c = candidate();
        c.candidate_id = HashVal::from_bytes([id; 32]);
        PendingItem {
            candidate: c,
            attempts: vec![(started(), finished())],
        }
    }

    /// Review fix N3b-a: 200 pending Candidates, read page by page from
    /// any order, are each seen once, in id order, in pages of at most
    /// 64; the last page says no more.
    #[test]
    fn pages_cover_every_pending_candidate_once() {
        let all: Vec<PendingItem> = (0..200u32)
            .map(|i| {
                let mut it = item(0);
                let mut b = [0u8; 32];
                b[..4].copy_from_slice(&(i.wrapping_mul(2_654_435_761)).to_be_bytes());
                it.candidate.candidate_id = HashVal::from_bytes(b);
                it
            })
            .collect();
        let mut seen = Vec::new();
        let mut after = None;
        let mut pages = 0;
        loop {
            let (got, more) = page(all.clone(), after);
            pages += 1;
            assert!(got.len() <= PENDING_PAGE);
            assert!(!got.is_empty() || !more);
            seen.extend(got.iter().map(|i| i.candidate.candidate_id));
            after = got.last().map(|i| i.candidate.candidate_id);
            if !more {
                break;
            }
        }
        assert_eq!(pages, 4, "64 + 64 + 64 + 8");
        let mut want: Vec<HashVal> = all.iter().map(|i| i.candidate.candidate_id).collect();
        want.sort_by_key(|h| *h.as_bytes());
        assert_eq!(seen, want, "each once, in order");
        // Nothing pending: one empty page.
        assert_eq!(page(Vec::new(), None), (Vec::new(), false));
    }

    /// A page ends early at about PENDING_PAGE_BYTES, never empty.
    #[test]
    fn a_page_ends_at_its_byte_bound() {
        let mut big = item(1);
        let mut f = big.attempts[0].1.clone();
        f.output = vec![0; PENDING_PAGE_BYTES / 2];
        big.attempts[0].1 = f;
        let items: Vec<PendingItem> = (1..=4u8)
            .map(|i| {
                let mut b = big.clone();
                b.candidate.candidate_id = HashVal::from_bytes([i; 32]);
                b
            })
            .collect();
        let (got, more) = page(items.clone(), None);
        assert_eq!(got.len(), 2, "two halves reach the bound");
        assert!(more);
        // One item larger than the bound still makes a page.
        let mut huge = items[0].clone();
        huge.attempts[0].1.output = vec![0; PENDING_PAGE_BYTES + 1];
        let (got, more) = page(vec![huge], None);
        assert_eq!((got.len(), more), (1, false));
    }

    fn proposal(op: u64, request_len: usize) -> ProposalItem {
        ProposalItem {
            lsn: Lsn::new(10 + op),
            intent: IntentRecord {
                op: OpId::new(op),
                provider: "mail".into(),
                request: vec![7; request_len],
                footprint: b"inbox:a".to_vec(),
                dispatch: Dispatch::Immediate,
                retry: RetryPolicy::ProviderDeduplicated { key: b"k".to_vec() },
                consequence: Consequence::Irreversible,
                authority: Vec::new(),
                barrier: Some(BarrierId::new(op)),
            },
            sealed: op.is_multiple_of(2),
        }
    }

    /// 4a: the Proposals request and reply round-trip under their own
    /// tags, and decoding stays strict.
    #[test]
    fn proposals_round_trip_and_decoding_is_strict() {
        let vessel = ChronicleId::from_bytes([5; 16]);
        for q in [
            Request::Proposals {
                vessel,
                after: None,
            },
            Request::Proposals {
                vessel,
                after: Some(41),
            },
        ] {
            let b = q.encode();
            assert_eq!(b[0], 3);
            assert_eq!(Request::decode(&b).unwrap(), q);
            let mut t = b.clone();
            t.push(0);
            assert!(matches!(
                Request::decode(&t),
                Err(DecodeError::Trailing { .. })
            ));
            assert!(Request::decode(&b[..b.len() - 1]).is_err());
        }
        for p in [
            Reply::Proposals {
                items: vec![],
                more: false,
                last_seal: None,
            },
            Reply::Proposals {
                items: vec![proposal(1, 3), proposal(2, 0)],
                more: true,
                last_seal: Some(Lsn::new(12)),
            },
        ] {
            let b = p.encode();
            assert_eq!(b[0], 4);
            assert_eq!(Reply::decode(&b).unwrap(), p);
            let mut t = b.clone();
            t.push(0);
            assert!(Reply::decode(&t).is_err());
            assert!(Reply::decode(&b[..b.len() - 1]).is_err());
        }
    }

    /// Approve and Deny, and their three replies, round-trip under their
    /// own tags, and decoding stays strict.
    #[test]
    fn decisions_round_trip_and_decoding_is_strict() {
        let vessel = ChronicleId::from_bytes([5; 16]);
        for (q, tag) in [
            (Request::Approve { vessel, op: 7 }, 4),
            (
                Request::Deny {
                    vessel,
                    op: 7,
                    reason: "not on the list".into(),
                },
                5,
            ),
            (
                Request::Deny {
                    vessel,
                    op: u64::MAX,
                    reason: String::new(),
                },
                5,
            ),
        ] {
            let b = q.encode();
            assert_eq!(b[0], tag);
            assert_eq!(Request::decode(&b).unwrap(), q);
            let mut t = b.clone();
            t.push(0);
            assert!(Request::decode(&t).is_err());
            assert!(Request::decode(&b[..b.len() - 1]).is_err());
        }
        for (p, tag) in [
            (
                Reply::Approved {
                    op: 7,
                    before: false,
                },
                5,
            ),
            (
                Reply::Denied {
                    op: 7,
                    before: true,
                },
                6,
            ),
            (
                Reply::Refused {
                    op: 7,
                    why: "op 7 is held but not sealed yet".into(),
                },
                7,
            ),
        ] {
            let b = p.encode();
            assert_eq!(b[0], tag);
            assert_eq!(Reply::decode(&b).unwrap(), p);
            let mut t = b.clone();
            t.push(0);
            assert!(Reply::decode(&t).is_err());
            assert!(Reply::decode(&b[..b.len() - 1]).is_err());
        }
        assert!(Request::decode(&[7]).is_err(), "no request 7");
        assert!(Reply::decode(&[9]).is_err(), "no reply 9");
    }

    /// Version 4: Resolve, each answer, and Resolved round-trip under
    /// their own tags; an answer tag past 2 is refused.
    #[test]
    fn a_resolution_round_trips_and_decoding_is_strict() {
        let vessel = ChronicleId::from_bytes([5; 16]);
        for (resolution, t) in [
            (Resolution::Applied, 0),
            (Resolution::NotApplied, 1),
            (Resolution::AcceptedUnknown, 2),
        ] {
            let q = Request::Resolve {
                vessel,
                op: 9,
                resolution,
                reason: "the provider's console shows it sent".into(),
            };
            let b = q.encode();
            assert_eq!(b[0], 6);
            assert_eq!(b[1 + 16 + 8], t, "the answer's tag after vessel and op");
            assert_eq!(Request::decode(&b).unwrap(), q);
            let mut x = b.clone();
            x.push(0);
            assert!(Request::decode(&x).is_err());
            assert!(Request::decode(&b[..b.len() - 1]).is_err());
            let mut bad = b.clone();
            bad[1 + 16 + 8] = 3;
            assert!(matches!(
                Request::decode(&bad),
                Err(DecodeError::BadTag { .. })
            ));
        }
        assert_eq!(Resolution::Applied.state(), OutcomeState::ConfirmedApplied);
        assert_eq!(
            Resolution::NotApplied.state(),
            OutcomeState::ConfirmedNotApplied
        );
        assert_eq!(
            Resolution::AcceptedUnknown.state(),
            OutcomeState::AcceptedUnknown
        );
        for before in [false, true] {
            let p = Reply::Resolved { op: 9, before };
            let b = p.encode();
            assert_eq!(b[0], 8);
            assert_eq!(Reply::decode(&b).unwrap(), p);
            let mut x = b.clone();
            x.push(0);
            assert!(Reply::decode(&x).is_err());
            assert!(Reply::decode(&b[..b.len() - 1]).is_err());
        }
    }

    /// Version 5 (D116): each control request and each of their replies
    /// round-trips under its own tag, and decoding is strict.  A Seal
    /// left out is not Seal 0; an exclude set out of order is refused
    /// (one encoding per set).
    #[test]
    fn the_control_requests_round_trip_and_decoding_is_strict() {
        let (p, c) = (
            ChronicleId::from_bytes([5; 16]),
            ChronicleId::from_bytes([6; 16]),
        );
        let exclude: BTreeSet<PathClass> = [PathClass::Config, PathClass::Source].into();
        let reqs = [
            (
                Request::Fork {
                    parent: p,
                    at: None,
                },
                8,
            ),
            (
                Request::Fork {
                    parent: p,
                    at: Some(Lsn::new(7)),
                },
                8,
            ),
            (
                Request::Promote {
                    parent: p,
                    child: c,
                    at: None,
                },
                9,
            ),
            (
                Request::Promote {
                    parent: p,
                    child: c,
                    at: Some(Lsn::new(3)),
                },
                9,
            ),
            (
                Request::Takeover {
                    vessel: p,
                    holder: 2,
                    epoch: 9,
                },
                10,
            ),
            (
                Request::Nominate {
                    vessel: p,
                    seal: None,
                    exclude: BTreeSet::new(),
                },
                11,
            ),
            (
                Request::Nominate {
                    vessel: p,
                    seal: Some(Lsn::new(4)),
                    exclude: exclude.clone(),
                },
                11,
            ),
            (Request::Purge { vessel: p }, 12),
        ];
        for (q, tag) in &reqs {
            let b = q.encode();
            assert_eq!(b[0], *tag, "{q:?}");
            assert_eq!(&Request::decode(&b).unwrap(), q);
            let mut x = b.clone();
            x.push(0);
            assert!(Request::decode(&x).is_err(), "{q:?}");
            assert!(Request::decode(&b[..b.len() - 1]).is_err(), "{q:?}");
        }
        assert_ne!(
            Request::Fork {
                parent: p,
                at: None
            }
            .encode(),
            Request::Fork {
                parent: p,
                at: Some(Lsn::new(0))
            }
            .encode()
        );
        // The same set, its two classes the other way round.
        let b = reqs[6].0.encode();
        let n = b.len();
        let mut swapped = b.clone();
        swapped.swap(n - 2, n - 1);
        assert_ne!(swapped, b);
        assert!(Request::decode(&swapped).is_err(), "a set out of order");
        for t in [13u8, 14] {
            assert!(matches!(
                Request::decode(&[t]),
                Err(DecodeError::BadTag { .. })
            ));
        }

        let replies = [
            (Reply::Done { before: false }, 10),
            (Reply::Done { before: true }, 10),
            (
                Reply::NotDone {
                    why: "a source lists it".into(),
                },
                11,
            ),
            (
                Reply::Forked {
                    child: c,
                    subject: "p-fork-3".into(),
                    slot: 3,
                    seal: Lsn::new(7),
                },
                12,
            ),
        ];
        for (r, tag) in &replies {
            let b = r.encode();
            assert_eq!(b[0], *tag, "{r:?}");
            assert_eq!(&Reply::decode(&b).unwrap(), r);
            let mut x = b.clone();
            x.push(0);
            assert!(Reply::decode(&x).is_err(), "{r:?}");
            assert!(Reply::decode(&b[..b.len() - 1]).is_err(), "{r:?}");
        }
        for t in [13u8, 14] {
            assert!(matches!(
                Reply::decode(&[t]),
                Err(DecodeError::BadTag { .. })
            ));
        }
    }

    fn record(id: u8) -> StatusItem {
        StatusItem {
            vessel: ChronicleId::from_bytes([id; 16]),
            subject: None,
            uid_slot: None,
            state: VesselState::Closed,
            why: String::new(),
            holding: None,
            last_seal: None,
            shipped: None,
            last_run: None,
            forks: vec![],
            held: 0,
            unanswered: 0,
            obligations: 0,
        }
    }

    /// Step 7: `Status` and its records round-trip, with every field
    /// empty and every field set, in every state and start; a trailing
    /// byte, a cut body, and a state or a start that is not one are
    /// refused.
    #[test]
    fn status_round_trips_and_decoding_is_strict() {
        let (v, w) = (
            ChronicleId::from_bytes([5; 16]),
            ChronicleId::from_bytes([6; 16]),
        );
        for r in [
            Request::Status {
                vessel: None,
                after: None,
            },
            Request::Status {
                vessel: Some(v),
                after: None,
            },
            Request::Status {
                vessel: None,
                after: Some(w),
            },
        ] {
            let b = r.encode();
            assert_eq!(b[0], 7);
            assert_eq!(Request::decode(&b).unwrap(), r);
            let mut x = b.clone();
            x.push(0);
            assert!(Request::decode(&x).is_err(), "{r:?}");
            assert!(Request::decode(&b[..b.len() - 1]).is_err(), "{r:?}");
        }
        let full = |state, start, agent_ok| StatusItem {
            vessel: v,
            subject: Some("a".into()),
            uid_slot: Some(3),
            state,
            why: "another Warden holds it".into(),
            holding: Some((2, 9)),
            last_seal: Some((Lsn::new(40), 7)),
            shipped: Some(Lsn::new(38)),
            last_run: Some(LastRun {
                start,
                agent_ok,
                stopped: true,
                fenced: true,
                birth_seal: Some(Lsn::new(2)),
                reset_to: Some(Lsn::new(40)),
                discarded_blocks: Some(12),
            }),
            forks: vec![(4, Some(w)), (5, None)],
            held: 1,
            unanswered: 2,
            obligations: 3,
        };
        let mut items = vec![record(1)];
        for state in [
            VesselState::Closed,
            VesselState::Open,
            VesselState::Running,
            VesselState::Fenced,
            VesselState::Refused,
            VesselState::Failed,
        ] {
            items.push(full(state, HowStarted::Open, Some(true)));
        }
        items.push(full(VesselState::Open, HowStarted::Birth, Some(false)));
        items.push(full(VesselState::Open, HowStarted::Rebirth, None));
        for (items, more) in [(vec![], false), (items.clone(), true)] {
            let r = Reply::Status { items, more };
            let b = r.encode();
            assert_eq!(b[0], 9);
            assert_eq!(Reply::decode(&b).unwrap(), r);
            let mut x = b.clone();
            x.push(0);
            assert!(Reply::decode(&x).is_err());
            assert!(Reply::decode(&b[..b.len() - 1]).is_err());
        }
        // One empty record: its state's byte follows the id (16 bytes
        // after the reply's tag and the count) and two empty options.
        let one = Reply::Status {
            items: vec![record(1)],
            more: false,
        };
        let b = one.encode();
        let at = b
            .iter()
            .rposition(|&x| x == 1)
            .map(|last_id_byte| last_id_byte + 3)
            .unwrap();
        assert_eq!(b[at], 0, "Closed");
        let mut x = b.clone();
        x[at] = 6;
        assert!(matches!(Reply::decode(&x), Err(DecodeError::BadTag { .. })));
    }

    /// Step 7: 150 records, given in any order and one of them twice, are
    /// each seen once, in Vessel id order, in pages of at most 64; none is
    /// one empty page.
    #[test]
    fn status_pages_cover_every_record_once() {
        let mut all: Vec<StatusItem> = (0..150u8).rev().map(record).collect();
        all.push(record(7));
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let (items, more) = status_page(all.clone(), after);
            assert!(items.len() <= STATUS_PAGE);
            seen.extend(items.iter().map(|i| i.vessel));
            after = items.last().map(|i| i.vessel);
            if !more {
                break;
            }
            assert_eq!(items.len(), STATUS_PAGE);
        }
        let want: Vec<ChronicleId> = (0..150u8).map(|i| record(i).vessel).collect();
        assert_eq!(seen, want);
        assert_eq!(status_page(vec![], None), (vec![], false));
    }

    /// 4a: 150 proposals, given in any order, are each seen once, in op
    /// order, in pages of at most 64; nothing held is one empty page.
    #[test]
    fn proposal_pages_cover_every_proposal_once() {
        let all: Vec<ProposalItem> = (1..=150u64).rev().map(|op| proposal(op, 8)).collect();
        let mut seen = Vec::new();
        let mut after = None;
        let mut pages = 0;
        loop {
            let (got, more) = proposal_page(all.clone(), after);
            pages += 1;
            assert!(got.len() <= PENDING_PAGE);
            assert!(!got.is_empty() || !more);
            seen.extend(got.iter().map(|i| i.intent.op.get()));
            after = got.last().map(|i| i.intent.op.get());
            if !more {
                break;
            }
        }
        assert_eq!(pages, 3, "64 + 64 + 22");
        assert_eq!(
            seen,
            (1..=150).collect::<Vec<u64>>(),
            "each once, in op order"
        );
        assert_eq!(proposal_page(Vec::new(), None), (Vec::new(), false));
        // `after` at or past the last op: an empty page, no more.
        assert_eq!(proposal_page(all, Some(150)), (Vec::new(), false));
    }

    /// 4a: a page of proposals ends at about PENDING_PAGE_BYTES, and one
    /// proposal larger than the bound still makes a page.
    #[test]
    fn a_proposal_page_ends_at_its_byte_bound() {
        let items: Vec<ProposalItem> = (1..=4)
            .map(|op| proposal(op, PENDING_PAGE_BYTES / 2))
            .collect();
        let (got, more) = proposal_page(items, None);
        assert_eq!((got.len(), more), (2, true), "two halves reach the bound");
        let (got, more) = proposal_page(vec![proposal(1, PENDING_PAGE_BYTES + 1)], None);
        assert_eq!((got.len(), more), (1, false));
    }
}
