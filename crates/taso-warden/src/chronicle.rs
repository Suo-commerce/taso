//! One Vessel's Chronicle: the coordinator, the local segment and the
//! layer store joined into the Warden's append and Seal paths
//! (v1.0 §1 P1, §3; v0.4 §5.2, §8).
//!
//! # Append
//!
//! Build the record at `tail + 1` under our epoch → [`Segment::append`]
//! (fsync) → [`Coord::append`] (CAS).  A refused CAS cuts the frame
//! off again and **fences** the Chronicle: a refusal means our view of the
//! head is no longer the coordinator's, so this Warden may not write
//! again.  A failure whose outcome is unknown ([`CoordError::outcome_unknown`]:
//! storage, a corrupt row, a lost connection to a remote coordinator)
//! leaves it unknown whether the CAS landed; the frame is kept, the
//! Chronicle is **poisoned** and must be reopened, and recovery against
//! the anchored head settles it either way.
//!
//! # Seal
//!
//! Build the Seal record (stream `Ctl`, as in the model) — its hash is
//! known before anything is written → side by side, write and sync its
//! frame into the segment and make the layer (`@taso-seal-<lsn>`, bound
//! to that hash) → CAS the record, once both are done.  If either fails,
//! the frame is cut and the layer destroyed.
//!
//! **A layer is a Seal only once its record is accepted.**  Accepting the
//! record before the layer exists would let a crash leave an accepted
//! Seal naming a layer that never existed, and a later layer would freeze
//! the wrong state.  Made side by side and accepted after both, a crash
//! leaves at worst a frame the coordinator never accepted, which reopen
//! cuts, and an orphan layer, which recovery recognises exactly: its lsn
//! is past the head, or the accepted record at its lsn has another hash.
//!
//! The Seal's `layer` is its own lsn, because that is what names the
//! layer.  The store's own id for it cannot go into the record: the
//! record's hash is fixed before the layer exists.
//!
//! # Open
//!
//! Opening is a claim of ownership, and a Warden may claim only ownership
//! it has read ([`Claim`]): a restart claims its own (`Mine`: the holder
//! must be this Warden, at whatever epoch it is), a takeover claims the
//! holder it means to fence (`TakeOver { from, epoch }`, what the operator
//! or the daemon read when it decided).  [`Chronicle::open`] first takes a
//! new epoch with [`Coord::transfer_if`] on that claim, so a previous
//! incarnation still alive somewhere is fenced *before* anything is read
//! — and a claim that no longer matches is refused
//! ([`CoordError::OwnershipChanged`]) instead of taking the Vessel back
//! from whoever took it over in the meantime (fencing review 2026-10-17,
//! F1).  Then it recovers the segment against the anchored head; then
//! destroys orphan snapshots and reports accepted Seals whose snapshot is
//! missing ([`Recovery::missing_layers`]).  Those stay in the log, and
//! `last_seal` still comes from the records, but nothing can build on
//! their layer.  Who may take over is decided above this module (the
//! daemon's `takeover`, P2).
//!
//! On one node, a lock file in the Chronicle's directory keeps two
//! processes off the same segment: without it, a fenced writer's frame
//! (and its truncation) could land on top of the new holder's accepted
//! frames before the CAS refuses it.  A lock that looks held is retried
//! briefly before it counts, because a process spawned at the moment the
//! previous holder closed may still hold a copy of its file (see
//! `lock_dir`).
//!
//! An accepted Seal whose layer is missing is detected at open
//! ([`Recovery::missing_layers`]).  If it is the last Seal, the Vessel's
//! files are behind its log: nothing here resets them to an older layer.
//! The Warden rebuilds such a Vessel from the store before it opens it
//! (P4 spec D99, `rebirth.rs`), and [`Chronicle::rollback_to_last_seal`]
//! refuses ([`ChronicleError::BehindItsLog`]) if one is reached all the
//! same.  A Seal's layer and its frame are made side by side, before the
//! record is accepted; a crash between them leaves a frame without a
//! layer or a layer without a frame, and open cuts the one and destroys
//! the other (D96).
//!
//! Normative references: v0.4 §2.1, §5.2, §8.2–8.7; v1.0 §1 (P1), §3.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use taso_core::canon::Canonical;
use taso_core::envelope::{
    BranchId, ChronicleHead, ChronicleId, Envelope, Epoch, HashVal, Lsn, Stream,
};
use taso_core::model::WardenId;
use taso_core::record::{
    GapRecord, LayerRef, Payload, Record, SealRecord, StreamCut, TurnId, Verdict,
};

use crate::coordinator::{Coord, CoordError};
use crate::segment::{self, Frame, Position, Segment, SegmentError};

/// Which ownership an open claims (see the module docs, "Open").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// A restart: the Chronicle is this Warden's, at whatever epoch it is.
    Mine,
    /// A takeover of exactly this ownership, as read before deciding.
    TakeOver {
        /// The holder to fence.
        from: WardenId,
        /// Its epoch.
        epoch: Epoch,
    },
}

impl fmt::Display for Claim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mine => f.write_str("mine"),
            Self::TakeOver { from, epoch } => write!(
                f,
                "takeover from warden {} at epoch {}",
                from.get(),
                epoch.get()
            ),
        }
    }
}

/// File name of the first segment of a Chronicle (base lsn 0).
const SEGMENT_FILE: &str = "seg-00000000000000000000";

/// A segment past this many bytes is closed, and the next append starts
/// a new one at the tail ([`Chronicle::set_roll_at`] changes it).
pub const SEGMENT_MAX: u64 = 64 << 20;

/// Prefix of every segment file name: `seg-<base lsn, 20 digits>`.
const SEGMENT_PREFIX: &str = "seg-";

/// The file name of the segment whose first frame follows `base`.
fn segment_name(base: Lsn) -> String {
    format!("{SEGMENT_PREFIX}{:020}", base.get())
}

/// E3's `seal.framed` is this process's hold and the harness has armed it
/// (`taso_core::hold`'s rule: `TASO_E3_HOLD=seal.framed` and
/// `<TASO_E3_HOLD_DIR>/seal.framed.arm`).  The environment is read once; off,
/// every Seal after the first pays one load and one compare.  Only with
/// the `test-hooks` feature ([`crate::hooks`]): without it, never armed.
fn framed_hold_armed() -> bool {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let name = crate::hooks::env("TASO_E3_HOLD")?;
        (name == "seal.framed").then(|| {
            crate::hooks::env_os("TASO_E3_HOLD_DIR")
                .map_or_else(|| PathBuf::from("/run/taso-e3"), PathBuf::from)
        })
    })
    .as_ref()
    .is_some_and(|dir| dir.join("seal.framed.arm").exists())
}

/// File name of the lock that keeps a second process out.
const LOCK_FILE: &str = "LOCK";

// ── Layers ──────────────────────────────────────────────────────────

/// Error from a layer store.
pub type LayerError = Box<dyn std::error::Error + Send + Sync>;

/// What a [`Layers::snapshot`] leaves to do once it has made the layer:
/// the thaw of a frozen Vessel (the block log), or nothing (a store that
/// freezes nothing, such as the records-only one or a test's).  The Chronicle runs it beside the Seal
/// record's commit and answers the Seal only once both are done (P5, the
/// 50 ms line, bite 2: the seal overlap design of 2026-11-02).
///
/// A thaw is never lost: one dropped without being run runs then, so no
/// path out of a Seal leaves its Vessel frozen.
#[must_use = "a Vessel stays frozen until its thaw runs"]
pub struct Thaw(Option<Box<dyn FnOnce() -> Result<(), LayerError> + Send>>);

impl Thaw {
    /// Nothing to do after the layer.
    pub fn none() -> Self {
        Self(None)
    }
    /// `thaw` is to run after the layer, before the Seal is answered.
    pub fn later(thaw: impl FnOnce() -> Result<(), LayerError> + Send + 'static) -> Self {
        Self(Some(Box::new(thaw)))
    }
    /// Run it here and now.
    pub fn run(mut self) -> Result<(), LayerError> {
        self.0.take().map_or(Ok(()), |f| f())
    }
    /// Start it on a thread of `scope` (none for nothing to do); its
    /// result is [`Thawing::finish`]'s.  The thread holds at E3's
    /// `seal.thawing` first, so a crash can be put exactly where the
    /// record is committed and the Vessel still frozen.
    fn start<'scope>(mut self, scope: &'scope std::thread::Scope<'scope, '_>) -> Thawing<'scope> {
        Thawing(self.0.take().map(|f| {
            scope.spawn(move || {
                taso_core::hold("seal.thawing");
                f()
            })
        }))
    }
}

impl Drop for Thaw {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            let _ = f();
        }
    }
}

impl fmt::Debug for Thaw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Thaw(pending)"
        } else {
            "Thaw(none)"
        })
    }
}

/// A [`Thaw`] running beside the commit.
struct Thawing<'scope>(Option<std::thread::ScopedJoinHandle<'scope, Result<(), LayerError>>>);

impl Thawing<'_> {
    /// Wait for it.
    fn finish(self) -> Result<(), LayerError> {
        match self.0 {
            None => Ok(()),
            Some(h) => h
                .join()
                .unwrap_or_else(|_| Err("the thaw's thread panicked".into())),
        }
    }
}

/// Where Seal layers live: the block log's layers
/// ([`crate::blk::BlkLayers`]).
///
/// Only layers Taso made and bound to a record hash are reported; anything
/// else on the dataset is ignored, never destroyed.
pub trait Layers {
    /// Freeze the current state as the layer for the Seal record at `lsn`
    /// with hash `hash`.  An existing layer at `lsn` is an error.  What is
    /// left to do once the layer exists (a frozen Vessel's thaw) comes
    /// back as a [`Thaw`]; every store says what, none by default (the
    /// lesson of a wrapper that forwards, 2026-10-29).
    fn snapshot(&mut self, lsn: Lsn, hash: HashVal) -> Result<Thaw, LayerError>;
    /// Every Seal layer, as `(lsn, record hash)`, in lsn order.
    fn list(&self) -> Result<Vec<(Lsn, HashVal)>, LayerError>;
    /// Destroy the layer at `lsn`, if it exists.  Used only for orphans:
    /// layers whose record was never accepted.  Called while the Vessel
    /// runs (a Seal whose record failed): must fail fast, never wait on
    /// what a running agent holds.
    fn destroy(&mut self, lsn: Lsn) -> Result<(), LayerError>;
    /// Destroy the orphan layer at `lsn` at open, with nothing running on
    /// the layers.  Where the current state stands on the orphan (the block
    /// log), the store may take it from under the current state, whose own
    /// changes since were never sealed either (F1, 2026-10-28).  The
    /// default is [`Layers::destroy`].
    fn destroy_orphan(&mut self, lsn: Lsn) -> Result<(), LayerError> {
        self.destroy(lsn)
    }
    /// Make the current state the layer at `lsn` again, which must be
    /// bound to `hash`: everything written after it is discarded.  Must
    /// refuse, changing nothing, if a later layer exists; never destroys
    /// one.  Every production store rolls back; a store that cannot says
    /// so here, in its own words, never by inheriting a default.
    fn rollback(&mut self, lsn: Lsn, hash: HashVal) -> Result<(), LayerError>;
    /// How many blocks of the filesystem the last [`Layers::rollback`]
    /// discarded, where the store can count them (the block log: the
    /// branch's own blocks below the Seal); `None` where it cannot (the
    /// records-only store, a test's) or before any rollback.  The Warden names it after a reset (spec
    /// rev. 33, D93 class (i)): an agent's write adds no Chronicle record,
    /// so this count is the only word on it.
    fn discarded_blocks(&self) -> Option<u64> {
        None
    }
    /// Fold the layer at `lsn` into the next layer, if the store can (S-c,
    /// the seal retention design of 2026-11-14).
    /// Nothing reads differently and the layer leaves [`Layers::list`];
    /// its Seal is then in the bucket only.  `Ok(false)` when the layer
    /// stays: the store never folds (the default: a records-only store
    /// has no layers, a test's keeps them), there is no such layer, or
    /// something stands on it (a fork, a view, the current state: the
    /// newest).  The caller decides which layers may go; the store only
    /// refuses what would change a read.
    fn fold(&mut self, lsn: Lsn) -> Result<bool, LayerError> {
        let _ = lsn;
        Ok(false)
    }
}

/// [`Layers`] of a Chronicle that has records only -- a Template's log,
/// a genesis Chronicle, the Warden's own Chronicle.  It never has a Seal
/// layer: a snapshot or a rollback is refused, the list is empty, and a
/// destroy has nothing to do.  The one such store; its sibling for
/// shipping is [`crate::ship::NoSend`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NoLayers;

impl Layers for NoLayers {
    fn snapshot(&mut self, lsn: Lsn, _: HashVal) -> Result<Thaw, LayerError> {
        Err(format!("a records-only Chronicle has no layers (lsn {})", lsn.get()).into())
    }
    fn list(&self) -> Result<Vec<(Lsn, HashVal)>, LayerError> {
        Ok(Vec::new())
    }
    fn destroy(&mut self, _: Lsn) -> Result<(), LayerError> {
        Ok(())
    }
    fn rollback(&mut self, lsn: Lsn, _: HashVal) -> Result<(), LayerError> {
        Err(format!(
            "a records-only Chronicle has no layer to roll back to (lsn {})",
            lsn.get()
        )
        .into())
    }
}

/// Which of a Vessel's Seal layers (`layers`, in lsn order) may be folded
/// away, oldest first: not among the newest `keep` (at least one), the
/// next layer's Seal at or below `shipped`, and not `pinned` (an open
/// Candidate's Seal).  The store may still refuse one (a fork on it).
fn fold_plan(layers: &[Lsn], keep: usize, shipped: Lsn, pinned: &HashSet<Lsn>) -> Vec<Lsn> {
    let old = layers.len().saturating_sub(keep.max(1));
    layers[..old]
        .iter()
        .zip(&layers[1..])
        .take_while(|(_, next)| **next <= shipped)
        .map(|(seal, _)| *seal)
        .filter(|seal| !pinned.contains(seal))
        .collect()
}

// ── Errors and reports ──────────────────────────────────────────────

/// Why a Chronicle operation failed.
#[derive(Debug)]
pub enum ChronicleError {
    /// The coordinator failed (storage or corrupt row) outside an append.
    Coord(CoordError),
    /// The coordinator refused our append.  The frame was cut off and the
    /// Chronicle is now fenced.
    Refused(CoordError),
    /// The local segment failed.
    Segment(SegmentError),
    /// The layer store failed.
    Layer(LayerError),
    /// Another process holds this Chronicle directory.
    Locked(PathBuf),
    /// The coordinator has accepted records but there is no local segment.
    MissingSegment {
        /// The anchored lsn.
        anchored: Lsn,
    },
    /// This Warden lost ownership earlier; it may not write again.
    Fenced,
    /// An earlier append's outcome is unknown; reopen to recover.
    Poisoned,
    /// A Seal's check failed after the layer was frozen; the layer was
    /// destroyed and no Seal record was written.
    CheckFailed(String),
    /// A file in the Chronicle directory is named like a segment but is not
    /// `seg-<20 digits>`.
    BadSegmentName(String),
    /// Two segment files do not join: the later one neither starts where
    /// the earlier one ends nor opens with a Gap record naming exactly the
    /// lost span; or the first one does not start at genesis.
    SegmentsDisagree {
        /// The later segment's base.
        at: Lsn,
        /// What is wrong.
        why: &'static str,
    },
    /// [`restore_log`] found the directory already there.
    StateExists(PathBuf),
    /// The last Seal has no layer on this node: the Vessel's files are
    /// behind its log (P4 spec D99).  Nothing was touched.
    BehindItsLog {
        /// The last Seal in the log.
        last: Position,
        /// The newest Seal layer on the node, if any.
        newest_layer: Option<Lsn>,
    },
    /// A continuation segment exists but its Gap record was never accepted
    /// (a takeover was interrupted).  [`Chronicle::open_after_gap`]
    /// finishes it; a plain open does not.
    GapPending {
        /// The last record kept before the gap.
        kept: Lsn,
        /// The anchored head the continuation starts at.
        head: Lsn,
    },
    /// A local record's payload does not decode.
    Decode {
        /// The record.
        lsn: Lsn,
        /// Why.
        error: taso_core::decode::DecodeError,
    },
    /// A Checkpoint needs the Lineage record, and this log has none.
    NoLineage,
    /// The Seal at `seal` is recorded and accepted, and its Vessel's thaw
    /// failed after it: the Seal stands (it is the Vessel's last), the
    /// Vessel is still frozen, and the Chronicle stops until it is opened
    /// again, which settles the Vessel from that Seal (bite 2, s-c).
    ThawFailed {
        /// The Seal that stands.
        seal: Lsn,
        /// Why the thaw failed.
        why: String,
    },
}

impl fmt::Display for ChronicleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coord(e) => write!(f, "coordinator: {e}"),
            Self::Refused(e) => write!(f, "append refused, chronicle fenced: {e}"),
            Self::Segment(e) => write!(f, "segment: {e}"),
            Self::Layer(e) => write!(f, "layer: {e}"),
            Self::Locked(p) => write!(f, "{} is held by another process", p.display()),
            Self::MissingSegment { anchored } => write!(
                f,
                "coordinator is at lsn {} but there is no local segment",
                anchored.get()
            ),
            Self::Fenced => write!(f, "chronicle is fenced: ownership was lost"),
            Self::Poisoned => write!(f, "chronicle is poisoned: reopen to recover"),
            Self::CheckFailed(why) => write!(f, "seal check failed: {why}"),
            Self::BadSegmentName(n) => write!(f, "{n} is not a segment file name"),
            Self::SegmentsDisagree { at, why } => {
                write!(
                    f,
                    "the segment at lsn {} does not join the one before: {why}",
                    at.get()
                )
            }
            Self::StateExists(p) => write!(f, "{} already exists", p.display()),
            Self::BehindItsLog { last, newest_layer } => write!(
                f,
                "the Vessel's files on this node are behind its log: the last Seal (lsn {}) has no \
                 layer here ({}); its state is not reset to an older Seal, the Vessel is rebuilt \
                 from the store instead (D99)",
                last.lsn.get(),
                match newest_layer {
                    Some(l) => format!("the newest layer is of the Seal at lsn {}", l.get()),
                    None => "no Seal layer is here".to_string(),
                }
            ),
            Self::Decode { lsn, error } => {
                write!(f, "record at lsn {} does not decode: {error}", lsn.get())
            }
            Self::NoLineage => write!(f, "the log has no Lineage record to checkpoint"),
            Self::ThawFailed { seal, why } => write!(
                f,
                "the Seal at lsn {} is recorded; its Vessel's thaw failed after it, so the \
                 Vessel is still frozen ({why}); reopen to settle it from that Seal",
                seal.get()
            ),
            Self::GapPending { kept, head } => write!(
                f,
                "a takeover after a gap ({}..={}) was interrupted; open_after_gap finishes it",
                kept.get() + 1,
                head.get()
            ),
        }
    }
}

impl std::error::Error for ChronicleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Coord(e) | Self::Refused(e) => Some(e),
            Self::Segment(e) => Some(e),
            Self::Layer(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<SegmentError> for ChronicleError {
    fn from(e: SegmentError) -> Self {
        Self::Segment(e)
    }
}

/// What [`Chronicle::open`] did to reach a consistent state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    /// The epoch this Warden now holds.
    pub epoch: Epoch,
    /// The anchored head recovery landed on.
    pub head: ChronicleHead,
    /// What the segment dropped.
    pub segment: segment::Recovery,
    /// Orphan layers destroyed (their records were never accepted).
    pub orphan_layers: Vec<Lsn>,
    /// The last accepted Seal record, if any.
    pub last_seal: Option<Position>,
    /// Accepted Seal records whose layer is not there: lost by hand, or
    /// never received after a rebirth (their `fs` section was not
    /// shipped).  Such a Seal stays in the log but cannot be forked,
    /// succeeded from or published.
    pub missing_layers: Vec<Position>,
    /// If this open continued past a gap: the last record kept and the
    /// head the Chronicle continued from (records in between are lost).
    pub gap: Option<(Position, Position)>,
}

/// What [`Chronicle::prune`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// The Checkpoint record written, if anything was pruned.
    pub checkpoint: Option<Position>,
    /// The segment files removed, oldest first.
    pub removed: Vec<PathBuf>,
}

/// A Seal that was taken and accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The Seal record's position (also its layer's name).
    pub seal: Position,
    /// The anchored head after it.
    pub head: ChronicleHead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Live,
    Fenced,
    Poisoned,
}

// ── Chronicle ───────────────────────────────────────────────────────

/// One Vessel's Chronicle, held by one Warden.
pub struct Chronicle<L: Layers> {
    id: ChronicleId,
    warden: WardenId,
    epoch: Epoch,
    coord: Arc<dyn Coord>,
    /// Older segment files, in order; read-only.
    closed: Vec<Segment>,
    /// The newest segment: the only one written.
    segment: Segment,
    layers: L,
    /// The effects adopted so far (format generation 3, G1): each Seal
    /// record carries the count; kept up to date as records are accepted.
    adoption: crate::summary::Adoption,
    last_seal: Option<Position>,
    /// Accepted Seals whose layer was not there at open.
    missing_layers: HashSet<Lsn>,
    /// Accepted Seals whose layer was folded away (S-c): shipped, and
    /// older than a Seal whose layer is here.  Not a loss: in the bucket.
    in_bucket_only: HashSet<Lsn>,
    health: Health,
    /// Roll to a new segment once the current one has this many bytes.
    roll_at: u64,
    _lock: File,
}

impl<L: Layers> Chronicle<L> {
    /// Register a new Chronicle with `warden` as its first holder and open
    /// it.  `dir` must exist; it holds the segment and the lock.
    pub fn create(
        dir: impl AsRef<Path>,
        coord: Arc<dyn Coord>,
        id: ChronicleId,
        warden: WardenId,
        layers: L,
    ) -> Result<(Self, Recovery), ChronicleError> {
        coord.register(id, warden).map_err(ChronicleError::Coord)?;
        Self::open(dir, coord, id, warden, layers)
    }

    /// Take ownership of an existing Chronicle and recover it, claiming
    /// it as this Warden's own ([`Claim::Mine`]); [`Chronicle::open_as`]
    /// takes any claim.
    ///
    /// In order: lock `dir`; transfer ownership to `warden` on the claim
    /// (new epoch, fences any previous holder; refused if the claim is
    /// stale); open the segment files, the newest one
    /// recovered against the anchored head and every older one read whole
    /// and verified (creating the first if the Chronicle has no records
    /// yet); check that the files join; destroy orphan layers.
    ///
    /// A takeover after a gap that was interrupted is refused
    /// ([`ChronicleError::GapPending`]); [`Chronicle::open_after_gap`]
    /// finishes it.
    pub fn open(
        dir: impl AsRef<Path>,
        coord: Arc<dyn Coord>,
        id: ChronicleId,
        warden: WardenId,
        layers: L,
    ) -> Result<(Self, Recovery), ChronicleError> {
        Self::open_inner(dir.as_ref(), coord, id, warden, layers, false, Claim::Mine)
    }

    /// [`Chronicle::open`] on `claim`.
    pub fn open_as(
        dir: impl AsRef<Path>,
        coord: Arc<dyn Coord>,
        id: ChronicleId,
        warden: WardenId,
        layers: L,
        claim: Claim,
    ) -> Result<(Self, Recovery), ChronicleError> {
        Self::open_inner(dir.as_ref(), coord, id, warden, layers, false, claim)
    }

    /// Take ownership of a Chronicle whose local log may end before the
    /// anchored head (rebirth on another node: the log was rebuilt from the
    /// shipped packs up to the shipped anchor, and the records after it
    /// are lost).
    ///
    /// If the newest local segment ends at the head, this is [`Chronicle::open`].
    /// If it ends before, a new segment is started at the head and a
    /// [`GapRecord`] is appended as its first
    /// record, accepted by the coordinator like any record: the lost
    /// records keep their place in the chain, and history continues from
    /// the head.  Crash-resumable: an interrupted takeover is finished.
    pub fn open_after_gap(
        dir: impl AsRef<Path>,
        coord: Arc<dyn Coord>,
        id: ChronicleId,
        warden: WardenId,
        layers: L,
    ) -> Result<(Self, Recovery), ChronicleError> {
        Self::open_inner(dir.as_ref(), coord, id, warden, layers, true, Claim::Mine)
    }

    /// [`Chronicle::open_after_gap`] on `claim`.
    pub fn open_after_gap_as(
        dir: impl AsRef<Path>,
        coord: Arc<dyn Coord>,
        id: ChronicleId,
        warden: WardenId,
        layers: L,
        claim: Claim,
    ) -> Result<(Self, Recovery), ChronicleError> {
        Self::open_inner(dir.as_ref(), coord, id, warden, layers, true, claim)
    }

    /// The ownership `claim` stands for, for [`Coord::transfer_if`]: a
    /// takeover names it; `Mine` is this Warden at the epoch read now.
    pub fn expected(
        coord: &dyn Coord,
        id: ChronicleId,
        warden: WardenId,
        claim: Claim,
    ) -> Result<(WardenId, Epoch), CoordError> {
        Ok(match claim {
            Claim::Mine => (warden, coord.ownership(id)?.epoch),
            Claim::TakeOver { from, epoch } => (from, epoch),
        })
    }

    fn open_inner(
        dir: &Path,
        coord: Arc<dyn Coord>,
        id: ChronicleId,
        warden: WardenId,
        layers: L,
        continue_gap: bool,
        claim: Claim,
    ) -> Result<(Self, Recovery), ChronicleError> {
        let lock = lock_dir(dir)?;

        let expected =
            Self::expected(coord.as_ref(), id, warden, claim).map_err(ChronicleError::Coord)?;
        let epoch = coord
            .transfer_if(id, warden, expected)
            .map_err(ChronicleError::Coord)?;
        let head = coord.head(id).map_err(ChronicleError::Coord)?;

        let mut files = list_segments(dir)?;
        // A newest file shorter than a header is a segment whose create
        // stopped midway: it held no frame, and the log ends in the file
        // before it (audit 2026-11-09, A7).  The only file of a log that
        // has records is not one: that is a damaged log, refused below.
        if let Some(last) = files.last() {
            if (files.len() > 1 || head.lsn == Lsn::new(0))
                && Segment::is_stub(last).map_err(SegmentError::Io)?
            {
                std::fs::remove_file(last).map_err(SegmentError::Io)?;
                std::fs::File::open(dir)
                    .and_then(|d| d.sync_all())
                    .map_err(SegmentError::Io)?;
                files.pop();
            }
        }
        let (closed, segment, seg_recovery) = match files.split_last() {
            None if head.lsn == Lsn::new(0) => {
                let seg = Segment::create(dir.join(SEGMENT_FILE), id, Position::GENESIS)?;
                (Vec::new(), seg, segment::Recovery::default())
            }
            None => return Err(ChronicleError::MissingSegment { anchored: head.lsn }),
            Some((last, older)) => {
                let mut closed = older
                    .iter()
                    .map(Segment::open_closed)
                    .collect::<Result<Vec<_>, _>>()?;
                let local = Segment::peek_tail(last)?;
                if continue_gap && local.lsn < head.lsn {
                    // The head's records are not here.  Cut any torn tail,
                    // close this file, and start the continuation at the head.
                    let at = ChronicleHead {
                        lsn: local.lsn,
                        hash: local.hash,
                        epoch,
                    };
                    let (_, rec) = Segment::open(last, at)?;
                    closed.push(Segment::open_closed(last)?);
                    let seg = Segment::create(
                        dir.join(segment_name(head.lsn)),
                        id,
                        Position::from(head),
                    )?;
                    (closed, seg, rec)
                } else {
                    let (seg, rec) = Segment::open(last, head)?;
                    (closed, seg, rec)
                }
            }
        };
        for seg in closed.iter().chain(std::iter::once(&segment)) {
            if seg.chronicle() != id {
                return Err(ChronicleError::SegmentsDisagree {
                    at: seg.base().lsn,
                    why: "another Chronicle's segment",
                });
            }
        }
        // Older segments may have been pruned: then the first one starts
        // after genesis, at or below the shipped anchor (only shipped
        // records are pruned), and a Checkpoint in what is left stands for
        // what is gone.
        let first_base = closed.first().unwrap_or(&segment).base();
        let pruned = first_base != Position::GENESIS;
        if pruned {
            let shipped = coord.shipped(id).map_err(ChronicleError::Coord)?;
            if first_base.lsn > shipped.lsn {
                return Err(ChronicleError::SegmentsDisagree {
                    at: first_base.lsn,
                    why: "the first segment starts after genesis, past what was shipped",
                });
            }
            let has_checkpoint =
                closed
                    .iter()
                    .chain(std::iter::once(&segment))
                    .try_fold(false, |found, seg| {
                        Ok::<bool, ChronicleError>(found || seg.frames()?.iter().any(is_checkpoint))
                    })?;
            if !has_checkpoint {
                return Err(ChronicleError::SegmentsDisagree {
                    at: first_base.lsn,
                    why: "the first segment starts after genesis and no Checkpoint stands for what is gone",
                });
            }
        }
        let pending = check_joints(&closed, &segment, pruned)?;

        let mut chronicle = Self {
            id,
            warden,
            epoch,
            coord,
            closed,
            segment,
            layers,
            last_seal: None,
            adoption: crate::summary::Adoption::default(),
            missing_layers: HashSet::new(),
            in_bucket_only: HashSet::new(),
            health: Health::Live,
            roll_at: SEGMENT_MAX,
            _lock: lock,
        };
        let mut gap = None;
        if let Some(kept) = pending {
            let resumes = chronicle.segment.base();
            if !continue_gap {
                return Err(ChronicleError::GapPending {
                    kept: kept.lsn,
                    head: resumes.lsn,
                });
            }
            // Only what was shipped may be kept: rebirth rebuilds the log
            // from the packs up to the shipped anchor, which the fenced
            // previous holder can no longer move.
            if chronicle.coord.shipped(id).map_err(ChronicleError::Coord)? != kept {
                return Err(ChronicleError::SegmentsDisagree {
                    at: resumes.lsn,
                    why: "the log kept before the gap does not end at the shipped anchor",
                });
            }
            chronicle.append(
                Stream::Ctl,
                Payload::Gap(GapRecord {
                    kept: kept.lsn,
                    kept_hash: kept.hash,
                    resumes: resumes.lsn,
                    resumes_hash: resumes.hash,
                }),
            )?;
            gap = Some((kept, resumes));
        }

        // Accepted Seal records, in lsn order, across every local segment;
        // if older segments were pruned, the last Seal before the newest
        // Checkpoint comes from it.
        let frames = chronicle.frames()?;
        let local_from = frames.first().map_or(Lsn::new(1), |f| f.envelope.lsn);
        let mut seals: Vec<Position> = frames
            .iter()
            .filter(|f| {
                f.envelope.stream == Stream::Ctl
                    && matches!(Payload::decode(&f.payload), Ok(Payload::Seal(_)))
            })
            .map(|f| Position {
                lsn: f.envelope.lsn,
                hash: f.envelope.hash,
            })
            .collect();
        let summary = crate::summary::Summary::of(&frames)
            .map_err(|(lsn, error)| ChronicleError::Decode { lsn, error })?;
        chronicle.adoption = summary.adoption;
        if let Some(cs) = summary.seal {
            if !seals.iter().any(|p| p.lsn == cs.lsn) {
                seals.insert(
                    0,
                    Position {
                        lsn: cs.lsn,
                        hash: cs.hash,
                    },
                );
            }
        }
        let by_lsn: HashMap<Lsn, HashVal> = seals.iter().map(|p| (p.lsn, p.hash)).collect();

        let mut orphan_layers = Vec::new();
        let mut present = HashSet::new();
        // A layer is a Seal's iff the accepted Seal record at its lsn has
        // its hash.  Past the head there is no accepted record, so that
        // case is covered too.
        for (lsn, hash) in chronicle.layers.list().map_err(ChronicleError::Layer)? {
            if by_lsn.get(&lsn) == Some(&hash) {
                present.insert(lsn);
            } else if lsn < local_from {
                // Its record was pruned with its segment; it was judged
                // when it was taken.  Kept, not judged again.
            } else {
                chronicle
                    .layers
                    .destroy_orphan(lsn)
                    .map_err(ChronicleError::Layer)?;
                orphan_layers.push(lsn);
            }
        }
        // The other way round: a Seal record whose layer is not there.  A
        // shipped one older than a Seal whose layer is here was folded away
        // (S-c, F-1 (a), decided 2026-11-14): its content is in the bucket
        // and in the newer layers, so it is no loss of the state, and only
        // a fork from it is refused.  The rest is missing, as before.
        let newest_present = seals.iter().rev().find(|p| present.contains(&p.lsn));
        let shipped = match newest_present {
            Some(_) => {
                chronicle
                    .coord
                    .shipped(id)
                    .map_err(ChronicleError::Coord)?
                    .lsn
            }
            None => Lsn::new(0),
        };
        let (in_bucket, missing_layers): (Vec<Position>, Vec<Position>) = seals
            .iter()
            .filter(|p| !present.contains(&p.lsn))
            .copied()
            .partition(|p| newest_present.is_some_and(|n| p.lsn < n.lsn) && p.lsn <= shipped);
        chronicle.in_bucket_only = in_bucket.iter().map(|p| p.lsn).collect();
        let last_seal = seals.last().copied();
        chronicle.last_seal = last_seal;
        chronicle.missing_layers = missing_layers.iter().map(|p| p.lsn).collect();
        let head = chronicle.coord.head(id).map_err(ChronicleError::Coord)?;
        let recovery = Recovery {
            epoch,
            head,
            segment: seg_recovery,
            orphan_layers,
            last_seal,
            missing_layers,
            gap,
        };
        Ok((chronicle, recovery))
    }

    /// Append one record: segment (fsync), then CAS.
    pub fn append(
        &mut self,
        stream: Stream,
        payload: Payload,
    ) -> Result<ChronicleHead, ChronicleError> {
        self.ready()?;
        let rec = self.next_record(stream, payload);
        self.commit(&rec)
    }

    /// Append consecutive records together: one segment write and fsync,
    /// one CAS ([`Coord::append_batch`]).  All are accepted or none: a
    /// refusal cuts them all and fences, an unknown outcome poisons.
    pub fn append_batch(
        &mut self,
        records: Vec<(Stream, Payload)>,
    ) -> Result<ChronicleHead, ChronicleError> {
        self.ready()?;
        let mut tail = self.segment.tail();
        let recs: Vec<Record> = records
            .into_iter()
            .map(|(stream, payload)| {
                let r = Record::new(
                    self.id,
                    BranchId::TRUNK,
                    self.epoch,
                    stream,
                    tail.lsn.next(),
                    tail.hash,
                    payload,
                );
                tail = Position {
                    lsn: r.envelope.lsn,
                    hash: r.envelope.hash,
                };
                r
            })
            .collect();
        if recs.is_empty() {
            return self.coord.head(self.id).map_err(ChronicleError::Coord);
        }
        self.commit_all(&recs)
    }

    /// Take a Seal: snapshot the layer bound to the Seal record's hash,
    /// then append and CAS the record.  On failure the snapshot is
    /// destroyed, unless the outcome is unknown (poisoned), in which case
    /// recovery decides.
    pub fn seal(
        &mut self,
        cut: StreamCut,
        verdict: Verdict,
        ledger_pos: Lsn,
        turn: TurnId,
    ) -> Result<Sealed, ChronicleError> {
        self.seal_checked(cut, verdict, ledger_pos, turn, || Ok(()))
    }

    /// Like [`Chronicle::seal`], with `check` run after the layer is frozen
    /// and before the Seal record is written.  If it fails, the layer is
    /// destroyed and there is no Seal — a frozen layer is a Seal only once
    /// its record is accepted.  Phase 1 uses this to refuse a Seal whose
    /// database moved after the harness said it was quiescent.
    pub fn seal_checked(
        &mut self,
        cut: StreamCut,
        verdict: Verdict,
        ledger_pos: Lsn,
        turn: TurnId,
        check: impl FnOnce() -> Result<(), String>,
    ) -> Result<Sealed, ChronicleError> {
        self.seal_made(cut, verdict, ledger_pos, turn, None, check)
    }

    /// A Seal whose layer is not a snapshot of the current state but made
    /// by `make(lsn, hash)`, which must leave the layer for the Seal record
    /// at `lsn` with hash `hash` (as [`Layers::snapshot`] would): a
    /// promotion's adoption, the child's state received as this Vessel's
    /// (P3 close-out C7).  Everything else is a Seal's: layer first, then
    /// the record; a layer whose record is not accepted is an orphan,
    /// destroyed now or by the next open.
    pub fn seal_with_layer(
        &mut self,
        cut: StreamCut,
        verdict: Verdict,
        ledger_pos: Lsn,
        turn: TurnId,
        make: impl FnOnce(Lsn, HashVal) -> Result<(), LayerError>,
    ) -> Result<Sealed, ChronicleError> {
        self.seal_made(cut, verdict, ledger_pos, turn, Some(Box::new(make)), || {
            Ok(())
        })
    }

    #[allow(clippy::type_complexity)]
    fn seal_made(
        &mut self,
        cut: StreamCut,
        verdict: Verdict,
        ledger_pos: Lsn,
        turn: TurnId,
        make: Option<Box<dyn FnOnce(Lsn, HashVal) -> Result<(), LayerError> + '_>>,
        check: impl FnOnce() -> Result<(), String>,
    ) -> Result<Sealed, ChronicleError> {
        self.ready()?;
        let _total = crate::timing::span("seal.total");
        self.roll_if_full()?;
        let before = self.segment.tail();
        let lsn = before.lsn.next();
        let rec = self.next_record(
            Stream::Ctl,
            Payload::Seal(SealRecord {
                parent: self.last_seal.map(|p| p.hash),
                cut,
                layer: LayerRef::new(lsn.get()),
                verdict,
                ledger_pos,
                turn,
                adopted: self.adoption.adopted,
            }),
        );
        let hash = rec.envelope.hash;
        // The record's frame is written and synced into the segment beside
        // the layer, not after it (P5, the next lever after s-g: on the bare-metal node
        // the segment's fsync was 8 ms of a 35 ms Seal at P=64).  What
        // accepts the Seal is the CAS below, which still waits for both; a
        // crash before it leaves a frame on disk the coordinator never
        // accepted, which reopen cuts (`unaccepted_frames`), and at most an
        // orphan layer, which reopen destroys, as after a crash between the
        // layer and the CAS before this change.
        let payload = rec.payload.canon_bytes();
        let (made, framed) = {
            let (layers, segment) = (&mut self.layers, &mut self.segment);
            let frame = [(&rec.envelope, payload.as_slice())];
            let mut write_frame = move || {
                let _t = crate::timing::span("seal.frame");
                segment.append_batch(&frame)
            };
            let make_layer = move || {
                let _t = crate::timing::span("seal.snapshot");
                match make {
                    None => layers.snapshot(lsn, hash),
                    // A promotion's adoption: nothing frozen to thaw (s-e).
                    Some(make) => make(lsn, hash).map(|()| Thaw::none()),
                }
            };
            if framed_hold_armed() {
                // E3 only (seal.framed): in order, so the cut finds the frame
                // synced and no layer yet, every time.  Never on a bench.
                let framed = write_frame();
                if framed.is_ok() {
                    taso_core::hold("seal.framed");
                }
                (make_layer(), framed)
            } else {
                std::thread::scope(|scope| {
                    let framing = scope.spawn(write_frame);
                    let made = make_layer();
                    (made, framing.join().expect("the frame's thread panicked"))
                })
            }
        };
        let thaw = match (made, framed) {
            (Ok(thaw), Ok(_)) => thaw,
            (made, framed) => {
                // Either failed: the frame (if written) is cut, the layer
                // (if any) is an orphan of a failed Seal, destroyed or the
                // Chronicle stops (destroying an absent layer is nothing),
                // and a frozen Vessel thaws as the Thaw is dropped.
                if framed.is_ok() && self.segment.truncate_to(before.lsn).is_err() {
                    // The frame is on disk but unaccepted; reopen cuts it.
                    self.health = Health::Poisoned;
                }
                let err = match (made, framed) {
                    (Err(e), _) => ChronicleError::Layer(e),
                    // The layer was made: thaw before saying why it failed
                    // (a failed thaw is the urgent one, as below).
                    (Ok(thaw), Err(e)) => match thaw.run() {
                        Err(t) => ChronicleError::Layer(t),
                        Ok(()) => e.into(),
                    },
                    (Ok(_), Ok(_)) => unreachable!("one of the two failed"),
                };
                self.drop_orphan(lsn);
                return Err(err);
            }
        };
        // The layer exists.  The thaw (the kernel's, on the Vessel's own
        // filesystem) and the check and commit (this Chronicle's segment and
        // the coordinator) need nothing of each other, so they run side by
        // side, and the Seal is answered only once both are done: the agent
        // sees no difference (bite 2).  A crash can now also leave the
        // record accepted with the Vessel still frozen; the next open
        // settles from that Seal, as after any crash (D92).
        let (checked, committed, thawed) = std::thread::scope(|scope| {
            let thawing = thaw.start(scope);
            let checked = check();
            let committed = checked.is_ok().then(|| {
                taso_core::hold("seal.recorded");
                self.accept_all(
                    std::slice::from_ref(&rec),
                    std::slice::from_ref(&payload),
                    before,
                )
            });
            (checked, committed, thawing.finish())
        });
        match (checked, committed, thawed) {
            (Ok(()), Some(Ok(head)), Ok(())) => {
                let seal = Position { lsn, hash };
                self.last_seal = Some(seal);
                Ok(Sealed { seal, head })
            }
            (Ok(()), Some(Ok(_)), Err(why)) => {
                // s-c: the record is accepted, so the Seal stands and is the
                // Vessel's last; the Vessel is still frozen, so nothing more
                // may run on it.  The Chronicle stops (as when an orphan
                // cannot be destroyed) and the next open settles from here.
                self.last_seal = Some(Position { lsn, hash });
                self.health = Health::Poisoned;
                Err(ChronicleError::ThawFailed {
                    seal: lsn,
                    why: why.to_string(),
                })
            }
            (Err(why), _, thawed) => {
                // The frame was written beside the layer: cut it, as a
                // refusal would (reopen would, if this fails).
                if self.segment.truncate_to(before.lsn).is_err() {
                    self.health = Health::Poisoned;
                }
                self.drop_orphan(lsn);
                // A failed thaw is the urgent one (the Vessel is still
                // frozen), as it was when the thaw came before the check.
                Err(match thawed {
                    Ok(()) => ChronicleError::CheckFailed(why),
                    Err(t) => ChronicleError::Layer(t),
                })
            }
            (Ok(()), Some(Err(e)), _) => {
                // The record was not accepted: the layer is an orphan, as
                // before.  The commit's error is the one returned, failed
                // thaw or not: it fences or poisons the Chronicle, which
                // stops the run either way.
                if self.health != Health::Poisoned {
                    self.drop_orphan(lsn);
                }
                Err(e)
            }
            (Ok(()), None, _) => unreachable!("a passed check always commits"),
        }
    }

    /// Destroy the layer of a Seal whose record was not accepted, while the
    /// Vessel runs.  If that fails (on the block log it always does: the
    /// state stands on it), stop: a later Seal would stand on the orphan
    /// and no open could take it away.  The next open destroys it
    /// ([`Layers::destroy_orphan`]), as PostgreSQL recovers what it could
    /// not clean up while running (F1, 2026-10-28).
    fn drop_orphan(&mut self, lsn: Lsn) {
        if self.layers.destroy(lsn).is_err() {
            self.health = Health::Poisoned;
        }
    }

    /// The Chronicle's id.
    pub fn id(&self) -> ChronicleId {
        self.id
    }

    /// The epoch this Warden holds.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The effect obligations the coordinator counts as open for this
    /// Chronicle, ascending by op id (P4 spec §1.5).  The coordinator
    /// derives them from the effect records it accepted and knows nothing
    /// of gaps, so the answer may name an op this log no longer holds
    /// (D100); the ledger asks at every open.
    pub fn counted_obligations(&self) -> Result<Vec<u64>, CoordError> {
        self.coord.obligations(self.id)
    }

    /// The local tail (equal to the anchored head while live).
    pub fn tail(&self) -> Position {
        self.segment.tail()
    }

    /// The last accepted Seal.
    pub fn last_seal(&self) -> Option<Position> {
        self.last_seal
    }

    /// Whether the accepted Seal at `seal` had no layer when this
    /// Chronicle was opened (see [`Recovery::missing_layers`]).
    pub fn layer_missing(&self, seal: Lsn) -> bool {
        self.missing_layers.contains(&seal)
    }

    /// Whether the accepted Seal at `seal` had its layer folded away when
    /// this Chronicle was opened: shipped, so in the bucket only (S-c).
    /// Not a loss, so not in [`Recovery::missing_layers`]; a fork from it
    /// is refused all the same (R-a: a fork starts from the newest Seal).
    pub fn in_bucket_only(&self, seal: Lsn) -> bool {
        self.in_bucket_only.contains(&seal)
    }

    /// How many accepted Seals had their layer folded away at open.
    pub fn seals_in_bucket_only(&self) -> usize {
        self.in_bucket_only.len()
    }

    /// Fold away the layers of old Seals this node no longer needs (S-c,
    /// the seal retention design of 2026-11-14), at most `max`
    /// of them, oldest first.  A Seal's layer folds into the next one only
    /// when it is not among the newest `keep` layers, the next Seal is
    /// shipped (so both are in the bucket and the next one's pack is
    /// made), and no open Candidate names it (the coordinator's open
    /// work).  The store refuses one a fork or a view stands on.  Nothing
    /// is folded if the coordinator cannot answer.  Returns how many were.
    pub fn fold_old_seals(&mut self, keep: usize, max: usize) -> Result<usize, ChronicleError> {
        let layers = self.layers.list().map_err(ChronicleError::Layer)?;
        if layers.len() <= keep.max(1) || max == 0 {
            return Ok(0);
        }
        let shipped = self
            .coord
            .shipped(self.id)
            .map_err(ChronicleError::Coord)?
            .lsn;
        let pinned: HashSet<Lsn> = self
            .coord
            .open_work(self.id)
            .map_err(ChronicleError::Coord)?
            .into_iter()
            .filter_map(|(_, r)| match r {
                taso_core::coordlog::Submitted::Contract(
                    taso_core::contract::ContractRecord::Candidate(c),
                ) => Some(c.seal.lsn),
                _ => None,
            })
            .collect();
        let lsns: Vec<Lsn> = layers.iter().map(|(l, _)| *l).collect();
        let mut folded = 0;
        for seal in fold_plan(&lsns, keep, shipped, &pinned) {
            if self.layers.fold(seal).map_err(ChronicleError::Layer)? {
                self.in_bucket_only.insert(seal);
                folded += 1;
                if folded == max {
                    break;
                }
            }
        }
        Ok(folded)
    }

    /// Roll the state back to the last Seal, discarding everything
    /// written after it (a restart resumes from a Seal, as a rebirth
    /// does).  Returns that Seal, or `None` if no Seal was taken yet
    /// (nothing is touched).
    ///
    /// The last Seal's layer must be here.  If it is not, the Vessel's
    /// files are behind its log and this refuses, touching nothing
    /// ([`ChronicleError::BehindItsLog`]): the state is never reset to an
    /// older Seal's layer, which would leave the agent told one turn and
    /// holding another's files.  Such a Vessel is rebuilt from the store
    /// (D99; D&D C-a (a), 2026-11-25: one way to recover).  After open
    /// every layer left is a Seal's (orphans are destroyed), so a layer
    /// past the last Seal is an inconsistency and refused, as is a fenced
    /// or poisoned Chronicle.  Nothing is appended: the log is not state.
    pub fn rollback_to_last_seal(&mut self) -> Result<Option<Position>, ChronicleError> {
        self.ready()?;
        let Some(last) = self.last_seal else {
            return Ok(None);
        };
        let layers = self.layers.list().map_err(ChronicleError::Layer)?;
        let newest = layers.last().copied();
        let Some((lsn, hash)) = newest.filter(|(l, _)| *l >= last.lsn) else {
            return Err(ChronicleError::BehindItsLog {
                last,
                newest_layer: newest.map(|(l, _)| l),
            });
        };
        if lsn > last.lsn {
            return Err(ChronicleError::Layer(
                format!(
                    "layer {} is past the last Seal {}: not rolling back",
                    lsn.get(),
                    last.lsn.get()
                )
                .into(),
            ));
        }
        if lsn == last.lsn && hash != last.hash {
            return Err(ChronicleError::Layer(
                format!("layer {} is not bound to the last Seal's record", lsn.get()).into(),
            ));
        }
        self.layers
            .rollback(lsn, hash)
            .map_err(ChronicleError::Layer)?;
        Ok(Some(Position { lsn, hash }))
    }

    /// The newest local segment: the one being written.
    pub fn segment(&self) -> &Segment {
        &self.segment
    }

    /// The coordinator this Chronicle commits through.
    pub(crate) fn coord(&self) -> &Arc<dyn Coord> {
        &self.coord
    }

    /// The Warden holding it.
    pub(crate) fn warden(&self) -> WardenId {
        self.warden
    }

    /// The local frame at `lsn`, if a local segment holds it (one read).
    pub fn frame(&self, lsn: Lsn) -> Result<Option<Frame>, SegmentError> {
        match self
            .segments()
            .into_iter()
            .rev()
            .find(|s| s.base().lsn < lsn && lsn <= s.tail().lsn)
        {
            Some(s) => s.frame(lsn),
            None => Ok(None),
        }
    }

    /// Every local segment, oldest first; the last is the one written.
    pub fn segments(&self) -> Vec<&Segment> {
        self.closed
            .iter()
            .chain(std::iter::once(&self.segment))
            .collect()
    }

    /// Every local record, oldest first, across all segment files.  After
    /// a gap the records jump from the kept lsn to the Gap record.
    pub fn frames(&self) -> Result<Vec<Frame>, SegmentError> {
        let mut out = Vec::new();
        for seg in self.closed.iter().chain(std::iter::once(&self.segment)) {
            out.extend(seg.frames()?);
        }
        Ok(out)
    }

    /// The layer store.
    pub fn layers(&self) -> &L {
        &self.layers
    }

    /// Remove the oldest local segment files that are no longer needed
    /// here, keeping the newest `keep_closed` closed ones (decision 1,
    /// 2026-10-16).
    ///
    /// A closed segment may go only when every record in it is at or
    /// below the shipped anchor: it is in the store, and a rebirth reads it
    /// from there.  Before any file goes, a Checkpoint record is appended
    /// and accepted: it carries what the readers need from the records
    /// before it ([`crate::summary`]), so they read from it instead.  Files
    /// are removed oldest first, so what is left is always a contiguous
    /// suffix of the log, which [`Chronicle::open`] accepts.  A crash
    /// anywhere leaves either nothing removed or a suffix with its
    /// Checkpoint.  Nothing to remove: nothing is written.
    pub fn prune(&mut self, keep_closed: usize) -> Result<Pruned, ChronicleError> {
        self.ready()?;
        if self.closed.len() <= keep_closed {
            return Ok(Pruned::default());
        }
        let shipped = self.coord.shipped(self.id).map_err(ChronicleError::Coord)?;
        let removable = |closed: &[Segment]| {
            closed[..closed.len().saturating_sub(keep_closed)]
                .iter()
                .take_while(|seg| seg.tail().lsn <= shipped.lsn)
                .count()
        };
        if removable(&self.closed) == 0 {
            return Ok(Pruned::default());
        }
        let summary = crate::summary::Summary::of(&self.frames()?)
            .map_err(|(lsn, error)| ChronicleError::Decode { lsn, error })?;
        let checkpoint = summary.checkpoint().ok_or(ChronicleError::NoLineage)?;
        let head = self.append(Stream::Ctl, Payload::Checkpoint(Box::new(checkpoint)))?;
        // Counted again: the Checkpoint's own append may have rolled.
        let n = removable(&self.closed);
        let mut removed = Vec::with_capacity(n);
        for _ in 0..n {
            let path = self.closed[0].path().to_path_buf();
            std::fs::remove_file(&path)
                .map_err(|e| ChronicleError::Segment(SegmentError::Io(e)))?;
            self.closed.remove(0);
            removed.push(path);
        }
        if let Some(dir) = removed.last().and_then(|p| p.parent()) {
            File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| ChronicleError::Segment(SegmentError::Io(e)))?;
        }
        Ok(Pruned {
            checkpoint: Some(Position {
                lsn: head.lsn,
                hash: head.hash,
            }),
            removed,
        })
    }

    /// Roll to a new segment file once the current one reaches `bytes`
    /// (default [`SEGMENT_MAX`]).
    pub fn set_roll_at(&mut self, bytes: u64) {
        self.roll_at = bytes.max(1);
    }

    /// True once ownership was lost.
    pub fn is_fenced(&self) -> bool {
        self.health == Health::Fenced
    }

    /// True once an operation's outcome is unknown: every later one is
    /// refused until the Chronicle is opened again (see the module docs).
    pub fn is_poisoned(&self) -> bool {
        self.health == Health::Poisoned
    }

    // ── internals ───────────────────────────────────────────────────

    /// Close a full segment and start the next at its tail.  Only called
    /// while live, so every frame in the old file is accepted: it opens
    /// later as a complete closed segment, and the new one joins it end to
    /// start.  A crash right after the new file is created leaves an empty
    /// newest segment based at the head, which opens as usual; one during
    /// its creation leaves nothing under a segment's name
    /// ([`Segment::create`]).
    fn roll_if_full(&mut self) -> Result<(), ChronicleError> {
        if self.segment.is_empty() || self.segment.bytes() < self.roll_at {
            return Ok(());
        }
        let tail = self.segment.tail();
        let dir = self
            .segment
            .path()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let next = Segment::create(dir.join(segment_name(tail.lsn)), self.id, tail)?;
        let old = std::mem::replace(&mut self.segment, next);
        self.closed.push(old);
        Ok(())
    }

    fn ready(&self) -> Result<(), ChronicleError> {
        match self.health {
            Health::Live => Ok(()),
            Health::Fenced => Err(ChronicleError::Fenced),
            Health::Poisoned => Err(ChronicleError::Poisoned),
        }
    }

    fn next_record(&self, stream: Stream, payload: Payload) -> Record {
        let tail = self.segment.tail();
        Record::new(
            self.id,
            BranchId::TRUNK,
            self.epoch,
            stream,
            tail.lsn.next(),
            tail.hash,
            payload,
        )
    }

    /// Segment append (fsync), then CAS; on refusal cut the frame off and
    /// fence; on coordinator failure poison.
    fn commit(&mut self, rec: &Record) -> Result<ChronicleHead, ChronicleError> {
        self.commit_all(std::slice::from_ref(rec))
    }

    /// [`Chronicle::commit`] for consecutive records: one segment write and
    /// fsync, one CAS for all of them.  On refusal every one is cut.
    fn commit_all(&mut self, recs: &[Record]) -> Result<ChronicleHead, ChronicleError> {
        let _t = crate::timing::span("append.total");
        self.roll_if_full()?;
        let before = self.segment.tail();
        let payloads: Vec<Vec<u8>> = recs.iter().map(|r| r.payload.canon_bytes()).collect();
        let frames: Vec<(&Envelope, &[u8])> = recs
            .iter()
            .zip(&payloads)
            .map(|(r, p)| (&r.envelope, p.as_slice()))
            .collect();
        self.segment.append_batch(&frames)?;
        self.accept_all(recs, &payloads, before)
    }

    /// The coordinator's CAS for records whose frames are in the segment
    /// already (from `before` on).  On refusal every one is cut.
    fn accept_all(
        &mut self,
        recs: &[Record],
        payloads: &[Vec<u8>],
        before: Position,
    ) -> Result<ChronicleHead, ChronicleError> {
        let envelopes: Vec<Envelope> = recs.iter().map(|r| r.envelope).collect();
        // The coordinator derives obligations from the Effect records'
        // bytes (P4 spec D33): they go with the CAS.
        let effects: Vec<Vec<u8>> = recs
            .iter()
            .zip(payloads)
            .filter(|(r, _)| r.envelope.stream == Stream::Effect)
            .map(|(_, p)| p.clone())
            .collect();
        let cas = crate::timing::span("append.cas");
        let accepted = if envelopes.len() == 1 && effects.is_empty() {
            self.coord.append(self.warden, &envelopes[0])
        } else {
            self.coord
                .append_batch_with(self.warden, &envelopes, &effects)
        };
        drop(cas);
        match accepted {
            Ok(head) => {
                for r in recs {
                    self.adoption.see(r.envelope.stream, &r.payload);
                }
                Ok(head)
            }
            // The CAS may have landed: keep the frame, let reopen decide.
            Err(e) if e.outcome_unknown() => {
                self.health = Health::Poisoned;
                Err(ChronicleError::Coord(e))
            }
            Err(e) => {
                self.health = Health::Fenced;
                if self.segment.truncate_to(before.lsn).is_err() {
                    // The frame is on disk but unaccepted; reopen cuts it.
                    self.health = Health::Poisoned;
                }
                Err(ChronicleError::Refused(e))
            }
        }
    }
}

/// How long [`lock_dir`] keeps retrying a lock that looks held.
const LOCK_WAIT: Duration = Duration::from_millis(500);

/// Take an exclusive lock on `dir/LOCK`, held for the Chronicle's life.
///
/// The lock (`flock`) belongs to the open file, not the process.  When
/// any thread spawns a process (`runc`, `mount`), the child holds copies of
/// every open file from the fork until it execs; all of them are
/// close-on-exec, so that hold ends within microseconds to milliseconds.
/// A lock dropped in that window still looks held, and a Vessel reopened
/// right after closing would be refused although nobody owns it.  So a
/// held lock is retried with short sleeps for up to [`LOCK_WAIT`] before
/// it counts as [`ChronicleError::Locked`].  A real second holder is
/// still refused, only not at once.
fn lock_dir(dir: &Path) -> Result<File, ChronicleError> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| ChronicleError::Segment(SegmentError::Io(e)))?;
    let start = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::WouldBlock) => return Err(ChronicleError::Locked(path)),
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(ChronicleError::Segment(SegmentError::Io(e)))
            }
        }
    }
}

/// Every valid frame in the Chronicle directory `dir`, oldest first,
/// read without writing anything and without the coordinator: no file is
/// opened for writing, a torn tail is ignored rather than cut, and
/// records past the anchored head are included.  For inspection (the gate
/// harness reads both nodes' logs this way); the joints and the chain are
/// for the caller to judge.
pub fn read_log(dir: &Path) -> Result<Vec<Frame>, ChronicleError> {
    let mut frames = Vec::new();
    let mut files = list_segments(dir)?;
    // A half-made newest file holds no frame (see `open_inner`); it is
    // left in place here, where nothing is written.
    if let Some(last) = files.last() {
        if files.len() > 1 && Segment::is_stub(last).map_err(SegmentError::Io)? {
            files.pop();
        }
    }
    for path in files {
        frames.extend(Segment::open_read_only(&path)?.frames()?);
    }
    Ok(frames)
}

/// Write a Chronicle's log into the new directory `dir` from `frames`:
/// oldest first, from genesis, jumping only at Gap records, as
/// [`crate::pack::Packs::chain`] returns them (rebirth, v1.0 §1 P2).
///
/// The files are what a Warden would have written: `seg-0` from genesis,
/// and at every jump a new file based at the Gap's `resumes` (the lsn
/// before it and its `prev`), so [`Chronicle::open_after_gap`] checks the
/// joints exactly as on any node.  Nothing here is trusted: the open
/// re-verifies every frame and the joints.
///
/// Written into `<dir>.restore` first (removed if left from a crash) and
/// renamed into place, so `dir` either does not exist or is complete.
/// Refuses if `dir` exists.
pub fn restore_log(dir: &Path, id: ChronicleId, frames: &[Frame]) -> Result<(), ChronicleError> {
    let io = |e| ChronicleError::Segment(SegmentError::Io(e));
    if dir.exists() {
        return Err(ChronicleError::StateExists(dir.to_path_buf()));
    }
    let mut tmp = dir.as_os_str().to_owned();
    tmp.push(".restore");
    let tmp = PathBuf::from(tmp);
    if tmp.exists() {
        std::fs::remove_dir_all(&tmp).map_err(io)?;
    }
    std::fs::create_dir_all(&tmp).map_err(io)?;
    let mut seg = Segment::create(tmp.join(SEGMENT_FILE), id, Position::GENESIS)?;
    let mut run: Vec<&Frame> = Vec::new();
    let flush = |seg: &mut Segment, run: &mut Vec<&Frame>| -> Result<(), ChronicleError> {
        for chunk in run.chunks(1024) {
            let batch: Vec<(&Envelope, &[u8])> = chunk
                .iter()
                .map(|f| (&f.envelope, f.payload.as_slice()))
                .collect();
            seg.append_batch(&batch)?;
        }
        run.clear();
        Ok(())
    };
    let mut tail = Position::GENESIS;
    for f in frames {
        if f.envelope.lsn != tail.lsn.next() {
            // A Gap record: the next file starts where it resumes.
            flush(&mut seg, &mut run)?;
            let base = Position {
                lsn: Lsn::new(f.envelope.lsn.get().saturating_sub(1)),
                hash: f.envelope.prev,
            };
            seg = Segment::create(tmp.join(segment_name(base.lsn)), id, base)?;
        }
        run.push(f);
        tail = Position {
            lsn: f.envelope.lsn,
            hash: f.envelope.hash,
        };
    }
    flush(&mut seg, &mut run)?;
    drop(seg);
    std::fs::File::open(&tmp)
        .and_then(|d| d.sync_all())
        .map_err(io)?;
    std::fs::rename(&tmp, dir).map_err(io)?;
    if let Some(parent) = dir.parent() {
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(io)?;
    }
    Ok(())
}

/// The segment files in `dir`, ordered by base lsn.  Any other file whose
/// name starts with `seg-` is refused rather than skipped.
fn list_segments(dir: &Path) -> Result<Vec<PathBuf>, ChronicleError> {
    let io = |e| ChronicleError::Segment(SegmentError::Io(e));
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        let Some(name) = name.to_str().map(str::to_owned) else {
            continue;
        };
        let Some(digits) = name.strip_prefix(SEGMENT_PREFIX) else {
            continue;
        };
        let base = (digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse::<u64>().ok())
            .flatten()
            .ok_or_else(|| ChronicleError::BadSegmentName(name.clone()))?;
        found.push((base, dir.join(&name)));
    }
    found.sort();
    Ok(found.into_iter().map(|(_, p)| p).collect())
}

/// Whether a frame is a Checkpoint record.
fn is_checkpoint(f: &Frame) -> bool {
    f.envelope.stream == Stream::Ctl
        && matches!(Payload::decode(&f.payload), Ok(Payload::Checkpoint(_)))
}

/// Check that the segments form one chain.  The first starts at genesis
/// (or, `pruned`, wherever the oldest kept segment starts: the caller
/// checked that a Checkpoint stands for what is gone);
/// each later one either starts where the one before ends, or starts
/// further on (at the anchored head of a takeover after a gap) and opens
/// with a Gap record naming exactly both ends.
///
/// Returns the kept position if the newest segment is such a continuation
/// whose Gap record is not written yet.
fn check_joints(
    closed: &[Segment],
    newest: &Segment,
    pruned: bool,
) -> Result<Option<Position>, ChronicleError> {
    let disagree = |at: Lsn, why| ChronicleError::SegmentsDisagree { at, why };
    let first = closed.first().unwrap_or(newest);
    if first.base() != Position::GENESIS && !pruned {
        return Err(disagree(
            first.base().lsn,
            "the first segment does not start at genesis",
        ));
    }
    let mut pending = None;
    let all: Vec<&Segment> = closed.iter().chain(std::iter::once(newest)).collect();
    for pair in all.windows(2) {
        let (prev, next) = (pair[0], pair[1]);
        let (kept, resumes) = (prev.tail(), next.base());
        if resumes == kept {
            continue;
        }
        if resumes.lsn <= kept.lsn {
            return Err(disagree(resumes.lsn, "it starts inside the one before"));
        }
        let frames = next.frames()?;
        let Some(first) = frames.first() else {
            // Only the newest can be empty: a continuation not yet begun.
            if std::ptr::eq(next, newest) {
                pending = Some(kept);
                continue;
            }
            return Err(disagree(resumes.lsn, "an empty segment after a gap"));
        };
        let gap = (first.envelope.stream == Stream::Ctl)
            .then(|| Payload::decode(&first.payload).ok())
            .flatten();
        let want = GapRecord {
            kept: kept.lsn,
            kept_hash: kept.hash,
            resumes: resumes.lsn,
            resumes_hash: resumes.hash,
        };
        if gap != Some(Payload::Gap(want)) {
            return Err(disagree(
                resumes.lsn,
                "it skips records without a Gap record",
            ));
        }
    }
    Ok(pending)
}

// ── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::Coordinator;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::rc::Rc;

    /// In-memory layers; clones share the same "dataset".
    #[derive(Clone, Default)]
    struct FakeLayers {
        snaps: Rc<RefCell<BTreeMap<Lsn, HashVal>>>,
        /// Take the snapshot, then report failure (a crash after it).
        fail_after_snapshot: Rc<RefCell<bool>>,
        /// Every rollback, by target lsn.
        rolled_back: Rc<RefCell<Vec<Lsn>>>,
        /// `destroy` refuses, as the block log's does while the state
        /// stands on the layer; `destroy_orphan` (at open) still works.
        refuse_destroy: Rc<RefCell<bool>>,
        /// `Some`: folds as the block log does (never the newest layer,
        /// never one in the set: a fork stands on it); `None`: keeps all.
        folds: Rc<RefCell<Option<std::collections::BTreeSet<Lsn>>>>,
        /// Every snapshot hands back a thaw, as the block log's does, so
        /// every Seal here runs its thaw beside its commit (bite 2).  The
        /// thaw counts itself, sleeps `thaw_ms`, then fails if told to.
        thaws: Arc<std::sync::atomic::AtomicUsize>,
        thaw_fails: Arc<std::sync::atomic::AtomicBool>,
        thaw_ms: Arc<std::sync::atomic::AtomicU64>,
        /// When the last thaw ended.
        thaw_end: Arc<std::sync::Mutex<Option<Instant>>>,
    }

    impl FakeLayers {
        fn snaps(&self) -> Vec<(Lsn, HashVal)> {
            self.snaps.borrow().iter().map(|(&l, &h)| (l, h)).collect()
        }
    }

    impl Layers for FakeLayers {
        fn snapshot(&mut self, lsn: Lsn, hash: HashVal) -> Result<Thaw, LayerError> {
            let mut s = self.snaps.borrow_mut();
            if s.contains_key(&lsn) {
                return Err(format!("layer {} exists", lsn.get()).into());
            }
            s.insert(lsn, hash);
            if *self.fail_after_snapshot.borrow() {
                return Err("crash after snapshot".into());
            }
            use std::sync::atomic::Ordering::SeqCst;
            let (n, fails, ms, end) = (
                Arc::clone(&self.thaws),
                Arc::clone(&self.thaw_fails),
                Arc::clone(&self.thaw_ms),
                Arc::clone(&self.thaw_end),
            );
            Ok(Thaw::later(move || {
                std::thread::sleep(Duration::from_millis(ms.load(SeqCst)));
                n.fetch_add(1, SeqCst);
                *end.lock().unwrap() = Some(Instant::now());
                if fails.load(SeqCst) {
                    return Err("thaw: device gone".into());
                }
                Ok(())
            }))
        }
        fn list(&self) -> Result<Vec<(Lsn, HashVal)>, LayerError> {
            Ok(self.snaps())
        }
        fn destroy(&mut self, lsn: Lsn) -> Result<(), LayerError> {
            if *self.refuse_destroy.borrow() {
                return Err(format!("layer {} has layers on top of it", lsn.get()).into());
            }
            self.snaps.borrow_mut().remove(&lsn);
            Ok(())
        }
        fn destroy_orphan(&mut self, lsn: Lsn) -> Result<(), LayerError> {
            self.snaps.borrow_mut().remove(&lsn);
            Ok(())
        }
        fn fold(&mut self, lsn: Lsn) -> Result<bool, LayerError> {
            let Some(forked) = self.folds.borrow().clone() else {
                return Ok(false);
            };
            let mut s = self.snaps.borrow_mut();
            let newest = s.keys().next_back().copied();
            if !s.contains_key(&lsn) || Some(lsn) == newest || forked.contains(&lsn) {
                return Ok(false);
            }
            s.remove(&lsn);
            Ok(true)
        }
        /// Like the block log's rollback: the layer must be there with this hash,
        /// and nothing later may exist.
        fn rollback(&mut self, lsn: Lsn, hash: HashVal) -> Result<(), LayerError> {
            let s = self.snaps.borrow();
            match s.get(&lsn) {
                None => return Err(format!("no layer {}", lsn.get()).into()),
                Some(h) if *h != hash => {
                    return Err(format!("layer {} has another hash", lsn.get()).into())
                }
                Some(_) => {}
            }
            if s.range(lsn.next()..).next().is_some() {
                return Err("more recent layers exist".into());
            }
            self.rolled_back.borrow_mut().push(lsn);
            Ok(())
        }
    }

    const A: WardenId = WardenId::new(1);
    const B: WardenId = WardenId::new(2);

    /// S-c: a store that does not fold keeps every layer; only the block
    /// log folds (`blk.rs`).
    #[test]
    fn a_store_that_does_not_fold_keeps_its_layers() {
        let mut l = FakeLayers::default();
        l.snapshot(Lsn::new(3), HashVal::from_bytes([3; 32]))
            .unwrap()
            .run()
            .unwrap();
        assert!(!l.fold(Lsn::new(3)).unwrap());
        assert_eq!(l.list().unwrap().len(), 1);
        assert!(!NoLayers.fold(Lsn::new(3)).unwrap());
    }

    fn cid() -> ChronicleId {
        ChronicleId::from_bytes([5; 16])
    }

    fn raw(n: u8) -> Payload {
        Payload::Raw(vec![n; 8])
    }

    fn cut() -> StreamCut {
        StreamCut {
            fs: Lsn::new(0),
            db: Lsn::new(0),
            transcript: Lsn::new(0),
        }
    }

    struct Env {
        _root: tempfile::TempDir,
        coord: Arc<dyn Coord>,
        dir: PathBuf,
        layers: FakeLayers,
    }

    fn env() -> Env {
        let root = tempfile::tempdir().unwrap();
        let coord = Arc::new(Coordinator::open(root.path().join("coord.redb")).unwrap());
        let dir = root.path().join("vessel");
        std::fs::create_dir(&dir).unwrap();
        Env {
            _root: root,
            coord,
            dir,
            layers: FakeLayers::default(),
        }
    }

    impl Env {
        fn create(&self) -> Chronicle<FakeLayers> {
            Chronicle::create(&self.dir, self.coord.clone(), cid(), A, self.layers.clone())
                .unwrap()
                .0
        }
        fn open(&self, w: WardenId) -> (Chronicle<FakeLayers>, Recovery) {
            Chronicle::open_as(
                &self.dir,
                self.coord.clone(),
                cid(),
                w,
                self.layers.clone(),
                claim(&*self.coord, w),
            )
            .unwrap()
        }
    }

    /// What a Warden deciding from a fresh read claims: its own, or a
    /// takeover of the holder it read (as the daemon does).
    fn claim(coord: &dyn Coord, w: WardenId) -> Claim {
        let o = coord.ownership(cid()).unwrap();
        if o.holder == w {
            Claim::Mine
        } else {
            Claim::TakeOver {
                from: o.holder,
                epoch: o.epoch,
            }
        }
    }

    fn seal<L: Layers>(c: &mut Chronicle<L>, turn: u64) -> Result<Sealed, ChronicleError> {
        c.seal(cut(), Verdict::Clean, Lsn::new(0), TurnId::new(turn))
    }

    // ── rolling ─────────────────────────────────────────────────────

    /// Audit 2026-11-09, A7: a roll that stopped between creating the
    /// next segment's file and writing its header (a full disk, a kill)
    /// left a file shorter than a header.  The running Chronicle then
    /// refused every append (the file exists), and after a restart it
    /// would not open ("file shorter than the header") until the file was
    /// removed by hand, with every accepted record intact beside it.
    #[test]
    fn a_half_made_segment_file_is_no_obstacle() {
        let e = env();
        let mut c = e.create();
        c.set_roll_at(crate::segment::HEADER_LEN + 300);
        c.append(Stream::Fs, raw(1)).unwrap();
        c.append(Stream::Fs, raw(2)).unwrap();
        // What the interrupted roll left: the next segment's name, empty.
        let stub = e.dir.join(segment_name(c.tail().lsn));
        std::fs::write(&stub, b"").unwrap();
        // The running Chronicle rolls over it.
        for n in 3..6 {
            c.append(Stream::Fs, raw(n)).unwrap();
        }
        let tail = c.tail();
        drop(c);
        // And one left as the newest file opens as if it were not there.
        let stub = e.dir.join(segment_name(Lsn::new(tail.lsn.get() + 100)));
        std::fs::write(&stub, b"TASO").unwrap();
        assert!(
            !read_log(&e.dir).unwrap().is_empty(),
            "read without a claim"
        );
        let (mut c, _) = e.open(A);
        assert_eq!(c.tail(), tail);
        assert!(!stub.exists(), "the half-made file is removed");
        c.append(Stream::Fs, raw(7)).unwrap();
    }

    /// A full segment is closed and the next starts at its tail: one log
    /// across many files, reopened whole, with a Seal found in a closed
    /// file and appends continuing.
    #[test]
    fn full_segments_roll_and_reopen_whole() {
        let e = env();
        let mut c = e.create();
        // Lineage-sized frames: roll after every second record or so.
        c.set_roll_at(crate::segment::HEADER_LEN + 300);
        for n in 0..9 {
            c.append(Stream::Fs, raw(n)).unwrap();
        }
        let sealed = seal(&mut c, 1).unwrap();
        c.append(Stream::Fs, raw(99)).unwrap();
        let files = list_segments(&e.dir).unwrap();
        assert!(files.len() >= 4, "{} files", files.len());
        assert_eq!(lsns(&c), (1..=11).collect::<Vec<_>>());
        // Every file starts where the one before ends.
        for pair in c.segments().windows(2) {
            assert_eq!(pair[0].tail(), pair[1].base());
        }
        drop(c);

        let (mut c, r) = e.open(A);
        assert_eq!(r.last_seal, Some(sealed.seal));
        assert_eq!((r.segment.unaccepted_frames, r.gap), (0, None));
        assert_eq!(lsns(&c), (1..=11).collect::<Vec<_>>());
        assert_eq!(
            c.frame(Lsn::new(3)).unwrap().unwrap().envelope.lsn,
            Lsn::new(3),
            "read from a closed file"
        );
        c.append(Stream::Fs, raw(100)).unwrap();
        assert_eq!(c.tail().lsn, Lsn::new(12));
        // The default never rolls a small log.
        drop(c);
        let (mut c, _) = e.open(A);
        let n = list_segments(&e.dir).unwrap().len();
        c.set_roll_at(SEGMENT_MAX);
        c.append(Stream::Fs, raw(101)).unwrap();
        assert_eq!(list_segments(&e.dir).unwrap().len(), n);
    }

    /// A roll whose first append is refused leaves an empty newest file
    /// based at the head (the crash case too): it opens, and the next
    /// holder writes into it.
    #[test]
    fn an_empty_rolled_segment_opens_at_the_head() {
        let e = env();
        let mut a = e.create();
        a.append(Stream::Fs, raw(1)).unwrap();
        a.set_roll_at(1);
        // Another incarnation takes over: A's next append rolls, then is refused.
        e.coord.transfer(cid(), B).unwrap();
        assert!(matches!(
            a.append(Stream::Fs, raw(2)),
            Err(ChronicleError::Refused(_))
        ));
        let files = list_segments(&e.dir).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files[1].file_name().unwrap().to_str().unwrap(),
            segment_name(Lsn::new(1)),
            "named after its base: the tail it starts at"
        );
        assert!(a.segment().is_empty());
        drop(a);
        let (mut b, r) = e.open(B);
        assert_eq!(r.segment.unaccepted_frames, 0);
        // Rolling at every append, but an empty file is written, not rolled.
        b.set_roll_at(1);
        b.append(Stream::Fs, raw(3)).unwrap();
        assert_eq!(
            lsns(&b),
            vec![1, 2],
            "A's refused record was cut; B's is lsn 2"
        );
        assert_eq!(
            b.segments().len(),
            2,
            "written into the empty file, not past it"
        );
        b.append(Stream::Fs, raw(4)).unwrap();
        b.append(Stream::Fs, raw(5)).unwrap();
        assert_eq!(lsns(&b), vec![1, 2, 3, 4]);
        assert_eq!(b.segments().len(), 4);
    }

    // ── pruning ─────────────────────────────────────────────────────

    fn lineage() -> Payload {
        Payload::Lineage(taso_core::record::LineageRecord {
            origin: taso_core::record::Origin::Void,
            namespace: taso_core::record::Namespace::from_bytes([1; 16]),
            ledger_pos: Lsn::new(0),
        })
    }

    /// A Chronicle with a Lineage and many small segments: `n` records,
    /// a Seal at the third.
    fn rolled(e: &Env, n: u8) -> (Chronicle<FakeLayers>, Sealed) {
        let mut c = e.create();
        c.append(Stream::Ctl, lineage()).unwrap();
        c.append(Stream::Fs, raw(0)).unwrap();
        let sealed = seal(&mut c, 1).unwrap();
        c.set_roll_at(crate::segment::HEADER_LEN + 200);
        for i in 0..n {
            c.append(Stream::Fs, raw(i)).unwrap();
        }
        (c, sealed)
    }

    fn ship_to_tail(e: &Env, c: &Chronicle<FakeLayers>) {
        e.coord
            .advance_shipped(A, cid(), c.epoch(), c.tail())
            .unwrap();
    }

    /// Nothing shipped: nothing pruned and nothing written.  Shipped:
    /// the oldest closed files go, the newest `keep` stay, a Checkpoint
    /// is accepted first, and the log reopens from what is left with its
    /// last Seal (whose record is gone) still known.
    #[test]
    fn prune_removes_only_shipped_segments_after_a_checkpoint() {
        let e = env();
        let (mut c, sealed) = rolled(&e, 12);
        let files = list_segments(&e.dir).unwrap().len();
        assert!(files >= 6, "{files}");
        let tail = c.tail();
        assert_eq!(c.prune(2).unwrap(), Pruned::default(), "nothing shipped");
        assert_eq!(c.tail(), tail, "no Checkpoint written");

        // Ship half of it: only files wholly at or below the anchor go.
        let half = c.segments()[files / 2].tail();
        e.coord.advance_shipped(A, cid(), c.epoch(), half).unwrap();
        let p = c.prune(2).unwrap();
        assert!(!p.removed.is_empty());
        assert_eq!(
            list_segments(&e.dir).unwrap().len(),
            c.segments().len(),
            "the files are the segments"
        );
        for gone in &p.removed {
            assert!(!gone.exists());
        }
        assert!(
            c.segments()[0].base().lsn <= half.lsn,
            "nothing past the anchor went"
        );
        let cp = p.checkpoint.unwrap();
        assert_eq!(cp.lsn, tail.lsn.next(), "the Checkpoint is the next record");

        // Everything shipped: prune down to 2 closed files.
        ship_to_tail(&e, &c);
        c.prune(2).unwrap();
        assert_eq!(c.segments().len(), 3);
        let first_kept = c.segments()[0].base().lsn;
        assert!(first_kept > sealed.seal.lsn, "the Seal's record is gone");
        let lsns_before = lsns(&c);
        drop(c);

        let (mut c, r) = e.open(A);
        assert_eq!(lsns(&c), lsns_before);
        assert_eq!(r.last_seal, Some(sealed.seal), "known from the Checkpoint");
        assert!(
            r.missing_layers.is_empty() && r.orphan_layers.is_empty(),
            "{r:?}"
        );
        assert!(
            e.layers.snaps().iter().any(|(l, _)| *l == sealed.seal.lsn),
            "its layer is kept"
        );
        c.append(Stream::Fs, raw(200)).unwrap();
        let s2 = seal(&mut c, 2).unwrap();
        drop(c);
        let (_, r) = e.open(A);
        assert_eq!(r.last_seal, Some(s2.seal));
    }

    /// Layers of Seals older than the summarised one, whose records went
    /// with their segment, are kept at open: not orphans.
    #[test]
    fn layers_of_pruned_seals_are_kept() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Ctl, lineage()).unwrap();
        c.append(Stream::Fs, raw(0)).unwrap();
        let first = seal(&mut c, 1).unwrap();
        c.append(Stream::Fs, raw(1)).unwrap();
        let second = seal(&mut c, 2).unwrap();
        c.set_roll_at(crate::segment::HEADER_LEN + 200);
        for i in 0..8 {
            c.append(Stream::Fs, raw(i)).unwrap();
        }
        ship_to_tail(&e, &c);
        c.prune(1).unwrap();
        assert!(
            c.segments()[0].base().lsn > second.seal.lsn,
            "both Seal records are gone"
        );
        drop(c);

        let (_, r) = e.open(A);
        assert_eq!(r.last_seal, Some(second.seal));
        assert!(r.orphan_layers.is_empty(), "{r:?}");
        let snaps: Vec<Lsn> = e.layers.snaps().iter().map(|(l, _)| *l).collect();
        assert!(
            snaps.contains(&first.seal.lsn) && snaps.contains(&second.seal.lsn),
            "{snaps:?}"
        );
    }

    #[test]
    fn prune_needs_a_lineage_and_a_live_chronicle() {
        let e = env();
        let mut c = e.create();
        c.set_roll_at(1);
        for i in 0..4 {
            c.append(Stream::Fs, raw(i)).unwrap();
        }
        ship_to_tail(&e, &c);
        assert!(matches!(c.prune(1), Err(ChronicleError::NoLineage)));
        assert_eq!(c.segments().len(), 4, "nothing removed");
        e.coord.transfer(cid(), B).unwrap();
        let (mut c2, _) = {
            drop(c);
            e.open(A)
        };
        c2.set_roll_at(1);
        e.coord.transfer(cid(), B).unwrap();
        assert!(
            c2.prune(0).is_err(),
            "fenced: it may not write the Checkpoint"
        );
    }

    /// A log cut without a Checkpoint, or cut past what was shipped, is
    /// refused at open.
    #[test]
    fn a_cut_log_without_its_checkpoint_is_refused() {
        let e = env();
        let (c, _) = rolled(&e, 6);
        ship_to_tail(&e, &c);
        drop(c);
        let files = list_segments(&e.dir).unwrap();
        std::fs::remove_file(&files[0]).unwrap();
        let r = Chronicle::open_as(
            &e.dir,
            e.coord.clone(),
            cid(),
            A,
            e.layers.clone(),
            claim(&*e.coord, A),
        );
        assert!(
            matches!(r, Err(ChronicleError::SegmentsDisagree { why, .. }) if why.contains("no Checkpoint")),
            "{:?}",
            r.err()
        );

        let e = env();
        let (c, _) = rolled(&e, 6);
        drop(c);
        let files = list_segments(&e.dir).unwrap();
        std::fs::remove_file(&files[0]).unwrap();
        let r = Chronicle::open_as(
            &e.dir,
            e.coord.clone(),
            cid(),
            A,
            e.layers.clone(),
            claim(&*e.coord, A),
        );
        assert!(
            matches!(r, Err(ChronicleError::SegmentsDisagree { why, .. }) if why.contains("past what was shipped")),
            "{:?}",
            r.err()
        );
    }

    // ── batches ─────────────────────────────────────────────────────

    #[test]
    fn a_batch_is_accepted_whole() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let h = c
            .append_batch(vec![
                (Stream::Effect, raw(2)),
                (Stream::Effect, raw(3)),
                (Stream::Fs, raw(4)),
            ])
            .unwrap();
        assert_eq!(h.lsn, Lsn::new(4));
        assert_eq!(e.coord.head(cid()).unwrap(), h);
        assert_eq!(Position::from(h), c.tail());
        drop(c);
        let (c, r) = e.open(A);
        assert_eq!(r.segment, segment::Recovery::default());
        assert_eq!(c.frames().unwrap().len(), 4);
    }

    /// A fenced Warden's batch is refused whole and cut whole.
    #[test]
    fn a_refused_batch_is_cut_whole() {
        let e = env();
        let mut a = e.create();
        a.append(Stream::Fs, raw(1)).unwrap();
        let len = std::fs::metadata(a.segment().path()).unwrap().len();
        e.coord.transfer(cid(), B).unwrap();
        let r = a.append_batch(vec![(Stream::Effect, raw(2)), (Stream::Effect, raw(3))]);
        assert!(matches!(r, Err(ChronicleError::Refused(_))), "{r:?}");
        assert!(a.is_fenced());
        assert_eq!(std::fs::metadata(a.segment().path()).unwrap().len(), len);
        assert_eq!(e.coord.head(cid()).unwrap().lsn, Lsn::new(1));
    }

    // ── rollback to the last Seal ───────────────────────────────────

    /// A restart rolls the state back to the last Seal: the newest layer,
    /// bound to the last Seal's record.
    #[test]
    fn rollback_goes_to_the_last_seal() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        seal(&mut c, 1).unwrap();
        let s2 = seal(&mut c, 2).unwrap().seal;
        c.append(Stream::Fs, raw(2)).unwrap(); // written after the Seal
        drop(c);
        let (mut c, _) = e.open(A);
        assert_eq!(c.rollback_to_last_seal().unwrap(), Some(s2));
        assert_eq!(*e.layers.rolled_back.borrow(), vec![s2.lsn]);
        assert_eq!(c.last_seal(), Some(s2), "the log is untouched");
    }

    /// No Seal yet: nothing to roll back to, nothing touched.
    #[test]
    fn rollback_without_a_seal_does_nothing() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        assert_eq!(c.rollback_to_last_seal().unwrap(), None);
        assert!(e.layers.rolled_back.borrow().is_empty());
    }

    /// The last Seal's layer is gone: the Vessel's files are behind its
    /// log.  The state is not reset to the Seal before it (C-a (a): one
    /// way to recover, the rebuild from the store); the rollback refuses
    /// and touches nothing.
    #[test]
    fn rollback_with_the_last_layer_missing_refuses_and_resets_nothing() {
        let e = env();
        let mut c = e.create();
        let s1 = seal(&mut c, 1).unwrap().seal;
        let s2 = seal(&mut c, 2).unwrap().seal;
        drop(c);
        e.layers.clone().destroy(s2.lsn).unwrap();
        let (mut c, _) = e.open(A);
        assert!(c.layer_missing(s2.lsn));
        let err = c.rollback_to_last_seal().unwrap_err();
        assert!(
            matches!(
                err,
                ChronicleError::BehindItsLog { last, newest_layer }
                    if last == s2 && newest_layer == Some(s1.lsn)
            ),
            "{err}"
        );
        assert!(err.to_string().contains("behind its log"), "{err}");
        assert!(e.layers.rolled_back.borrow().is_empty(), "nothing reset");
        assert_eq!(c.last_seal(), Some(s2), "the log is untouched");
    }

    /// No layer at all although Seals exist (every one lost): behind its
    /// log too, refused the same way.
    #[test]
    fn rollback_with_every_layer_missing_refuses() {
        let e = env();
        let mut c = e.create();
        let s1 = seal(&mut c, 1).unwrap().seal;
        drop(c);
        e.layers.clone().destroy(s1.lsn).unwrap();
        let (mut c, _) = e.open(A);
        let err = c.rollback_to_last_seal().unwrap_err();
        assert!(
            matches!(
                err,
                ChronicleError::BehindItsLog { last, newest_layer: None } if last == s1
            ),
            "{err}"
        );
        assert!(e.layers.rolled_back.borrow().is_empty());
    }

    /// A Seal in the middle without its layer, the last Seal's layer
    /// here (D&D R6-b (a)): the Vessel is not behind.  Its files are at
    /// its last Seal, and the rollback goes there as always.
    #[test]
    fn rollback_with_a_middle_layer_missing_goes_to_the_last_seal() {
        let e = env();
        let mut c = e.create();
        seal(&mut c, 1).unwrap();
        let s2 = seal(&mut c, 2).unwrap().seal;
        let s3 = seal(&mut c, 3).unwrap().seal;
        drop(c);
        e.layers.clone().destroy(s2.lsn).unwrap();
        let (mut c, r) = e.open(A);
        assert_eq!(r.missing_layers, vec![s2], "never shipped, and gone");
        assert_eq!(c.rollback_to_last_seal().unwrap(), Some(s3));
        assert_eq!(*e.layers.rolled_back.borrow(), vec![s3.lsn]);
    }

    /// A layer past the last Seal, or one bound to another record, is
    /// refused: nothing rolled back.
    #[test]
    fn rollback_refuses_layers_that_do_not_match_the_log() {
        let e = env();
        let mut c = e.create();
        let s1 = seal(&mut c, 1).unwrap().seal;
        // Made behind the Chronicle's back after open.
        e.layers
            .clone()
            .snapshot(Lsn::new(9), HashVal::from_bytes([9; 32]))
            .unwrap()
            .run()
            .unwrap();
        let err = c.rollback_to_last_seal().unwrap_err();
        assert!(err.to_string().contains("past the last Seal"), "{err}");
        e.layers.clone().destroy(Lsn::new(9)).unwrap();
        e.layers.clone().destroy(s1.lsn).unwrap();
        e.layers
            .clone()
            .snapshot(s1.lsn, HashVal::from_bytes([7; 32]))
            .unwrap()
            .run()
            .unwrap();
        let err = c.rollback_to_last_seal().unwrap_err();
        assert!(
            err.to_string().contains("not bound to the last Seal"),
            "{err}"
        );
        assert!(e.layers.rolled_back.borrow().is_empty());
    }

    /// A fenced Chronicle does not touch the state.
    #[test]
    fn a_fenced_chronicle_does_not_roll_back() {
        let e = env();
        let mut a = e.create();
        seal(&mut a, 1).unwrap();
        e.coord.transfer(cid(), B).unwrap();
        assert!(matches!(
            a.append(Stream::Fs, raw(1)),
            Err(ChronicleError::Refused(_))
        ));
        assert!(matches!(
            a.rollback_to_last_seal(),
            Err(ChronicleError::Fenced)
        ));
        assert!(e.layers.rolled_back.borrow().is_empty());
    }

    /// The records-only store refuses a snapshot and a rollback in its own
    /// words; nothing pretends either worked.
    #[test]
    fn a_records_only_chronicle_refuses_layers() {
        let mut none = NoLayers;
        let h = HashVal::from_bytes([3; 32]);
        let e = none.snapshot(Lsn::new(3), h).unwrap_err();
        assert!(e.to_string().contains("has no layers"), "{e}");
        let e = none.rollback(Lsn::new(3), h).unwrap_err();
        assert!(e.to_string().contains("no layer to roll back to"), "{e}");
        assert!(none.list().unwrap().is_empty());
        none.destroy(Lsn::new(3)).unwrap();
    }

    // ── layers that are not there ───────────────────────────────────

    /// An accepted Seal whose snapshot is gone is reported, stays the last
    /// Seal (it is in the log), and is marked so nothing builds on it.
    #[test]
    fn an_accepted_seal_without_its_layer_is_reported() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let s1 = seal(&mut c, 1).unwrap().seal;
        c.append(Stream::Fs, raw(2)).unwrap();
        let s2 = seal(&mut c, 2).unwrap().seal;
        drop(c);
        e.layers.clone().destroy(s2.lsn).unwrap(); // lost by hand
        let (c, r) = e.open(A);
        assert_eq!(r.missing_layers, vec![s2]);
        assert_eq!(
            r.last_seal,
            Some(s2),
            "the last Seal comes from the records"
        );
        assert!(r.orphan_layers.is_empty());
        assert!(c.layer_missing(s2.lsn));
        assert!(!c.layer_missing(s1.lsn));
        assert_eq!(e.layers.snaps(), vec![(s1.lsn, s1.hash)]);
        // Nothing missing: nothing reported.
        let e = env();
        let mut c = e.create();
        let s = seal(&mut c, 1).unwrap().seal;
        drop(c);
        let (c, r) = e.open(A);
        assert!(r.missing_layers.is_empty());
        assert!(!c.layer_missing(s.lsn));
    }

    /// S-c, F-1 (a): a shipped Seal older than one whose layer is here was
    /// folded away: in the bucket only, not a loss, so not reported
    /// missing (the next Seal stays Clean).  Unshipped, or with no newer
    /// layer here, it is missing as before.
    #[test]
    fn a_folded_seal_is_in_the_bucket_only_not_missing() {
        let e = env();
        let mut c = e.create();
        let s1 = seal(&mut c, 1).unwrap().seal;
        let s2 = seal(&mut c, 2).unwrap().seal;
        let s3 = seal(&mut c, 3).unwrap().seal;
        e.coord.advance_shipped(A, cid(), c.epoch(), s2).unwrap();
        drop(c);
        e.layers.clone().destroy(s1.lsn).unwrap(); // folded: shipped
        e.layers.clone().destroy(s2.lsn).unwrap(); // folded: shipped
        let (c, r) = e.open(A);
        assert!(r.missing_layers.is_empty(), "{:?}", r.missing_layers);
        assert!(c.in_bucket_only(s1.lsn) && c.in_bucket_only(s2.lsn));
        assert!(!c.layer_missing(s1.lsn) && !c.in_bucket_only(s3.lsn));
        assert_eq!(c.seals_in_bucket_only(), 2);
        assert_eq!(r.last_seal, Some(s3));
        drop(c);

        // Shipped only up to s1: s2's layer gone is a loss.
        let e = env();
        let mut c = e.create();
        let s1 = seal(&mut c, 1).unwrap().seal;
        let s2 = seal(&mut c, 2).unwrap().seal;
        seal(&mut c, 3).unwrap();
        e.coord.advance_shipped(A, cid(), c.epoch(), s1).unwrap();
        drop(c);
        e.layers.clone().destroy(s1.lsn).unwrap();
        e.layers.clone().destroy(s2.lsn).unwrap();
        let (c, r) = e.open(A);
        assert_eq!(r.missing_layers, vec![s2]);
        assert!(c.in_bucket_only(s1.lsn));

        // No newer layer here: even a shipped Seal is missing.
        let e = env();
        let mut c = e.create();
        let s1 = seal(&mut c, 1).unwrap().seal;
        e.coord.advance_shipped(A, cid(), c.epoch(), s1).unwrap();
        drop(c);
        e.layers.clone().destroy(s1.lsn).unwrap();
        let (c, r) = e.open(A);
        assert_eq!(r.missing_layers, vec![s1]);
        assert_eq!(c.seals_in_bucket_only(), 0);
    }

    /// S-c, R-b (a), R-c (a): old layers fold away, oldest first, up to
    /// `max`; never the newest `keep`, never one whose next Seal is not
    /// shipped, never one a fork stands on (an open Candidate's Seal: the
    /// plan's test).  Reopened, the folded Seals are in the bucket only.
    #[test]
    fn old_seals_fold_only_when_nothing_here_needs_them() {
        let e = env();
        *e.layers.folds.borrow_mut() = Some([Lsn::new(4)].into_iter().collect());
        let mut c = e.create();
        let s: Vec<Position> = (1..=8).map(|t| seal(&mut c, t).unwrap().seal).collect();
        let lsns = |e: &Env| {
            e.layers
                .snaps()
                .into_iter()
                .map(|(l, _)| l.get())
                .collect::<Vec<_>>()
        };
        assert_eq!(lsns(&e), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(c.fold_old_seals(3, 100).unwrap(), 0, "nothing shipped");

        // Shipped to s[4]: s[0..4] may go (their next Seals are shipped);
        // a fork stands on s[3].
        e.coord.advance_shipped(A, cid(), c.epoch(), s[4]).unwrap();
        assert_eq!(c.fold_old_seals(3, 1).unwrap(), 1, "at most max");
        assert_eq!(lsns(&e), [2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(c.fold_old_seals(3, 100).unwrap(), 2);
        assert_eq!(lsns(&e), [4, 5, 6, 7, 8], "the fork's stays");
        assert!(c.in_bucket_only(Lsn::new(1)) && c.in_bucket_only(Lsn::new(3)));

        // All shipped: only the newest 3 stay, and the fork's.
        e.coord.advance_shipped(A, cid(), c.epoch(), s[7]).unwrap();
        assert_eq!(c.fold_old_seals(3, 100).unwrap(), 1);
        assert_eq!(lsns(&e), [4, 6, 7, 8]);
        drop(c);
        let (c, r) = e.open(A);
        assert!(r.missing_layers.is_empty(), "{:?}", r.missing_layers);
        assert_eq!(c.seals_in_bucket_only(), 4);
    }

    /// The plan: oldest first, never the newest `keep` (nor all of them
    /// with `keep` 0), stops at the first whose next Seal is not shipped,
    /// skips an open Candidate's Seal.
    #[test]
    fn the_fold_plan_keeps_the_newest_the_unshipped_and_the_pinned() {
        let l = |v: &[u64]| v.iter().map(|n| Lsn::new(*n)).collect::<Vec<_>>();
        let none = HashSet::new();
        let all = Lsn::new(u64::MAX);
        assert_eq!(
            fold_plan(&l(&[1, 2, 3, 4, 5]), 2, all, &none),
            l(&[1, 2, 3])
        );
        assert_eq!(fold_plan(&l(&[1, 2, 3]), 0, all, &none), l(&[1, 2]));
        assert_eq!(fold_plan(&l(&[1, 2, 3]), 5, all, &none), l(&[]));
        assert_eq!(
            fold_plan(&l(&[1, 2, 3, 4, 5]), 1, Lsn::new(3), &none),
            l(&[1, 2])
        );
        assert_eq!(
            fold_plan(&l(&[1, 2, 3, 4, 5]), 1, Lsn::new(1), &none),
            l(&[])
        );
        let pinned = [Lsn::new(2)].into_iter().collect();
        assert_eq!(
            fold_plan(&l(&[1, 2, 3, 4, 5]), 1, all, &pinned),
            l(&[1, 3, 4])
        );
    }

    /// A layer is a Seal's only: one bound to an accepted record that is
    /// not a Seal is an orphan.
    #[test]
    fn a_layer_on_a_record_that_is_not_a_seal_is_an_orphan() {
        let e = env();
        let mut c = e.create();
        let h = c.append(Stream::Ctl, raw(1)).unwrap();
        drop(c);
        e.layers
            .clone()
            .snapshot(h.lsn, h.hash)
            .unwrap()
            .run()
            .unwrap();
        let (_c, r) = e.open(A);
        assert_eq!(r.orphan_layers, vec![h.lsn]);
        assert!(e.layers.snaps().is_empty());
    }

    // ── happy paths ─────────────────────────────────────────────────

    #[test]
    fn append_advances_local_and_anchored_head_together() {
        let e = env();
        let mut c = e.create();
        for n in 1..=3 {
            let h = c.append(Stream::Fs, raw(n)).unwrap();
            assert_eq!(h.lsn, Lsn::new(n as u64));
            assert_eq!(Position::from(h), c.tail());
            assert_eq!(e.coord.head(cid()).unwrap(), h);
        }
    }

    #[test]
    fn seal_binds_snapshot_to_accepted_record_and_chains_parents() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let s1 = seal(&mut c, 1).unwrap();
        c.append(Stream::Fs, raw(2)).unwrap();
        let s2 = seal(&mut c, 2).unwrap();
        assert_eq!(
            e.layers.snaps(),
            vec![(s1.seal.lsn, s1.seal.hash), (s2.seal.lsn, s2.seal.hash)]
        );
        assert_eq!(c.last_seal(), Some(s2.seal));

        let frames = c.segment().frames().unwrap();
        let at = |lsn: Lsn| frames.iter().find(|f| f.envelope.lsn == lsn).unwrap();
        assert_eq!(at(s2.seal.lsn).envelope.hash, s2.seal.hash);
        assert_eq!(at(s2.seal.lsn).envelope.stream, Stream::Ctl);
        // Seal 2's parent is Seal 1: rebuild the expected record and compare.
        let expected = Record::new(
            cid(),
            BranchId::TRUNK,
            c.epoch(),
            Stream::Ctl,
            s2.seal.lsn,
            at(Lsn::new(s2.seal.lsn.get() - 1)).envelope.hash,
            Payload::Seal(SealRecord {
                parent: Some(s1.seal.hash),
                cut: cut(),
                layer: LayerRef::new(s2.seal.lsn.get()),
                verdict: Verdict::Clean,
                ledger_pos: Lsn::new(0),
                turn: TurnId::new(2),
                adopted: 0,
            }),
        );
        assert_eq!(expected.envelope.hash, s2.seal.hash);
    }

    #[test]
    fn reopen_finds_the_last_seal_and_continues() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let s = seal(&mut c, 1).unwrap();
        c.append(Stream::Fs, raw(2)).unwrap();
        let tail = c.tail();
        drop(c);

        let (mut c, r) = e.open(A);
        assert_eq!(r.last_seal, Some(s.seal));
        assert!(r.orphan_layers.is_empty());
        assert_eq!(r.segment, segment::Recovery::default());
        assert_eq!(c.tail(), tail);
        assert_eq!(c.epoch(), Epoch::new(3)); // create took 2, reopen 3
        c.append(Stream::Fs, raw(3)).unwrap();
    }

    // ── fencing ─────────────────────────────────────────────────────

    #[test]
    fn second_process_on_same_dir_is_locked_out() {
        let e = env();
        let _c = e.create();
        assert!(matches!(
            Chronicle::open_as(
                &e.dir,
                e.coord.clone(),
                cid(),
                A,
                e.layers.clone(),
                claim(&*e.coord, A)
            ),
            Err(ChronicleError::Locked(_))
        ));
    }

    /// A lock dropped while another thread spawns processes may still be
    /// held for a moment by a child between fork and exec.  Reopening must
    /// not be refused for that.  (Without the retry about 1 in 20 relocks
    /// failed here.)
    #[test]
    fn relock_while_processes_spawn_is_not_refused() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let spawned = Arc::new(AtomicU64::new(0));
        let spawner = {
            let (stop, spawned) = (stop.clone(), spawned.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::process::Command::new("true").status();
                    spawned.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        // Relock for as long as it takes the spawner to start 300
        // processes, so the two really overlap.
        let (mut relocks, mut refused) = (0u64, 0u64);
        let t = Instant::now();
        while spawned.load(Ordering::Relaxed) < 300 && t.elapsed() < Duration::from_secs(10) {
            match lock_dir(dir.path()) {
                Ok(lock) => drop(lock),
                Err(_) => refused += 1,
            }
            relocks += 1;
        }
        stop.store(true, Ordering::Relaxed);
        spawner.join().unwrap();
        let n = spawned.load(Ordering::Relaxed);
        assert!(n >= 300, "the spawner only started {n} processes");
        assert_eq!(
            refused, 0,
            "{refused} of {relocks} relocks refused while {n} processes were spawned"
        );
    }

    /// A second incarnation elsewhere (a copy of the segment, as rebirth
    /// will fetch it) takes ownership: the first is refused, cuts its
    /// frame, is fenced, and takes no Seal.
    #[test]
    fn new_incarnation_fences_the_old_one() {
        let e = env();
        let mut a = e.create();
        a.append(Stream::Fs, raw(1)).unwrap();
        let a_seg_len = std::fs::metadata(a.segment().path()).unwrap().len();

        let dir_b = e.dir.with_file_name("vessel-b");
        std::fs::create_dir(&dir_b).unwrap();
        std::fs::copy(a.segment().path(), dir_b.join(SEGMENT_FILE)).unwrap();
        let layers_b = FakeLayers::default();
        let (mut b, _) = Chronicle::open_as(
            &dir_b,
            e.coord.clone(),
            cid(),
            B,
            layers_b.clone(),
            claim(&*e.coord, B),
        )
        .unwrap();

        assert!(matches!(
            a.append(Stream::Fs, raw(2)),
            Err(ChronicleError::Refused(_))
        ));
        assert!(a.is_fenced());
        assert_eq!(
            std::fs::metadata(a.segment().path()).unwrap().len(),
            a_seg_len
        );
        assert!(matches!(seal(&mut a, 9), Err(ChronicleError::Fenced)));
        assert!(e.layers.snaps().is_empty());

        assert_eq!(b.append(Stream::Fs, raw(2)).unwrap().lsn, Lsn::new(2));
        seal(&mut b, 1).unwrap();
        assert_eq!(layers_b.snaps().len(), 1);
    }

    /// F1 (fencing review 2026-10-17): A reads the ownership and decides
    /// to restart; B takes the Vessel over in between; A's open is refused
    /// with the current ownership instead of taking the Vessel back, and
    /// B keeps appending.  A takeover on a stale read is refused the same
    /// way; one on the ownership B holds now succeeds.
    #[test]
    fn a_stale_claim_does_not_take_the_vessel_back() {
        let e = env();
        let mut a = e.create();
        a.append(Stream::Fs, raw(1)).unwrap();
        // Shipped, as a Warden does before anything that may need it.
        let h = e.coord.head(cid()).unwrap();
        e.coord
            .advance_shipped(
                A,
                cid(),
                h.epoch,
                Position {
                    lsn: h.lsn,
                    hash: h.hash,
                },
            )
            .unwrap();
        drop(a);

        // 1. A reads: it is the holder (its own restart).
        let a_read = e.coord.ownership(cid()).unwrap();
        assert_eq!(a_read.holder, A);
        let e_b = a_read.epoch.next();

        // 2. B takes over from what B read: the same ownership.
        let dir_b = e.dir.with_file_name("vessel-b");
        std::fs::create_dir(&dir_b).unwrap();
        std::fs::copy(e.dir.join(SEGMENT_FILE), dir_b.join(SEGMENT_FILE)).unwrap();
        let (mut b, _) = Chronicle::open_as(
            &dir_b,
            e.coord.clone(),
            cid(),
            B,
            FakeLayers::default(),
            Claim::TakeOver {
                from: a_read.holder,
                epoch: a_read.epoch,
            },
        )
        .unwrap();
        assert_eq!(b.append(Stream::Fs, raw(2)).unwrap().lsn, Lsn::new(2));

        // 3. A acts on its read: refused, and nothing moved.
        let r = Chronicle::open(&e.dir, e.coord.clone(), cid(), A, e.layers.clone()).err();
        assert!(
            matches!(r, Some(ChronicleError::Coord(CoordError::OwnershipChanged { holder, epoch })) if holder == B && epoch == e_b),
            "{r:?}"
        );
        let o = e.coord.ownership(cid()).unwrap();
        assert_eq!((o.holder, o.epoch), (B, e_b));
        assert_eq!(b.append(Stream::Fs, raw(3)).unwrap().lsn, Lsn::new(3));

        // A takeover on the stale read is refused too; on the current one it wins.
        let stale = Claim::TakeOver {
            from: a_read.holder,
            epoch: a_read.epoch,
        };
        let r =
            Chronicle::open_as(&e.dir, e.coord.clone(), cid(), A, e.layers.clone(), stale).err();
        assert!(
            matches!(
                r,
                Some(ChronicleError::Coord(CoordError::OwnershipChanged { .. }))
            ),
            "{r:?}"
        );
        drop(b);
        let now = Claim::TakeOver {
            from: B,
            epoch: e_b,
        };
        // A's copy ends at lsn 1 while the head is 3: a takeover continues
        // from the head after a gap (open_after_gap), as rebirth does.
        let (mut a, r) =
            Chronicle::open_after_gap_as(&e.dir, e.coord.clone(), cid(), A, e.layers.clone(), now)
                .unwrap();
        assert_eq!(e.coord.ownership(cid()).unwrap().epoch, e_b.next());
        assert!(r.gap.is_some());
        assert!(a.append(Stream::Fs, raw(4)).unwrap().lsn > Lsn::new(3));
    }

    /// A Seal refused by the coordinator leaves neither a frame nor a
    /// snapshot.
    #[test]
    fn refused_seal_leaves_no_layer() {
        let e = env();
        let mut a = e.create();
        // Ownership moves away underneath A (an operator transfer).
        e.coord.transfer(cid(), B).unwrap();
        assert!(matches!(seal(&mut a, 1), Err(ChronicleError::Refused(_))));
        assert!(e.layers.snaps().is_empty());
        assert_eq!(a.tail(), Position::GENESIS);
    }

    // ── crash points ────────────────────────────────────────────────

    /// Crash after the snapshot, before the record is written: reopen
    /// destroys the orphan.
    /// The layer made and the call failed after it (on the block log a
    /// thaw that failed after the Seal), the Vessel still running: the
    /// orphan is destroyed at once and the Chronicle goes on (review
    /// 2026-10-29, after V14).  Before, it was left with no record and the
    /// next Seal stood on it.
    #[test]
    fn a_layer_made_by_a_failed_snapshot_is_destroyed_at_once() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        *e.layers.fail_after_snapshot.borrow_mut() = true;
        assert!(matches!(seal(&mut c, 1), Err(ChronicleError::Layer(_))));
        assert!(e.layers.snaps().is_empty(), "no orphan left behind");
        *e.layers.fail_after_snapshot.borrow_mut() = false;
        let s = seal(&mut c, 2).unwrap();
        assert_eq!(e.layers.snaps(), vec![(s.seal.lsn, s.seal.hash)]);
    }

    #[test]
    fn crash_after_snapshot_before_append() {
        // A crash runs no cleanup: the live destroy refuses here, as the
        // block log's does, so the orphan is left for the open.
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        *e.layers.refuse_destroy.borrow_mut() = true;
        *e.layers.fail_after_snapshot.borrow_mut() = true;
        assert!(matches!(seal(&mut c, 1), Err(ChronicleError::Layer(_))));
        assert_eq!(e.layers.snaps().len(), 1);
        assert!(
            matches!(seal(&mut c, 1), Err(ChronicleError::Poisoned)),
            "no Seal on top of the orphan"
        );
        drop(c);
        *e.layers.fail_after_snapshot.borrow_mut() = false;
        *e.layers.refuse_destroy.borrow_mut() = false;

        let (c, r) = e.open(A);
        assert_eq!(r.orphan_layers, vec![Lsn::new(2)]);
        assert!(e.layers.snaps().is_empty());
        assert_eq!(r.last_seal, None);
        assert_eq!(c.tail().lsn, Lsn::new(1));
    }

    /// Crash after the snapshot and the local fsync, before the CAS:
    /// reopen cuts the frame and destroys the orphan.
    #[test]
    fn crash_after_local_fsync_before_cas() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let tail = c.tail();
        let epoch = c.epoch();
        let seg_path = c.segment().path().to_path_buf();
        drop(c);

        // Replay exactly what `seal` does, stopping before the CAS.
        let rec = Record::new(
            cid(),
            BranchId::TRUNK,
            epoch,
            Stream::Ctl,
            tail.lsn.next(),
            tail.hash,
            Payload::Seal(SealRecord {
                parent: None,
                cut: cut(),
                layer: LayerRef::new(tail.lsn.next().get()),
                verdict: Verdict::Clean,
                ledger_pos: Lsn::new(0),
                turn: TurnId::new(1),
                adopted: 0,
            }),
        );
        let mut layers = e.layers.clone();
        layers
            .snapshot(rec.envelope.lsn, rec.envelope.hash)
            .unwrap()
            .run()
            .unwrap();
        let (mut seg, _) = Segment::open(&seg_path, e.coord.head(cid()).unwrap()).unwrap();
        seg.append(&rec.envelope, &rec.payload.canon_bytes())
            .unwrap();
        drop(seg);

        let (c, r) = e.open(A);
        assert_eq!(r.segment.unaccepted_frames, 1);
        assert_eq!(r.orphan_layers, vec![Lsn::new(2)]);
        assert!(e.layers.snaps().is_empty());
        assert_eq!(c.tail(), tail);
    }

    /// Crash after the CAS, before `seal` returns: the Seal stands.
    #[test]
    fn crash_after_cas_keeps_the_seal() {
        let e = env();
        let mut c = e.create();
        let s = seal(&mut c, 1).unwrap();
        drop(c); // as if the process died right after the CAS
        let (_c, r) = e.open(A);
        assert!(r.orphan_layers.is_empty());
        assert_eq!(r.last_seal, Some(s.seal));
        assert_eq!(e.layers.snaps(), vec![(s.seal.lsn, s.seal.hash)]);
    }

    /// Bite 2: the thaw runs beside the check and the commit, and the Seal
    /// is answered only once it has finished.  The thaw here takes 300 ms;
    /// the check runs before it ends, and the Seal returns after.
    #[test]
    fn a_seals_thaw_runs_beside_its_commit_and_ends_before_its_answer() {
        use std::sync::atomic::Ordering::SeqCst;
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        e.layers.thaw_ms.store(300, SeqCst);
        let checked = std::cell::Cell::new(None);
        let s = c
            .seal_checked(cut(), Verdict::Clean, Lsn::new(0), TurnId::new(1), || {
                checked.set(Some(Instant::now()));
                Ok(())
            })
            .unwrap();
        let answered = Instant::now();
        let ended = e.layers.thaw_end.lock().unwrap().expect("the thaw ran");
        assert_eq!(e.layers.thaws.load(SeqCst), 1);
        assert!(
            checked.get().unwrap() < ended,
            "the check ran while the thaw did"
        );
        assert!(ended <= answered, "the Seal was answered after its thaw");
        assert_eq!(c.last_seal(), Some(s.seal));
    }

    /// Bite 2, s-c: a thaw that fails after the Seal's record is accepted
    /// leaves the Seal standing (it is recorded: no orphan is destroyed),
    /// names both, and stops the Chronicle; the next open finds that Seal
    /// as the last and nothing to clean up.
    #[test]
    fn a_thaw_that_fails_after_the_record_leaves_the_seal_standing() {
        use std::sync::atomic::Ordering::SeqCst;
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        e.layers.thaw_fails.store(true, SeqCst);
        let r = seal(&mut c, 1);
        let Err(ChronicleError::ThawFailed { seal: at, why }) = r else {
            panic!("expected ThawFailed, got {r:?}")
        };
        assert_eq!(at, Lsn::new(2));
        assert!(why.contains("device gone"), "{why}");
        assert_eq!(e.layers.snaps().len(), 1, "the recorded Seal's layer stays");
        assert_eq!(c.last_seal().map(|p| p.lsn), Some(Lsn::new(2)));
        assert!(
            matches!(seal(&mut c, 2), Err(ChronicleError::Poisoned)),
            "nothing more runs on a frozen Vessel"
        );
        drop(c);
        e.layers.thaw_fails.store(false, SeqCst);
        let (mut c, r) = e.open(A);
        assert_eq!(r.last_seal.map(|p| p.lsn), Some(Lsn::new(2)));
        assert!(r.orphan_layers.is_empty(), "the Seal was no orphan");
        seal(&mut c, 2).unwrap();
    }

    /// Bite 2: a failed check with a failed thaw returns the thaw's error
    /// (the Vessel is still frozen: the urgent one), and the layer, which
    /// has no record, is destroyed as before.
    #[test]
    fn a_failed_check_with_a_failed_thaw_names_the_thaw() {
        use std::sync::atomic::Ordering::SeqCst;
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        e.layers.thaw_fails.store(true, SeqCst);
        let r = c.seal_checked(cut(), Verdict::Clean, Lsn::new(0), TurnId::new(1), || {
            Err("wal moved".into())
        });
        assert!(
            matches!(&r, Err(ChronicleError::Layer(e)) if e.to_string().contains("device gone")),
            "{r:?}"
        );
        assert!(
            e.layers.snaps().is_empty(),
            "no record: the layer is an orphan, destroyed"
        );
        assert_eq!(c.last_seal(), None);
    }

    /// A failed check after the snapshot leaves neither a layer nor a
    /// record, and the Chronicle stays live.
    #[test]
    fn failed_seal_check_leaves_nothing() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let tail = c.tail();
        let layers = e.layers.clone();
        let r = c.seal_checked(cut(), Verdict::Clean, Lsn::new(0), TurnId::new(1), || {
            // The check runs with the layer already frozen.
            assert_eq!(layers.snaps().len(), 1);
            Err("wal moved".into())
        });
        assert!(matches!(r, Err(ChronicleError::CheckFailed(ref w)) if w == "wal moved"));
        assert!(e.layers.snaps().is_empty());
        assert_eq!(c.tail(), tail);
        assert!(!c.is_fenced());
        seal(&mut c, 2).unwrap();
    }

    /// F1, 2026-10-28: when the orphan of a failed Seal cannot be destroyed
    /// while the Vessel runs (the block log: the state stands on it), the
    /// Chronicle stops rather than seal on top of it, and the next open
    /// destroys it.
    #[test]
    fn an_orphan_that_cannot_go_while_running_stops_the_chronicle_and_goes_at_open() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        *e.layers.refuse_destroy.borrow_mut() = true;
        let r = c.seal_checked(cut(), Verdict::Clean, Lsn::new(0), TurnId::new(1), || {
            Err("wal moved".into())
        });
        assert!(matches!(r, Err(ChronicleError::CheckFailed(_))));
        assert_eq!(e.layers.snaps().len(), 1, "the orphan is still there");
        assert!(
            matches!(seal(&mut c, 2), Err(ChronicleError::Poisoned)),
            "no Seal on top of the orphan"
        );
        drop(c);
        let (mut c, r) = e.open(A);
        assert_eq!(r.orphan_layers.len(), 1, "the open destroyed it");
        assert!(e.layers.snaps().is_empty());
        seal(&mut c, 3).unwrap();
    }

    /// A layer whose lsn is accepted but holds another record (a refused
    /// Seal's snapshot that survived, then a different record was accepted
    /// at that lsn) is an orphan too.
    #[test]
    fn layer_with_wrong_hash_at_accepted_lsn_is_orphan() {
        let e = env();
        let mut c = e.create();
        let mut layers = e.layers.clone();
        layers
            .snapshot(Lsn::new(1), HashVal::from_bytes([0xEE; 32]))
            .unwrap()
            .run()
            .unwrap();
        c.append(Stream::Fs, raw(1)).unwrap();
        drop(c);
        let (_c, r) = e.open(A);
        assert_eq!(r.orphan_layers, vec![Lsn::new(1)]);
        assert!(e.layers.snaps().is_empty());
    }

    #[test]
    fn missing_segment_with_accepted_records_is_refused() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        let seg = c.segment().path().to_path_buf();
        drop(c);
        std::fs::remove_file(seg).unwrap();
        assert!(matches!(
            Chronicle::open_as(
                &e.dir,
                e.coord.clone(),
                cid(),
                A,
                e.layers.clone(),
                claim(&*e.coord, A)
            ),
            Err(ChronicleError::MissingSegment { .. })
        ));
    }

    // ── several segments; takeover after a gap ──────────────────────

    /// Node A writes `n` records and ships the first `shipped` of them;
    /// node B's directory gets a log with exactly those (as rebirth
    /// rebuilds it from the packs).  Returns (A's chronicle, B's dir).
    fn shipped_elsewhere(e: &Env, n: u8, shipped: u64) -> (Chronicle<FakeLayers>, PathBuf) {
        let mut a = e.create();
        for k in 1..=n {
            a.append(Stream::Fs, raw(k)).unwrap();
        }
        let frames = a.frames().unwrap();
        let to = Position {
            lsn: Lsn::new(shipped),
            hash: frames[shipped as usize - 1].envelope.hash,
        };
        e.coord.advance_shipped(A, cid(), a.epoch(), to).unwrap();
        let b_dir = e.dir.parent().unwrap().join("node-b");
        std::fs::create_dir(&b_dir).unwrap();
        let mut seg = Segment::create(b_dir.join(SEGMENT_FILE), cid(), Position::GENESIS).unwrap();
        for f in &frames[..shipped as usize] {
            seg.append(&f.envelope, &f.payload).unwrap();
        }
        (a, b_dir)
    }

    fn open_b(
        e: &Env,
        dir: &Path,
        layers: FakeLayers,
    ) -> Result<(Chronicle<FakeLayers>, Recovery), ChronicleError> {
        Chronicle::open_after_gap_as(dir, e.coord.clone(), cid(), B, layers, claim(&*e.coord, B))
    }

    fn lsns(c: &Chronicle<FakeLayers>) -> Vec<u64> {
        c.frames()
            .unwrap()
            .iter()
            .map(|f| f.envelope.lsn.get())
            .collect()
    }

    #[test]
    fn takeover_after_a_gap_continues_from_the_head() {
        let e = env();
        let (mut a, b_dir) = shipped_elsewhere(&e, 5, 3);
        let head = e.coord.head(cid()).unwrap();
        let kept = e.coord.shipped(cid()).unwrap();
        // A crash on B tore the log's tail; that is cut, not refused.
        let seg0 = b_dir.join(SEGMENT_FILE);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&seg0)
            .unwrap()
            .write_all(&[7; 20])
            .unwrap();

        let (mut b, r) = open_b(&e, &b_dir, FakeLayers::default()).unwrap();
        assert_eq!(r.gap, Some((kept, Position::from(head))));
        assert_eq!(r.segment.invalid_bytes, 20);
        assert_eq!(b.segment().path(), b_dir.join(segment_name(Lsn::new(5))));
        b.append(Stream::Fs, raw(9)).unwrap();
        assert_eq!(lsns(&b), vec![1, 2, 3, 6, 7]);
        let gap = &b.frames().unwrap()[3];
        assert_eq!(gap.envelope.stream, Stream::Ctl);
        assert_eq!(gap.envelope.prev, head.hash);
        assert_eq!(
            Payload::decode(&gap.payload).unwrap(),
            Payload::Gap(GapRecord {
                kept: kept.lsn,
                kept_hash: kept.hash,
                resumes: head.lsn,
                resumes_hash: head.hash
            })
        );
        assert_eq!(Position::from(e.coord.head(cid()).unwrap()), b.tail());
        // The old holder is fenced.
        assert!(matches!(
            a.append(Stream::Fs, raw(1)),
            Err(ChronicleError::Refused(_))
        ));

        // Both opens read the joined files back the same way.
        drop(b);
        let (b, r) = Chronicle::open_as(
            &b_dir,
            e.coord.clone(),
            cid(),
            B,
            FakeLayers::default(),
            claim(&*e.coord, B),
        )
        .unwrap();
        assert_eq!((lsns(&b), r.gap), (vec![1, 2, 3, 6, 7], None));
        drop(b);
        let (b, r) = open_b(&e, &b_dir, FakeLayers::default()).unwrap();
        assert_eq!((lsns(&b), r.gap), (vec![1, 2, 3, 6, 7], None));
    }

    /// A log with a gap, restored from its frames into a fresh directory
    /// (as rebirth does on a third node), opens to the same records, the
    /// joint in the same place; and a restore never overwrites.
    #[test]
    fn a_restored_log_opens_to_the_same_records() {
        let e = env();
        let (_a, b_dir) = shipped_elsewhere(&e, 5, 3);
        let (mut b, _) = open_b(&e, &b_dir, FakeLayers::default()).unwrap();
        b.append(Stream::Fs, raw(9)).unwrap();
        let frames = b.frames().unwrap();
        drop(b);
        let c_dir = e.dir.with_file_name("vessel-c");
        restore_log(&c_dir, cid(), &frames).unwrap();
        assert!(
            c_dir.join(SEGMENT_FILE).exists() && c_dir.join(segment_name(Lsn::new(5))).exists()
        );
        assert!(!c_dir.with_file_name("vessel-c.restore").exists());
        let (c, r) = Chronicle::open_after_gap_as(
            &c_dir,
            e.coord.clone(),
            cid(),
            WardenId::new(3),
            FakeLayers::default(),
            claim(&*e.coord, WardenId::new(3)),
        )
        .unwrap();
        assert_eq!((c.frames().unwrap(), r.gap), (frames.clone(), None));
        drop(c);
        assert!(matches!(
            restore_log(&c_dir, cid(), &frames),
            Err(ChronicleError::StateExists(_))
        ));
        // A leftover from a crashed restore is replaced.
        let d_dir = e.dir.with_file_name("vessel-d");
        std::fs::create_dir_all(d_dir.with_file_name("vessel-d.restore")).unwrap();
        std::fs::write(d_dir.with_file_name("vessel-d.restore").join("junk"), b"x").unwrap();
        restore_log(&d_dir, cid(), &frames[..3]).unwrap();
        assert!(!d_dir.join("junk").exists());
        // Nothing yet: an empty first segment.
        let n_dir = e.dir.with_file_name("vessel-n");
        restore_log(&n_dir, cid(), &[]).unwrap();
        assert!(n_dir.join(SEGMENT_FILE).exists());
    }

    #[test]
    fn interrupted_takeover_is_finished_only_by_open_after_gap() {
        let e = env();
        let (_a, b_dir) = shipped_elsewhere(&e, 5, 3);
        let head = e.coord.head(cid()).unwrap();
        // Crash after the continuation file was created, before its Gap record.
        Segment::create(
            b_dir.join(segment_name(head.lsn)),
            cid(),
            Position::from(head),
        )
        .unwrap();
        assert!(matches!(
            Chronicle::open_as(&b_dir, e.coord.clone(), cid(), B, FakeLayers::default(), claim(&*e.coord, B)),
            Err(ChronicleError::GapPending { kept, head: h }) if kept == Lsn::new(3) && h == head.lsn
        ));
        let (b, r) = open_b(&e, &b_dir, FakeLayers::default()).unwrap();
        assert_eq!(r.gap.map(|(k, _)| k.lsn), Some(Lsn::new(3)));
        assert_eq!(lsns(&b), vec![1, 2, 3, 6]);
    }

    #[test]
    fn a_gap_must_start_at_the_shipped_anchor() {
        let e = env();
        let (a, b_dir) = shipped_elsewhere(&e, 5, 3);
        // B holds one record less than was shipped.
        let two = a.frames().unwrap()[1].envelope.hash;
        let at_two = ChronicleHead {
            lsn: Lsn::new(2),
            hash: two,
            epoch: a.epoch(),
        };
        Segment::open(b_dir.join(SEGMENT_FILE), at_two).unwrap();
        let head = e.coord.head(cid()).unwrap();
        assert!(matches!(
            open_b(&e, &b_dir, FakeLayers::default()),
            Err(ChronicleError::SegmentsDisagree { at, .. }) if at == head.lsn
        ));
        // Nothing was accepted past the head.
        assert_eq!(e.coord.head(cid()).unwrap().lsn, head.lsn);
    }

    #[test]
    fn open_after_gap_without_a_gap_is_a_plain_open() {
        let e = env();
        let mut c = e.create();
        c.append(Stream::Fs, raw(1)).unwrap();
        drop(c);
        let (c, r) = open_b(&e, &e.dir, e.layers.clone()).unwrap();
        assert_eq!((lsns(&c), r.gap), (vec![1], None));
        assert_eq!(list_segments(&e.dir).unwrap().len(), 1);
    }

    #[test]
    fn last_seal_is_found_in_a_closed_segment() {
        let e = env();
        let mut a = e.create();
        a.append(Stream::Fs, raw(1)).unwrap();
        let s = seal(&mut a, 1).unwrap();
        a.append(Stream::Fs, raw(2)).unwrap();
        a.append(Stream::Fs, raw(3)).unwrap();
        e.coord
            .advance_shipped(A, cid(), a.epoch(), s.seal)
            .unwrap();
        let b_dir = e.dir.parent().unwrap().join("node-b");
        std::fs::create_dir(&b_dir).unwrap();
        let mut seg = Segment::create(b_dir.join(SEGMENT_FILE), cid(), Position::GENESIS).unwrap();
        for f in &a.frames().unwrap()[..2] {
            seg.append(&f.envelope, &f.payload).unwrap();
        }
        drop(seg);
        // B's layers hold the Seal (rebirth received it) and an orphan.
        let layers = FakeLayers::default();
        layers.snaps.borrow_mut().insert(s.seal.lsn, s.seal.hash);
        layers
            .snaps
            .borrow_mut()
            .insert(Lsn::new(3), HashVal::from_bytes([9; 32]));
        let (b, r) = open_b(&e, &b_dir, layers.clone()).unwrap();
        assert_eq!(b.last_seal(), Some(s.seal));
        assert_eq!(r.orphan_layers, vec![Lsn::new(3)]);
        assert_eq!(layers.snaps(), vec![(s.seal.lsn, s.seal.hash)]);
    }

    #[test]
    fn a_torn_closed_segment_is_refused() {
        let e = env();
        let (_a, b_dir) = shipped_elsewhere(&e, 5, 3);
        drop(open_b(&e, &b_dir, FakeLayers::default()).unwrap());
        let seg0 = b_dir.join(SEGMENT_FILE);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&seg0)
            .unwrap()
            .write_all(&[7; 20])
            .unwrap();
        assert!(matches!(
            open_b(&e, &b_dir, FakeLayers::default()),
            Err(ChronicleError::Segment(SegmentError::ClosedTorn {
                invalid_bytes: 20
            }))
        ));
    }

    /// `read_log` returns every valid frame across the segments and
    /// writes nothing: a torn tail stays on disk.
    #[test]
    fn read_log_reads_every_segment_and_writes_nothing() {
        let e = env();
        let (c, _) = rolled(&e, 6);
        assert!(c.segments().len() > 1);
        let want = c.frames().unwrap();
        drop(c);
        let newest = list_segments(&e.dir).unwrap().pop().unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&newest)
            .unwrap()
            .write_all(&[7; 20])
            .unwrap();
        let bytes = |p: &Path| std::fs::read(p).unwrap();
        let before: Vec<Vec<u8>> = list_segments(&e.dir)
            .unwrap()
            .iter()
            .map(|p| bytes(p))
            .collect();
        assert_eq!(read_log(&e.dir).unwrap(), want);
        let after: Vec<Vec<u8>> = list_segments(&e.dir)
            .unwrap()
            .iter()
            .map(|p| bytes(p))
            .collect();
        assert_eq!(before, after, "nothing was cut or written");
        assert!(read_log(&e.dir.join("missing")).is_err());
    }

    #[test]
    fn another_chronicles_segment_is_refused() {
        let e = env();
        drop(e.create());
        let seg0 = e.dir.join(SEGMENT_FILE);
        std::fs::remove_file(&seg0).unwrap();
        Segment::create(&seg0, ChronicleId::from_bytes([6; 16]), Position::GENESIS).unwrap();
        assert!(matches!(
            Chronicle::open_as(
                &e.dir,
                e.coord.clone(),
                cid(),
                A,
                e.layers.clone(),
                claim(&*e.coord, A)
            ),
            Err(ChronicleError::SegmentsDisagree {
                why: "another Chronicle's segment",
                ..
            })
        ));
    }

    #[test]
    fn a_misnamed_segment_file_is_refused() {
        let e = env();
        drop(e.create());
        std::fs::write(e.dir.join("seg-12"), b"").unwrap();
        assert!(matches!(
            Chronicle::open_as(&e.dir, e.coord.clone(), cid(), A, e.layers.clone(), claim(&*e.coord, A)),
            Err(ChronicleError::BadSegmentName(n)) if n == "seg-12"
        ));
    }

    /// Joint checks on segment files built directly.
    #[test]
    fn segments_join_only_end_to_start_or_through_a_gap_record() {
        let root = tempfile::tempdir().unwrap();
        let rec = |prev: Position, stream, payload| {
            Record::new(
                cid(),
                BranchId::TRUNK,
                Epoch::new(1),
                stream,
                prev.lsn.next(),
                prev.hash,
                payload,
            )
        };
        let mut n = 0;
        // A segment from `base` holding `payloads`.
        let mut seg = |base: Position, payloads: Vec<(Stream, Payload)>| {
            n += 1;
            let mut s = Segment::create(root.path().join(format!("s{n}")), cid(), base).unwrap();
            for (stream, p) in payloads {
                let r = rec(s.tail(), stream, p);
                s.append(&r.envelope, &r.payload.canon_bytes()).unwrap();
            }
            s
        };
        let first = seg(
            Position::GENESIS,
            vec![(Stream::Fs, raw(1)), (Stream::Fs, raw(2))],
        );
        let kept = first.tail();
        let far = Position {
            lsn: Lsn::new(9),
            hash: HashVal::from_bytes([3; 32]),
        };
        let gap = |k: Position, r: Position| {
            (
                Stream::Ctl,
                Payload::Gap(GapRecord {
                    kept: k.lsn,
                    kept_hash: k.hash,
                    resumes: r.lsn,
                    resumes_hash: r.hash,
                }),
            )
        };
        let why = |r: Result<Option<Position>, ChronicleError>| match r {
            Err(ChronicleError::SegmentsDisagree { why, .. }) => why,
            other => panic!("expected disagreement, got {other:?}"),
        };

        // End to start; a gap with its record; a continuation not begun.
        let next = seg(kept, vec![(Stream::Fs, raw(3))]);
        assert_eq!(
            check_joints(std::slice::from_ref(&first), &next, false).unwrap(),
            None
        );
        let cont = seg(far, vec![gap(kept, far), (Stream::Fs, raw(4))]);
        assert_eq!(
            check_joints(std::slice::from_ref(&first), &cont, false).unwrap(),
            None
        );
        let empty = seg(far, vec![]);
        assert_eq!(
            check_joints(std::slice::from_ref(&first), &empty, false).unwrap(),
            Some(kept)
        );

        // Refusals.
        let not_genesis = seg(kept, vec![]);
        assert_eq!(
            why(check_joints(&[], &not_genesis, false)),
            "the first segment does not start at genesis"
        );
        let inside = seg(
            Position {
                lsn: Lsn::new(1),
                hash: HashVal::from_bytes([1; 32]),
            },
            vec![],
        );
        assert_eq!(
            why(check_joints(std::slice::from_ref(&first), &inside, false)),
            "it starts inside the one before"
        );
        let same_lsn = seg(
            Position {
                lsn: kept.lsn,
                hash: HashVal::from_bytes([1; 32]),
            },
            vec![],
        );
        assert_eq!(
            why(check_joints(std::slice::from_ref(&first), &same_lsn, false)),
            "it starts inside the one before"
        );
        let no_record = seg(far, vec![(Stream::Fs, raw(4))]);
        assert_eq!(
            why(check_joints(
                std::slice::from_ref(&first),
                &no_record,
                false
            )),
            "it skips records without a Gap record"
        );
        let wrong_kept = seg(
            far,
            vec![gap(
                Position {
                    lsn: Lsn::new(1),
                    hash: kept.hash,
                },
                far,
            )],
        );
        assert_eq!(
            why(check_joints(
                std::slice::from_ref(&first),
                &wrong_kept,
                false
            )),
            "it skips records without a Gap record"
        );
        let wrong_resumes = seg(
            far,
            vec![gap(
                kept,
                Position {
                    lsn: far.lsn,
                    hash: HashVal::from_bytes([4; 32]),
                },
            )],
        );
        assert_eq!(
            why(check_joints(
                std::slice::from_ref(&first),
                &wrong_resumes,
                false
            )),
            "it skips records without a Gap record"
        );
        let gap_on_fs = seg(far, vec![(Stream::Fs, gap(kept, far).1)]);
        assert_eq!(
            why(check_joints(
                std::slice::from_ref(&first),
                &gap_on_fs,
                false
            )),
            "it skips records without a Gap record"
        );
        let empty_middle = seg(far, vec![]);
        let after = seg(far, vec![(Stream::Fs, raw(5))]);
        assert_eq!(
            why(check_joints(&[first, empty_middle], &after, false)),
            "an empty segment after a gap"
        );
    }

    // ── unknown outcomes (remote coordinator) ───────────────────────

    /// Applies every request; when armed, reports the next append's
    /// answer as lost (as a connection dropping after the CAS).
    struct LoseAnswer {
        inner: Coordinator,
        lose_next: std::sync::atomic::AtomicBool,
    }

    impl Coord for LoseAnswer {
        fn register(&self, c: ChronicleId, h: WardenId) -> Result<ChronicleHead, CoordError> {
            self.inner.register(c, h)
        }
        fn append(
            &self,
            w: WardenId,
            e: &taso_core::envelope::Envelope,
        ) -> Result<ChronicleHead, CoordError> {
            let r = self.inner.append(w, e);
            if self
                .lose_next
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(CoordError::Unavailable(
                    std::io::ErrorKind::ConnectionReset.into(),
                ));
            }
            r
        }
        fn append_batch_with(
            &self,
            w: WardenId,
            es: &[taso_core::envelope::Envelope],
            fx: &[Vec<u8>],
        ) -> Result<ChronicleHead, CoordError> {
            let r = self.inner.append_batch_with(w, es, fx);
            if self
                .lose_next
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(CoordError::Unavailable(
                    std::io::ErrorKind::ConnectionReset.into(),
                ));
            }
            r
        }
        fn transfer_if(
            &self,
            c: ChronicleId,
            h: WardenId,
            e: (WardenId, Epoch),
        ) -> Result<Epoch, CoordError> {
            self.inner.transfer_if(c, h, e)
        }
        fn transfer(&self, c: ChronicleId, h: WardenId) -> Result<Epoch, CoordError> {
            self.inner.transfer(c, h)
        }
        fn ownership(&self, c: ChronicleId) -> Result<taso_core::model::Ownership, CoordError> {
            self.inner.ownership(c)
        }
        fn head(&self, c: ChronicleId) -> Result<ChronicleHead, CoordError> {
            self.inner.head(c)
        }
        fn advance_shipped(
            &self,
            w: WardenId,
            c: ChronicleId,
            e: Epoch,
            to: Position,
        ) -> Result<Position, CoordError> {
            self.inner.advance_shipped(w, c, e, to)
        }
        fn shipped(&self, c: ChronicleId) -> Result<Position, CoordError> {
            self.inner.shipped(c)
        }
    }

    /// The CAS landed but the answer was lost.  The Chronicle must keep
    /// the frame (it is accepted) and be poisoned, not fenced; reopen
    /// finds it accepted and carries on after it.
    #[test]
    fn lost_answer_after_cas_keeps_the_frame() {
        let root = tempfile::tempdir().unwrap();
        let coord = Arc::new(LoseAnswer {
            inner: Coordinator::open(root.path().join("coord.redb")).unwrap(),
            lose_next: false.into(),
        });
        let dir = root.path().join("vessel");
        std::fs::create_dir(&dir).unwrap();
        let layers = FakeLayers::default();
        let (mut c, _) = Chronicle::create(&dir, coord.clone(), cid(), A, layers.clone()).unwrap();
        c.append(Stream::Fs, raw(1)).unwrap();

        coord
            .lose_next
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = c.append(Stream::Fs, raw(2)).unwrap_err();
        assert!(
            matches!(err, ChronicleError::Coord(CoordError::Unavailable(_))),
            "{err}"
        );
        assert!(!c.is_fenced(), "an unknown outcome is not a refusal");
        assert_eq!(c.tail().lsn, Lsn::new(2), "the frame is kept");
        assert_eq!(
            coord.head(cid()).unwrap().lsn,
            Lsn::new(2),
            "the CAS did land"
        );
        assert!(matches!(
            c.append(Stream::Fs, raw(3)),
            Err(ChronicleError::Poisoned)
        ));
        assert!(matches!(seal(&mut c, 1), Err(ChronicleError::Poisoned)));
        assert!(layers.snaps().is_empty());
        drop(c);

        let (mut c, r) = {
            let cl = claim(&*coord, A);
            Chronicle::open_as(&dir, coord.clone(), cid(), A, layers, cl)
        }
        .unwrap();
        assert_eq!(r.segment.unaccepted_frames, 0);
        assert_eq!(c.tail().lsn, Lsn::new(2));
        assert_eq!(c.append(Stream::Fs, raw(3)).unwrap().lsn, Lsn::new(3));
    }

    fn socket_env() -> (tempfile::TempDir, PathBuf, PathBuf, crate::coordsrv::Server) {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("coord.redb");
        let sock = root.path().join("coord.sock");
        let server = spawn_server(&sock, &db);
        (root, db, sock, server)
    }

    fn spawn_server(sock: &Path, db: &Path) -> crate::coordsrv::Server {
        crate::coordsrv::Server::spawn(sock, Arc::new(Coordinator::open(db).unwrap())).unwrap()
    }

    fn remote(sock: &Path) -> Arc<dyn Coord> {
        Arc::new(crate::coordsrv::RemoteCoord::with_timeout(
            sock,
            std::time::Duration::from_secs(5),
        ))
    }

    /// The coordinator process goes away during an append: the Chronicle
    /// is poisoned with the frame kept and takes no Seal; after a restart,
    /// reopen finds the frame unaccepted, cuts it, and carries on.
    #[test]
    fn coordinator_gone_mid_append_poisons_then_recovers() {
        let (root, db, sock, server) = socket_env();
        let coord = remote(&sock);
        let dir = root.path().join("vessel");
        std::fs::create_dir(&dir).unwrap();
        let layers = FakeLayers::default();
        let (mut c, _) = Chronicle::create(&dir, coord.clone(), cid(), A, layers.clone()).unwrap();
        c.append(Stream::Fs, raw(1)).unwrap();

        server.stop();
        let err = c.append(Stream::Fs, raw(2)).unwrap_err();
        assert!(
            matches!(err, ChronicleError::Coord(CoordError::Unavailable(_))),
            "{err}"
        );
        assert!(!c.is_fenced());
        assert_eq!(
            c.tail().lsn,
            Lsn::new(2),
            "the frame is kept until recovery decides"
        );
        assert!(matches!(seal(&mut c, 1), Err(ChronicleError::Poisoned)));
        assert!(layers.snaps().is_empty());
        drop(c);

        let _server = spawn_server(&sock, &db);
        let (mut c, r) = {
            let cl = claim(&*coord, A);
            Chronicle::open_as(&dir, coord, cid(), A, layers, cl)
        }
        .unwrap();
        assert_eq!(r.segment.unaccepted_frames, 1);
        assert_eq!(c.tail().lsn, Lsn::new(1));
        assert_eq!(c.append(Stream::Fs, raw(2)).unwrap().lsn, Lsn::new(2));
        seal(&mut c, 1).unwrap();
    }

    /// Two incarnations, each with its own connection to one coordinator
    /// process (the P2 topology): the newer one fences the older.
    #[test]
    fn new_incarnation_fences_the_old_one_over_the_socket() {
        let (root, _db, sock, _server) = socket_env();
        let dir_a = root.path().join("vessel-a");
        let dir_b = root.path().join("vessel-b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();
        let layers_a = FakeLayers::default();
        let (mut a, _) =
            Chronicle::create(&dir_a, remote(&sock), cid(), A, layers_a.clone()).unwrap();
        a.append(Stream::Fs, raw(1)).unwrap();
        let a_len = std::fs::metadata(a.segment().path()).unwrap().len();

        std::fs::copy(a.segment().path(), dir_b.join(SEGMENT_FILE)).unwrap();
        let (mut b, rb) = {
            let c = remote(&sock);
            let cl = claim(&*c, B);
            Chronicle::open_as(&dir_b, c, cid(), B, FakeLayers::default(), cl)
        }
        .unwrap();
        assert_eq!(rb.head.lsn, Lsn::new(1));

        assert!(matches!(
            a.append(Stream::Fs, raw(2)),
            Err(ChronicleError::Refused(_))
        ));
        assert!(a.is_fenced());
        assert_eq!(std::fs::metadata(a.segment().path()).unwrap().len(), a_len);
        assert!(matches!(seal(&mut a, 1), Err(ChronicleError::Fenced)));
        assert!(layers_a.snaps().is_empty());
        assert_eq!(b.append(Stream::Fs, raw(2)).unwrap().lsn, Lsn::new(2));
    }
}
