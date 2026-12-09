//! The Warden daemon: one node's Vessels, end to end (v1.0 §1 P1, §3).
//!
//! `taso-wardend <config.json>` reads a [`Config`] and runs every Vessel
//! it lists, one thread each, until their agents exit.
//!
//! # Where Vessels come from
//!
//! The config's `"source"` ([`SourceConf`]): its own `"vessels"` list
//! (`static`, the default), or the Vessel resources of a Kubernetes
//! cluster that name this node (`kubernetes`, [`KubeSourceConf`]).  A
//! cluster is not trusted: what a Vessel resource may ask for is bounded by
//! this node's config (which Kubernetes namespaces map to which tenant,
//! where rootfs directories may be, memory and process maxima, whether
//! Landlock may be turned off), and anything outside it is refused, never
//! clamped.  Every source goes through the same guard
//! ([`crate::source::Guard`]).
//!
//! A Vessel may carry its own runtime ([`VesselRuntime`]: rootfs, command
//! line, environment, Landlock, limits, quiescence); what it leaves out is
//! the node's `"runtime"`.  It is resolved ([`VesselConf::effective`])
//! before anything else in a start, so a Vessel whose runtime is incomplete
//! is refused before the coordinator hears of it.
//!
//! # Starting
//!
//! First, [`Node::new`] refuses a host with SELinux enabled
//! ([`refuse_selinux`], P4 spec rev. 12 D32): SELinux labels every file
//! with an xattr, in permissive mode too, and a manifest refuses every
//! entry that has one, so nothing on such a host could become a Template.
//! Supported hosts are Linux without SELinux (Ubuntu, Debian).
//!
//! Then, before any Vessel, it claims the run directory
//! ([`claim_run_dir`]: one daemon per `run_dir`, held until it exits) and
//! then sweeps its runc root ([`sweep_stale`]).  Holding the lock proves
//! that every container in that root was left by a dead incarnation of
//! this daemon, whichever Vessel it ran, including one since reborn on
//! another node.  If any of them cannot be removed the daemon does not
//! start: an old agent may still be writing into its dataset.
//!
//! # One Vessel
//!
//! 1. **Find it** ([`decide`]): born from the void if the coordinator does
//!    not know it; opened if this node has its state; reborn from the
//!    store if not ([`crate::rebirth`]).  A Vessel held by another Warden
//!    is taken over only if its entry names that ownership,
//!    `"takeover": {"holder": <warden>, "epoch": <n>}` (read from
//!    `taso-logcheck` or from the refusal line): taking over fences the
//!    other Warden, so it is the operator's call, never the daemon's, and
//!    it is one call — once the ownership moved, the instruction no
//!    longer matches and refuses itself, so a daemon restarted with it
//!    left in cannot fence anyone again (fencing review F2).  An entry
//!    naming this Warden as the holder is spent and ignored.  A takeover
//!    for a Vessel nobody holds (the coordinator does not know it, or its
//!    birth never finished) is refused, not turned into a birth: the
//!    operator expected an existing Vessel, and starting an empty one
//!    there would hide a wrong coordinator or a wrong node (decided
//!    2026-10-21).  Without the takeover it is born as usual.  A takeover
//!    onto this node's old state of the Vessel opens it as it is only
//!    when its log holds the coordinator's head and it is not behind;
//!    else that state is of an earlier holding, kept aside, put back and
//!    reborn from the store before the holder is fenced (D&D 5-a, 5-b
//!    (a); [`crate::vessel::Host::take_over_here`]).
//! 2. **Settle the state** ([`settle`]).  A Vessel with no Seal takes its
//!    birth Seal (turn 0, [`Vessel::seal_birth`]) before anything else:
//!    every Vessel has a Seal before its agent first runs.  Then the
//!    dataset is rolled back to the last Seal ([`Vessel::rollback`]), so
//!    a restart on this node starts from exactly what a rebirth elsewhere
//!    would: what a crashed turn wrote after its last Seal is discarded.
//!    This is safe only because nothing is writing: the startup sweep
//!    removed every old container (with its mount namespace, where the
//!    Vessel's files are bound and where the host's unmount would not
//!    see them), and a run's own container is deleted when it ends.  The
//!    block log's rollback unmounts the dataset first and refuses,
//!    changing nothing, if anything on the host still holds it open (the
//!    unmount fails busy); the start then stops with that error.  If the
//!    last Seal's layer is
//!    missing, the rollback goes to the newest Seal that has one and a
//!    warning says so.  A failed rollback stops the start.
//! 3. **Publish what is not yet published**: the last Seal, if a crash
//!    came between taking and publishing it (the birth Seal on a new
//!    Vessel: shipped and anchored, so it is reborn elsewhere even if it
//!    dies before turn 1).
//! 4. **Effects**: the engine is opened (and reconciles) with the pack
//!    publisher: no effect is sent before its authorization is shipped.
//!    Taso never sends; the sender's contract is in `docs/relay.md`.
//!    A promotion whose files are not adopted yet is finished here too
//!    (C7): the child's increment from the fork Seal becomes this Vessel's
//!    adoption Seal before the agent runs ([`Host::adopt_files`]), so the
//!    agent starts on the child's files and continues its turns.  A
//!    promotion asked for over the Field ends the run for that.
//! 5. **Field socket** at `<run_dir>/v-<id>/field.sock`, owned by the
//!    Vessel's mapped root so the agent can connect.  Each Vessel has its
//!    own host uid/gid range ([`VesselConf::uid_slot`]); the dataset's
//!    top directory and the socket belong to it.
//! 6. **runc**: a stale container of the same id is deleted (a backstop;
//!    the startup sweep already removed it), then the agent runs in the
//!    foreground on its own thread.
//! 7. **Serve** the agent's socket until the agent exits.  The sender's,
//!    at `<run_dir>/senders/<id>.sock` (the Warden's own, mode 0600, never
//!    mounted into the Vessel: only a sender lists released effects and
//!    reports outcomes; [`crate::field::Socket`]), is not the run's: the
//!    Vessel's owner serves it for the whole time the Vessel is open
//!    here, and during a run its requests are answered between the
//!    agent's ([`crate::field::SenderService`], [`WardenHold`]).  Every Seal is published
//!    right after it is taken ([`SealPublisher`]): ship the `fs` section
//!    and the log, advance the shipped anchor.  A failed publish is
//!    counted and logged; the Seal stands and the next one catches up.
//!
//! # Stopping
//!
//! The Warden is built to be killed: every step is durable before it is
//! answered, and recovery finishes or drops what was in flight.  SIGKILL
//! is a crash.  SIGTERM or SIGINT asks `taso-wardend` for a stop: every
//! agent is stopped (its container killed), every run waited for, and the
//! daemon exits; a second signal is a crash (see `taso-wardend`).  That is
//! no safer than a crash, but it leaves no agent behind.  (After a crash
//! the agent's container outlives the daemon until the next start sweeps
//! it; it can no longer record anything or reach the network.)
//!
//! One Vessel can be stopped on its own ([`Stop`], [`Node::run_vessel_until`]):
//! its container is killed, which is a crash of that agent only; the next
//! start rolls the state back to the last Seal.  Each Vessel says whether its
//! agent is started again after it exits ([`Restart`], `"restart"`).
//!
//! # One owner per Vessel
//!
//! Every Vessel on this node has one owner in the Warden (spec D115,
//! [`crate::owner`], [`WardenHold`]): a thread that alone opens it, runs
//! its agent and does what the decider socket, the verifiers' waiting
//! list and the TTL pass ask about it, one request after the other.  The
//! steps above are its opening ([`Node::open_and_recover`]) and its run
//! ([`Node::run_open`]).  A Vessel a source lists stays open after its
//! opening, under one epoch, whether or not its agent runs; before each
//! later start of its agent the owner does steps 2 to 4 again on the open
//! Vessel ([`Node::recover`]).  A Vessel no source lists is opened for a
//! request and closed after it.  Before an owner does anything on a
//! Vessel opened earlier, with no agent running, it asks the coordinator
//! whether this Warden still holds it; held elsewhere, the owner closes it
//! and refuses from then on (fenced, D113).
//!
//! # Not yet
//!
//! - Successions from a config entry (forks are: [`ForkConf`], and forks
//!   asked for over the Field: [`ForksConf`]).
//! - A fork is reborn only where its parent's Seal is (decided
//!   2026-10-23, option c): on its parent's node, on a node its parent was
//!   reborn on, or where the parent's Seal is kept as a Template.  The
//!   supervisor starts a parent listed with its fork first, so a node that
//!   takes both over rebirths the parent, then the child; anywhere else
//!   the child's rebirth is refused before anything changes, naming the
//!   missing Seal.  Fetching the parent's sections to rebirth a fork alone
//!   (option a) is for when children must outlive their parent's node.
//! - Children asked for over the Field are run by the Warden that made
//!   them; a new Warden does not list them again.  What happens to them
//!   then is the prime agent's call: their datasets, logs and slots stay,
//!   so it can still promote one (a promotion reads the log, it does not
//!   need the child running), or ask for new forks in its remaining
//!   slots.  A child cut short by the restart stays at its last Seal and
//!   keeps its slot.
//!
//! - A coordinator on another node: `remote` is a Unix socket, so across
//!   nodes it is forwarded (e.g. `ssh -L local.sock:remote.sock`).

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use taso_core::envelope::{ChronicleId, Epoch, Lsn};
use taso_core::record::{vessel_id, Namespace, TurnId, Verdict};

use crate::blk::{BlkLayers, BlkPool, BlkSend};
use crate::chronicle::Layers;
use crate::chronicle::{Claim, LayerError, Recovery};
use crate::coordinator::{Coord, CoordError};
use crate::decidesrv::{Act, Acted};
use crate::effects::{Effects, Mode};
use crate::field::{
    answer_sender, serve_vessel, AfterSeal, Branches, FieldSocket, SenderRequest, SenderService,
    ServeEvent, Session,
};
use crate::owner::{self, Hold, Holding, Jobs, NotRun, Opening, Owner, Refusal};
use crate::pack::{PackPublisher, Packs};
use crate::quiesce::Watch;
use crate::rebirth::{Reborn, Rebuilt};
use crate::runtime::{
    work_dir_range, write_bundle, Runc, RuncCli, RuncRunner, Swept, VesselSpec, ID_RANGE,
};
use crate::s3::{S3Config, S3Store};
use crate::segment::Position;
use crate::ship::{LocalStore, SharedStore};
use crate::source::{Held, Requested};
use crate::storage::Holdings;
use crate::storage::{Dataset, Snapshot};
use crate::template::{TemplateError, TemplateLayers};
use crate::vessel::{
    Ensured, Host, Pool, ReadLog, SealAt, TemplateBirth, Vessel, VesselError, BIRTH_TURN,
};
use taso_core::contract::{
    ContractRecord, LogicalKey, NominatedBy, PathClass, Peer, TemplateRef, VerdictRequest,
};
use taso_core::coordlog::Submitted;
use taso_core::decider::{
    HowStarted, LastRun, PendingItem, RetryReason, StatusItem, VerdictAnswer, VesselState,
};
use taso_core::model::WardenId;
use taso_core::record::{Origin, TemplateAsked};
use taso_field::protocol::{NominateResult, PromoteResult};

// ── Config ──────────────────────────────────────────────────────────

/// Where the coordinator is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordConf {
    /// In this process, in a redb file; also served on `serve` if given
    /// (for Wardens on other nodes).
    Local {
        /// The redb file.
        path: PathBuf,
        /// A Unix socket to serve it on.
        serve: Option<PathBuf>,
        /// `store.deleted_quarantine`, in seconds
        /// (`"deleted_quarantine_seconds"`, default
        /// [`crate::coordinator::DELETED_QUARANTINE`]): fixed when the
        /// coordinator's database is made; a later change is refused at
        /// open ([`crate::coordinator::CoordError::QuarantineChanged`]).
        deleted_quarantine: u64,
    },
    /// Behind a Unix socket ([`crate::coordsrv`]).
    Remote {
        /// The socket.
        socket: PathBuf,
    },
}

/// Where packs are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreConf {
    /// A local directory (one node, or a test).
    Local(PathBuf),
    /// An S3 bucket: Garage.  The secret is read from a file at start, so
    /// it is never in the config.
    S3 {
        /// `http://host:port`.
        endpoint: String,
        /// Signature region (`garage` by default).
        region: String,
        /// The bucket.
        bucket: String,
        /// The access key id.
        access_key_id: String,
        /// A file holding the secret key (mode 0600 is the operator's job).
        secret_key_file: PathBuf,
        /// For an `https://` endpoint: trust only this CA (PEM).
        ca_file: Option<PathBuf>,
        /// `"plaintext": true`: the operator's yes to an `http://`
        /// endpoint (review fix M4).
        plaintext: bool,
    },
}

impl StoreConf {
    /// The `"store"` field of `v`: a directory, or `{"s3": {endpoint,
    /// bucket, access_key_id, secret_key_file, region?, ca_file?}}`.  The
    /// Warden's config and `taso-coordd --store-config` read it the same
    /// way.
    pub fn parse_in(v: &Value) -> Result<Self, ConfigError> {
        Ok(match field(v, "store")? {
            Value::String(_) => StoreConf::Local(abs_path(v, "store")?),
            Value::Object(o) if o.contains_key("s3") => {
                only_keys(&Value::Object(o.clone()), "store", &["s3"])?;
                let s = &o["s3"];
                only_keys(
                    s,
                    "store.s3",
                    &[
                        "endpoint",
                        "region",
                        "bucket",
                        "access_key_id",
                        "secret_key_file",
                        "ca_file",
                        "plaintext",
                    ],
                )?;
                StoreConf::S3 {
                    endpoint: string(s, "endpoint")?,
                    region: string_or(s, "region", "garage")?,
                    bucket: string(s, "bucket")?,
                    access_key_id: string(s, "access_key_id")?,
                    secret_key_file: abs_path(s, "secret_key_file")?,
                    ca_file: if s.get("ca_file").is_some() {
                        Some(abs_path(s, "ca_file")?)
                    } else {
                        None
                    },
                    plaintext: bool_or(s, "plaintext", false)?,
                }
            }
            _ => return Err(bad("\"store\" must be a directory or {\"s3\": {...}}")),
        })
    }

    /// Open the store.
    pub fn open(&self) -> std::io::Result<SharedStore> {
        Ok(match self {
            Self::Local(dir) => Arc::new(LocalStore::new(dir)),
            Self::S3 {
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_key_file,
                ca_file,
                plaintext,
            } => {
                let secret = std::fs::read_to_string(secret_key_file).map_err(|e| {
                    std::io::Error::new(e.kind(), format!("{}: {e}", secret_key_file.display()))
                })?;
                Arc::new(S3Store::new(
                    S3Config {
                        endpoint: endpoint.clone(),
                        region: region.clone(),
                        bucket: bucket.clone(),
                        access_key_id: access_key_id.clone(),
                        secret_key: secret.trim().to_string(),
                        ca_file: ca_file.clone(),
                        plaintext: *plaintext,
                    },
                    Duration::from_secs(30),
                )?)
            }
        })
    }
}

/// How Vessels run on this node: the defaults for what a Vessel's own
/// [`VesselRuntime`] leaves out, and the node-wide settings (the uid base,
/// the Landlock shim).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConf {
    /// The image's root filesystem (read-only), if Vessels share one.
    pub rootfs: Option<PathBuf>,
    /// First host uid/gid of the node's Vessel ranges: the Vessel in
    /// slot `n` maps its uids 0..65536 to `host_uid_base + n·65536`
    /// ([`VesselConf::uid_slot`]).
    pub host_uid_base: u32,
    /// The Template uid range's slot (P4 spec rev. 17 §5.6, D53): a
    /// Template's layer is owned by `host_uid_base + template_slot·65536`,
    /// the same on every node of a cluster.  Required for Template births;
    /// no Vessel and no fork slot may use it.
    pub template_slot: Option<u32>,
    /// The Landlock shim inside the rootfs, if used.
    pub landlock_shim: Option<String>,
    /// The agent's command line (may be empty if every Vessel names its own).
    pub args: Vec<String>,
    /// Extra environment, `KEY=value`.
    pub env: Vec<String>,
    /// Memory limit in bytes.
    pub memory_bytes: Option<u64>,
    /// Maximum number of processes.
    pub pids: Option<u64>,
}

/// A Vessel's own runtime: each field it sets replaces the node's
/// ([`RuntimeConf`], and the config's `"quiescence"`); each it leaves out
/// (`None`) is the node's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VesselRuntime {
    /// Its root filesystem (read-only), an absolute path on the node.
    pub rootfs: Option<PathBuf>,
    /// Its agent's command line (not empty).
    pub args: Option<Vec<String>>,
    /// Its agent's environment, `NAME=value`.
    pub env: Option<Vec<String>>,
    /// Run the agent through the node's Landlock shim (`true`) or not
    /// (`false`).  `true` on a node without a shim is an error, not a
    /// silent run without it.
    pub landlock: Option<bool>,
    /// Memory limit in bytes (at least 1).
    pub memory_bytes: Option<u64>,
    /// Maximum number of processes (at least 1).
    pub pids: Option<u64>,
    /// Databases whose quiescence is checked at each Seal.
    pub quiescence: Option<Vec<String>>,
}

/// What a Vessel runs with: its own runtime over the node's, resolved and
/// checked ([`VesselConf::effective`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    /// The root filesystem.
    pub rootfs: PathBuf,
    /// The agent's command line (not empty).
    pub args: Vec<String>,
    /// The agent's environment.
    pub env: Vec<String>,
    /// The Landlock shim inside the rootfs, if used.
    pub landlock_shim: Option<String>,
    /// Memory limit in bytes.
    pub memory_bytes: Option<u64>,
    /// Maximum number of processes.
    pub pids: Option<u64>,
    /// Databases whose quiescence is checked at each Seal.
    pub quiescence: Vec<String>,
}

/// Check an environment: each entry `NAME=value`, the name a C identifier
/// that steers no loader ([`crate::runtime::steers_the_loader`], finding
/// 2.10), no NUL anywhere.  A config or a Kubernetes resource with an
/// `LD_*` entry is refused where it is read, not at the Vessel's launch.
pub fn check_env(env: &[String]) -> Result<(), String> {
    for e in env {
        let name = e
            .split_once('=')
            .map(|(n, _)| n)
            .ok_or_else(|| format!("env {e:?} must be NAME=value"))?;
        let mut chars = name.chars();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("env {e:?}: {name:?} is not a valid variable name"));
        }
        if crate::runtime::steers_the_loader(name) {
            return Err(format!(
                "env {name:?} steers the dynamic loader; a Vessel's environment may not"
            ));
        }
        if e.contains('\0') {
            return Err(format!("env {name:?} contains a NUL byte"));
        }
    }
    Ok(())
}

/// Check quiescence paths: relative to the dataset, not empty, no `..`.
pub fn check_quiescence(dbs: &[String]) -> Result<(), String> {
    match dbs.iter().find(|q| {
        q.is_empty()
            || q.contains('\0')
            || Path::new(q).is_absolute()
            || q.split('/').any(|c| c == "..")
    }) {
        Some(q) => Err(format!(
            "quiescence path {q:?} must be relative to the dataset, without \"..\""
        )),
        None => Ok(()),
    }
}

/// The ownership a takeover replaces: what the operator read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakeOver {
    /// The Warden to fence.
    pub holder: WardenId,
    /// Its epoch.
    pub epoch: Epoch,
}

impl TakeOver {
    /// `{"holder": <warden>, "epoch": <n>}`.
    fn parse(v: &Value) -> Result<Self, ConfigError> {
        let Value::Object(_) = v else {
            return Err(bad("\"takeover\" must be {\"holder\": <warden>, \"epoch\": <n>}: the ownership to replace, as read (true/false is no longer accepted)"));
        };
        only_keys(v, "takeover", &["holder", "epoch"])?;
        let n = |k: &str| {
            field(v, k)?
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| bad(format!("\"takeover.{k}\" must be a positive integer")))
        };
        Ok(Self {
            holder: WardenId::new(n("holder")?),
            epoch: Epoch::new(n("epoch")?),
        })
    }
}

/// One Vessel to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VesselConf {
    /// Its namespace.
    pub namespace: Namespace,
    /// Its subject (the id is derived from both).
    pub subject: String,
    /// Take it over from exactly this ownership, if another Warden holds
    /// it (none: never).
    pub takeover: Option<TakeOver>,
    /// Its host uid/gid range: slot `n` is
    /// `host_uid_base + n·65536 ..+65536`.  No two Vessels on a node share
    /// one, so one Vessel's processes cannot touch another's files or
    /// signal its processes.  A Vessel born from the void owns its
    /// dataset's files with host ids in this range and the shipped stream
    /// keeps them (it carries blocks, not files), so it keeps its slot on
    /// every node it runs on.  A fork in
    /// another slot runs over its lineage's files through an idmapped mount
    /// (F6): its files stay in that range, and its slot is this entry's.
    pub uid_slot: u32,
    /// What to do when its agent exits ([`Restart`]); `never` by default.
    pub restart: Restart,
    /// Its own runtime, over the node's; `None` runs it with the node's.
    /// (Boxed: most Vessels have none, and a `VesselConf` is moved a lot.)
    pub runtime: Option<Box<VesselRuntime>>,
    /// Forked from another Vessel on this node instead of born from the
    /// void ([`ForkConf`]); `None`: a birth.
    pub fork: Option<ForkConf>,
    /// Its verifier requirement (D57, `"verifier"`); `None`: it cannot
    /// nominate.  (Boxed, as `runtime`.)
    pub verifier: Option<Box<VerifierConf>>,
    /// Its Seal nominated at each start (`"candidate"`); needs `verifier`.
    /// (Boxed, as `runtime`.)
    pub candidate: Option<Box<CandidateConf>>,
    /// Born from a Template (P4 §5.5, D50: `"template": "<name>@<version>"`
    /// or `"<template_id>"`) instead of the void; `None`: not.  Excludes
    /// `fork`.  A Vessel that exists already must have been born from this
    /// Template, asked by this name.  (Boxed, as `runtime`.)
    pub template: Option<Box<TemplateRef>>,
    /// Whether its effects are released or held ([`EffectsConf`],
    /// `"effects": "dispatch" | "hold"`); `None`: by origin (P3 D4: a
    /// fork holds, a Vessel born from the void or by succession
    /// dispatches).  A config entry may say otherwise; an agent never can.
    pub effects: Option<EffectsConf>,
    /// Promote a fork at start time, before the agent runs
    /// ([`PromoteConf`], `"promote": {"child": "<subject>", "seal":
    /// "last"}`).  The child must be a fork of this Vessel, on this node.
    /// Used by the no-trace gate (P3 file 10).
    pub promote: Option<PromoteConf>,
    /// Forks its agent may ask for over the Field ([`ForksConf`],
    /// `"forks": {"slots": [<uid slot>, ...]}`); `None`: none.  (Boxed,
    /// as `runtime`.)
    pub forks: Option<Box<ForksConf>>,
}

/// The forks a Vessel's agent may ask for over the Field (P3 D1: a
/// request, never an authority).  Each request takes the first slot of
/// `slots` that no child of this Vessel has taken yet, so the list is
/// also the quota: one child per slot, a slot never given twice.  The
/// child is an entry the Warden makes ([`ForksConf::child`]): named
/// `<subject>-fork-<slot>`, forked from the Seal asked for (refused
/// until that Seal is shipped: [`Host::shipped_seal`]), in this
/// Vessel's namespace and runtime, effects always held, never restarted,
/// and with no forks of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForksConf {
    /// The uid slots its children may take, in order.
    pub slots: Vec<u32>,
}

impl ForksConf {
    /// The name of `parent`'s child in `slot`.
    pub fn child_name(parent: &str, slot: u32) -> String {
        format!("{parent}-fork-{slot}")
    }

    /// The entry of `parent`'s child in `slot`, forked from its Seal at
    /// `seal`.
    pub fn child(parent: &VesselConf, slot: u32, seal: Lsn) -> VesselConf {
        VesselConf {
            candidate: None,
            verifier: None,
            template: None,
            namespace: parent.namespace,
            subject: Self::child_name(&parent.subject, slot),
            takeover: None,
            uid_slot: slot,
            restart: Restart::Never,
            runtime: parent.runtime.clone(),
            fork: Some(ForkConf {
                parent: parent.subject.clone(),
                seal: SealAt::At(seal),
            }),
            effects: Some(EffectsConf::Hold),
            promote: None,
            forks: None,
        }
    }
}

/// What a Vessel's entry says about its effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectsConf {
    /// Released: a sender may act on them (`"dispatch"`).
    Dispatch,
    /// Held as proposals until a parent promotes (`"hold"`).
    Hold,
}

impl EffectsConf {
    /// The engine's mode for `origin`, with this entry's say if any.
    pub fn mode(this: Option<Self>, origin: &taso_core::record::Origin) -> Mode {
        match this {
            Some(EffectsConf::Dispatch) => Mode::Dispatch,
            Some(EffectsConf::Hold) => Mode::Hold,
            None => Mode::of(origin),
        }
    }
}

/// `"effects": "dispatch" | "hold"`, or absent (`None`), for a Vessel's
/// entry and for the node's default alike.
fn effects_conf(v: Option<&Value>) -> Result<Option<EffectsConf>, ConfigError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(e) => match e.as_str() {
            Some("dispatch") => Ok(Some(EffectsConf::Dispatch)),
            Some("hold") => Ok(Some(EffectsConf::Hold)),
            _ => Err(bad("\"effects\" must be \"dispatch\" or \"hold\"")),
        },
    }
}

/// A Vessel forked from another on this node (fencing review F6 step 3c,
/// decision D1 of 2026-10-21; config: `"fork": {"parent": "<subject>",
/// "seal": "last" | <lsn>}`, `seal` defaulting to `"last"`).
///
/// Its first start forks it from the parent's accepted Seal, read from the
/// parent's local log without opening or claiming the parent
/// ([`Host::fork_from_log`]): a running parent is not disturbed.  The child
/// is in the parent's namespace (the entry's `namespace`, which names the
/// parent too), runs in its own `uid_slot`, and over the parent's files
/// through an idmapped `/work` when its slot is another
/// ([`crate::runtime::work_dir_range`]).  After that it opens like any
/// Vessel; an entry that names another parent than its Chronicle's
/// Lineage record is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkConf {
    /// The parent's subject (same namespace).
    pub parent: String,
    /// Which of its accepted Seals.
    pub seal: SealAt,
}

/// Promote a fork at start time, before the agent runs
/// (`"promote": {"child": "<subject>", "seal": "last" | <lsn>}`).
/// The child (same namespace) must be a fork of this Vessel, on this
/// node, with a sealed log.  The promotion is recorded and its
/// proposals adopted before the Field socket opens, so the agent's
/// first `Open` sees the released effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromoteConf {
    /// The child's subject (same namespace as this Vessel).
    pub child: String,
    /// Which of the child's accepted Seals to promote.
    pub seal: SealAt,
}

/// When a long-running Warden starts a Vessel's agent again after it
/// exited (`"restart"` in the config).  A Vessel stopped on purpose (removed
/// from the Warden's source) is never restarted, whatever this says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Restart {
    /// Run once (`"never"`): today's behaviour, and the default.
    #[default]
    Never,
    /// Again only if the agent failed, or never started (`"on-failure"`).
    OnFailure,
    /// Again whenever it exits (`"always"`).
    Always,
}

impl Restart {
    /// Whether to run again after a run that did not stop on purpose.
    /// `agent_ok` is `Some(true)` if the agent exited successfully,
    /// `Some(false)` if it failed, `None` if it never ran (the start
    /// failed, or the container could not be started).
    pub fn again(self, agent_ok: Option<bool>) -> bool {
        match self {
            Self::Never => false,
            Self::OnFailure => agent_ok != Some(true),
            Self::Always => true,
        }
    }
}

/// Asks a running Vessel to stop ([`Node::run_vessel_until`]).  Clones share
/// one request.  Stopping kills the agent's container: the turn in progress
/// was never sealed, and the next start rolls the state back to the last
/// Seal, so a stop is as safe as a crash and no more.
#[derive(Clone, Debug, Default)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    /// A stop not yet requested.
    pub fn new() -> Self {
        Self::default()
    }

    /// Request the stop.  Idempotent.
    pub fn request(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether a stop was requested.
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl RuntimeConf {
    /// The first host uid of the Template range, if a `template_slot` is
    /// set and its range fits in a u32.
    pub fn template_base(&self) -> Option<u32> {
        let base = self
            .template_slot?
            .checked_mul(ID_RANGE)?
            .checked_add(self.host_uid_base)?;
        base.checked_add(ID_RANGE - 1)?;
        Some(base)
    }
}

impl VesselConf {
    /// The Vessel's id.
    pub fn id(&self) -> ChronicleId {
        vessel_id(self.namespace, self.subject.as_bytes())
    }

    /// The first host uid/gid of its range, if the range fits in a u32.
    pub fn host_uid(&self, rt: &RuntimeConf) -> Option<u32> {
        let base = self
            .uid_slot
            .checked_mul(ID_RANGE)?
            .checked_add(rt.host_uid_base)?;
        base.checked_add(ID_RANGE - 1)?;
        Some(base)
    }

    /// Its uid slot and host uid range as the Warden's log says them
    /// (F-a (a)): `uid slot 2, host uids 231072-296607`.  A host that sees
    /// a process's uid finds the Vessel, or the fork, it belongs to.
    pub fn slot_text(&self, rt: &RuntimeConf) -> String {
        match self.host_uid(rt) {
            Some(b) => format!(
                "uid slot {}, host uids {b}-{}",
                self.uid_slot,
                b + (ID_RANGE - 1)
            ),
            None => format!("uid slot {}, which does not fit", self.uid_slot),
        }
    }

    /// What it runs with: its own runtime over the node's `rt` and the
    /// config's `quiescence`, checked.  An error says what is missing or
    /// wrong; the Vessel is not started.
    pub fn effective(&self, rt: &RuntimeConf, quiescence: &[String]) -> Result<Effective, String> {
        let own = self.runtime.as_deref().cloned().unwrap_or_default();
        let rootfs = own
            .rootfs
            .or_else(|| rt.rootfs.clone())
            .ok_or("no rootfs: neither the Vessel nor the node's runtime names one")?;
        if !rootfs.is_absolute() || rootfs.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(format!(
                "rootfs {} must be an absolute path",
                rootfs.display()
            ));
        }
        let args = own.args.unwrap_or_else(|| rt.args.clone());
        if args.is_empty() {
            return Err("no agent: neither the Vessel nor the node's runtime has args".into());
        }
        if args.iter().any(|a| a.contains('\0')) {
            return Err("args contain a NUL byte".into());
        }
        let env = own.env.unwrap_or_else(|| rt.env.clone());
        check_env(&env)?;
        let landlock_shim = match own.landlock {
            None => rt.landlock_shim.clone(),
            Some(false) => None,
            Some(true) => Some(
                rt.landlock_shim
                    .clone()
                    .ok_or("Landlock asked for, but the node has no runtime.landlock_shim")?,
            ),
        };
        let memory_bytes = own.memory_bytes.or(rt.memory_bytes);
        let pids = own.pids.or(rt.pids);
        if memory_bytes == Some(0) || pids == Some(0) {
            return Err("memory_bytes and pids must be at least 1".into());
        }
        let quiescence = own.quiescence.unwrap_or_else(|| quiescence.to_vec());
        check_quiescence(&quiescence)?;
        Ok(Effective {
            rootfs,
            args,
            env,
            landlock_shim,
            memory_bytes,
            pids,
            quiescence,
        })
    }
}

/// Where a node's Vessels come from (`"source"`; see the module docs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SourceConf {
    /// The config's own `"vessels"` list (`"static"`, the default).
    #[default]
    Static,
    /// Vessel resources in a Kubernetes cluster (`{"kubernetes": {...}}`).
    Kubernetes(KubeSourceConf),
}

/// How to reach the Kubernetes API, if not from inside a pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubeApiConf {
    /// `https://host:port` (never plain http: the token goes with every
    /// request).
    pub url: String,
    /// A file holding the bearer token (re-read on every request).
    pub token_file: PathBuf,
    /// Trust only this CA (PEM), if given.
    pub ca_file: Option<PathBuf>,
}

/// What a Kubernetes cluster may ask of this node.  Every bound is checked
/// per Vessel resource, which is refused if it asks for more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubeSourceConf {
    /// This node's name: only Vessels whose `spec.node` is it are run here.
    pub node: String,
    /// The Kubernetes namespaces Vessels are taken from, each with the one
    /// Taso tenant its Vessels must name (decision D1).  No tenant belongs to
    /// two namespaces, so one namespace's users can never name another's
    /// Vessels.  Vessels in any other namespace are refused.
    pub tenants: std::collections::BTreeMap<String, Namespace>,
    /// Every Vessel's `spec.rootfs.path` must resolve to a directory inside
    /// this one (D2).
    pub rootfs_dir: PathBuf,
    /// The most memory a Vessel may ask for, in bytes.
    pub max_memory_bytes: u64,
    /// The most processes a Vessel may ask for.
    pub max_pids: u64,
    /// Whether a Vessel may ask to run without Landlock (`false`: refused).
    pub allow_without_landlock: bool,
    /// The API server; `None` is the in-cluster service account.
    pub api: Option<KubeApiConf>,
}

/// A Kubernetes namespace name (an RFC 1123 label: lowercase letters,
/// digits and `-`, at most 63, starting and ending with a letter or digit).
pub fn valid_kube_namespace(s: &str) -> bool {
    s.len() <= 63 && !s.contains('.') && crate::kube::valid_name(s)
}

/// The daemon's configuration (JSON).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// This Warden.
    pub warden: WardenId,
    /// The coordinator.
    pub coordinator: CoordConf,
    /// Parent dataset of every Vessel dataset.
    pub root: Dataset,
    /// Parent of every Vessel's Warden state (outside `root`).
    pub state_dir: PathBuf,
    /// Where the Vessels live: the block log,
    /// `{"blk": {"socket": ..., "mounts": ..., "spool": ...}}` (required).
    pub storage: StorageConf,
    /// Where packs are kept: a directory (`"store": "/path"`) or Garage
    /// (`"store": {"s3": {...}}`).
    pub store: StoreConf,
    /// Key prefix in the store.
    pub prefix: String,
    /// `store.orphan_grace` (`"orphan_grace_seconds"`, default 24 h, at
    /// least 1 h): how old an unheld content object must be before the
    /// reclaimer claims it ([`crate::reclaim`]).
    pub orphan_grace: Duration,
    /// Sockets, bundles and runc state.
    pub run_dir: PathBuf,
    /// How Vessels run.
    pub runtime: RuntimeConf,
    /// Databases (paths in the dataset) whose quiescence is checked at
    /// each Seal.
    pub quiescence: Vec<String>,
    /// Where the Vessels come from.
    pub source: SourceConf,
    /// The Vessels to run (a static source; empty for any other).
    pub vessels: Vec<VesselConf>,
    /// The node's default for a Vessel whose entry says nothing about its
    /// effects (`"effects": "dispatch" | "hold"` at the top level; P5 C1,
    /// c-e): `taso-ctl init` writes `"hold"`, so a Vessel a stranger adds
    /// by hand acts outward only once its entry says `"dispatch"`.
    /// `None`: by origin, as before (a fork holds, a birth dispatches).
    pub effects: Option<EffectsConf>,
    /// Nominations on this node (P4 §3.1, D58): `"sanction": {"classmap":
    /// "<path>", "allowed_exclude": [<class>, ...]}`; `None`: this node
    /// nominates nothing.
    pub sanction: Option<SanctionNodeConf>,
    /// The decider socket (§5.1, §11.1): `"decider": {"socket": "<path>",
    /// "max_frame_bytes": <n>, "max_connections": <n>}`, each optional;
    /// by default `<run_dir>/decide/decide.sock`, 1 MiB, 8.
    pub decider: crate::decidesrv::DeciderConf,
    /// Purge at TTL (§6.7, D81): `"purge": {"ttl_seconds": <n>,
    /// "recheck_seconds": <n>}`; `None` (the default): never.
    pub purge: Option<PurgeConf>,
}

/// The node's `"purge"` (§6.7, §11.1, D81).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgeConf {
    /// `purge.ttl`: a Vessel not sanctioned is purged this long after its
    /// TTL starts.
    pub ttl: Duration,
    /// `purge.recheck_interval` (default 1 h).
    pub recheck: Duration,
}

fn purge_conf(v: Option<&Value>) -> Result<Option<PurgeConf>, ConfigError> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    only_keys(v, "purge", &["ttl_seconds", "recheck_seconds"])?;
    let ttl = opt_positive(v, "ttl_seconds")?
        .ok_or_else(|| bad("\"purge.ttl_seconds\" is needed (a positive integer)"))?;
    let recheck = opt_positive(v, "recheck_seconds")?.unwrap_or(3600);
    Ok(Some(PurgeConf {
        ttl: Duration::from_secs(ttl),
        recheck: Duration::from_secs(recheck),
    }))
}

/// The node's `"decider"` ([`Config::decider`]).
fn decider_conf(
    v: Option<&Value>,
    run_dir: &Path,
) -> Result<crate::decidesrv::DeciderConf, ConfigError> {
    let mut c = crate::decidesrv::DeciderConf::defaults(run_dir);
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(c);
    };
    only_keys(
        v,
        "decider",
        &["socket", "max_frame_bytes", "max_connections"],
    )?;
    if v.get("socket").is_some() {
        c.socket = abs_path(v, "socket")?;
    }
    if let Some(n) = opt_positive(v, "max_frame_bytes")? {
        c.max_frame_bytes = u32::try_from(n)
            .ok()
            .filter(|n| *n <= taso_core::frame::MAX_FRAME)
            .ok_or_else(|| {
                bad(format!(
                    "\"decider.max_frame_bytes\" is at most {}",
                    taso_core::frame::MAX_FRAME
                ))
            })?;
    }
    if let Some(n) = opt_positive(v, "max_connections")? {
        c.max_connections =
            usize::try_from(n).map_err(|_| bad("\"decider.max_connections\" is too large"))?;
    }
    Ok(c)
}

/// The node's `"sanction"` (D58).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanctionNodeConf {
    /// The classification map's file, read when the node starts.
    pub classmap: PathBuf,
    /// The classes a nomination may drop (default `[Scratch]`).
    pub allowed_exclude: std::collections::BTreeSet<PathClass>,
}

/// A Vessel's `"verifier"` (D57): its verifier requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierConf {
    /// The verifier Template, `name@version` or a `template_id` (D50).
    pub template: TemplateRef,
    /// The verifier config's file: its bytes are the `vconf` object.
    pub config: PathBuf,
    /// The requirement's version, set by the operator.
    pub version: u32,
}

/// A Vessel's `"candidate"`: its Seal nominated at start (§3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateConf {
    /// Which Seal.
    pub seal: SealAt,
    /// The classes dropped.
    pub exclude: std::collections::BTreeSet<PathClass>,
}

/// Where a node's Vessels live: the block log served by `taso-blkd`
/// (`"storage": {"blk": {...}}`).  Required: a Warden never assumes where
/// its Vessels are.  Any other value is refused, a retired storage's
/// included (V4b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageConf {
    /// The daemon's control socket.
    pub socket: PathBuf,
    /// Datasets are mounted under it (`<mounts>/<dataset>`).
    pub mounts: PathBuf,
    /// Where shipped streams pass through files (shared with the daemon,
    /// on this host).
    pub spool: PathBuf,
    /// `storage.blk.local_seals`: how many of each Vessel's newest Seal
    /// layers stay on this node (S-c, R-b (a)); older ones fold into the
    /// next once shipped and are then in the bucket only.  At least
    /// [`MIN_LOCAL_SEALS`], [`DEFAULT_LOCAL_SEALS`] if absent.
    pub local_seals: usize,
}

/// The default `storage.blk.local_seals` (R-b (a), decided 2026-11-14).
pub const DEFAULT_LOCAL_SEALS: usize = 16;
/// The smallest `storage.blk.local_seals`: a Seal just nominated stays
/// within it until its Candidate is accepted and pinned.
pub const MIN_LOCAL_SEALS: usize = 4;
/// Old Seal layers folded after each published Seal, at most: one falls
/// out of `local_seals` per Seal, the rest of the allowance works off what
/// a fork or a Candidate held back (R-c (a)).
pub const FOLDS_PER_SEAL: usize = 8;
/// Old Seal layers folded when a Vessel's run starts, at most: an upgraded
/// node works off its backlog over several starts, never stalling one
/// (R-d (a)).
pub const FOLDS_AT_START: usize = 256;

impl StorageConf {
    /// The block log this configuration names.
    pub fn open(&self) -> crate::blk::BlkPool {
        crate::blk::BlkPool::new(&self.socket, &self.mounts, &self.spool)
    }
}

const STORAGE_SHAPE: &str = "{\"blk\": {\"socket\", \"mounts\", \"spool\"}}";

fn storage_conf(v: &Value) -> Result<StorageConf, ConfigError> {
    let o = match v.get("storage") {
        None => return Err(bad(format!("\"storage\" is required: {STORAGE_SHAPE}"))),
        Some(o @ Value::Object(m)) if m.contains_key("blk") => o,
        Some(_) => return Err(bad(format!("\"storage\" must be {STORAGE_SHAPE}"))),
    };
    only_keys(o, "storage", &["blk"])?;
    let b = &o["blk"];
    only_keys(
        b,
        "storage.blk",
        &["socket", "mounts", "spool", "local_seals"],
    )?;
    let local_seals = match opt_u64(b, "local_seals")? {
        None => DEFAULT_LOCAL_SEALS,
        Some(n) if n >= MIN_LOCAL_SEALS as u64 => usize::try_from(n).unwrap_or(usize::MAX),
        Some(n) => {
            return Err(bad(format!(
                "\"storage.blk.local_seals\" must be at least {MIN_LOCAL_SEALS}, not {n}"
            )))
        }
    };
    let mounts = abs_path(b, "mounts")?;
    if mounts == Path::new("/") {
        return Err(bad("\"storage.blk.mounts\" must not be /"));
    }
    Ok(StorageConf {
        socket: abs_path(b, "socket")?,
        mounts,
        spool: abs_path(b, "spool")?,
        local_seals,
    })
}

/// The shortest `store.orphan_grace`: an hour.  A writer puts an object
/// and holds it within seconds; the grace only keeps the reclaimer from
/// racing a writer that is slow (the coordinator orders a claim and a hold
/// either way, §2.4).
pub const MIN_ORPHAN_GRACE: Duration = Duration::from_secs(3600);

fn orphan_grace(v: &Value) -> Result<Duration, ConfigError> {
    match opt_u64(v, "orphan_grace_seconds")? {
        None => Ok(crate::reclaim::ORPHAN_GRACE),
        Some(s) if Duration::from_secs(s) >= MIN_ORPHAN_GRACE => Ok(Duration::from_secs(s)),
        Some(s) => Err(bad(format!(
            "\"orphan_grace_seconds\" must be at least {}, not {s}",
            MIN_ORPHAN_GRACE.as_secs()
        ))),
    }
}

/// A bad configuration: where and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn bad(why: impl Into<String>) -> ConfigError {
    ConfigError(why.into())
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, ConfigError> {
    v.get(key).ok_or_else(|| bad(format!("missing {key:?}")))
}

fn string(v: &Value, key: &str) -> Result<String, ConfigError> {
    field(v, key)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| bad(format!("{key:?} must be a string")))
}

fn abs_path(v: &Value, key: &str) -> Result<PathBuf, ConfigError> {
    let p = PathBuf::from(string(v, key)?);
    if !p.is_absolute() {
        return Err(bad(format!("{key:?} must be an absolute path")));
    }
    Ok(p)
}

fn opt_u64(v: &Value, key: &str) -> Result<Option<u64>, ConfigError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => x
            .as_u64()
            .map(Some)
            .ok_or_else(|| bad(format!("{key:?} must be a non-negative integer"))),
    }
}

fn strings(v: &Value, key: &str) -> Result<Vec<String>, ConfigError> {
    match v.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| bad(format!("{key:?} must be strings")))
            })
            .collect(),
        Some(_) => Err(bad(format!("{key:?} must be an array of strings"))),
    }
}

fn bool_or(v: &Value, key: &str, default: bool) -> Result<bool, ConfigError> {
    match v.get(key) {
        None => Ok(default),
        Some(x) => x
            .as_bool()
            .ok_or_else(|| bad(format!("{key:?} must be true or false"))),
    }
}

/// An optional string: `default` when the key is absent; a present value
/// of another type is refused, never defaulted.
fn string_or(v: &Value, key: &str, default: &str) -> Result<String, ConfigError> {
    match v.get(key) {
        None => Ok(default.to_string()),
        Some(x) => x
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| bad(format!("{key:?} must be a string"))),
    }
}

/// Refuse keys of `v` not in `keys`: in objects where a misspelt key
/// would quietly loosen a bound.
fn only_keys(v: &Value, what: &str, keys: &[&str]) -> Result<(), ConfigError> {
    let o = v
        .as_object()
        .ok_or_else(|| bad(format!("{what:?} must be an object")))?;
    match o.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(bad(format!("{what:?}: unknown key {k:?}"))),
        None => Ok(()),
    }
}

/// An optional integer of at least 1.
fn opt_positive(v: &Value, key: &str) -> Result<Option<u64>, ConfigError> {
    match opt_u64(v, key)? {
        Some(0) => Err(bad(format!("{key:?} must be at least 1"))),
        n => Ok(n),
    }
}

/// An optional array of strings (`None` if absent).
fn opt_strings(v: &Value, key: &str) -> Result<Option<Vec<String>>, ConfigError> {
    if v.get(key).is_none() {
        return Ok(None);
    }
    strings(v, key).map(Some)
}

/// A list of class names (D58): each one a map assigns, at most once.
fn classes(v: &Value, what: &str) -> Result<std::collections::BTreeSet<PathClass>, ConfigError> {
    let Some(a) = v.as_array() else {
        return Err(bad(format!("{what:?} must be an array of class names")));
    };
    let mut out = std::collections::BTreeSet::new();
    for x in a {
        let name = x
            .as_str()
            .ok_or_else(|| bad(format!("{what:?}: every class must be a string")))?;
        let c = crate::nominate::class_named(name)
            .ok_or_else(|| bad(format!("{what:?}: {name:?} is not a class")))?;
        if !out.insert(c) {
            return Err(bad(format!("{what:?}: {name:?} is listed twice")));
        }
    }
    Ok(out)
}

/// The node's `"sanction"` ([`SanctionNodeConf`]).
fn sanction_conf(v: &Value) -> Result<SanctionNodeConf, ConfigError> {
    only_keys(v, "sanction", &["classmap", "allowed_exclude"])?;
    Ok(SanctionNodeConf {
        classmap: abs_path(v, "classmap")?,
        allowed_exclude: match v.get("allowed_exclude") {
            None => [PathClass::Scratch].into(),
            Some(a) => classes(a, "sanction.allowed_exclude")?,
        },
    })
}

/// A Vessel's `"verifier"` ([`VerifierConf`]).
fn verifier_conf(v: &Value) -> Result<VerifierConf, ConfigError> {
    only_keys(v, "verifier", &["template", "config", "version"])?;
    Ok(VerifierConf {
        template: TemplateRef::parse(&string(v, "template")?)
            .map_err(|e| bad(format!("\"verifier.template\": {e}")))?,
        config: abs_path(v, "config")?,
        version: u32::try_from(
            field(v, "version")?
                .as_u64()
                .ok_or_else(|| bad("\"verifier.version\" must be an integer"))?,
        )
        .map_err(|_| bad("\"verifier.version\" is too large"))?,
    })
}

/// A Vessel's `"candidate"` ([`CandidateConf`]).
fn candidate_conf(v: &Value) -> Result<CandidateConf, ConfigError> {
    only_keys(v, "candidate", &["seal", "exclude"])?;
    let seal = match v.get("seal") {
        None => SealAt::Last,
        Some(Value::String(s)) if s == "last" => SealAt::Last,
        Some(n) => SealAt::At(Lsn::new(n.as_u64().filter(|n| *n > 0).ok_or_else(
            || bad("\"candidate.seal\" must be \"last\" or a positive lsn"),
        )?)),
    };
    Ok(CandidateConf {
        seal,
        exclude: match v.get("exclude") {
            None => std::collections::BTreeSet::new(),
            Some(a) => classes(a, "candidate.exclude")?,
        },
    })
}

/// A Vessel's `"fork"` ([`ForkConf`]).  Unknown keys are refused: a
/// misspelt `seal` must not quietly fork from the newest Seal.
fn fork_conf(f: &Value) -> Result<ForkConf, ConfigError> {
    only_keys(f, "fork", &["parent", "seal"])?;
    let parent = string(f, "parent")?;
    if parent.is_empty() {
        return Err(bad("\"fork\": \"parent\" must not be empty"));
    }
    let seal = match f.get("seal") {
        None => SealAt::Last,
        Some(Value::String(s)) if s == "last" => SealAt::Last,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(l) if l >= 1 => SealAt::At(Lsn::new(l)),
            _ => {
                return Err(bad(
                    "\"fork\": \"seal\" must be \"last\" or an lsn of at least 1",
                ))
            }
        },
        Some(_) => {
            return Err(bad(
                "\"fork\": \"seal\" must be \"last\" or an lsn of at least 1",
            ))
        }
    };
    Ok(ForkConf { parent, seal })
}

/// A Vessel's `"promote"` ([`PromoteConf`]).  Unknown keys are refused.
fn forks_conf(f: &Value) -> Result<ForksConf, ConfigError> {
    only_keys(f, "forks", &["slots"])?;
    let Some(a) = field(f, "slots")?.as_array() else {
        return Err(bad("\"forks\": \"slots\" must be an array of uid slots"));
    };
    if a.is_empty() {
        return Err(bad(
            "\"forks\": \"slots\" is empty (leave \"forks\" out for no forks)",
        ));
    }
    let mut slots = Vec::new();
    for x in a {
        let s = x
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| bad("\"forks\": every slot must be an integer that fits a uid slot"))?;
        if slots.contains(&s) {
            return Err(bad(format!("\"forks\": slot {s} is listed twice")));
        }
        slots.push(s);
    }
    Ok(ForksConf { slots })
}

fn promote_conf(p: &Value) -> Result<PromoteConf, ConfigError> {
    only_keys(p, "promote", &["child", "seal"])?;
    let child = string(p, "child")?;
    if child.is_empty() {
        return Err(bad("\"promote\": \"child\" must not be empty"));
    }
    let seal = match p.get("seal") {
        None => SealAt::Last,
        Some(Value::String(s)) if s == "last" => SealAt::Last,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(l) if l >= 1 => SealAt::At(Lsn::new(l)),
            _ => {
                return Err(bad(
                    "\"promote\": \"seal\" must be \"last\" or an lsn of at least 1",
                ))
            }
        },
        Some(_) => {
            return Err(bad(
                "\"promote\": \"seal\" must be \"last\" or an lsn of at least 1",
            ))
        }
    };
    Ok(PromoteConf { child, seal })
}

/// A Vessel's own `"runtime"` in a static config.
fn vessel_runtime(r: &Value) -> Result<VesselRuntime, ConfigError> {
    only_keys(
        r,
        "runtime",
        &[
            "rootfs",
            "args",
            "env",
            "landlock",
            "memory_bytes",
            "pids",
            "quiescence",
        ],
    )?;
    Ok(VesselRuntime {
        rootfs: if r.get("rootfs").is_some() {
            Some(abs_path(r, "rootfs")?)
        } else {
            None
        },
        args: opt_strings(r, "args")?,
        env: opt_strings(r, "env")?,
        landlock: match r.get("landlock") {
            None => None,
            Some(x) => Some(
                x.as_bool()
                    .ok_or_else(|| bad("\"landlock\" must be true or false"))?,
            ),
        },
        memory_bytes: opt_positive(r, "memory_bytes")?,
        pids: opt_positive(r, "pids")?,
        quiescence: opt_strings(r, "quiescence")?,
    })
}

/// The `"kubernetes"` source.
fn kube_source(k: &Value, rt: &RuntimeConf) -> Result<KubeSourceConf, ConfigError> {
    only_keys(
        k,
        "kubernetes",
        &[
            "node",
            "tenants",
            "rootfs_dir",
            "max_memory_bytes",
            "max_pids",
            "allow_without_landlock",
            "api",
        ],
    )?;
    let node = string(k, "node")?;
    if !crate::kube::valid_name(&node) {
        return Err(bad(format!(
            "kubernetes.node {node:?} is not a valid node name"
        )));
    }
    let mut tenants = std::collections::BTreeMap::new();
    let mut owner: std::collections::BTreeMap<[u8; 16], String> = std::collections::BTreeMap::new();
    match field(k, "tenants")? {
        Value::Object(o) if !o.is_empty() => {
            for (ns, t) in o {
                if !valid_kube_namespace(ns) {
                    return Err(bad(format!(
                        "kubernetes.tenants: {ns:?} is not a valid namespace name"
                    )));
                }
                let t = t.as_str().ok_or_else(|| {
                    bad(format!("kubernetes.tenants.{ns}: must be 32 hex digits"))
                })?;
                let tenant = namespace(t)?;
                if let Some(other) = owner.insert(*tenant.as_bytes(), ns.clone()) {
                    return Err(bad(format!("kubernetes.tenants: {other:?} and {ns:?} map to the same tenant (one namespace per tenant)")));
                }
                tenants.insert(ns.clone(), tenant);
            }
        }
        _ => {
            return Err(bad(
                "kubernetes.tenants must map at least one namespace to its tenant",
            ))
        }
    }
    let max = |key: &str| -> Result<u64, ConfigError> {
        opt_positive(k, key)?.ok_or_else(|| {
            bad(format!(
                "kubernetes.{key} is required (no unbounded agents from a cluster)"
            ))
        })
    };
    let (max_memory_bytes, max_pids) = (max("max_memory_bytes")?, max("max_pids")?);
    if rt.memory_bytes.is_some_and(|m| m > max_memory_bytes)
        || rt.pids.is_some_and(|p| p > max_pids)
    {
        return Err(bad(
            "the node's runtime memory_bytes/pids are above kubernetes.max_memory_bytes/max_pids",
        ));
    }
    let allow_without_landlock = bool_or(k, "allow_without_landlock", false)?;
    if rt.landlock_shim.is_none() && !allow_without_landlock {
        return Err(bad(
            "kubernetes needs runtime.landlock_shim (or allow_without_landlock: true)",
        ));
    }
    let api = match k.get("api") {
        None => None,
        Some(a) => {
            only_keys(a, "api", &["url", "token_file", "ca_file"])?;
            let url = string(a, "url")?;
            if !url.starts_with("https://") {
                return Err(bad(
                    "kubernetes.api.url must be https:// (the token goes with every request)",
                ));
            }
            Some(KubeApiConf {
                url,
                token_file: abs_path(a, "token_file")?,
                ca_file: if a.get("ca_file").is_some() {
                    Some(abs_path(a, "ca_file")?)
                } else {
                    None
                },
            })
        }
    };
    Ok(KubeSourceConf {
        node,
        tenants,
        rootfs_dir: abs_path(k, "rootfs_dir")?,
        max_memory_bytes,
        max_pids,
        allow_without_landlock,
        api,
    })
}

/// A namespace: 32 hex digits.
fn namespace(s: &str) -> Result<Namespace, ConfigError> {
    let err = || bad(format!("namespace {s:?} must be 32 hex digits"));
    if s.len() != 32 {
        return Err(err());
    }
    let mut b = [0u8; 16];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(s.get(2 * i..2 * i + 2).ok_or_else(err)?, 16).map_err(|_| err())?;
    }
    Ok(Namespace::from_bytes(b))
}

impl Config {
    /// Parse and check a configuration.
    pub fn parse(json: &str) -> Result<Self, ConfigError> {
        let v: Value = serde_json::from_str(json).map_err(|e| bad(format!("not JSON: {e}")))?;
        // Every object the Warden reads refuses keys it does not know: a
        // misspelt key never silently leaves a bound unset.
        only_keys(
            &v,
            "config",
            &[
                "warden",
                "coordinator",
                "root",
                "storage",
                "store",
                "prefix",
                "run_dir",
                "state_dir",
                "runtime",
                "quiescence",
                "orphan_grace_seconds",
                "sanction",
                "vessels",
                "source",
                "purge",
                "decider",
                "effects",
            ],
        )?;
        let warden = field(&v, "warden")?
            .as_u64()
            .filter(|w| *w > 0)
            .ok_or_else(|| bad("\"warden\" must be a positive integer"))?;
        let c = field(&v, "coordinator")?;
        only_keys(
            c,
            "coordinator",
            &["local", "remote", "serve", "deleted_quarantine_seconds"],
        )?;
        let coordinator = match (c.get("local"), c.get("remote")) {
            (Some(_), None) => CoordConf::Local {
                path: abs_path(c, "local")?,
                serve: if c.get("serve").is_some() {
                    Some(abs_path(c, "serve")?)
                } else {
                    None
                },
                deleted_quarantine: match opt_u64(c, "deleted_quarantine_seconds")? {
                    None => crate::coordinator::DELETED_QUARANTINE,
                    Some(s) => crate::coordinator::deleted_quarantine(s).map_err(bad)?,
                },
            },
            // A remote coordinator is configured where it runs
            // (taso-coordd): what only a local one uses is refused here,
            // never silently ignored.
            (None, Some(_)) => {
                for k in ["serve", "deleted_quarantine_seconds"] {
                    if c.get(k).is_some() {
                        return Err(bad(format!(
                            "\"coordinator.{k}\" is for a local coordinator only"
                        )));
                    }
                }
                CoordConf::Remote {
                    socket: abs_path(c, "remote")?,
                }
            }
            _ => {
                return Err(bad(
                    "\"coordinator\" needs exactly one of \"local\" or \"remote\"",
                ))
            }
        };
        let root = Dataset::new(&string(&v, "root")?).map_err(|e| bad(e.to_string()))?;
        let r = field(&v, "runtime")?;
        only_keys(
            r,
            "runtime",
            &[
                "rootfs",
                "host_uid_base",
                "memory_bytes",
                "pids",
                "landlock_shim",
                "template_slot",
                "args",
                "env",
            ],
        )?;
        let runtime = RuntimeConf {
            rootfs: if r.get("rootfs").is_some() {
                Some(abs_path(r, "rootfs")?)
            } else {
                None
            },
            host_uid_base: u32::try_from(
                field(r, "host_uid_base")?
                    .as_u64()
                    .ok_or_else(|| bad("\"host_uid_base\" must be an integer"))?,
            )
            .map_err(|_| bad("\"host_uid_base\" is too large"))?,
            template_slot: match opt_u64(r, "template_slot")? {
                None => None,
                Some(n) => {
                    Some(u32::try_from(n).map_err(|_| bad("\"template_slot\" is too large"))?)
                }
            },
            landlock_shim: match r.get("landlock_shim") {
                None | Some(Value::Null) => None,
                Some(_) => Some(abs_path(r, "landlock_shim")?.to_string_lossy().into_owned()),
            },
            args: strings(r, "args")?,
            env: strings(r, "env")?,
            memory_bytes: opt_u64(r, "memory_bytes")?,
            pids: opt_u64(r, "pids")?,
        };
        check_env(&runtime.env).map_err(|e| bad(format!("runtime: {e}")))?;
        let source = match v.get("source") {
            None => SourceConf::Static,
            Some(Value::String(s)) if s == "static" => SourceConf::Static,
            Some(s @ Value::Object(o)) if o.contains_key("kubernetes") => {
                only_keys(s, "source", &["kubernetes"])?;
                SourceConf::Kubernetes(kube_source(&o["kubernetes"], &runtime)?)
            }
            Some(_) => {
                return Err(bad(
                    "\"source\" must be \"static\" or {\"kubernetes\": {...}}",
                ))
            }
        };
        let vessels = match (v.get("vessels"), &source) {
            (None, SourceConf::Kubernetes(_)) => Vec::new(),
            (Some(Value::Array(a)), SourceConf::Kubernetes(_)) if a.is_empty() => Vec::new(),
            (Some(_), SourceConf::Kubernetes(_)) => {
                return Err(bad("\"vessels\" and a kubernetes source exclude each other: the cluster lists the Vessels"))
            }
            (None, SourceConf::Static) => return Err(bad("missing \"vessels\"")),
            (Some(Value::Array(a)), SourceConf::Static) => a
                .iter()
                .map(|x| {
                    // A Vessel entry refuses a key the Warden does not
                    // read, like every other object: "effect" for
                    // "effects" must not leave the Vessel dispatching
                    // (audit 2026-11-09, vessel entry keys).
                    only_keys(
                        x,
                        "vessel",
                        &[
                            "namespace",
                            "subject",
                            "takeover",
                            "uid_slot",
                            "restart",
                            "runtime",
                            "fork",
                            "verifier",
                            "candidate",
                            "template",
                            "effects",
                            "promote",
                            "forks",
                        ],
                    )?;
                    Ok(VesselConf {
                        namespace: namespace(&string(x, "namespace")?)?,
                        subject: string(x, "subject")?,
                        takeover: match x.get("takeover") {
                            None | Some(Value::Null) => None,
                            Some(t) => Some(TakeOver::parse(t)?),
                        },
                        uid_slot: u32::try_from(
                            field(x, "uid_slot")?.as_u64().ok_or_else(|| bad("\"uid_slot\" must be an integer"))?,
                        )
                        .map_err(|_| bad("\"uid_slot\" is too large"))?,
                        restart: match x.get("restart") {
                            None => Restart::Never,
                            Some(r) => match r.as_str() {
                                Some("never") => Restart::Never,
                                Some("on-failure") => Restart::OnFailure,
                                Some("always") => Restart::Always,
                                _ => return Err(bad("\"restart\" must be \"never\", \"on-failure\" or \"always\"")),
                            },
                        },
                        runtime: match x.get("runtime") {
                            None => None,
                            Some(r) => Some(Box::new(vessel_runtime(r)?)),
                        },
                        fork: match x.get("fork") {
                            None | Some(Value::Null) => None,
                            Some(f) => Some(fork_conf(f)?),
                        },
                        verifier: match x.get("verifier") {
                            None | Some(Value::Null) => None,
                            Some(f) => Some(Box::new(verifier_conf(f)?)),
                        },
                        candidate: match x.get("candidate") {
                            None | Some(Value::Null) => None,
                            Some(f) => Some(Box::new(candidate_conf(f)?)),
                        },
                        template: match x.get("template") {
                            None | Some(Value::Null) => None,
                            Some(Value::String(t)) => Some(Box::new(
                                TemplateRef::parse(t).map_err(|e| bad(format!("\"template\": {e}")))?,
                            )),
                            Some(_) => return Err(bad("\"template\" must be \"<name>@<version>\" or a template_id (32 hex digits)")),
                        },
                        effects: effects_conf(x.get("effects"))?,
                        promote: match x.get("promote") {
                            None | Some(Value::Null) => None,
                            Some(p) => Some(promote_conf(p)?),
                        },
                        forks: match x.get("forks") {
                            None | Some(Value::Null) => None,
                            Some(f) => Some(Box::new(forks_conf(f)?)),
                        },
                    })
                })
                .collect::<Result<Vec<_>, ConfigError>>()?,
            (Some(_), SourceConf::Static) => return Err(bad("\"vessels\" must be an array")),
        };
        let quiescence = strings(&v, "quiescence")?;
        check_quiescence(&quiescence).map_err(bad)?;
        let mut ids = std::collections::BTreeSet::new();
        let mut slots = std::collections::BTreeMap::new();
        // The Template range is reserved (D53): named here first, no
        // Vessel or fork slot may be it.
        if let Some(t) = runtime.template_slot {
            if runtime.template_base().is_none() {
                return Err(bad(format!(
                    "runtime: template_slot {t} does not fit above host_uid_base"
                )));
            }
            slots.insert(t, "the Template range (runtime.template_slot)".to_string());
        }
        for vc in &vessels {
            if !ids.insert(*vc.id().as_bytes()) {
                return Err(bad(format!("vessel {:?} is listed twice", vc.subject)));
            }
            // The rule for a Vessel resource's `spec.subject`, held for
            // the file too: the session refuses a child name longer than
            // any fork of such a subject could have
            // ([`crate::field::MAX_CHILD_NAME`]), so a longer subject
            // here would be one whose fork could never be promoted.
            if vc.subject.len() > MAX_SUBJECT {
                return Err(bad(format!(
                    "vessel: \"subject\" is {} bytes; at most {MAX_SUBJECT}",
                    vc.subject.len()
                )));
            }
            if vc.host_uid(&runtime).is_none() {
                return Err(bad(format!(
                    "vessel {:?}: uid_slot {} does not fit above host_uid_base",
                    vc.subject, vc.uid_slot
                )));
            }
            if let Some(other) = slots.insert(vc.uid_slot, vc.subject.clone()) {
                return Err(bad(format!(
                    "vessels {other:?} and {:?} share uid_slot {}",
                    vc.subject, vc.uid_slot
                )));
            }
            vc.effective(&runtime, &quiescence)
                .map_err(|e| bad(format!("vessel {:?}: {e}", vc.subject)))?;
            // `"sanction": null` is no sanction, as where it is read
            // below (audit 2026-11-09, null sanction).
            let sanction = !matches!(v.get("sanction"), None | Some(Value::Null));
            if vc.candidate.is_some() && (vc.verifier.is_none() || !sanction) {
                return Err(bad(format!(
                    "vessel {:?}: a \"candidate\" needs its \"verifier\" and the node's \"sanction\"",
                    vc.subject
                )));
            }
            if vc.template.is_some() && vc.fork.is_some() {
                return Err(bad(format!(
                    "vessel {:?}: \"template\" and \"fork\" exclude each other",
                    vc.subject
                )));
            }
            if vc.template.is_some() && runtime.template_slot.is_none() {
                return Err(bad(format!(
                    "vessel {:?}: a Template birth needs runtime.template_slot",
                    vc.subject
                )));
            }
            if vc.fork.as_ref().is_some_and(|f| f.parent == vc.subject) {
                return Err(bad(format!(
                    "vessel {:?} cannot be forked from itself",
                    vc.subject
                )));
            }
        }
        // A fork slot is given to one child only, and never to a listed
        // Vessel: every slot named anywhere is named once.
        for vc in &vessels {
            for &s in vc.forks.iter().flat_map(|f| &f.slots) {
                let child = VesselConf {
                    uid_slot: s,
                    ..ForksConf::child(vc, s, Lsn::new(1))
                };
                if child.host_uid(&runtime).is_none() {
                    return Err(bad(format!(
                        "vessel {:?}: fork slot {s} does not fit above host_uid_base",
                        vc.subject
                    )));
                }
                if let Some(other) = slots.insert(s, vc.subject.clone()) {
                    return Err(bad(format!(
                        "vessel {:?}: fork slot {s} is also {other:?}'s",
                        vc.subject
                    )));
                }
                if !ids.insert(*child.id().as_bytes()) {
                    return Err(bad(format!(
                        "vessel {:?}: its fork {:?} is listed as a vessel too",
                        vc.subject, child.subject
                    )));
                }
            }
        }
        Ok(Self {
            warden: WardenId::new(warden),
            coordinator,
            root,
            state_dir: abs_path(&v, "state_dir")?,
            storage: storage_conf(&v)?,
            store: StoreConf::parse_in(&v)?,
            prefix: string_or(&v, "prefix", "vessels")?,
            orphan_grace: orphan_grace(&v)?,
            run_dir: abs_path(&v, "run_dir")?,
            decider: decider_conf(v.get("decider"), &abs_path(&v, "run_dir")?)?,
            purge: purge_conf(v.get("purge"))?,
            runtime,
            quiescence,
            source,
            effects: effects_conf(v.get("effects"))?,
            sanction: match v.get("sanction") {
                None | Some(Value::Null) => None,
                Some(s) => {
                    let c = sanction_conf(s)?;
                    for vc in &vessels {
                        if let Some(k) = &vc.candidate {
                            if !k.exclude.is_subset(&c.allowed_exclude) {
                                return Err(bad(format!(
                                    "vessel {:?}: \"candidate.exclude\" is not within \"sanction.allowed_exclude\"",
                                    vc.subject
                                )));
                            }
                        }
                    }
                    Some(c)
                }
            },
            vessels,
        })
    }
}

// ── Deciding how a Vessel starts ────────────────────────────────────

/// How a Vessel starts on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Start {
    /// Unknown to the coordinator (or its birth was interrupted): born
    /// here from the void.
    Birth,
    /// This node has its state: opened (a new epoch fences any other
    /// incarnation).
    Open,
    /// This node has no state: rebuilt from the store.
    Rebirth,
    /// Held by another Warden and not ours to take.
    Refuse(String),
}

/// What the coordinator says about a Vessel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    /// Not registered.
    No,
    /// Registered, no record yet: an interrupted birth.
    Unborn,
    /// Registered and held by a Warden at an epoch.
    Held(WardenId, Epoch),
}

/// How the Vessel starts (see the module docs).  A takeover must name
/// the ownership read, exactly; one that names this Warden is spent; one
/// for a Vessel nobody holds is refused.
pub fn decide(known: Known, local_state: bool, me: WardenId, takeover: Option<TakeOver>) -> Start {
    match known {
        Known::No | Known::Unborn => match takeover {
            None => Start::Birth,
            Some(t) => Start::Refuse(format!(
                "takeover names Warden {} at epoch {}, but nobody holds the Vessel ({}): nothing to take over, nothing started; without \"takeover\" it is born here",
                t.holder.get(),
                t.epoch.get(),
                if known == Known::No {
                    "the coordinator does not know it"
                } else {
                    "its birth never finished"
                }
            )),
        },
        Known::Held(holder, epoch) if holder != me => match takeover {
            None => Start::Refuse(format!(
                "held by Warden {} at epoch {}; to fence it and take the Vessel over, set \"takeover\": {{\"holder\": {}, \"epoch\": {}}}",
                holder.get(),
                epoch.get(),
                holder.get(),
                epoch.get()
            )),
            Some(t) if (t.holder, t.epoch) != (holder, epoch) => Start::Refuse(format!(
                "takeover names Warden {} at epoch {}, but Warden {} holds the Vessel at epoch {}: not what was read, nothing fenced",
                t.holder.get(),
                t.epoch.get(),
                holder.get(),
                epoch.get()
            )),
            Some(_) if local_state => Start::Open,
            Some(_) => Start::Rebirth,
        },
        Known::Held(..) if local_state => Start::Open,
        Known::Held(..) => Start::Rebirth,
    }
}

/// The verdict of the first Seal after an open: `Unverified`, naming
/// what was lost, if recovery dropped anything (v0.4 §8.5).
pub fn verdict_after_open(r: &Recovery) -> Verdict {
    let mut lost = Vec::new();
    if r.segment.unaccepted_frames > 0 {
        lost.push(format!(
            "{} unaccepted records dropped",
            r.segment.unaccepted_frames
        ));
    }
    if r.segment.invalid_bytes > 0 {
        lost.push(format!(
            "a torn tail of {} bytes cut",
            r.segment.invalid_bytes
        ));
    }
    if let Some((kept, resumes)) = r.gap {
        lost.push(format!(
            "records {}..{} lost in a takeover",
            kept.lsn.get() + 1,
            resumes.lsn.get()
        ));
    }
    // Not the last Seal's: a Vessel whose last Seal has no layer is
    // rebuilt before it is opened (D99), and its settle refuses.  What is
    // left is a Seal in the middle, taken while the store could not be
    // reached and gone from this node since (D&D R6-b (a)): the files
    // are at the last Seal, and only a fork from that Seal is impossible.
    if !r.missing_layers.is_empty() {
        lost.push(format!(
            "{} Seal(s) with no layer on this node, never shipped",
            r.missing_layers.len()
        ));
    }
    if lost.is_empty() {
        Verdict::Clean
    } else {
        Verdict::Unverified(format!("recovered: {}", lost.join(", ")))
    }
}

/// The verdict of the first Seal after a rebirth.
pub fn verdict_after_rebirth(r: &Reborn) -> Verdict {
    let mut lost = Vec::new();
    if let Some((kept, resumes)) = r.gap {
        lost.push(format!(
            "records {}..{} were never shipped",
            kept.lsn.get() + 1,
            resumes.lsn.get()
        ));
    }
    if !r.missing_layers.is_empty() {
        lost.push(format!(
            "{} Seals without their layer",
            r.missing_layers.len()
        ));
    }
    if lost.is_empty() {
        Verdict::Clean
    } else {
        Verdict::Unverified(format!("reborn: {}", lost.join(", ")))
    }
}

/// The runc container id of a Vessel run by `warden`.  The Warden is in
/// it because runc derives the container's cgroup from the id: a
/// Vessel's old container (its Warden frozen or cut off, the agent still
/// alive) must not share a cgroup with the one its new holder starts.  On
/// one machine they would collide; across machines it says who ran it.
/// The Vessel part comes first, so the hostname (the id's first 12
/// characters) stays the same across holders.
pub fn container_id(id: ChronicleId, warden: WardenId) -> String {
    let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("taso-{hex}-w{}", warden.get())
}

/// Whether this Vessel's log holds a Promotion of `child`: in its local
/// records `local`, or, where pruning has taken the records that follow
/// the Seal `fork` the child was forked at, in the shipped ones (`shipped`
/// reads the records `from..=to` from the packs).
///
/// A Promotion is written after the Seal its child was forked at and
/// before the next Seal (one choice per fork point), so the shipped log
/// is read from that Seal to the next one and no further.  Read from the
/// local log alone, a configured promotion looked "not done" once its
/// record was pruned; it was tried again, refused because the parent had
/// moved on, and every start of the Vessel was refused (audit 2026-11-09,
/// A5).
pub(crate) fn promoted_before<E>(
    local: &[crate::segment::Frame],
    child: ChronicleId,
    fork: Option<Lsn>,
    shipped: impl Fn(Lsn, Lsn) -> Result<Vec<crate::segment::Frame>, E>,
) -> Result<bool, E> {
    use taso_core::record::Payload;
    // What a record says: a Promotion of `child`, a Seal, or neither.
    let read = |f: &crate::segment::Frame| match Payload::decode(&f.payload) {
        Ok(Payload::Promotion(p)) if p.child == child => Some(true),
        Ok(Payload::Seal(_)) if f.envelope.stream == taso_core::envelope::Stream::Ctl => {
            Some(false)
        }
        _ => None,
    };
    if local.iter().any(|f| read(f) == Some(true)) {
        return Ok(true);
    }
    let (Some(fork), Some(first)) = (fork, local.first().map(|f| f.envelope.lsn.get())) else {
        return Ok(false);
    };
    // The shipped records after the fork Seal that are not local, a
    // window at a time, up to the first Seal.
    const WINDOW: u64 = 1024;
    let mut from = fork.get() + 1;
    while from < first {
        let to = (from + WINDOW - 1).min(first - 1);
        for f in shipped(Lsn::new(from), Lsn::new(to))? {
            if let Some(found) = read(&f) {
                return Ok(found);
            }
        }
        from = to + 1;
    }
    Ok(false)
}

/// Why a Vessel is to be purged at this TTL pass, or `None`, from what
/// the coordinator says of it: `ended` (its purge's end is accepted) and
/// its Chronicle `view`.  `start` reads the Vessel's TTL start and is
/// asked only when the TTL decides.
///
/// A sanctioned Vessel is kept (D81).  Whether it is sanctioned is the
/// coordinator's word (`view.sanctioned`), never the Vessel's local log:
/// that log loses its prefix to pruning after every published Seal, and
/// read from it a sanctioned Vessel was purged once the commit's record
/// was pruned (audit 2026-11-09, A1; the class of review fix A2-1).
fn ttl_reason(
    ended: bool,
    view: Option<&taso_core::coordlog::ChronicleView>,
    now: u64,
    ttl: Duration,
    start: impl FnOnce() -> Result<u64, String>,
) -> Result<Option<String>, String> {
    if ended {
        return Ok(None);
    }
    if view.is_some_and(|v| v.retired) {
        return Ok(Some("committed before: finishing it".into()));
    }
    if view.is_some_and(|v| v.sanctioned) {
        return Ok(None);
    }
    // A blocked Vessel is checked again at every pass from its TTL
    // start: nothing is recorded while it is blocked (D85).
    let start = start()?;
    if now >= start.saturating_add(ttl.as_secs()) {
        Ok(Some(format!(
            "its TTL of {}s from {start} has passed",
            ttl.as_secs()
        )))
    } else {
        Ok(None)
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn id_hex(id: ChronicleId) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

// ── Publishing Seals ────────────────────────────────────────────────

/// Publishes each Seal as it is taken: finds its layer (one lookup, never
/// the whole list) and runs [`Vessel::publish_seal`].
pub struct SealPublisher {
    storage: BlkPool,
    packs: Packs<SharedStore, BlkSend>,
    /// The parent's Seal snapshot, for a Vessel forked from one whose
    /// first `fs` section is not shipped yet: that section is incremental
    /// from it.  Cleared once a section is shipped (later Seals are
    /// incremental from the last named one, and `origin` is refused).
    origin: Option<Snapshot>,
    /// Seals published.
    pub published: u64,
    /// Segment files pruned after a publish.
    pub pruned: u64,
    /// Prunes that failed (the publish stood; the files stay for the next).
    pub prune_failures: u64,
    /// The last prune failure.
    pub prune_error: Option<String>,
    /// `storage.blk.local_seals`.
    pub local_seals: usize,
    /// Old Seal layers folded after a publish (S-c).
    pub folded: u64,
    /// Folds that failed (the publish stood; the next one tries again),
    /// and the last reason.
    pub fold_failures: (u64, Option<String>),
    /// The lsn of the newest Seal this publisher shipped (0: none yet),
    /// for the Vessel's status record: its owner reads it between the
    /// agent's requests and asks nobody ([`Node::note_running`]).
    pub shipped: Arc<std::sync::atomic::AtomicU64>,
}

/// Closed segment files kept on local disk after a prune: the newest
/// ones, for readers that start near the head.
pub const KEEP_CLOSED: usize = 2;

impl SealPublisher {
    /// Publish `seal` of `vessel`.  `Ok(true)` if this call shipped it,
    /// `Ok(false)` if an earlier one had (a retry: only the log and the
    /// anchor were brought up to date).
    pub fn publish(
        &mut self,
        vessel: &mut Vessel<BlkLayers>,
        seal: Position,
    ) -> Result<bool, String> {
        let snap = self
            .storage
            .snapshot(vessel.dataset(), seal.lsn)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Seal {} has no snapshot", seal.lsn.get()))?;
        let published = vessel
            .publish_seal(&self.packs, &snap, self.origin.as_ref())
            .map_err(|e| e.to_string())?;
        self.origin = None;
        Ok(published.record.is_some())
    }
}

impl AfterSeal<BlkLayers> for SealPublisher {
    fn after_seal(&mut self, vessel: &mut Vessel<BlkLayers>, seal: Position) -> Result<(), String> {
        self.publish(vessel, seal)?;
        self.published += 1;
        self.shipped.fetch_max(seal.lsn.get(), Ordering::Relaxed);
        // What is shipped need not stay on local disk.  A failed prune
        // leaves the files in place; the next publish tries again.
        match vessel.prune(KEEP_CLOSED) {
            Ok(p) => self.pruned += p.removed.len() as u64,
            Err(e) => {
                self.prune_failures += 1;
                self.prune_error = Some(e.to_string());
            }
        }
        // Nor need old Seal layers once shipped (S-c, R-c (a)).  A failed
        // fold leaves them; the next publish tries again.
        match vessel.fold_old_seals(self.local_seals, FOLDS_PER_SEAL) {
            Ok(n) => self.folded += n as u64,
            Err(e) => {
                self.fold_failures.0 += 1;
                self.fold_failures.1 = Some(e.to_string());
            }
        }
        Ok(())
    }
}

/// Whether the log already names a shipped `fs` section.
/// A Vessel's Fork and Promote requests on this node ([`ForksConf`]).
struct NodeBranches<'n> {
    node: &'n Node,
    vc: &'n VesselConf,
    /// Requested once a promotion is done: the run ends, and the files are
    /// adopted at the next start (C7).
    promoted: &'n Stop,
}

/// A Vessel's Nominate requests on this node (§3.1).
struct NodeNominations<'n, 's, 'e> {
    node: &'n Node,
    vc: &'n VesselConf,
    /// A Candidate nominated is attempted (D68).
    verif: &'n std::cell::RefCell<Verifications<'s, 'e>>,
}

/// The path classes a Nominate's `exclude` names, or why not.  A name is
/// the agent's: the refusal quotes at most its first 64 bytes.  It used
/// to quote it whole, and the refusal of one Field frame of name was
/// written into the Warden's log at ten times its size (audit 2026-11-09,
/// a huge name logged at ten times its size).
fn exclude_classes(exclude: &[String]) -> Result<std::collections::BTreeSet<PathClass>, String> {
    let mut ex = std::collections::BTreeSet::new();
    for name in exclude {
        match crate::nominate::class_named(name) {
            Some(c) if ex.insert(c) => {}
            Some(_) => return Err(format!("{} is listed twice", quoted_name(name))),
            None => return Err(format!("{} is not a class", quoted_name(name))),
        }
    }
    Ok(ex)
}

/// `name` quoted, at most its first 64 bytes, and its length if longer.
fn quoted_name(name: &str) -> String {
    const SHOWN: usize = 64;
    if name.len() <= SHOWN {
        return format!("{name:?}");
    }
    let mut end = SHOWN;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{:?}... ({} bytes)", &name[..end], name.len())
}

impl crate::field::Nominations<BlkLayers> for NodeNominations<'_, '_, '_> {
    fn nominate(
        &mut self,
        vessel: &mut Vessel<BlkLayers>,
        seal: Option<u64>,
        exclude: &[String],
    ) -> NominateResult {
        let ex = match exclude_classes(exclude) {
            Ok(ex) => ex,
            Err(reason) => return NominateResult::Refused { reason },
        };
        let answer =
            self.node
                .nominate(self.vc, vessel, seal.map(Lsn::new), ex, NominatedBy::Agent);
        if matches!(
            answer,
            NominateResult::Nominated { .. } | NominateResult::Pending { .. }
        ) {
            self.verif.borrow_mut().want();
        }
        answer
    }
}

/// The session's work between requests: the attempts (D68) and the
/// requests its owner was asked for this Vessel while it runs (D74, D115).
struct NodeTick<'n, 's, 'e, 'j> {
    node: &'n Node,
    /// The running Vessel's entry.
    vc: &'n VesselConf,
    verif: &'n std::cell::RefCell<Verifications<'s, 'e>>,
    jobs: &'n Jobs<'j, WardenHold>,
    /// The newest Seal this run shipped ([`SealPublisher::shipped`]).
    shipped: Arc<std::sync::atomic::AtomicU64>,
    /// What the Vessel's status record was last brought up to: its
    /// newest Seal, the newest shipped, and the engine's two counts.
    noted: Option<(Option<Lsn>, u64, usize, usize)>,
}

impl crate::field::Tick<BlkLayers> for NodeTick<'_, '_, '_, '_> {
    fn tick(&mut self, vessel: &mut Vessel<BlkLayers>, mut effects: Option<&mut Effects>) {
        self.verif.borrow_mut().tick(vessel);
        while let Some((job, done)) = self.jobs.try_next() {
            let look = job.may_leave_attempts();
            match effects.as_deref_mut() {
                Some(fx) => self.node.do_job(vessel, fx, Some(self.vc), job),
                // Every session of the Warden's has the open Vessel's
                // engine: a job is never dropped unanswered for want of
                // one.
                None => unreachable!("a run's session has its Vessel's effect engine"),
            }
            done.send(Ok(()));
            // A Never closes, a Sanction commits: nothing more to attempt
            // may be the case; a look is cheap.
            if look {
                self.verif.borrow_mut().want();
            }
        }
        // The status record follows the run (D115 item 6): four values
        // compared, and a write only when one changed.
        if let Some(fx) = effects.as_deref() {
            let shipped = self.shipped.load(Ordering::Relaxed);
            let now = (
                vessel.last_seal().map(|p| p.lsn),
                shipped,
                fx.unanswered(),
                fx.open_obligations().len(),
            );
            if self.noted != Some(now) {
                self.noted = Some(now);
                self.node
                    .note_running(vessel, fx, (shipped != 0).then(|| Lsn::new(shipped)));
            }
        }
    }
}

/// What a Vessel's owner is asked (D115): by the decider socket (D74; its
/// control requests, D116), the verifiers' waiting list (N5a), the TTL
/// pass (§6.7) and the Vessel's sender (its socket).  The owner
/// answers that the job was done, or why it was not handed to the Vessel;
/// what the job found goes to the sender it carries.
pub(crate) enum Job {
    /// A verdict, its `request_id` checked.
    Verdict(
        Box<VerdictRequest>,
        Peer,
        std::sync::mpsc::Sender<Result<VerdictAnswer, String>>,
    ),
    /// Its held proposals and the Seal that says which are sealed (4a).
    Proposals(std::sync::mpsc::Sender<Result<HeldProposals, String>>),
    /// A reviewer's decision on its held proposal `op` (Approve, Deny).
    Decide(
        u64,
        crate::decidesrv::Ruling,
        Peer,
        std::sync::mpsc::Sender<Result<crate::decidesrv::Ruled, String>>,
    ),
    /// The verifiers' waiting list (N5a): run its attempts, the first with
    /// the slot taken for it.  Answered with when to look at it again.
    Attempts(VerifierSlot, std::sync::mpsc::Sender<Option<Instant>>),
    /// The TTL pass (§6.7): purge it, or finish its committed purge.  What
    /// that did is said in the Warden's log.
    Purge,
    /// A request of the Vessel's sender, from its socket
    /// ([`SenderService`]; step 5 of the Warden as a service): answered
    /// with [`answer_sender`], whether or not the agent runs.
    Sender(
        SenderRequest,
        std::sync::mpsc::Sender<taso_field::protocol::Reply>,
    ),
    /// Nothing but its opening: a fork no source lists, which still
    /// waits for its sender's answer, is opened so that its sender is
    /// served (S5-b (a); [`Node::reopen_waiting_forks`]).
    Wake,
    /// An operator's control request (D116; step 6 of the Warden as a
    /// service), for the Vessel the act names ([`Act::vessel`]).
    Act(Act, Peer, std::sync::mpsc::Sender<Result<Acted, String>>),
}

impl Job {
    /// Whether the Vessel's attempts are worth a look after it: a verdict
    /// closes or sanctions a Candidate, the waiting list has one to start.
    fn may_leave_attempts(&self) -> bool {
        matches!(
            self,
            Job::Verdict(..) | Job::Attempts(..) | Job::Act(Act::Nominate { .. }, ..)
        )
    }
}

/// A Vessel's held proposals, in op order, and its last accepted Seal.
type HeldProposals = (Vec<taso_core::decider::ProposalItem>, Option<Lsn>);

/// Why [`Node::ask`] did not hand a job to a Vessel.
enum NotAsked {
    /// Its owner says why: it could not be opened here, it is fenced, or
    /// whether this Warden still holds it could not be asked.
    Refused(String),
    /// Its owner did not come to it in the time given.  The job keeps its
    /// place and is still done.
    Busy,
}

/// A Vessel's owner on this node, and the entry it is listed with.
struct OwnerEntry {
    owner: Owner<WardenHold>,
    listed: Listed,
}

/// The source's entry a Vessel is listed with, if any: set by its run
/// ([`Node::run_vessel_until`]) and, for a configured Vessel, from the
/// start.  A listed Vessel is kept open (A-4 (a)).
type Listed = Arc<std::sync::Mutex<Option<VesselConf>>>;

/// How long a decider request waits for a Vessel's owner to do it: a
/// running session between two of its agent's requests, an opening.
const SESSION_WAIT: Duration = Duration::from_secs(30);

/// The decider socket's side of a node (D73, D74).
pub struct NodeDecider(pub Arc<Node>);

/// Whether this Warden (`me`) holds a Vessel and has its local log here,
/// from whether its log directory is here and who the coordinator says
/// holds it.  `Err` if the coordinator could not say: never "not here".
fn held_here<E: fmt::Display>(
    log_here: bool,
    holder: Result<WardenId, E>,
    me: WardenId,
) -> Result<bool, String> {
    if !log_here {
        return Ok(false);
    }
    holder.map(|h| h == me).map_err(|e| e.to_string())
}

impl crate::decidesrv::Decide for NodeDecider {
    /// What the owners and the Warden last wrote: no owner is asked
    /// (S7-a (a)).
    fn status(&self, vessel: Option<ChronicleId>) -> Result<Vec<StatusItem>, String> {
        Ok(self.0.status(vessel))
    }

    fn pending(&self) -> Result<Vec<PendingItem>, String> {
        let node = &*self.0;
        let mut items = Vec::new();
        for id in node.local_vessels()? {
            // Another Warden's, or no local log: not this node's to list.
            // The coordinator unreachable: the list fails, it is not
            // answered short.  It used to skip such a Vessel and answer
            // "nothing pending" while the coordinator was down (audit
            // 2026-11-09, the decider's pending list).
            if !held_here(
                node.host().dir_for(id).exists(),
                node.coord.ownership(id).map(|o| o.holder),
                node.config.warden,
            )
            .map_err(|e| format!("Vessel {}: coordinator: {e}", id_hex(id)))?
            {
                continue;
            }
            // The coordinator's list, whether or not the Vessel runs:
            // a running session answered from the same query (before
            // rev. 42 it was asked through the session, and a busy one
            // was left out of the list).
            items.extend(
                crate::verdict::pending(node.coord.as_ref(), id)
                    .map_err(|e| format!("coordinator: {e}"))?,
            );
        }
        Ok(items)
    }

    fn verdict(&self, req: &VerdictRequest, peer: Peer) -> Result<VerdictAnswer, String> {
        let node = &*self.0;
        let cid = req.candidate_id;
        let id = match node
            .coord
            .query_logical(taso_core::contract::logical_id(&LogicalKey::Candidate(cid)))
            .map_err(|e| format!("coordinator: {e}"))?
        {
            Some((_, Submitted::Contract(ContractRecord::Candidate(c)))) => c.chronicle,
            _ => {
                return Ok(VerdictAnswer::Retry(RetryReason::NotHere(format!(
                    "no Candidate {cid} is accepted"
                ))))
            }
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let job = Job::Verdict(Box::new(req.clone()), peer, tx);
        match node.ask(id, job, Some(SESSION_WAIT)) {
            Ok(()) => rx
                .recv()
                .map_err(|_| "the verdict was not answered".to_string())?,
            // Not done in time: it may still be recorded, so the same
            // request is to be sent again (D78).
            Err(NotAsked::Busy) => Ok(VerdictAnswer::Retry(RetryReason::Pending(format!(
                "Vessel {} has not answered within {}s: send the same request again",
                id_hex(id),
                SESSION_WAIT.as_secs()
            )))),
            Err(NotAsked::Refused(why)) => Ok(VerdictAnswer::Retry(RetryReason::NotHere(why))),
        }
    }

    /// Approve, Deny, Resolve.  The Vessel's owner takes the decision in
    /// its turn (D115): a running Vessel's session between two of its
    /// requests, through the effect engine it answers its sender from; a
    /// Vessel no agent runs on its open log, where a denial is recorded and
    /// an approval refused (see [`Node::do_job`]).  An owner that does not
    /// come to it in time may still take it: the same request, sent again,
    /// is answered the same.
    fn decide(
        &self,
        vessel: ChronicleId,
        op: u64,
        ruling: &crate::decidesrv::Ruling,
        peer: Peer,
    ) -> Result<crate::decidesrv::Ruled, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        match self.0.ask(
            vessel,
            Job::Decide(op, ruling.clone(), peer, tx),
            Some(SESSION_WAIT),
        ) {
            Ok(()) => rx
                .recv()
                .map_err(|_| "the decision was not answered".to_string())?,
            Err(NotAsked::Busy) => Err(format!(
                "Vessel {} has not answered within {}s; it may still take the decision: send the same request again",
                id_hex(vessel),
                SESSION_WAIT.as_secs()
            )),
            Err(NotAsked::Refused(why)) => Err(why),
        }
    }

    /// 4a.  The Vessel's owner answers from its open log in its turn
    /// (D115): a running session between two of its requests, so the
    /// answer is never of a half-written record.  A Vessel that is not
    /// open is opened for it, as for any request (before rev. 42 its log
    /// was read from disk without an opening).  Whatever keeps the Warden
    /// from answering is an error that says so, never an empty list
    /// (rule R).
    fn proposals(&self, vessel: ChronicleId) -> Result<HeldProposals, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        match self.0.ask(vessel, Job::Proposals(tx), Some(SESSION_WAIT)) {
            Ok(()) => rx
                .recv()
                .map_err(|_| format!("Vessel {}: its list was not answered", id_hex(vessel)))?
                .map_err(|e| format!("Vessel {}: {e}", id_hex(vessel))),
            Err(NotAsked::Busy) => Err(format!(
                "Vessel {} has not answered within {}s: ask again",
                id_hex(vessel),
                SESSION_WAIT.as_secs()
            )),
            Err(NotAsked::Refused(why)) => Err(why),
        }
    }

    /// D116.  The act is handed to the owner of the Vessel it names (a
    /// fork's or a promotion's parent, else the Vessel) and done there, by
    /// the rules the act has always had.  What can be said before any
    /// owner is asked is said here: a `Purge` of a Vessel a source lists
    /// is not done (S6-d (a), 2026-12-04: the list says it should run,
    /// and a purge cannot be undone); a `Takeover` needs the Vessel
    /// listed (its entry gives the uid slot its files are restored with),
    /// and one of a Vessel this Warden holds already is done before.  An
    /// owner that does not come to it in time may still take it: the same
    /// request, sent again, is answered as the act answers a repeat.
    fn act(&self, act: &Act, peer: Peer) -> Result<Acted, String> {
        let node = &self.0;
        let id = act.vessel();
        let said = |r: Result<Acted, String>| {
            node.log_act(id, act, peer, &r);
            r
        };
        let entry = node.entry_of(id);
        match act {
            Act::Purge { .. } => {
                if let Some(vc) = &entry {
                    return said(Ok(Acted::NotDone(format!(
                        "a source lists {:?} (Vessel {}) on this Warden: take it off the list first; a purge cannot be undone",
                        vc.subject,
                        id_hex(id)
                    ))));
                }
            }
            Act::Takeover { .. } => {
                if entry.is_none() {
                    return said(Ok(Acted::NotDone(format!(
                        "no source lists Vessel {} on this Warden: list it first (its entry gives the uid slot its files are restored with), then take it over",
                        id_hex(id)
                    ))));
                }
                match node.coord.ownership(id) {
                    Ok(o) if o.holder == node.config.warden => {
                        return said(Ok(Acted::Done { before: true }))
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return said(Err(format!(
                            "Vessel {}: who holds it could not be asked ({e}): send the same request again",
                            id_hex(id)
                        )))
                    }
                }
            }
            Act::Fork { .. } | Act::Promote { .. } | Act::Nominate { .. } => {}
        }
        // A takeover is an opening with a claim: a fenced owner of an
        // earlier holding gives way to a new one, as for a run.
        let owner = match (act, &entry) {
            (Act::Takeover { .. }, Some(vc)) => node.owner_of(id, Some(vc)),
            _ => node.owner_of(id, None),
        };
        let owner = match owner {
            Ok(o) => o,
            Err(e) => return said(Err(e)),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        match owner.ask_within(Job::Act(act.clone(), peer, tx), SESSION_WAIT) {
            // Said by the owner, where it was done.
            Ok(Some(Ok(()))) => rx
                .recv()
                .map_err(|_| format!("Vessel {}: the request was not answered", id_hex(id)))?,
            // Not opened here, fenced, or not known to be held: nothing
            // was done.  A takeover or a purge that its opening refused
            // is not done, and the reason is the opening's.
            Ok(Some(Err(why))) => said(match act {
                Act::Takeover { .. } | Act::Purge { .. } => Ok(Acted::NotDone(why)),
                _ => Err(why),
            }),
            Ok(None) => said(Err(format!(
                "Vessel {}: its owner has ended: send the same request again",
                id_hex(id)
            ))),
            Err(owner::TimedOut) => said(Err(format!(
                "Vessel {} has not answered within {}s; it may still take the request: send the same request again",
                id_hex(id),
                SESSION_WAIT.as_secs()
            ))),
        }
    }
}

/// What an attempt's thread sends back.
struct Done {
    started: taso_core::contract::VerificationStarted,
    result: Result<(taso_core::contract::Outcome, Vec<u8>), crate::attempt::Stopped>,
}

/// How long the next attempt of a Candidate waits after its attempts
/// ended `Interrupted` in this Warden's life (review fix B-a): after the
/// first, the second and the third.  A short outage then does not use up
/// D88's reruns in seconds.
const RERUN_WAITS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(25 * 60),
];

/// The rerun waits of this Warden's life (B-a), by Candidate: how many of
/// its attempts ended `Interrupted` here (or could not start for a reason
/// that may pass, N5a), and when the next may start.  In memory only: the
/// Warden's own start reruns at once (D88).
#[derive(Default)]
struct Reruns(std::sync::Mutex<std::collections::BTreeMap<[u8; 32], (usize, Instant)>>);

impl Reruns {
    /// An attempt of `candidate` ended `Interrupted` at `now`.
    fn interrupted(&self, candidate: [u8; 32], now: Instant) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let e = m.entry(candidate).or_insert((0, now));
        let wait = RERUN_WAITS[e.0.min(RERUN_WAITS.len() - 1)];
        *e = (e.0 + 1, now + wait);
    }

    /// When the next attempt of `candidate` may start, if it must wait
    /// past `now`.
    fn not_before(&self, candidate: [u8; 32], now: Instant) -> Option<Instant> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&candidate).map(|e| e.1).filter(|t| *t > now)
    }
}

/// What an attempt's thread answers if it panicked: the attempt stays
/// open, as at a failpoint, and the next open closes it `Interrupted`
/// (D69).
const ATTEMPT_PANICKED: &str = "the attempt's thread panicked";

/// Whether an attempt that could not start may start later by itself:
/// not a final refusal and not a failpoint (N5a; a store or coordinator
/// outage passes).
fn start_retries(e: &crate::attempt::AttemptError) -> bool {
    use crate::attempt::AttemptError as A;
    use crate::submit::SubmitError as S;
    !matches!(
        e,
        A::Failpoint(_) | A::Submit(S::Refused(_) | S::Stopped(_))
    )
}

// ── The node's verifier slots and waiting list (D68, N5a) ───────────

/// How long a waiting Vessel that could not be looked at (a transient
/// failure) waits before it is looked at again.
const QUEUE_RETRY: Duration = Duration::from_secs(30);
/// How long a waiting Vessel that the decider or a run has open waits.
const QUEUE_BUSY: Duration = Duration::from_secs(1);
/// The longest the list's worker sleeps without being woken.
const QUEUE_TICK: Duration = Duration::from_secs(5);
/// How long a Vessel's owner waits for a request between two looks at its
/// running attempts, when no session ticks (S4-b).
const ATTEMPT_STEP: Duration = Duration::from_millis(50);

#[derive(Default)]
struct QueueState {
    /// Slots taken.
    used: usize,
    /// The next arrival's number.
    next: u64,
    /// Vessels with an attempt to start, by id: arrival, not before.
    waiting: std::collections::BTreeMap<[u8; 16], (u64, Instant)>,
    /// Vessels the worker took, being worked on.
    taken: std::collections::BTreeSet<[u8; 16]>,
    /// Something changed since the worker last looked.
    poked: bool,
    /// The Warden is ending: nothing more is taken.
    stopping: bool,
}

/// The node's verifier slots (D68) and its waiting list (N5a): Vessels
/// with an open Candidate to attempt that no running session will start
/// (their run ended, or the Warden started).  Every freed slot looks at
/// the list; a Vessel taken from it is opened for its attempts as the
/// decider opens one (D74).  Slots and list share one lock, so a slot
/// given back is never missed by the worker.
pub(crate) struct Verifiers {
    max: usize,
    state: std::sync::Mutex<QueueState>,
    cv: std::sync::Condvar,
}

/// A verifier slot, given back when dropped: by the attempt's thread
/// however it ends, a panic included (review fixes B1, B2).
pub(crate) struct VerifierSlot(Arc<Verifiers>);

impl Drop for VerifierSlot {
    fn drop(&mut self) {
        self.0.give_back();
    }
}

impl Verifiers {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            state: Default::default(),
            cv: Default::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn poke(&self, mut s: std::sync::MutexGuard<'_, QueueState>) {
        s.poked = true;
        drop(s);
        self.cv.notify_all();
    }

    /// A free slot, if any.
    fn take(self: &Arc<Self>) -> Option<VerifierSlot> {
        let mut s = self.lock();
        if s.used >= self.max {
            return None;
        }
        s.used += 1;
        Some(VerifierSlot(self.clone()))
    }

    fn give_back(&self) {
        let mut s = self.lock();
        s.used = s.used.saturating_sub(1);
        self.poke(s);
    }

    /// Put Vessel `id` on the list, looked at from `not_before`.  Already
    /// there, it keeps its place and the earlier time.
    fn add(&self, id: [u8; 16], not_before: Instant) {
        let mut s = self.lock();
        Self::insert(&mut s, id, not_before);
        self.poke(s);
    }

    fn insert(s: &mut QueueState, id: [u8; 16], not_before: Instant) {
        let next = s.next;
        match s.waiting.entry(id) {
            std::collections::btree_map::Entry::Occupied(mut e) => {
                let t = &mut e.get_mut().1;
                *t = (*t).min(not_before);
            }
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert((next, not_before));
                s.next += 1;
            }
        }
    }

    /// The Vessel that has waited longest among those due at `now` and
    /// not being worked on, with a slot for it; `None` if there is no free
    /// slot, nothing is due, or the Warden is ending.
    fn next(self: &Arc<Self>, now: Instant) -> Option<([u8; 16], VerifierSlot)> {
        let mut s = self.lock();
        if s.stopping || s.used >= self.max {
            return None;
        }
        let id = s
            .waiting
            .iter()
            .filter(|(id, (_, t))| *t <= now && !s.taken.contains(*id))
            .min_by_key(|(_, (n, _))| *n)
            .map(|(id, _)| *id)?;
        s.waiting.remove(&id);
        s.taken.insert(id);
        s.used += 1;
        Some((id, VerifierSlot(self.clone())))
    }

    /// The worker is done with `id`: back on the list at `again`, if set.
    fn done(&self, id: [u8; 16], again: Option<Instant>) {
        let mut s = self.lock();
        s.taken.remove(&id);
        if let Some(t) = again {
            Self::insert(&mut s, id, t);
        }
        self.poke(s);
    }

    /// The worker gives Vessel `id`, which it took with [`Self::next`],
    /// a thread of its own (built by `thread`) to be looked at: `look`
    /// answers when to look at it again, and the id is then given back
    /// with that answer.  A `look` that panics gives it back for later
    /// (said in the log under `who`).
    ///
    /// The OS may refuse a thread.  `std::thread::spawn` panics then, and
    /// that panic ended the list's worker for the Warden's life with the
    /// id still taken, so the Warden's end waited for it for ever (audit
    /// 2026-11-09, thread spawn).  Here the refusal is an error the
    /// worker is told: the id is back on the list first, looked at again
    /// after [`QUEUE_RETRY`] (a cause that may pass is tried again, N5a),
    /// and what `look` held, its slot too, is dropped with it.
    fn look_at(
        self: &Arc<Self>,
        id: [u8; 16],
        who: String,
        thread: std::thread::Builder,
        look: impl FnOnce() -> Option<Instant> + Send + 'static,
    ) -> io::Result<()> {
        let list = self.clone();
        let spawned = thread.spawn(move || {
            let again = std::panic::catch_unwind(std::panic::AssertUnwindSafe(look))
                .unwrap_or_else(|_| {
                    eprintln!("{who}: the verifiers' waiting list: a panic; looked at again later");
                    Some(Instant::now() + QUEUE_RETRY)
                });
            list.done(id, again);
        });
        match spawned {
            Ok(_) => Ok(()),
            Err(e) => {
                self.done(id, Some(Instant::now() + QUEUE_RETRY));
                Err(e)
            }
        }
    }

    /// Sleep until something changes or the next waiting Vessel is due
    /// (at most [`QUEUE_TICK`]).
    fn wait(&self, now: Instant) {
        let mut s = self.lock();
        if !s.poked {
            let due = s
                .waiting
                .values()
                .map(|(_, t)| t.saturating_duration_since(now))
                .min()
                .unwrap_or(QUEUE_TICK);
            let timeout = due.clamp(Duration::from_millis(10), QUEUE_TICK);
            s = self
                .cv
                .wait_timeout(s, timeout)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        s.poked = false;
    }

    /// At the Warden's end: wait until nothing is being worked on (and,
    /// with `due`, nothing due could start), then take nothing more.  What
    /// waits for later stays for the next start.
    fn settle(&self, due: bool) {
        let mut s = self.lock();
        if !due {
            s.stopping = true;
        }
        loop {
            let now = Instant::now();
            let ready = !s.stopping
                && s.waiting
                    .iter()
                    .any(|(id, (_, t))| *t <= now && !s.taken.contains(id));
            if s.taken.is_empty() && !(ready && s.used < self.max) {
                s.stopping = true;
                return;
            }
            s = self
                .cv
                .wait_timeout(s, Duration::from_millis(200))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// A run's verification attempts (D68): started on the session's
/// thread, run on threads of `scope`, finished on the session's thread.
struct Verifications<'s, 'e> {
    scope: &'s std::thread::Scope<'s, 'e>,
    node: &'e Node,
    /// The Vessel, as the Warden's log names it.
    label: String,
    tx: std::sync::mpsc::Sender<Done>,
    rx: std::sync::mpsc::Receiver<Done>,
    /// The Candidates whose attempt runs now.
    running: std::collections::BTreeSet<[u8; 32]>,
    /// Look for Candidates to attempt (at the start, after a nomination,
    /// when a slot frees).
    want: bool,
    /// When it last looked.
    looked: Option<std::time::Instant>,
    /// Not before then: every Candidate it found waits for a rerun (B-a).
    wake: Option<Instant>,
    /// A slot taken for it before it ran (the waiting list's).
    slot: Option<VerifierSlot>,
}

impl<'s, 'e> Verifications<'s, 'e> {
    fn new(scope: &'s std::thread::Scope<'s, 'e>, node: &'e Node, label: String) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        Self {
            scope,
            node,
            label,
            tx,
            rx,
            running: Default::default(),
            want: true,
            looked: None,
            wake: None,
            slot: None,
        }
    }

    /// With a slot already taken for its first attempt.
    fn with_slot(mut self, slot: VerifierSlot) -> Self {
        self.slot = Some(slot);
        self
    }

    /// When what it could not start may start: `None` if nothing is left.
    fn left(&self) -> Option<Instant> {
        self.want.then(|| self.wake.unwrap_or_else(Instant::now))
    }

    fn log(&self, msg: impl fmt::Display) {
        eprintln!(
            "taso-wardend[{}] {}: {msg}",
            self.node.config.warden.get(),
            self.label
        );
    }

    fn want(&mut self) {
        self.want = true;
        self.looked = None;
        self.wake = None;
    }

    /// The Candidates could not be listed (the coordinator unreachable, a
    /// store read failed): look again after [`QUEUE_RETRY`].  It used to
    /// stop looking until a nomination or a restart, so a Vessel's open
    /// Candidates went unverified after one failed look (audit
    /// 2026-11-09, a coordinator error while listing Candidates).
    fn look_again_later(&mut self, now: Instant) {
        self.want = true;
        self.wake = Some(now + QUEUE_RETRY);
    }

    fn tick(&mut self, vessel: &mut Vessel<BlkLayers>) {
        while let Ok(d) = self.rx.try_recv() {
            self.done(vessel, d);
        }
        // At most once a second while waiting for a slot.
        let due = self
            .looked
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
            && self.wake.is_none_or(|t| Instant::now() >= t);
        if self.want && due {
            self.launch(vessel);
        }
    }

    /// Start an attempt of every open Candidate never attempted, while
    /// slots are free.
    fn launch(&mut self, vessel: &mut Vessel<BlkLayers>) {
        self.looked = Some(std::time::Instant::now());
        self.want = false;
        let at = self.node.attempts();
        let todo = match at.to_attempt(vessel) {
            Ok(t) => t,
            Err(e) => {
                self.log(format_args!("listing Candidates to verify: {e}"));
                self.look_again_later(Instant::now());
                return;
            }
        };
        let packs = match self.node.packs(vessel.id()) {
            Ok(p) => p,
            Err(e) => {
                self.log(format_args!("packs: {e}"));
                self.look_again_later(Instant::now());
                return;
            }
        };
        self.wake = None;
        for cand in todo {
            if self.running.contains(cand.candidate_id.as_bytes()) {
                continue;
            }
            // Its last attempt ended Interrupted here: it waits (B-a).
            if let Some(t) = self
                .node
                .reruns
                .not_before(*cand.candidate_id.as_bytes(), Instant::now())
            {
                self.want = true;
                self.wake = Some(self.wake.map_or(t, |w| w.min(t)));
                continue;
            }
            let Some(slot) = self.slot.take().or_else(|| self.node.verifiers.take()) else {
                // Later, when a slot frees: looked for each second (a
                // slot another Vessel frees is not told here), whatever
                // waits for a rerun.
                self.want = true;
                self.wake = None;
                return;
            };
            let st = match at.start(vessel, &packs, &cand) {
                Ok(st) => st,
                Err(e) => {
                    drop(slot);
                    self.log(format_args!(
                        "Candidate {}: its attempt was not started: {e}",
                        cand.candidate_id
                    ));
                    // A cause that may pass is tried again, after the
                    // rerun waits (N5a); a final refusal or a failpoint
                    // is not.
                    if start_retries(&e) {
                        let now = Instant::now();
                        let id = *cand.candidate_id.as_bytes();
                        self.node.reruns.interrupted(id, now);
                        if let Some(t) = self.node.reruns.not_before(id, now) {
                            self.want = true;
                            self.wake = Some(self.wake.map_or(t, |w| w.min(t)));
                        }
                    }
                    continue;
                }
            };
            self.log(format_args!(
                "attempt {} of Candidate {}: started",
                st.attempt_id, cand.candidate_id
            ));
            let (attempt, candidate) = (st.attempt_id, *cand.candidate_id.as_bytes());
            self.running.insert(candidate);
            let (node, tx) = (self.node, self.tx.clone());
            let spawned = std::thread::Builder::new().spawn_scoped(self.scope, move || {
                // However the run ends, its slot is given back and the
                // session hears of it (B1, B2): a panic is an attempt
                // stopped, left open for the next open to close.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    match &node.layers {
                    None => Ok((
                        taso_core::contract::Outcome::LaunchFailed,
                        b"a verifier runs on its Template's layer: runtime.template_slot is not set"
                            .to_vec(),
                    )),
                    Some(layers) => {
                        let (limits, reserved) = (
                            crate::classify::Limits::default(),
                            crate::classify::Reserved::defaults(),
                        );
                        crate::attempt::AttemptRun {
                            pool: &node.storage,
                            layers,
                            store: &node.store,
                            prefix: &node.config.prefix,
                            root: &node.config.root,
                            run_dir: &node.config.run_dir,
                            limits: node.verifier_limits,
                            walk_limits: &limits,
                            reserved: &reserved,
                            failpoint: node.attempt_failpoint.clone(),
                        }
                        .run(&st, &cand)
                    }
                }
                }))
                .unwrap_or(Err(crate::attempt::Stopped(ATTEMPT_PANICKED)));
                drop(slot);
                let _ = tx.send(Done {
                    started: st,
                    result,
                });
            });
            // The OS gave no thread (`scope.spawn` panicked here, on the
            // session's thread: audit 2026-11-09, thread spawn).  The
            // attempt is started and nothing ran it: as after a panic of
            // its thread, it stays open and the next open closes it
            // (D69).  Its slot came back when the unrun thread's closure
            // was dropped.
            if let Err(e) = spawned {
                self.running.remove(&candidate);
                self.log(format_args!(
                    "attempt {attempt}: no thread to run it ({e}); it stays open until the next open closes it"
                ));
            }
        }
    }

    fn done(&mut self, vessel: &mut Vessel<BlkLayers>, d: Done) {
        // Its slot was given back by its thread.
        self.running.remove(d.started.candidate_id.as_bytes());
        self.want();
        let id = d.started.attempt_id;
        match d.result {
            Err(crate::attempt::Stopped(ATTEMPT_PANICKED)) => self.log(format_args!(
                "attempt {id}: {ATTEMPT_PANICKED}; it stays open until the next open closes it"
            )),
            Err(crate::attempt::Stopped(p)) => self.log(format_args!(
                    "attempt {id}: stopped at failpoint {p}; it stays open until the next start closes it"
                ),
            ),
            Ok((outcome, output)) => {
                let finished = self
                    .node
                    .packs(vessel.id())
                    .map_err(|e| e.to_string())
                    .and_then(|packs| {
                        self.node
                            .attempts()
                            .finish(vessel, &packs, &d.started, outcome, output.clone())
                            .map_err(|e| e.to_string())
                    });
                match finished {
                    Ok(_) => {
                        self.log(format_args!(
                                "attempt {id}: finished {outcome:?}, {} bytes of output",
                                output.len()
                            ),
                        );
                        if outcome == taso_core::contract::Outcome::Interrupted {
                            self.node.reruns.interrupted(
                                *d.started.candidate_id.as_bytes(),
                                Instant::now(),
                            );
                            self.log(format_args!(
                                "attempt {id}: {}",
                                String::from_utf8_lossy(&output)
                            ));
                        }
                        if let Err(e) = crate::attempt::destroy_candidate(
                            &self.node.storage,
                            &self.node.config.root,
                            id,
                        ) {
                            self.log(format_args!("attempt {id}: its /candidate dataset: {e}"));
                        }
                    }
                    Err(e) => self.log(format_args!(
                            "attempt {id}: ended {outcome:?} but its record was not accepted: {e}; the next start closes it"
                        ),
                    ),
                }
            }
        }
    }

    /// One step of waiting for the attempts still running: those that
    /// have ended are finished, and what can start is started.  Whether
    /// any still runs.  Its caller repeats it until none does, doing the
    /// requests its owner is asked in between (a run's end,
    /// [`Node::run_attempts`]).
    ///
    /// A Candidate nominated just before the agent exited may not have
    /// been looked at by a tick yet: launched here (D68, D82), so a run
    /// ends with every attempt it could start finished.
    ///
    /// An attempt that ends sets `want` (its slot is free), which says
    /// "look again", not "something waits": so after every end the
    /// Candidates are looked at again here, and `want` is left set only
    /// for one that truly could not start (no slot, a rerun's wait).
    /// Without that last look the run handed itself to the waiting list
    /// after any attempt that ended here, and the list's open closed an
    /// attempt left open (a failpoint, a panic) as interrupted and ran it
    /// again in the same Warden's life — up to the D88 cap, so the next
    /// start had none left (p4-verify 9b, 2026-11-06).  An attempt left
    /// open stays open until the next start, as before N5a.
    fn step(&mut self, vessel: &mut Vessel<BlkLayers>) -> bool {
        while let Ok(d) = self.rx.try_recv() {
            self.done(vessel, d);
        }
        if self.want {
            self.launch(vessel);
        }
        !self.running.is_empty()
    }
}

/// How long an agent that asked for a promotion has to exit by itself
/// before its container is killed (C7).
const PROMOTED_GRACE: Duration = Duration::from_secs(2);

/// How long an agent whose request was refused as fenced has to read that
/// refusal and exit by itself before its container is killed.  A fenced
/// Warden says so in its own log and tells its agent, both (decided
/// 2026-10-29; E3's line F).  Killed at once (finding 6, 73594c2), the
/// agent lost the race with its reply: E3 on main bbbd06a, both takeover
/// rounds of the subset, "no reply (the agent is gone)".
const FENCED_GRACE: Duration = Duration::from_secs(2);

/// Whether the run's stop thread kills the agent now: a stop was asked
/// for, or the grace after a promotion (C7) or after a fence is over.
fn kill_due(
    stop: bool,
    promoted_since: Option<std::time::Instant>,
    fenced_since: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    stop || promoted_since.is_some_and(|t| now.saturating_duration_since(t) >= PROMOTED_GRACE)
        || fenced_since.is_some_and(|t| now.saturating_duration_since(t) >= FENCED_GRACE)
}

/// End an agent the run cannot go on with: the Warden kills container
/// `id` until `agent`, the thread that runs it, is done (`exited`), and
/// joins that thread.  A kill can fail while the container is still being
/// created, so it is sent again every 20 ms, as a stop sends it.
fn end_agent<R: RuncRunner>(runc: &Runc<R>, id: &str, exited: &AtomicBool, agent: AgentThread) {
    while !exited.load(Ordering::SeqCst) && !agent.is_finished() {
        // Refused while there is no container yet: sent again below.
        let _ = runc.kill(id);
        std::thread::sleep(Duration::from_millis(20));
    }
    // How a killed agent ended is not this run's result: the caller
    // answers the error that made it end the agent.
    let _ = agent.join();
    // Its thread is gone, even if it panicked before it could say so:
    // whoever waits for `exited` (the stopper) ends too.
    exited.store(true, Ordering::SeqCst);
}

/// The agent of one run and the thread that stops it, from the moment
/// both are started until the run takes them back with
/// [`RunningAgent::finish`].
///
/// A run that returns an error in between (the quiescence watch cannot
/// be set up, the session cannot be opened, serving the sockets fails)
/// used to return with the container still running and both threads
/// alive: nothing stopped that agent until the next start of the Vessel
/// deleted the stale container (audit 2026-11-09, container left
/// running).  Dropped without `finish`, this ends the agent
/// ([`end_agent`]) and joins the stopper, so no error path of the run
/// can leave them behind.
struct RunningAgent<R: RuncRunner> {
    runc: Runc<R>,
    id: String,
    exited: Arc<AtomicBool>,
    threads: Option<(AgentThread, std::thread::JoinHandle<bool>)>,
}

/// The thread that runs an agent's container.
type AgentThread = std::thread::JoinHandle<std::io::Result<(bool, String)>>;

impl<R: RuncRunner> RunningAgent<R> {
    /// The run goes on to its end: it joins the two threads itself.
    fn finish(mut self) -> (AgentThread, std::thread::JoinHandle<bool>) {
        self.threads.take().expect("taken once, here")
    }
}

impl<R: RuncRunner> Drop for RunningAgent<R> {
    fn drop(&mut self) {
        if let Some((agent, stopper)) = self.threads.take() {
            end_agent(&self.runc, &self.id, &self.exited, agent);
            // It ends once `exited` is set, which `end_agent` did.
            let _ = stopper.join();
        }
    }
}

/// The TTL pass's line for a Vessel it does not purge while a fork of it
/// lives on this node.
fn live_fork_line(child: ChronicleId) -> String {
    format!(
        "purge: a fork of it, {}, lives on this node; checked again at the next pass",
        id_hex(child)
    )
}

/// The first Vessel of `children` that is a fork of `parent` and whose
/// own purge has not ended: `(id, its Lineage as read from its local log,
/// whether its purge ended)`.  A Lineage that cannot be read is an error:
/// the parent is not purged on a guess.
fn live_fork(
    parent: ChronicleId,
    children: impl IntoIterator<
        Item = (
            ChronicleId,
            Result<Option<taso_core::record::LineageRecord>, String>,
            bool,
        ),
    >,
) -> Result<Option<ChronicleId>, String> {
    for (c, lineage, ended) in children {
        let lineage = lineage.map_err(|e| format!("the Lineage of {}: {e}", id_hex(c)))?;
        let of_parent = lineage
            .as_ref()
            .and_then(|l| l.origin.parent())
            .is_some_and(|p| p.chronicle == parent);
        if of_parent && !ended {
            return Ok(Some(c));
        }
    }
    Ok(None)
}

/// The first of `slots` that no child of `vc` has taken: not asked for
/// in this Warden's life, no child of that name born (`born`: the
/// coordinator accepted a record of it), and no files of anyone's owned
/// by its range.  `None` if every one is taken.
///
/// A child is taken by being born, not by having a directory on this
/// node: a fork interrupted after its directory was made, before its
/// Lineage was accepted, left a directory and nothing else, and its slot
/// read as taken for good (audit 2026-11-09, an interrupted fork uses up
/// its uid slot).  The next fork of that slot finishes or replaces what
/// it left ([`crate::vessel::Host::fork_from_log`]).
fn free_fork_slot(
    node: &Node,
    vc: &VesselConf,
    slots: &[u32],
    born: impl Fn(ChronicleId) -> Result<bool, String>,
) -> Result<Option<u32>, String> {
    for &slot in slots {
        let id = vessel_id(
            vc.namespace,
            ForksConf::child_name(&vc.subject, slot).as_bytes(),
        );
        if node.requested.contains(id.as_bytes())
            || node.held.iter().any(|h| h.slots.contains(&slot))
        {
            continue;
        }
        if !born(id).map_err(|e| format!("is the fork in uid slot {slot} born? {e}"))? {
            return Ok(Some(slot));
        }
    }
    Ok(None)
}

impl Branches<BlkLayers> for NodeBranches<'_> {
    fn fork(&mut self, vessel: &Vessel<BlkLayers>, at: SealAt) -> Result<(String, u64), String> {
        let (made, seal) = self.node.make_fork(self.vc, vessel, at)?;
        let name = made.subject.clone();
        let slot_text = made.slot_text(&self.node.config.runtime);
        // Run once, in this life of the Warden: its agent's own fork.
        self.node.requested.add(made);
        self.node.log(
            self.vc,
            format_args!(
                "forked {name:?} ({slot_text}) at Seal lsn {} on its agent's request",
                seal.get()
            ),
        );
        Ok((name, seal.get()))
    }

    fn child_log(&mut self, vessel: &Vessel<BlkLayers>, child: &str) -> Result<ReadLog, String> {
        let id = vessel_id(vessel.namespace(), child.as_bytes());
        self.node
            .host()
            .read_log_of(id)
            .map_err(|e| format!("the log of {child:?} cannot be read here: {e}"))
    }

    fn promoted(&mut self, child: &str, result: &PromoteResult) {
        match result {
            PromoteResult::Promoted { seal, adopted } => {
                self.node.log(
                    self.vc,
                    format_args!(
                        "promoted {child:?} at Seal lsn {seal} on its agent's request: {} effect(s) adopted; its files at the next start",
                        adopted.len()
                    ),
                );
                self.promoted.request();
            }
            PromoteResult::Refused { reason } => self.node.log(
                self.vc,
                format_args!("promotion of {child:?} refused: {reason}"),
            ),
        }
    }

    fn promotion_unfinished(&mut self, child: &str) {
        self.node.log(
            self.vc,
            format_args!(
                "the promotion of {child:?} is recorded and not finished: ending the run; the next start finishes it"
            ),
        );
        self.promoted.request();
    }
}

fn has_fs_shipped(vessel: &Vessel<BlkLayers>) -> Result<bool, DaemonError> {
    let frames = vessel
        .chronicle()
        .frames()
        .map_err(|e| DaemonError::Io(format!("reading the log: {e}")))?;
    let summary = crate::summary::Summary::of(&frames).map_err(|(lsn, e)| {
        DaemonError::Io(format!("reading the log at lsn {}: {e}", lsn.get()))
    })?;
    Ok(summary.fs_shipped.is_some())
}

// ── Running a Vessel ────────────────────────────────────────────────

/// What became of one Vessel.
#[derive(Debug)]
pub struct Report {
    /// Its subject.
    pub subject: String,
    /// How it started.
    pub start: Start,
    /// Field connections served.
    pub connections: u64,
    /// Seals published.
    pub published: u64,
    /// Publishes that failed (the Seal stood).
    pub publish_failures: u64,
    /// Segment files pruned.
    pub pruned: u64,
    /// Prunes that failed, and the last reason.
    pub prune_failures: (u64, Option<String>),
    /// Whether the agent exited successfully, and its stderr.
    pub agent: Option<(bool, String)>,
    /// What settling the state did before the agent ran.
    pub settled: Settled,
    /// The run ended because a stop was requested ([`Stop`]): the agent
    /// was killed, or never started.
    pub stopped: bool,
    /// Another Warden holds the Vessel now: the agent was stopped and the
    /// Vessel is not started again here (finding 6).
    pub fenced: bool,
}

/// How often a running Vessel's holding is asked of the coordinator (D&D
/// 6 (d), 2026-11-27: 60 s).  One read, on its own thread: a read
/// transaction on the coordinator, which waits for no write and joins no
/// queue (a remote coordinator: one request, on a pooled connection of
/// its own), so no Seal waits for it.
pub const OWNERSHIP_EVERY: Duration = Duration::from_secs(60);

/// Whether another Warden holds `id` now, as `coord` answers: the
/// reason, if the holder is not `me` at `epoch`.  An error answers
/// nothing: an agent is stopped on an answer naming someone else, never
/// on a coordinator that cannot be asked.
pub fn moved_from(
    coord: &dyn Coord,
    id: ChronicleId,
    me: WardenId,
    epoch: Epoch,
) -> Option<String> {
    match coord.ownership(id) {
        Ok(o) if (o.holder, o.epoch) != (me, epoch) => Some(format!(
            "Warden {} holds this Vessel now, at epoch {} (this run held it at epoch {})",
            o.holder.get(),
            o.epoch.get(),
            epoch.get()
        )),
        _ => None,
    }
}

/// Ask [`moved_from`] every `every`, until `ended` (looked at every
/// second, so the watch ends within a second of the run) or it answers.
pub fn watch_ownership(
    coord: &dyn Coord,
    id: ChronicleId,
    me: WardenId,
    epoch: Epoch,
    every: Duration,
    ended: &AtomicBool,
) -> Option<String> {
    let step = every.min(Duration::from_secs(1));
    let mut since = std::time::Instant::now();
    while !ended.load(Ordering::SeqCst) {
        std::thread::sleep(step);
        if since.elapsed() >= every {
            since = std::time::Instant::now();
            if let Some(why) = moved_from(coord, id, me, epoch) {
                return Some(why);
            }
        }
    }
    None
}

/// What [`settle`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// The birth Seal, if this start took it.
    pub birth: Option<Position>,
    /// The log's tail when the rollback was asked: where the state was.
    /// Records between it and `rolled_back_to` stay in the log and are
    /// not in the Vessel's filesystem; the report names them (spec rev. 33,
    /// D93 class (i)).
    pub was_at: Option<Position>,
    /// The Seal the state was rolled back to, if any had a layer.
    pub rolled_back_to: Option<Position>,
    /// Blocks of the Vessel's filesystem the rollback discarded, where the
    /// store counts them (the block log); `None` where it cannot.  The agent's own
    /// writes after the Seal are here and nowhere else (D93 class (i)).
    pub discarded_blocks: Option<u64>,
    /// The last Seal in the log.
    pub last_seal: Option<Position>,
}

impl Settled {
    /// The state is older than the last Seal.
    ///
    /// Never true since C-a (a) (2026-11-25; file 6, 2026-11-26): a
    /// Vessel whose last Seal has no layer is rebuilt from the store
    /// before it is opened (D99), and the settle refuses to put its state
    /// at an older Seal.  Kept only because the Kubernetes status carries
    /// it (`settled.behind`, always false now); it goes with the status
    /// format when the Kubernetes work is done (D&D R6-c (a)).
    pub fn behind(&self) -> bool {
        self.rolled_back_to != self.last_seal
    }
}

/// Put a Vessel's state at a Seal before its agent runs (step 2 in the
/// module docs): the birth Seal if it has none, then a rollback to the
/// last Seal.  `NotPristine` (no Seal, but records after Lineage) is an
/// error: there is no level to put the state at.
pub fn settle<L: Layers>(vessel: &mut Vessel<L>) -> Result<Settled, VesselError> {
    settle_at(vessel, BIRTH_TURN)
}

/// [`settle`] with the birth Seal (if one is taken) at `birth_turn`: a
/// fork's or succession's parent's turn ([`Host::birth_turn`]), so its agent
/// continues the parent's count.
pub fn settle_at<L: Layers>(
    vessel: &mut Vessel<L>,
    birth_turn: TurnId,
) -> Result<Settled, VesselError> {
    let birth = match vessel.last_seal() {
        None => Some(vessel.seal_birth_at(birth_turn)?.seal),
        Some(_) => None,
    };
    let was_at = vessel.tail();
    let rolled_back_to = vessel.rollback()?;
    let discarded_blocks = rolled_back_to.and(vessel.chronicle().layers().discarded_blocks());
    Ok(Settled {
        birth,
        was_at: Some(was_at),
        rolled_back_to,
        discarded_blocks,
        last_seal: vessel.last_seal(),
    })
}

impl Settled {
    /// Records after the Seal the state was reset to: in the log, not in
    /// the Vessel's filesystem.  `0` when nothing was discarded.
    pub fn discarded(&self) -> u64 {
        match (self.was_at, self.rolled_back_to) {
            (Some(at), Some(to)) => at.lsn.get().saturating_sub(to.lsn.get()),
            _ => 0,
        }
    }
}

/// Why a Vessel could not run.
#[derive(Debug)]
pub enum DaemonError {
    /// The Vessel layer refused or failed.
    Vessel(VesselError),
    /// The coordinator failed.
    Coord(CoordError),
    /// The file system, the socket or runc failed.
    Io(String),
    /// Held by another Warden.
    Refused(String),
    /// Its runtime is incomplete or wrong ([`VesselConf::effective`]).
    Runtime(String),
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vessel(e) => write!(f, "{e}"),
            Self::Coord(e) => write!(f, "coordinator: {e}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Refused(e) => write!(f, "refused: {e}"),
            Self::Runtime(e) => write!(f, "runtime: {e}"),
        }
    }
}

impl std::error::Error for DaemonError {}

impl From<VesselError> for DaemonError {
    fn from(e: VesselError) -> Self {
        Self::Vessel(e)
    }
}

fn io(what: &str) -> impl Fn(std::io::Error) -> DaemonError + '_ {
    move |e| DaemonError::Io(format!("{what}: {e}"))
}

/// The longest subject a Vessel may have, in bytes: in the config file
/// and in a Vessel resource alike.
pub const MAX_SUBJECT: usize = 256;

/// The lock file in a run directory.
pub const RUN_LOCK: &str = "daemon.lock";

/// A claimed run directory: the lock is held until this is dropped (or
/// the process exits, however it exits).
#[derive(Debug)]
pub struct RunDirLock {
    _file: File,
    path: PathBuf,
}

impl RunDirLock {
    /// The lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Where the kernel shows SELinux: this file exists exactly when SELinux
/// is enabled, enforcing or permissive (relative to the sysfs root).
pub const SELINUX_ENFORCE: &str = "fs/selinux/enforce";

/// Refuse to start on a host with SELinux enabled (P4 spec rev. 12 D32).
/// `sys` is the sysfs root, `/sys` on a real host.  A host whose sysfs
/// cannot be read is refused too: not knowing is not "no SELinux".
pub fn refuse_selinux(sys: &Path) -> io::Result<()> {
    let enforce = sys.join(SELINUX_ENFORCE);
    match std::fs::symlink_metadata(&enforce) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "SELinux is enabled ({} exists): unsupported host; Taso runs on Linux \
                 without SELinux (e.g. Ubuntu, Debian), because SELinux labels every \
                 file and a manifest refuses labelled entries (P4 spec D32)",
                enforce.display()
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Absent: no SELinux, provided sysfs itself is there.
            std::fs::metadata(sys.join("fs")).map(|_| ()).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "cannot tell whether SELinux is enabled ({}: {e})",
                        sys.display()
                    ),
                )
            })
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "cannot tell whether SELinux is enabled ({}: {e})",
                enforce.display()
            ),
        )),
    }
}

/// Claim `run_dir` for this daemon: create it, then take an exclusive
/// `flock` on [`RUN_LOCK`] without waiting.  Two daemons on one run
/// directory would share a runc root and sweep each other's agents, so a
/// held lock is a refusal (`WouldBlock`), not something to wait out.  The
/// kernel releases it when the holder dies, so a restart after a crash is
/// never refused by its own dead predecessor.
pub fn claim_run_dir(run_dir: &Path) -> io::Result<RunDirLock> {
    std::fs::create_dir_all(run_dir)?;
    let path = run_dir.join(RUN_LOCK);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)?;
    // A lock just released can still be held for a moment by a process
    // another thread is spawning (a child between fork and exec holds a
    // copy of every open file): retry briefly, as the Chronicle's own
    // directory lock does, before calling it another daemon's.
    let start = std::time::Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(RunDirLock { _file: file, path }),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < RUN_LOCK_WAIT => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "{} is held by another taso-wardend (one daemon per run_dir)",
                        path.display()
                    ),
                ))
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// How long [`claim_run_dir`] retries a held lock before refusing.
const RUN_LOCK_WAIT: Duration = Duration::from_millis(500);

/// Remove every container in a claimed run directory's runc root
/// ([`Runc::sweep`]).  Any container that could not be removed is an
/// error naming it: its agent may still be writing into its dataset, so
/// the daemon must not start Vessels beside it.
pub fn sweep_stale<R: RuncRunner>(runc: &Runc<R>) -> io::Result<Swept> {
    let swept = runc.sweep()?;
    if swept.failed.is_empty() {
        return Ok(swept);
    }
    let failed: Vec<String> = swept
        .failed
        .iter()
        .map(|(id, why)| format!("{id} ({})", why.trim()))
        .collect();
    Err(io::Error::other(format!(
        "stale containers could not be removed: {}",
        failed.join(", ")
    )))
}

/// What the node's pool holds of each Vessel under `root`, for
/// [`crate::source::Guard::seeded`]: for every `v-<id>` dataset, the uid
/// slots whose ranges own files in it (a walk of its mounted file
/// system), and its parent
/// from the Lineage record of its local Chronicle under `state_dir`
/// ([`crate::vessel::lineage_in`]; F6: a fork's files are its lineage's).
/// A log that cannot be read gives a warning and no parent: that can only
/// keep the Vessel apart from a lineage (blocked, never let in).
/// Root (uid 0) owns a fresh dataset's top directory and counts for no
/// slot.  Also returns warnings: datasets that are not a Vessel's, and uids
/// in no slot's range (they count for none).  Any failure to read the pool
/// is an error: without it, a slot could be given to a second Vessel.
pub fn held_on<H: Holdings>(
    pool: &H,
    root: &Dataset,
    host_uid_base: u32,
    template_slot: Option<u32>,
    state_dir: &Path,
) -> Result<(Vec<Held>, Vec<String>), LayerError> {
    let mut held = Vec::new();
    let mut warnings = Vec::new();
    for ds in pool.children(root)? {
        let name = ds.as_str().rsplit('/').next().unwrap_or_default();
        // A Template's layer or build (P4 §5.6), or an attempt's
        // /candidate (D66): no Vessel's, its range the Template range.
        if name.starts_with("t-") || name.starts_with("tb-") || name.starts_with("a-") {
            continue;
        }
        let Some(key) = name.strip_prefix("v-").and_then(key_of_hex) else {
            warnings.push(format!("{ds} is not a Vessel dataset (v-<id>): ignored"));
            continue;
        };
        let hex = name.strip_prefix("v-").unwrap_or_default();
        let (parent, from_template) = match crate::vessel::lineage_in(&state_dir.join(hex)) {
            Ok(Some(l)) => (
                l.origin.parent().map(|p| *p.chronicle.as_bytes()),
                matches!(l.origin, Origin::Template { .. }),
            ),
            // No Lineage yet: a birth or a fork stopped after its clone.
            // A clone of a Template's layer (`<root>/t-<hex>`) is a
            // Template birth; a clone of a Vessel's Seal (`<root>/v-<hex>`)
            // is that Vessel's interrupted fork, of its lineage: its files
            // are in the parent's range (F4, 2026-10-28).
            Ok(None) => {
                let origin = pool.origin(&ds)?.map(|(o, _)| o);
                let under = |kind: &str| {
                    origin
                        .as_ref()
                        .and_then(|o| o.as_str().strip_prefix(root.as_str()))
                        .and_then(|rest| rest.strip_prefix(kind))
                        .and_then(key_of_hex)
                };
                (under("/v-"), under("/t-").is_some())
            }
            Err(e) => {
                warnings.push(format!(
                    "{ds}: its local Chronicle's Lineage cannot be read ({e}): taken as no parent"
                ));
                (None, false)
            }
        };
        let mut slots = std::collections::BTreeSet::new();
        for uid in pool.owner_uids(&ds)? {
            if uid == 0 {
                continue;
            }
            match uid.checked_sub(host_uid_base) {
                // A Template-born Vessel's files are the Template range's
                // (D53), shared by every Vessel born from a Template: they
                // count for no slot.  Anyone else's count as any slot's.
                Some(off) if from_template && Some(off / ID_RANGE) == template_slot => {}
                Some(off) => {
                    slots.insert(off / ID_RANGE);
                }
                None => warnings.push(format!(
                    "{ds} has files of uid {uid}, below host_uid_base {host_uid_base}: in no slot"
                )),
            }
        }
        held.push(Held { key, slots, parent });
    }
    Ok((held, warnings))
}

/// The disk range a fork may inherit, from its top directory's owner
/// `(uid, gid)`: a whole slot's range above `host_uid_base`, the same for
/// both; anything else (root's 0:0 for a fresh one, a stray or half owner)
/// is no range, and [`work_dir_range`] then decides as for a birth.
fn inherited_range((uid, gid): (u32, u32), host_uid_base: u32) -> Option<u32> {
    let aligned = uid
        .checked_sub(host_uid_base)
        .is_some_and(|off| off % ID_RANGE == 0);
    (uid == gid && uid != 0 && aligned).then_some(uid)
}

/// The Vessels under `state_dir` whose local log (at `dir_for(id)`) opens
/// to a lineage, ascending by id.  Refuses to answer when the directory
/// itself cannot be read; an entry that cannot be read is given to `warn`
/// by name and skipped, so one bad Vessel does not hide the rest.
fn vessels_in(
    state_dir: &Path,
    dir_for: impl Fn(ChronicleId) -> PathBuf,
    warn: impl Fn(String),
) -> Result<Vec<ChronicleId>, String> {
    let rd = std::fs::read_dir(state_dir)
        .map_err(|e| format!("reading the state directory {}: {e}", state_dir.display()))?;
    let mut out = Vec::new();
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn(format!(
                    "an entry of {} cannot be read: {e}",
                    state_dir.display()
                ));
                continue;
            }
        };
        let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(key_of_hex)
            .map(ChronicleId::from_bytes)
        else {
            continue; // not a Vessel directory
        };
        match crate::vessel::lineage_in(&dir_for(id)) {
            Ok(Some(_)) => out.push(id),
            Ok(None) => {} // a directory without a log yet
            Err(e) => warn(format!("the log of {} cannot be read: {e}", id_hex(id))),
        }
    }
    out.sort_by_key(|id| *id.as_bytes());
    Ok(out)
}

/// A Vessel key from 32 lowercase hex digits.
fn key_of_hex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut k = [0u8; 16];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(k)
}

/// Everything a node's Vessels share.
pub struct Node {
    /// The configuration.
    pub config: Config,
    /// The coordinator.
    pub coord: Arc<dyn Coord>,
    /// Where the Vessels live: the block log.
    pub storage: BlkPool,
    /// The store (opened from `config.store`).
    pub store: SharedStore,
    /// The run directory, held for the node's lifetime.
    run_lock: RunDirLock,
    /// What the pool held of each Vessel when the node started ([`held_on`]).
    held: Vec<Held>,
    /// The children its Vessels' agents asked for over the Field: the
    /// daemon runs them next to its source's entries
    /// ([`crate::source::WithRequested`]).
    requested: Requested,
    /// Vessels whose run got past its start in this Warden's life (their
    /// datasets settled here): a fork of one may start (C6).
    started: std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>,
    /// Template layers on this node (P4 §5.6), if `runtime.template_slot`
    /// is set.
    layers: Option<TemplateLayers<BlkPool, BlkSend>>,
    /// A failpoint of a Template birth to stop at ([`BIRTH_FAILPOINTS`];
    /// tests on a node, `TASO_FAILPOINT`).
    failpoint: Option<&'static str>,
    /// Nominations on this node (P4 §3.1), if `"sanction"` is set.
    nominator: Option<crate::nominate::Nominator>,
    /// The verifier slots, at most `warden.max_concurrent_verifiers`
    /// (D68), and the Vessels waiting for one (N5a).
    verifiers: Arc<Verifiers>,
    /// The rerun waits of attempts ended `Interrupted` here (B-a).
    reruns: Reruns,
    /// The node's verifier limits (`verifier.*`, §11.1).
    verifier_limits: crate::verify::VerifierLimits,
    /// A failpoint of an attempt or a verdict to stop at (D70, §10.2
    /// row 8).
    attempt_failpoint: crate::attempt::Failpoint,
    /// The owners of this node's Vessels, by id (D115): each made when
    /// something first needs its Vessel ([`Node::owner_of`]).
    owners: std::sync::Mutex<std::collections::BTreeMap<[u8; 16], OwnerEntry>>,
    /// The status record of each Vessel this Warden holds, has refused or
    /// failed to start (D115 item 6): written by the Vessel's owner
    /// ([`Node::note`]) and by the Warden for a Vessel with no owner here
    /// ([`Node::note_refused`]); read by `Status` (S7-a (a)).
    status: crate::status::Table,
    /// This node, for its owners' threads: set by [`Node::into_shared`].
    this: std::sync::Weak<Node>,
    /// Stand-ins for running sessions (tests of the decider's side).
    #[cfg(test)]
    sessions: std::sync::Mutex<std::collections::BTreeMap<[u8; 16], std::sync::mpsc::Sender<Job>>>,
}

/// What [`Node::open_and_recover`] leaves: the Vessel open and recovered,
/// with its ledger open (D115 step 5).
struct Opened {
    vessel: Vessel<BlkLayers>,
    /// Its effect engine, opened by this opening (which reconciled).
    effects: Effects,
    publisher: SealPublisher,
    /// The last Seal, if its publish failed: retried before the agent's
    /// first effect.
    unpublished: Option<(Position, String)>,
    start: Start,
    verdict: Verdict,
    settled: Settled,
}

/// What [`Node::recover`] leaves of an open Vessel: its ledger open, its
/// Seals' publisher, and what the reset did.
struct Recovered {
    /// The effect engine, if this recovery opened it (an opening's does;
    /// a later start of the agent uses the open Vessel's own).
    effects: Option<Effects>,
    publisher: SealPublisher,
    /// The last Seal, if its publish failed: retried before the agent's
    /// first effect.
    unpublished: Option<(Position, String)>,
    settled: Settled,
}

/// What [`Node::purge_open`] did, in the words its log line has always
/// had.
enum PurgeOut {
    /// Purged: how it ended.
    Purged(String),
    /// Not purged, nothing of it gone: why (a live fork, a blocker).
    NotPurged(String),
    /// It stopped on the way: why.  Running it again continues.
    Stopped(String),
}

impl PurgeOut {
    /// The TTL pass's log line for it.
    fn line(&self) -> String {
        match self {
            PurgeOut::Purged(out) => format!("purge: {out}"),
            PurgeOut::NotPurged(why) if why.starts_with("purge: ") => why.clone(),
            PurgeOut::NotPurged(why) => format!("purge: {why}"),
            PurgeOut::Stopped(e) => format!("purge: stopped: {e}"),
        }
    }
}

/// Who opens a Vessel, where it changes the opening: only the TTL pass may
/// open a Vessel whose purge is committed, to finish it (§6.3, §6.7).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opener {
    FinishPurge,
    Other,
}

/// Whose lines an opening logs: a run's entry, or a Vessel by id.
enum Who<'a> {
    Entry(&'a VesselConf),
    Id(&'a str),
}

/// `warden.max_concurrent_verifiers` (§11.1).
const MAX_CONCURRENT_VERIFIERS: usize = 2;

/// The failpoints of a Template birth (P4 spec rev. 17 §10.2, file 5): the
/// layer's, then the Vessel's.  [`Node::with_failpoint`] stops a birth at
/// one of them.
pub const BIRTH_FAILPOINTS: [&str; 7] = [
    "layer.after_build_put",
    "layer.before_shipped_accept",
    "layer.after_shipped_accept",
    "layer.after_receive",
    "birth.after_clone",
    "birth.after_lineage_append",
    "birth.before_accept",
];

/// The file in the Warden's `state_dir` that says which format its local
/// state is in (review G-a).
pub const STATE_GENERATION_FILE: &str = "taso-generation";

/// An operator's file that becomes a content object (a classification map,
/// a vconf), read within its kind's limit (review fix H4): one larger
/// would be stored and then never read back by any node.
pub fn read_object_file(path: &Path, kind: taso_core::contract::ObjectKind) -> io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    taso_core::contract::read_object(&mut f, kind)
}

/// The local state's format generation: 2 since V4b's format break (the
/// Vessels' local logs and the Warden Chronicle hold the records that
/// break changed); 3 since generation 3 (a Seal and a Checkpoint carry the
/// adopted count).  Read as written, `"3\n"`.
pub const STATE_GENERATION: u32 = 3;

/// Check `dir`'s generation before anything reads it (review G-a).  A
/// directory with this generation's file passes; an empty (or missing)
/// one gets the file, written durably; one holding anything else and no
/// file, or another generation, is refused: old local logs would be
/// misread (their old records skipped as undecodable), so a Warden of
/// this version starts on an empty state directory.  `lost+found` (a
/// directory that is a filesystem's root) is not state.
pub fn check_state_generation(dir: &Path) -> io::Result<()> {
    use std::io::Write;
    let want = format!("{STATE_GENERATION}\n");
    std::fs::create_dir_all(dir)?;
    let mark = dir.join(STATE_GENERATION_FILE);
    match std::fs::read_to_string(&mark) {
        Ok(got) if got == want => return Ok(()),
        Ok(got) => {
            return Err(io::Error::other(format!(
                "{} says generation {:?}, this Warden's is {STATE_GENERATION}: \
                 its local state is another format, which is refused, not converted",
                mark.display(),
                got.trim()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut held: Vec<String> = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let name = e?.file_name().to_string_lossy().into_owned();
        // Review fix, 2026-11-07: our own temporary from a first start that
        // stopped before its rename is not state; it is rewritten below.
        if name != "lost+found" && name != format!("{STATE_GENERATION_FILE}.tmp") {
            held.push(name);
        }
    }
    if !held.is_empty() {
        held.sort();
        return Err(io::Error::other(format!(
            "{} holds local state ({} entries, {:?} first) and no {STATE_GENERATION_FILE}: \
             it is from before the format break of V4b and is refused, not converted; \
             a Warden of this version starts on an empty state directory",
            dir.display(),
            held.len(),
            held[0]
        )));
    }
    let tmp = dir.join(format!("{STATE_GENERATION_FILE}.tmp"));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(want.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &mark)?;
    std::fs::File::open(dir)?.sync_all()
}

/// The file in the Warden's `state_dir` that names the block log its
/// Vessels' datasets are on (P4 spec D102; F-b (a)): the log's id, 32 hex
/// digits and a newline.
pub const BLOCK_LOG_ID_FILE: &str = "block-log-id";

/// What [`pair_block_log`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pairing {
    /// The recorded id.
    Same,
    /// No id was recorded: this one is now.  A first start on a node, or
    /// a state directory from before the id was recorded (W-b (a)).
    Recorded,
    /// Another id, and the log holds none of this Warden's Vessels: the
    /// block log was made anew.  The new id is recorded; every Vessel is
    /// rebuilt from the store at its start (W-f (a), W-e (a)).
    Replaced {
        /// The id recorded before.
        was: String,
    },
}

fn is_log_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Record `id` as the block log of the Warden whose state is in
/// `state_dir`: written under a temporary name, synced, renamed, and the
/// directory synced.  The node's operator's re-pair (`taso-ctl block-log
/// pair`) writes it too.
pub fn write_block_log_id(state_dir: &Path, id: &str) -> io::Result<()> {
    use std::io::Write;
    if !is_log_id(id) {
        return Err(io::Error::other(format!(
            "{id:?} is not a block log id (32 hex digits)"
        )));
    }
    let tmp = state_dir.join(format!("{BLOCK_LOG_ID_FILE}.tmp"));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(format!("{}\n", id.to_ascii_lowercase()).as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, state_dir.join(BLOCK_LOG_ID_FILE))?;
    std::fs::File::open(state_dir)?.sync_all()
}

/// The block log id recorded in `state_dir`, if any.  A file that does
/// not hold one is refused, not guessed.
pub fn recorded_block_log_id(state_dir: &Path) -> io::Result<Option<String>> {
    let path = state_dir.join(BLOCK_LOG_ID_FILE);
    match std::fs::read_to_string(&path) {
        Ok(t) if is_log_id(t.trim()) => Ok(Some(t.trim().to_ascii_lowercase())),
        Ok(t) => Err(io::Error::other(format!(
            "{} holds {:?}, not a block log id",
            path.display(),
            t.trim()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Check the block log `id` against the one recorded in `state_dir`, and
/// record it where that is safe (P4 spec D102; W-b (a), W-f (a)).
/// `mine`: the datasets of this Warden's Vessels that the log holds,
/// asked only when the ids differ.
///
/// Refused, writing nothing, when the ids differ and the log holds a
/// dataset of one of this Warden's Vessels: it may be another node's log,
/// or the config may name another block log than before, and the right
/// one may still hold work that was never shipped.  Only the node's
/// operator can tell; the refusal says what to check and how to pair the
/// Warden with this log if it is the right one.
pub fn pair_block_log(
    state_dir: &Path,
    id: &str,
    mine: impl FnOnce() -> Result<Vec<String>, String>,
) -> io::Result<Pairing> {
    let id = id.to_ascii_lowercase();
    let Some(was) = recorded_block_log_id(state_dir)? else {
        write_block_log_id(state_dir, &id)?;
        return Ok(Pairing::Recorded);
    };
    if was == id {
        return Ok(Pairing::Same);
    }
    let held = mine().map_err(io::Error::other)?;
    if held.is_empty() {
        write_block_log_id(state_dir, &id)?;
        return Ok(Pairing::Replaced { was });
    }
    Err(io::Error::other(format!(
        "the block log is {id}, and this Warden's state names {was}; the log holds dataset(s) of \
         its Vessels ({}{}), so it is not a log made anew: it may be another node's, or the config \
         may name another block log than before.  Nothing was changed.  Check which block log the \
         config's storage.socket serves.  If this is the right log, pair the Warden with it: \
         taso-ctl block-log pair --id {id}",
        held.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
        if held.len() > 3 {
            format!(" and {} more", held.len() - 3)
        } else {
            String::new()
        }
    )))
}

/// What the Warden says at its start about the block log (P4 spec D102,
/// D103): whether it is the log its state names ([`pair_block_log`]), and
/// what `taso-blkd`'s own start cut or set aside.  Returns the lines to
/// log; an error refuses the Warden's start (W-c (a)).  `has`: whether the
/// log holds a dataset.
pub fn block_log_at_start(
    state_dir: &Path,
    root: &Dataset,
    start: &taso_blk::client::LogStart,
    has: impl Fn(&Dataset) -> Result<bool, String>,
) -> io::Result<Vec<String>> {
    let mine = || -> Result<Vec<String>, String> {
        let rd = std::fs::read_dir(state_dir)
            .map_err(|e| format!("reading {}: {e}", state_dir.display()))?;
        let mut out = Vec::new();
        for e in rd {
            let name = e.map_err(|e| e.to_string())?.file_name();
            let Some(hex) = name.to_str().filter(|n| key_of_hex(n).is_some()) else {
                continue; // not a Vessel's state
            };
            let ds =
                Dataset::new(&format!("{}/v-{hex}", root.as_str())).map_err(|e| e.to_string())?;
            if has(&ds)? {
                out.push(ds.to_string());
            }
        }
        out.sort();
        Ok(out)
    };
    let mut lines = Vec::new();
    match pair_block_log(state_dir, &start.id, mine)? {
        Pairing::Same => {}
        Pairing::Recorded => lines.push(format!(
            "block log {}: recorded as this Warden's (its first start on it)",
            start.id
        )),
        Pairing::Replaced { was } => lines.push(format!(
            "THE BLOCK LOG WAS REPLACED: it is {}, this Warden's state named {was}, and it holds \
             none of this Warden's Vessels.  Paired with it.  Each Vessel is rebuilt from the store \
             at its start; what was not shipped is lost (D99)",
            start.id
        )),
    }
    if start.cut > 0 {
        lines.push(format!(
            "taso-blkd's start cut {} byte(s) from the block log's end: a torn tail, writes after the \
             last group that was made durable, never promised (D102)",
            start.cut
        ));
    }
    if let Some(a) = &start.set_aside {
        lines.push(format!(
            "DAMAGE IN THE BLOCK LOG: taso-blkd set {} byte(s) aside, from offset {} (the record at \
             {} no longer verified, below the durable end {} a later group named), into {}.  Seal \
             layers that lay there are gone from this node: each Vessel they were of is behind its \
             log and is rebuilt from the store at its start (D103, D99).  The file is kept; the \
             Warden never deletes it",
            a.bytes, a.from, a.at, a.durable, a.file
        ));
    }
    Ok(lines)
}

/// The TTL start kept in file `f`; if none is kept yet, the Warden keeps
/// `now` there first.  Whoever asks gets what the file holds.
///
/// The run's thread and the TTL pass both come here for one Vessel, so
/// the Warden lets one of them in at a time: the first writes, the other
/// reads what the first wrote.  The file is written under a temporary
/// name of this writer alone, synced, renamed, and its directory synced,
/// so a power cut leaves the old state or the whole new file.  An empty
/// file is what a power cut left of a write before that was so (the name
/// without its bytes): nothing was kept, and the start is kept anew.  Any
/// other content that is not a number is refused, not guessed (audit
/// 2026-11-09, TTL start file).
fn keep_ttl_start(f: &Path, now: u64) -> io::Result<u64> {
    use std::io::Write;
    static ONE_WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let _one = ONE_WRITER.lock().unwrap_or_else(|e| e.into_inner());
    match std::fs::read_to_string(f) {
        Ok(t) if t.is_empty() => {}
        Ok(t) => {
            return t
                .trim()
                .parse()
                .map_err(|_| io::Error::other(format!("{}: not a number", f.display())))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let dir = f
        .parent()
        .ok_or_else(|| io::Error::other(format!("{}: no directory", f.display())))?;
    std::fs::create_dir_all(dir)?;
    let tmp = f.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        WRITES.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut w = File::create(&tmp)?;
        w.write_all(format!("{now}\n").as_bytes())?;
        w.sync_all()?;
        drop(w);
        std::fs::rename(&tmp, f)
    })();
    if let Err(e) = written {
        // The write's own error is the answer; the temporary is this
        // writer's alone and is taken away if it is there.
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(dir)?.sync_all()?;
    Ok(now)
}

impl Node {
    /// A node: refuses a host with SELinux ([`refuse_selinux`]), claims
    /// the run directory, checks the state directory's generation
    /// ([`check_state_generation`]), sweeps containers a dead
    /// incarnation left in its runc root (see "Starting" in the module
    /// docs), then opens the store.  Each error says which step failed.
    pub fn new(config: Config, coord: Arc<dyn Coord>, storage: BlkPool) -> std::io::Result<Self> {
        let ctx = |what: &'static str| {
            move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"))
        };
        refuse_selinux(Path::new("/sys")).map_err(ctx("checking the host"))?;
        let run_lock = claim_run_dir(&config.run_dir).map_err(ctx("claiming the run directory"))?;
        // Before anything reads it: state from before the format break is
        // refused, never misread (review G-a).
        check_state_generation(&config.state_dir).map_err(ctx("the state directory"))?;
        // The block log: this Warden's, and what taso-blkd's start found
        // (D102, D103).  Another log that holds its Vessels refuses the
        // Warden's start (W-c (a), W-f (a)).
        let start = storage
            .recovered()
            .map_err(|e| io::Error::other(format!("asking taso-blkd what its start found: {e}")))?;
        let said = block_log_at_start(&config.state_dir, &config.root, &start, |ds| {
            Pool::info(&storage, ds)
                .map(|i| i.is_some())
                .map_err(|e| e.to_string())
        })
        .map_err(ctx("the block log"))?;
        for line in &said {
            eprintln!("taso-wardend[{}]: {line}", config.warden.get());
        }
        // Before the sweep: an agent writing into a file system its killed
        // Warden left frozen (mid-Seal) waits in the kernel and cannot be
        // killed until a thaw (soak, the test VM 2026-11-08).  Thawed, the
        // sweep kills it; the reopen rolls the Vessel back to its last
        // Seal, so nothing it wrote after the freeze stays.
        let thawed = storage
            .thaw_left_frozen(&config.root)
            .map_err(|e| io::Error::other(format!("thawing what a dead Warden froze: {e}")))?;
        for dir in &thawed {
            eprintln!(
                "taso-wardend[{}]: thawed {}, left frozen by a dead incarnation",
                config.warden.get(),
                dir.display()
            );
        }
        let swept = sweep_stale(&Runc::new(RuncCli::new(config.run_dir.join("runc"))))
            .map_err(ctx("sweeping stale containers"))?;
        for id in &swept.deleted {
            eprintln!(
                "taso-wardend[{}]: deleted stale container {id}",
                config.warden.get()
            );
        }
        // After the sweep: nothing writes into a dataset now.
        let (held, warnings) = held_on(
            &storage,
            &config.root,
            config.runtime.host_uid_base,
            config.runtime.template_slot,
            &config.state_dir,
        )
        .map_err(|e| {
            io::Error::other(format!("reading the uid slots of the pool's Vessels: {e}"))
        })?;
        for w in &warnings {
            eprintln!("taso-wardend[{}]: {w}", config.warden.get());
        }
        let store = config.store.open().map_err(ctx("opening the store"))?;
        let layers = config
            .runtime
            .template_base()
            .map(|template_base| TemplateLayers {
                pool: Clone::clone(&storage),
                sender: storage.sender(),
                store: store.clone(),
                prefix: config.prefix.clone(),
                coord: coord.clone(),
                warden: config.warden,
                state_dir: config.state_dir.clone(),
                root: config.root.clone(),
                template_base,
                limits: crate::classify::Limits::default(),
                reserved: crate::classify::Reserved::defaults(),
                failpoint: crate::template::no_failpoints(),
                lock: std::sync::Mutex::new(()),
            });
        let nominator = match &config.sanction {
            None => None,
            Some(sc) => {
                let bytes =
                    read_object_file(&sc.classmap, taso_core::contract::ObjectKind::Classmap)
                        .map_err(|e| {
                            io::Error::new(
                                e.kind(),
                                format!(
                                    "reading the classification map {}: {e}",
                                    sc.classmap.display()
                                ),
                            )
                        })?;
                let mut conf = crate::nominate::SanctionConf::new(bytes).map_err(|e| {
                    io::Error::other(format!(
                        "the classification map {}: {e}",
                        sc.classmap.display()
                    ))
                })?;
                conf.allowed_exclude = sc.allowed_exclude.clone();
                Some(crate::nominate::Nominator::new(
                    store.clone(),
                    config.prefix.clone(),
                    coord.clone(),
                    config.warden,
                    config.runtime.host_uid_base,
                    config.state_dir.join("nominate-tmp"),
                    conf,
                ))
            }
        };
        Ok(Self {
            config,
            coord,
            storage,
            store,
            run_lock,
            held,
            requested: Requested::new(),
            started: Default::default(),
            layers,
            failpoint: None,
            nominator,
            verifiers: Verifiers::new(MAX_CONCURRENT_VERIFIERS),
            reruns: Reruns::default(),
            verifier_limits: crate::verify::VerifierLimits::default(),
            attempt_failpoint: crate::attempt::no_failpoints(),
            owners: Default::default(),
            status: Default::default(),
            this: std::sync::Weak::new(),
            #[cfg(test)]
            sessions: Default::default(),
        })
    }

    /// This node, shared.  Its Vessels' owners (D115) are threads that
    /// reach the node through this: a node that is not shared this way
    /// opens no Vessel.
    pub fn into_shared(self) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            this: this.clone(),
            ..self
        })
    }

    /// Stop every Template birth at `name`, one of [`BIRTH_FAILPOINTS`]
    /// (tests on a node); `None`: never.  Refused for any other name.
    pub fn with_failpoint(mut self, name: Option<&str>) -> Result<Self, String> {
        let Some(name) = name else {
            self.failpoint = None;
            return Ok(self);
        };
        let at = BIRTH_FAILPOINTS
            .iter()
            .chain(crate::nominate::FAILPOINTS.iter())
            .chain(crate::attempt::FAILPOINTS.iter())
            .chain(crate::verdict::FAILPOINTS.iter())
            .chain(crate::finish::FAILPOINTS.iter())
            .chain(crate::purge::FAILPOINTS.iter())
            .copied()
            .find(|p| *p == name)
            .ok_or_else(|| {
                format!(
                    "{name:?} is not a failpoint of a Template birth, a nomination, an attempt, a verdict, a sanction's finish or a purge ({}, {}, {}, {}, {}, {})",
                    BIRTH_FAILPOINTS.join(", "),
                    crate::nominate::FAILPOINTS.join(", "),
                    crate::attempt::FAILPOINTS.join(", "),
                    crate::verdict::FAILPOINTS.join(", "),
                    crate::finish::FAILPOINTS.join(", "),
                    crate::purge::FAILPOINTS.join(", ")
                )
            })?;
        self.attempt_failpoint = std::sync::Arc::new(move |p| p == at);
        if let Some(n) = self.nominator.as_mut() {
            n.failpoint = Box::new(move |p| {
                if p == at {
                    Err(crate::nominate::NominateError::Failpoint(p))
                } else {
                    Ok(())
                }
            });
        }
        if let Some(l) = self.layers.as_mut() {
            l.failpoint = Box::new(move |p| {
                if p == at {
                    Err(TemplateError::Failpoint(p))
                } else {
                    Ok(())
                }
            });
        }
        self.failpoint = Some(at);
        Ok(self)
    }

    /// Stop at the Vessel's failpoint, if this is it.
    fn birth_failpoint(&self, p: &'static str) -> Result<(), VesselError> {
        if self.failpoint == Some(p) {
            Err(VesselError::Failpoint(p))
        } else {
            Ok(())
        }
    }

    /// The Template `t` names, and the name it was asked by (§5.5): a
    /// `name@version` resolved through its accepted `TemplateNamed`.
    fn resolve_template(
        &self,
        t: &TemplateRef,
    ) -> Result<(ChronicleId, Option<TemplateAsked>), DaemonError> {
        match t {
            TemplateRef::Id(id) => Ok((*id, None)),
            TemplateRef::Named { name, version } => {
                let logical = t.logical_id().expect("a name has a logical id");
                match self
                    .coord
                    .query_logical(logical)
                    .map_err(DaemonError::Coord)?
                {
                    Some((_, Submitted::Contract(ContractRecord::TemplateNamed(n)))) => Ok((
                        n.template_id,
                        Some(TemplateAsked {
                            name: name.clone(),
                            version: *version,
                        }),
                    )),
                    None => Err(DaemonError::Refused(format!(
                        "no Template is named {name}@{version}"
                    ))),
                    Some(_) => Err(DaemonError::Refused(format!(
                        "{name}@{version}: the log holds another record for that name"
                    ))),
                }
            }
        }
    }

    /// An attempt's records for this node (D68).
    fn attempts(&self) -> crate::attempt::Attempts {
        crate::attempt::Attempts {
            coord: self.coord.clone(),
            warden: self.config.warden,
            failpoint: self.attempt_failpoint.clone(),
        }
    }

    /// At an open (D69): every open attempt of `vessel` closed
    /// `Interrupted`, and every `/candidate` dataset of a finished attempt
    /// destroyed by guid (D66).
    /// Close `vessel`'s open attempts (D69) and destroy their leftovers
    /// (D66), logging through `log`.
    fn settle_attempts_with(
        &self,
        vessel: &mut Vessel<BlkLayers>,
        log: &dyn Fn(String),
    ) -> Result<(), DaemonError> {
        let at = self.attempts();
        let packs = self.packs(vessel.id())?;
        let closed = at.interrupt_open(vessel, &packs).map_err(|e| {
            DaemonError::Refused(format!("closing its open verification attempts: {e}"))
        })?;
        for st in &closed {
            log(format!(
                "attempt {} of Candidate {}: interrupted (it was open at this start)",
                st.attempt_id, st.candidate_id
            ));
        }
        let finished = at
            .finished(vessel)
            .map_err(|e| DaemonError::Refused(format!("reading its verification attempts: {e}")))?;
        for st in finished {
            match crate::attempt::destroy_candidate(&self.storage, &self.config.root, st.attempt_id)
            {
                Ok(true) => log(format!(
                    "attempt {}: destroyed its /candidate dataset, left by an earlier run",
                    st.attempt_id
                )),
                Ok(false) => {}
                Err(e) => log(format!(
                    "attempt {}: its /candidate dataset: {e}",
                    st.attempt_id
                )),
            }
        }
        Ok(())
    }

    fn owners(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<[u8; 16], OwnerEntry>> {
        self.owners.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The owner of Vessel `id` (D115), made now if it has none: a thread
    /// that alone touches the Vessel, for this Warden's life.  `entry` is
    /// the source's entry of a run: the Vessel is listed with it from then
    /// on, and kept open (A-4 (a)); a Vessel of the node's own config is
    /// listed from the start.
    ///
    /// A run of a Vessel whose owner is fenced gets a new owner: the
    /// supervisor starts a fenced Vessel again only once it was removed
    /// from its source and listed again (D113), and that start decides as
    /// any start does (refused naming the holder, or taken over).
    fn owner_of(
        &self,
        id: ChronicleId,
        entry: Option<&VesselConf>,
    ) -> Result<Owner<WardenHold>, String> {
        let mut owners = self.owners();
        if let Some(e) = owners.get(id.as_bytes()) {
            if entry.is_none() || e.owner.state() != owner::State::Fenced {
                if let Some(vc) = entry {
                    *e.listed.lock().unwrap_or_else(|p| p.into_inner()) = Some(vc.clone());
                }
                return Ok(e.owner.clone());
            }
            // Fenced: it holds nothing open, so its end is at once.
            if let Some(old) = owners.remove(id.as_bytes()) {
                old.owner.close();
            }
        }
        let listed: Listed = Arc::new(std::sync::Mutex::new(
            entry
                .or_else(|| self.config.vessels.iter().find(|vc| vc.id() == id))
                .cloned(),
        ));
        let hold = WardenHold {
            node: self.this.clone(),
            id,
            listed: listed.clone(),
        };
        let owner = Owner::spawn(&id_hex(id)[..8], hold)
            .map_err(|e| format!("Vessel {}: no thread for its owner: {e}", id_hex(id)))?;
        owners.insert(
            *id.as_bytes(),
            OwnerEntry {
                owner: owner.clone(),
                listed,
            },
        );
        Ok(owner)
    }

    /// The entry a source lists Vessel `id` with, if one does: the one its
    /// owner was given at a run, else the node's own config's.
    fn entry_of(&self, id: ChronicleId) -> Option<VesselConf> {
        if let Some(e) = self.owners().get(id.as_bytes()) {
            if let Some(vc) = e.listed.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                return Some(vc);
            }
        }
        self.config.vessels.iter().find(|vc| vc.id() == id).cloned()
    }

    /// Fork a child of `vessel`, whose entry is `vc`, from its shipped
    /// Seal `at`, in the first free of its entry's fork slots: for its
    /// agent ([`NodeBranches`]) and for an operator ([`Act::Fork`]) alike.
    /// Returns the child's entry (its subject and uid slot) and the Seal
    /// it was forked from.  `Err`: why not, for the one who asked;
    /// nothing was made.
    /// The whole status record of the open Vessel, read from what its
    /// owner has: called by the owner at a change of its state, and after
    /// a request that changed an idle Vessel (never between a running
    /// agent's requests: [`Node::note_running`]).  It reads the Vessel's
    /// log for its held actions (S7-c (b)) and asks the coordinator for
    /// the shipped anchor and whether each fork slot's child is born.
    /// What cannot be read stays as the record before had it.  `last_run`
    /// `None` keeps the last run the record before named.
    #[allow(clippy::too_many_arguments)]
    fn status_of(
        &self,
        entry: Option<&VesselConf>,
        vessel: &Vessel<BlkLayers>,
        effects: &Effects,
        state: VesselState,
        why: String,
        last_run: Option<LastRun>,
    ) -> StatusItem {
        let id = vessel.id();
        let before = self.status.one(id);
        let host = self.host();
        let forks = match entry.and_then(|vc| vc.forks.as_ref().map(|f| (vc, f))) {
            None => Vec::new(),
            Some((vc, forks)) => forks
                .slots
                .iter()
                .map(|&slot| {
                    let child = vessel_id(
                        vc.namespace,
                        ForksConf::child_name(&vc.subject, slot).as_bytes(),
                    );
                    let born = match host.is_born(child) {
                        Ok(born) => born,
                        // As the record before had this slot.
                        Err(_) => before.as_ref().is_some_and(|b| {
                            b.forks.iter().any(|(s, c)| *s == slot && c.is_some())
                        }),
                    };
                    (slot, born.then_some(child))
                })
                .collect(),
        };
        StatusItem {
            vessel: id,
            subject: entry.map(|vc| vc.subject.clone()),
            uid_slot: entry.map(|vc| vc.uid_slot),
            state,
            why,
            holding: Some((self.config.warden.get(), vessel.chronicle().epoch().get())),
            last_seal: last_seal_and_turn(vessel),
            shipped: match self.coord.shipped(id) {
                Ok(p) => (p.lsn != Lsn::new(0)).then_some(p.lsn),
                Err(_) => before.as_ref().and_then(|b| b.shipped),
            },
            last_run: last_run.or_else(|| before.as_ref().and_then(|b| b.last_run.clone())),
            forks,
            held: match vessel.held_proposals() {
                Ok((held, _)) => held.len() as u64,
                Err(_) => before.as_ref().map_or(0, |b| b.held),
            },
            unanswered: effects.unanswered() as u64,
            obligations: effects.open_obligations().len() as u64,
        }
    }

    /// The owner's record of its open Vessel, written whole
    /// ([`Node::status_of`]).
    fn note(
        &self,
        entry: Option<&VesselConf>,
        vessel: &Vessel<BlkLayers>,
        effects: &Effects,
        state: VesselState,
        why: String,
        last_run: Option<LastRun>,
    ) {
        self.status
            .put(self.status_of(entry, vessel, effects, state, why, last_run));
    }

    /// The record of a running Vessel, brought up to what its owner has
    /// at hand between two of the agent's requests: its newest Seal (one
    /// record read for its turn), the newest Seal this run shipped, and
    /// the two counts the effect engine keeps.  The held actions are not
    /// counted here (S7-c (b)), and nobody is asked.
    fn note_running(&self, vessel: &Vessel<BlkLayers>, effects: &Effects, shipped: Option<Lsn>) {
        let Some(mut r) = self.status.one(vessel.id()) else {
            return;
        };
        if r.last_seal.map(|(lsn, _)| lsn) != vessel.last_seal().map(|p| p.lsn) {
            r.last_seal = last_seal_and_turn(vessel);
        }
        r.shipped = r.shipped.max(shipped);
        r.unanswered = effects.unanswered() as u64;
        r.obligations = effects.open_obligations().len() as u64;
        self.status.put(r);
    }

    /// The record's state alone (and why), for a Vessel whose owner has
    /// one: a run starts, a fence is learnt, the Vessel is closed.
    fn note_state(&self, id: ChronicleId, state: VesselState, why: String) {
        if let Some(mut r) = self.status.one(id) {
            r.state = state;
            r.why = why;
            self.status.put(r);
        }
    }

    /// A listed Vessel that could not be opened or started here: `failed`
    /// with why.  What the record before named of it stays.
    fn note_failed(&self, id: ChronicleId, entry: &VesselConf, why: String) {
        let mut r = self.status.one(id).unwrap_or(StatusItem {
            vessel: id,
            subject: None,
            uid_slot: None,
            state: VesselState::Failed,
            why: String::new(),
            holding: None,
            last_seal: None,
            shipped: None,
            last_run: None,
            forks: Vec::new(),
            held: 0,
            unanswered: 0,
            obligations: 0,
        });
        r.subject = Some(entry.subject.clone());
        r.uid_slot = Some(entry.uid_slot);
        r.state = VesselState::Failed;
        r.why = why;
        self.status.put(r);
    }

    /// An entry the source's guard refused (the supervisor's `Refused`
    /// event): `refused` with why, unless the Vessel keeps running with
    /// its entry before, whose owner's record stands.
    pub fn note_refused(&self, id: ChronicleId, subject: &str, why: &str, kept_previous: bool) {
        if kept_previous && self.status.one(id).is_some() {
            return;
        }
        let mut r = self.status.one(id).unwrap_or(StatusItem {
            vessel: id,
            subject: None,
            uid_slot: None,
            state: VesselState::Refused,
            why: String::new(),
            holding: None,
            last_seal: None,
            shipped: None,
            last_run: None,
            forks: Vec::new(),
            held: 0,
            unanswered: 0,
            obligations: 0,
        });
        r.subject = Some(subject.to_string());
        r.state = VesselState::Refused;
        r.why = why.to_string();
        self.status.put(r);
    }

    /// The Warden's status records, as `Status` is answered (D115 item
    /// 6): the one of `vessel`, or all.
    pub fn status(&self, vessel: Option<ChronicleId>) -> Vec<StatusItem> {
        self.status.answer(vessel)
    }

    fn make_fork(
        &self,
        vc: &VesselConf,
        vessel: &Vessel<BlkLayers>,
        at: SealAt,
    ) -> Result<(VesselConf, Lsn), String> {
        let Some(forks) = &vc.forks else {
            return Err(format!(
                "{:?} may not fork: its entry gives no uid slots for forks",
                vc.subject
            ));
        };
        let host = self.host();
        let slot = free_fork_slot(self, vc, &forks.slots, |id| {
            host.is_born(id).map_err(|e| e.to_string())
        })?;
        let Some(slot) = slot else {
            return Err(format!(
                "no fork slot left: all {} of {:?}'s are taken",
                forks.slots.len(),
                vc.subject
            ));
        };
        let name = ForksConf::child_name(&vc.subject, slot);
        // Only from a shipped Seal (C3): a child of a Seal only this node
        // holds could be reborn nowhere once the node is lost.  "last" is
        // fixed here to the Seal checked.
        let seal = host
            .shipped_seal(vessel.id(), at)
            .map_err(|e| format!("fork of {:?} at {at:?}: {e}", vc.subject))?;
        let child = {
            let _t = crate::timing::span("fork.total");
            host.fork_from_log(vessel.id(), SealAt::At(seal.lsn), name.as_bytes())
                .map_err(|e| format!("fork of {:?} at {at:?}: {e}", vc.subject))?
        };
        let seal = child
            .lineage()
            .origin
            .parent()
            .map(|p| p.seal)
            .ok_or_else(|| format!("the fork {name:?} has no parent in its Lineage"))?;
        drop(child);
        let made = ForksConf::child(vc, slot, seal);
        // The parent's status record names the child in its slot now,
        // also while the parent's agent runs (nothing else of the record
        // is read again here).
        if let Some(mut r) = self.status.one(vessel.id()) {
            if let Some(f) = r.forks.iter_mut().find(|(s, _)| *s == slot) {
                f.1 = Some(made.id());
                self.status.put(r);
            }
        }
        Ok((made, seal))
    }

    /// Do `act` on `vessel`, which is open on its owner's thread, with
    /// its `entry` if a source lists it (D116).  `Takeover` and `Purge`
    /// of a Vessel not yet open are done by its opening
    /// ([`WardenHold::open`], [`WardenHold::serve`]); here they find it
    /// open.
    fn do_act(
        &self,
        vessel: &mut Vessel<BlkLayers>,
        entry: Option<&VesselConf>,
        act: &Act,
    ) -> Result<Acted, String> {
        let unlisted = |what: &str| {
            Ok(Acted::NotDone(format!(
                "no source lists Vessel {} on this Warden, and {what}",
                id_hex(vessel.id())
            )))
        };
        match act {
            Act::Fork { at, .. } => {
                let Some(vc) = entry else {
                    return unlisted(
                        "a fork is made in one of the uid slots its parent's entry gives for forks",
                    );
                };
                let at = at.map_or(SealAt::Last, SealAt::At);
                // Made, and not put on the Warden's own list of forks to
                // run: its agent runs when a source lists it (S6-b (a)).
                Ok(match self.make_fork(vc, vessel, at) {
                    Ok((child, seal)) => Acted::Forked {
                        child: child.id(),
                        slot: child.uid_slot,
                        seal,
                        subject: child.subject,
                    },
                    Err(why) => Acted::NotDone(why),
                })
            }
            Act::Nominate { seal, exclude, .. } => {
                let Some(vc) = entry else {
                    return unlisted("a nomination is verified by the verifier its entry names");
                };
                let before = vessel.tail();
                match self.nominate(vc, vessel, *seal, exclude.clone(), NominatedBy::Config) {
                    NominateResult::Nominated { .. } => {
                        // A Vessel no agent runs is looked at by the
                        // waiting list; a running one by its run.
                        self.verifiers.add(*vessel.id().as_bytes(), Instant::now());
                        Ok(Acted::Done {
                            before: vessel.tail() == before,
                        })
                    }
                    NominateResult::Pending { candidate } => Err(format!(
                        "the nomination of Candidate {candidate} was sent and its answer did not come: send the same request again"
                    )),
                    NominateResult::Refused { reason } => Ok(Acted::NotDone(reason)),
                    NominateResult::Retry { why } => Err(why),
                    NominateResult::NoVerifier => Ok(Acted::NotDone(format!(
                        "{:?}'s entry names no verifier (or this Warden's config has no sanction section): nothing could verify the Candidate",
                        vc.subject
                    ))),
                }
            }
            // It is open here: this Warden holds it.
            Act::Takeover { .. } => Ok(Acted::Done { before: true }),
            Act::Purge { .. } => Ok(Acted::NotDone(format!(
                "Vessel {} is running: a Vessel is purged only once no source lists it",
                id_hex(vessel.id())
            ))),
            // S6-c (c), 2026-12-08: an operator's promotion is done when
            // no agent runs ([`Node::promote_open`]).  A running agent did
            // not ask for it: what it did since its last Seal would be
            // replaced under it.
            Act::Promote { .. } => Ok(Acted::NotDone(format!(
                "the agent of Vessel {} runs: promote once it has exited (a running agent promotes its own fork over the Field)",
                id_hex(vessel.id())
            ))),
        }
    }

    /// An operator's `Promote` of `child` at its Seal `at` (D116), on an
    /// open Vessel whose agent does not run: recorded and its effects
    /// adopted now, by the steps the agent's own promotion takes
    /// ([`crate::field::promote_fork`]); the child's files are adopted at
    /// the Vessel's next start, before its agent runs (C7).  The same
    /// promotion asked again is done before.
    fn promote_open(
        &self,
        open: &mut OpenVessel,
        child: ChronicleId,
        at: Option<Lsn>,
    ) -> Result<Acted, String> {
        let again = "send the same request again";
        let name = id_hex(child);
        let log = self.host().read_log_of(child);
        let frames = open
            .vessel
            .chronicle()
            .frames()
            .map_err(|e| format!("reading the Vessel's log: {e}: {again}"))?;
        let fork = log
            .as_ref()
            .ok()
            .and_then(|c| c.lineage.origin.parent().map(|p| p.seal));
        let packs = self
            .packs(open.vessel.id())
            .map_err(|e| format!("{e}: {again}"))?;
        let already = promoted_before(&frames, child, fork, |from, to| {
            packs.shipped_frames(from, to)
        })
        .map_err(|e| {
            format!(
                "whether {name} was promoted before cannot be read from this Vessel's shipped log ({e}): {again}"
            )
        })?;
        if already {
            return Ok(Acted::Done { before: true });
        }
        let log = match log {
            Ok(l) => l,
            Err(e) => {
                return Ok(Acted::NotDone(format!(
                    "the log of {name} cannot be read on this node: {e}"
                )))
            }
        };
        // A fork takes its first Seal when its agent first runs: one that
        // never ran has none, and the operator is told that, not only
        // that a Seal could not be proven.
        if at.is_none() {
            if let Err(e @ VesselError::ParentNotProven(_)) = log.prove(SealAt::Last) {
                return Ok(Acted::NotDone(format!(
                    "the fork {name} has no Seal that can be promoted ({e}): a fork that has never run has none yet"
                )));
            }
        }
        // The Promotion is shipped before anything is adopted, and the
        // log does not ship past a Seal that is not shipped.
        if let Some(last) = open.vessel.last_seal() {
            if let Err(e) = self.host().shipped_seal(open.vessel.id(), SealAt::Last) {
                return Err(format!(
                    "this Vessel's newest Seal (lsn {}) is not shipped ({e}): nothing was recorded; {again} once it is",
                    last.lsn.get()
                ));
            }
        }
        let (result, adopting) = crate::field::promote_fork(
            &mut open.vessel,
            &mut open.effects,
            &log,
            &name,
            at.map(|l| l.get()),
        );
        if adopting {
            // Its next run starts with the recovery again: the adoption.
            open.ready = None;
        }
        match result {
            PromoteResult::Promoted { seal, adopted } => {
                eprintln!(
                    "taso-wardend[{}] {}: promoted {name} at Seal lsn {seal} on an operator's request: {} effect(s) adopted; its files at the next start",
                    self.config.warden.get(),
                    id_hex(open.vessel.id()),
                    adopted.len()
                );
                Ok(Acted::Done { before: false })
            }
            // Recorded and not finished: neither done nor not done.
            PromoteResult::Refused { reason } if adopting => Err(reason),
            PromoteResult::Refused { reason } => Ok(Acted::NotDone(reason)),
        }
    }

    /// One line in the Warden's log for an operator's act and what became
    /// of it, with the kernel's word on who asked, as for a reviewer's
    /// decision.
    fn log_act(&self, id: ChronicleId, act: &Act, peer: Peer, r: &Result<Acted, String>) {
        let what = match act {
            Act::Fork { at, .. } => format!(
                "Fork at {}",
                at.map_or("its newest Seal".to_string(), |l| format!(
                    "Seal lsn {}",
                    l.get()
                ))
            ),
            Act::Promote { child, at, .. } => format!(
                "Promote of {} at {}",
                id_hex(*child),
                at.map_or("its newest Seal".to_string(), |l| format!(
                    "Seal lsn {}",
                    l.get()
                ))
            ),
            Act::Takeover { holder, epoch, .. } => {
                format!("Takeover from Warden {holder} at epoch {epoch}")
            }
            Act::Nominate { seal, exclude, .. } => format!(
                "Nominate of {}, {} class(es) dropped",
                seal.map_or("its newest Seal".to_string(), |l| format!(
                    "Seal lsn {}",
                    l.get()
                )),
                exclude.len()
            ),
            Act::Purge { .. } => "Purge".to_string(),
        };
        eprintln!(
            "taso-wardend[{}] {}: control request {what} from uid {} pid {}: {}",
            self.config.warden.get(),
            id_hex(id),
            peer.uid,
            peer.pid,
            match r {
                Ok(Acted::Done { before: false }) => "done".to_string(),
                Ok(Acted::Done { before: true }) => "done before".to_string(),
                Ok(Acted::Forked {
                    subject,
                    slot,
                    seal,
                    ..
                }) => format!(
                    "forked {subject:?} (uid slot {slot}) at Seal lsn {}; its agent runs when a source lists it",
                    seal.get()
                ),
                Ok(Acted::NotDone(why)) => format!("not done: {why}"),
                Err(e) => format!("failed: {e}"),
            }
        );
    }

    /// Bind and serve the sender's socket of Vessel `id`, which its owner
    /// is opening (C5: the Warden's own, never mounted into the Vessel; one
    /// per Vessel, so its path says whose; step 5 of the Warden as a
    /// service: for the whole time the Vessel is open, not for a run).
    ///
    /// Each request goes to the Vessel's owner as a [`Job::Sender`].  It
    /// never makes an owner: with none (the Vessel was purged, this Warden
    /// is stopping) the connection ends.  What the owner refuses is the
    /// sender's reply: `Fenced` when the owner found the Vessel held by
    /// another Warden, else the reason as an internal error (it could not
    /// be opened here, the coordinator could not be asked).
    fn start_sender(&self, id: ChronicleId) -> Result<SenderService, DaemonError> {
        use taso_field::protocol::{ErrorCode, Reply};
        let senders = self.config.run_dir.join("senders");
        std::fs::create_dir_all(&senders).map_err(io("sender socket dir"))?;
        std::fs::set_permissions(
            &senders,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .map_err(io("sender socket dir"))?;
        let node = self.this.clone();
        let ask = move |req: SenderRequest| -> Option<Reply> {
            let node = node.upgrade()?;
            let owner = node.owners().get(id.as_bytes()).map(|e| e.owner.clone())?;
            let (tx, rx) = std::sync::mpsc::channel();
            match owner.ask(Job::Sender(req, tx))? {
                Ok(()) => rx.recv().ok(),
                Err(why) => Some(Reply::Error {
                    code: if owner.state() == owner::State::Fenced {
                        ErrorCode::Fenced
                    } else {
                        ErrorCode::Internal
                    },
                    message: why,
                }),
            }
        };
        let said = format!(
            "taso-wardend[{}] {}",
            self.config.warden.get(),
            self.subject_or_id(id)
        );
        let on_event = move |e: ServeEvent<'_>| {
            match e {
            ServeEvent::Ended(c) => {
                eprintln!("{said}: {:?} connection ended: {:?}", c.socket, c.ended)
            }
            ServeEvent::Fenced { request, message } => eprintln!(
                "{said}: fenced: its sender's {request} refused, another Warden holds this Vessel now: {message}"
            ),
            ServeEvent::Refused {
                socket,
                open,
                refused,
            } => eprintln!(
                "{said}: {socket:?} connection refused: {open} open (at most {}), {refused} refused so far",
                crate::field::MAX_CONNECTIONS_PER_SOCKET
            ),
        }
        };
        SenderService::start(
            senders.join(format!("{}.sock", id_hex(id))),
            Box::new(ask),
            Box::new(on_event),
        )
        .map_err(io("sender socket"))
    }

    /// Hand `job` to the owner of Vessel `id` and wait until it is done
    /// (at most `wait`, if set).  Done: what it found is in the sender the
    /// job carries.
    fn ask(&self, id: ChronicleId, job: Job, wait: Option<Duration>) -> Result<(), NotAsked> {
        #[cfg(test)]
        if let Some(tx) = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id.as_bytes())
        {
            return tx
                .send(job)
                .map_err(|_| NotAsked::Refused("the Vessel's run ended".into()));
        }
        // No owner is made for a Vessel with nothing on this node (a verdict
        // names any Candidate's Vessel): refused as its opening would.
        if !self.owners().contains_key(id.as_bytes()) && !self.host().dir_for(id).exists() {
            return Err(NotAsked::Refused(format!(
                "Vessel {} has no local log on this node",
                id_hex(id)
            )));
        }
        let owner = self.owner_of(id, None).map_err(NotAsked::Refused)?;
        let answer = match wait {
            Some(wait) => owner.ask_within(job, wait).map_err(|_| NotAsked::Busy)?,
            None => owner.ask(job),
        };
        match answer {
            Some(Ok(())) => Ok(()),
            Some(Err(why)) => Err(NotAsked::Refused(why)),
            None => {
                self.forget_owner(id, &owner);
                Err(NotAsked::Refused(format!(
                    "Vessel {}: its owner on this node has ended (its purge ended, it panicked, or this Warden is stopping): ask again",
                    id_hex(id)
                )))
            }
        }
    }

    /// `owner` has ended without being closed by the node (a panic on its
    /// thread took what it held open with it): it is forgotten, so what
    /// needs the Vessel next gets a new owner, which opens it anew as after
    /// a crash of that run.
    fn forget_owner(&self, id: ChronicleId, owner: &Owner<WardenHold>) {
        let mut owners = self.owners();
        if owners.get(id.as_bytes()).is_some_and(|e| e.owner.is(owner)) {
            owners.remove(id.as_bytes());
        }
    }

    /// The owner of a Vessel whose purge has ended has nothing left to
    /// own: its thread ends.  (A request for the Vessel after this makes a
    /// new owner, whose opening refuses it as purged.)
    fn end_owner(&self, id: ChronicleId) {
        let ended = self.owners().remove(id.as_bytes());
        if let Some(e) = ended {
            e.owner.close();
        }
    }

    /// At the Warden's end: every owner closes its Vessel and ends.  A run
    /// still going is stopped first.
    pub fn close_owners(&self) {
        let owners = std::mem::take(&mut *self.owners());
        for e in owners.into_values() {
            e.owner.close();
        }
    }

    /// The name of Vessel `id` in this Warden's log where its entry's
    /// subject is used: the config's subject, if it has one.
    fn subject_or_id(&self, id: ChronicleId) -> String {
        self.config
            .vessels
            .iter()
            .find(|vc| vc.id() == id)
            .map_or_else(|| id_hex(id), |vc| vc.subject.clone())
    }

    fn finisher(&self) -> crate::finish::Finisher {
        crate::finish::Finisher {
            coord: self.coord.clone(),
            store: self.store.clone(),
            prefix: self.config.prefix.clone(),
            warden: self.config.warden,
            state_dir: self.config.state_dir.clone(),
            claim_wait: crate::finish::CLAIM_WAIT,
            failpoint: self.attempt_failpoint.clone(),
        }
    }

    /// The restart rule (§5.3 step 6): finish every accepted commit of
    /// `vessel` without its `SanctionCompleted`.  What does not finish
    /// stays committed and is logged; the next open tries again.
    fn finish_sanctions(&self, vessel: &mut Vessel<BlkLayers>, log: &dyn Fn(String)) {
        let fin = self.finisher();
        let commits = match fin.unfinished(vessel) {
            Ok(c) => c,
            Err(e) => return log(format!("reading its sanctions: {e}")),
        };
        if commits.is_empty() {
            return;
        }
        let packs = match self.packs(vessel.id()) {
            Ok(p) => p,
            Err(e) => return log(format!("finishing its sanctions: {e}")),
        };
        for s in commits {
            match fin.finish(vessel, &packs, &s) {
                Ok(done) => {
                    for n in &done.notes {
                        log(format!("sanction of Candidate {}: {n}", s.candidate_id));
                    }
                    if done.elsewhere {
                        log(format!(
                            "sanction of Candidate {}: Template {} ready, finished by another Warden (D87)",
                            s.candidate_id,
                            id_hex(s.template_id)
                        ));
                    } else {
                        log(format!(
                            "sanction of Candidate {}: Template {} ready, sanction completed",
                            s.candidate_id,
                            id_hex(s.template_id)
                        ));
                    }
                }
                Err(e) => log(format!(
                    "sanction of Candidate {}: Template {} not finished: {e}",
                    s.candidate_id,
                    id_hex(s.template_id)
                )),
            }
        }
    }

    fn purger(&self) -> crate::purge::Purger {
        crate::purge::Purger {
            coord: self.coord.clone(),
            store: self.store.clone(),
            prefix: self.config.prefix.clone(),
            warden: self.config.warden,
            failpoint: self.attempt_failpoint.clone(),
        }
    }

    /// `purged at lsn L` if Vessel `id`'s purge is committed (§6.5): L is
    /// its cutoff Seal's lsn.
    fn purged_at(&self, id: ChronicleId) -> Result<Option<String>, DaemonError> {
        Ok(
            match self
                .coord
                .query_logical(taso_core::contract::logical_id(&LogicalKey::Purge(id)))
                .map_err(DaemonError::Coord)?
            {
                Some((_, Submitted::Contract(ContractRecord::PurgeCommitted(p)))) => {
                    Some(format!("purged at lsn {}", p.cutoff.seal.lsn.get()))
                }
                _ => None,
            },
        )
    }

    /// Where Vessel `id`'s TTL start is kept (D81).
    fn ttl_file(&self, id: ChronicleId) -> PathBuf {
        self.config.state_dir.join("ttl").join(id_hex(id))
    }

    /// When Vessel `id`'s TTL started (seconds since the Unix epoch): kept
    /// once, the first time this Warden runs it or checks it (D81).
    fn ttl_start(&self, id: ChronicleId) -> io::Result<u64> {
        keep_ttl_start(&self.ttl_file(id), unix_now())
    }

    /// One reclaimer pass ([`crate::reclaim`]): what it did is logged.
    pub fn reclaim_pass(&self) {
        let r = crate::reclaim::Reclaimer {
            coord: self.coord.clone(),
            store: self.store.clone(),
            prefix: self.config.prefix.clone(),
            warden: self.config.warden,
            state_dir: self.config.state_dir.clone(),
            grace: self.config.orphan_grace,
        };
        let w = self.config.warden.get();
        match r.pass(std::time::SystemTime::now()) {
            Ok(p) => {
                if !p.reclaimed.is_empty() || !p.failed.is_empty() || p.refused > 0 {
                    eprintln!(
                        "taso-wardend[{w}] reclaim: {} looked at, {} young, {} reclaimed, {} refused (held, claimed or quarantined), {} failed",
                        p.looked,
                        p.young,
                        p.reclaimed.len(),
                        p.refused,
                        p.failed.len()
                    );
                }
                for (k, o) in &p.reclaimed {
                    eprintln!("taso-wardend[{w}] reclaim: {k} {o:?}");
                }
                for f in &p.failed {
                    eprintln!("taso-wardend[{w}] reclaim: {f}; tried again at the next pass");
                }
            }
            Err(e) => eprintln!("taso-wardend[{w}] reclaim: pass stopped: {e}"),
        }
    }

    /// One TTL pass (§6.7, D81): every Vessel held here, not sanctioned,
    /// whose TTL has passed (or whose purge was deferred or committed
    /// before: the expiry stands), not running, is opened here (the fence)
    /// and purged.  What each did is logged.
    pub fn ttl_pass(&self) {
        let Some(conf) = self.config.purge else {
            return;
        };
        let now = unix_now();
        let vessels = match self.local_vessels() {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "taso-wardend[{}] TTL pass skipped: {e}",
                    self.config.warden.get()
                );
                return;
            }
        };
        for &id in &vessels {
            let label = id_hex(id);
            let log =
                |m: String| eprintln!("taso-wardend[{}] {label}: {m}", self.config.warden.get());
            if self.mine_here(id).is_err() {
                continue;
            }
            // An ended purge's dataset, left by a stop before its local
            // delete (D81): deleted without opening the Vessel.
            if let Ok(Some(_)) = self.purger().ended(id) {
                self.end_owner(id);
                let ds = self.host().dataset_for(id);
                match self.purger().delete_ended(&self.storage, id, &ds) {
                    Ok(true) => log(format!("purge: ended; its dataset {ds} deleted now")),
                    Ok(false) => {}
                    Err(e) => log(format!("purge: ended; deleting its dataset: {e}")),
                }
                continue;
            }
            match self.ttl_due(id, now, conf.ttl) {
                Ok(None) => continue,
                Ok(Some(why)) => log(format!("purge: {why}")),
                Err(e) => {
                    log(format!("purge: not checked: {e}"));
                    continue;
                }
            }
            match self.live_fork_of(id, &vessels) {
                Ok(None) => {}
                Ok(Some(child)) => {
                    log(live_fork_line(child));
                    continue;
                }
                Err(e) => {
                    log(format!("purge: not checked for forks: {e}"));
                    continue;
                }
            }
            // Its owner purges it, or finishes its committed purge (§6.7),
            // and says what that did; a running one says so.
            match self.ask(id, Job::Purge, Some(SESSION_WAIT)) {
                Ok(()) => {}
                Err(NotAsked::Busy) => log(format!(
                    "purge: it has not come to it within {}s: done when it does",
                    SESSION_WAIT.as_secs()
                )),
                Err(NotAsked::Refused(why)) => log(format!("purge: opening it: {why}")),
            }
        }
    }

    /// A fork of Vessel `id` that lives on this node, among `vessels`.
    ///
    /// A fork of it on this node restores from its Seal's packs, and the
    /// coordinator knows nothing of forks (a fork submits no Birth): the
    /// Warden does not purge a parent while a fork of it lives here (audit
    /// 2026-11-09, finding 1.2; D&D F1).
    fn live_fork_of(
        &self,
        id: ChronicleId,
        vessels: &[ChronicleId],
    ) -> Result<Option<ChronicleId>, String> {
        let children = vessels.iter().filter(|c| **c != id).map(|&c| {
            let lineage =
                crate::vessel::lineage_in(&self.host().dir_for(c)).map_err(|e| e.to_string());
            let ended = matches!(self.purger().ended(c), Ok(Some(_)));
            (c, lineage, ended)
        });
        live_fork(id, children)
    }

    /// The owner's side of the TTL pass: purge the open Vessel, or finish
    /// its committed purge (§6.7).  Whether a fork of it lives here is
    /// looked at again now, on the owner's thread: the pass looked before
    /// it asked, and a fork may have been born since.
    fn purge_open(&self, open: &mut OpenVessel) -> PurgeOut {
        let id = open.vessel.id();
        match self
            .local_vessels()
            .and_then(|vessels| self.live_fork_of(id, &vessels))
        {
            Ok(None) => {}
            Ok(Some(child)) => return PurgeOut::NotPurged(live_fork_line(child)),
            Err(e) => return PurgeOut::Stopped(format!("not checked for forks: {e}")),
        }
        let packs = match self.packs(id) {
            Ok(p) => p,
            Err(e) => return PurgeOut::Stopped(e.to_string()),
        };
        match self.purger().purge(&self.storage, &mut open.vessel, &packs) {
            Ok(crate::purge::Purged::Blocked(b)) => PurgeOut::NotPurged(format!(
                "blocked by {b:?}; nothing recorded; checked again at the next pass"
            )),
            // Still live: nothing of it is gone.
            Ok(out @ crate::purge::Purged::Refused(_)) => PurgeOut::NotPurged(format!("{out:?}")),
            // Purged, or stopped on the way: this open Vessel is not used
            // again (a committed purge is finished by the next pass's
            // opening).
            Ok(out) => {
                open.spent = true;
                self.status.remove(id);
                PurgeOut::Purged(format!("{out:?}"))
            }
            Err(e) => {
                open.spent = true;
                PurgeOut::Stopped(e.to_string())
            }
        }
    }

    /// At the Warden's own start (D88, D90; N5a): every Vessel whose local
    /// log is here goes on the waiting list, looked at at once.  The
    /// list's worker ([`Node::run_attempt_queue`]) opens those with an
    /// attempt to start.
    pub fn queue_local_vessels(&self) {
        match self.local_vessels() {
            Ok(vessels) => {
                let now = Instant::now();
                for id in vessels {
                    self.verifiers.add(*id.as_bytes(), now);
                }
            }
            Err(e) => eprintln!(
                "taso-wardend[{}] the verifiers' waiting list is not filled at start: {e}",
                self.config.warden.get()
            ),
        }
    }

    /// The waiting list's worker (N5a), for the Warden's life: whenever a
    /// slot is free and a waiting Vessel is due, that Vessel is looked at
    /// on its own thread ([`Node::attempt_waiting`]), with the slot taken
    /// for it.  Woken by every slot given back and every Vessel added.
    pub fn run_attempt_queue(self: Arc<Self>) {
        loop {
            while let Some((id, slot)) = self.verifiers.next(Instant::now()) {
                let node = self.clone();
                let cid = ChronicleId::from_bytes(id);
                let who = format!("taso-wardend[{}] {}", self.config.warden.get(), id_hex(cid));
                let looked = self.verifiers.look_at(
                    id,
                    who.clone(),
                    std::thread::Builder::new(),
                    move || node.attempt_waiting(cid, slot),
                );
                // No thread for it: the worker goes on, and the Vessel is
                // on the list again (audit 2026-11-09, thread spawn).
                if let Err(e) = looked {
                    eprintln!(
                        "{who}: the verifiers' waiting list: no thread to look at it ({e}); looked at again later"
                    );
                }
            }
            self.verifiers.wait(Instant::now());
        }
    }

    /// At the Warden's end: the waiting list's work under way finishes,
    /// and with `due`, what is due too (a finite source's end; not when
    /// asked to stop); then nothing more is taken.  What waits for later
    /// is the next start's.
    pub fn settle_attempt_queue(&self, due: bool) {
        self.verifiers.settle(due);
    }

    /// One waiting Vessel, with a slot taken for it (N5a): if this Warden
    /// holds it here, it is not retired, not running and has an open
    /// Candidate to attempt that waits for no rerun, it is opened here as
    /// for a verdict (D74: a new epoch; open attempts closed
    /// `Interrupted`, D69), its attempts run and finished, and it is
    /// kept open or closed again as its owner keeps it (D115).  Everything
    /// before that reads only its local log and the coordinator.  The
    /// answer is when to look at it again, or `None` if nothing is left
    /// for the list.
    fn attempt_waiting(&self, id: ChronicleId, slot: VerifierSlot) -> Option<Instant> {
        let later = || Some(Instant::now() + QUEUE_RETRY);
        // Its name in this Warden's log: the config's subject, if any.
        let label = self.subject_or_id(id);
        let log = |m: String| eprintln!("taso-wardend[{}] {label}: {m}", self.config.warden.get());
        if !self.host().dir_for(id).exists() {
            return None;
        }
        match self.coord.ownership(id) {
            Ok(o) if o.holder == self.config.warden => {}
            Ok(_) => return None,
            Err(e) => {
                log(format!("verifier: coordinator: {e}"));
                return later();
            }
        }
        match self.coord.query_chronicle(id) {
            Ok(Some(v)) if !v.retired => {}
            Ok(_) => return None,
            Err(e) => {
                log(format!("verifier: coordinator: {e}"));
                return later();
            }
        }
        let work = match crate::attempt::open_work(self.coord.as_ref(), id) {
            Ok(w) => w,
            Err(e) => {
                log(format!("verifier: coordinator: {e}"));
                return later();
            }
        };
        let todo = match self.attempts().to_attempt_in(&work, true) {
            Ok(t) => t,
            Err(e) => {
                log(format!("verifier: listing Candidates to verify: {e}"));
                return later();
            }
        };
        if todo.is_empty() {
            return None;
        }
        // Every one waits for a rerun (B-a): nothing to open for yet.
        let now = Instant::now();
        let waits: Option<Vec<Instant>> = todo
            .iter()
            .map(|c| self.reruns.not_before(*c.candidate_id.as_bytes(), now))
            .collect();
        if let Some(t) = waits.and_then(|w| w.into_iter().min()) {
            return Some(t);
        }
        // Its owner runs them (D115): a running Vessel's session takes
        // them as its own; a Vessel no agent runs is opened for them if
        // it is not open, and answers other requests between their steps.
        let (tx, rx) = std::sync::mpsc::channel();
        match self.ask(id, Job::Attempts(slot, tx), None) {
            Ok(()) => rx.recv().unwrap_or_else(|_| later()),
            Err(NotAsked::Refused(why)) => {
                log(format!("verifier: opening it: {why}"));
                later()
            }
            Err(NotAsked::Busy) => later(),
        }
    }

    /// The owner's side of the waiting list (N5a): the open Vessel's
    /// attempts are started and finished here, on the owner's thread, the
    /// first with `slot`.  While they run (up to `verifier.wall_seconds`
    /// each) the owner answers the requests that come, between their steps
    /// (S4-b).  The answer is when to look at the Vessel again.
    fn run_attempts(
        &self,
        open: &mut OpenVessel,
        slot: VerifierSlot,
        jobs: &Jobs<'_, WardenHold>,
    ) -> Option<Instant> {
        let label = self.subject_or_id(open.vessel.id());
        std::thread::scope(|scope| {
            let mut v = Verifications::new(scope, self, label).with_slot(slot);
            v.launch(&mut open.vessel);
            while v.step(&mut open.vessel) {
                jobs.answer_within(open, ATTEMPT_STEP);
                if std::mem::take(&mut open.look_again) {
                    v.want();
                }
            }
            v.left()
        })
    }

    /// Why Vessel `id` is to be purged now, or `None` (D81).
    fn ttl_due(&self, id: ChronicleId, now: u64, ttl: Duration) -> Result<Option<String>, String> {
        let view = self
            .coord
            .query_chronicle(id)
            .map_err(|e| format!("coordinator: {e}"))?;
        let accepted = |key: LogicalKey| -> Result<bool, String> {
            Ok(self
                .coord
                .query_logical(taso_core::contract::logical_id(&key))
                .map_err(|e| format!("coordinator: {e}"))?
                .is_some())
        };
        let ended = accepted(LogicalKey::PurgeEnd(id))?;
        ttl_reason(ended, view.as_ref(), now, ttl, || {
            self.ttl_start(id)
                .map_err(|e| format!("its TTL start: {e}"))
        })
    }

    fn verdicts(&self) -> crate::verdict::Verdicts {
        crate::verdict::Verdicts {
            coord: self.coord.clone(),
            warden: self.config.warden,
            failpoint: self.attempt_failpoint.clone(),
        }
    }

    /// Do a job on `vessel`: on its session's thread while it runs, with
    /// the session's effect engine; or on its owner's thread while no agent
    /// runs, with none.  The waiting list's and the TTL pass's jobs get
    /// here only while it runs, or while its run or an attempt of its
    /// owner's is still ending: the answer is that its session has it (on a
    /// Vessel no agent runs its owner does them itself, [`WardenHold`]).
    fn do_job(
        &self,
        vessel: &mut Vessel<BlkLayers>,
        effects: &mut Effects,
        entry: Option<&VesselConf>,
        job: Job,
    ) {
        match job {
            Job::Decide(op, ruling, peer, tx) => {
                use crate::decidesrv::{Ruled, Ruling};
                use crate::effects::{DecideError, Decided};
                use taso_core::record::OpId;
                let id = vessel.id();
                let done = |r: Result<Decided, DecideError>| match r {
                    Ok(d) => Ok(Ruled::Done {
                        before: d == Decided::Before,
                    }),
                    // It could not be recorded: not an answer about the
                    // action.
                    Err(DecideError::Vessel(e)) => Err(format!("Vessel {}: {e}", id_hex(id))),
                    Err(e) => Ok(Ruled::Refused(e.to_string())),
                };
                // On any open Vessel, its agent running or not (§1.9;
                // before step 5 of the Warden as a service an approval
                // and a resolution were refused on a Vessel not running:
                // its sender was served only by its run).
                let r = match &ruling {
                    Ruling::Approve => done(effects.approve(vessel, OpId::new(op))),
                    Ruling::Deny(why) => done(effects.deny(vessel, OpId::new(op), why)),
                    Ruling::Resolve(resolution, why) => {
                        resolve_open(effects, vessel, op, *resolution, why, peer)
                    }
                };
                eprintln!(
                    "taso-wardend[{}] {}: {} from uid {} pid {}: {}",
                    self.config.warden.get(),
                    id_hex(id),
                    match &ruling {
                        Ruling::Approve => format!("approval of held op {op}"),
                        Ruling::Deny(why) => format!("denial ({why:?}) of held op {op}"),
                        Ruling::Resolve(resolution, why) => {
                            format!("resolution {resolution:?} ({why:?}) of open effect op {op}")
                        }
                    },
                    peer.uid,
                    peer.pid,
                    match &r {
                        Ok(Ruled::Done { before: false }) => "recorded".to_string(),
                        Ok(Ruled::Done { before: true }) => "recorded before".to_string(),
                        Ok(Ruled::Refused(why)) => format!("refused: {why}"),
                        Err(e) => format!("failed: {e}"),
                    }
                );
                let _ = tx.send(r);
            }
            // Its session starts what can start (the caller has it look);
            // the slot goes back to the node.
            Job::Attempts(slot, tx) => {
                drop(slot);
                let _ = tx.send(None);
            }
            Job::Purge => eprintln!(
                "taso-wardend[{}] {}: purge: it is running: checked again after its run",
                self.config.warden.get(),
                id_hex(vessel.id())
            ),
            Job::Proposals(tx) => {
                let _ = tx.send(vessel.held_proposals().map_err(|e| e.to_string()));
            }
            Job::Sender(req, tx) => {
                let _ = tx.send(answer_sender(vessel, Some(effects), req));
            }
            // It is open: that was all.
            Job::Wake => {}
            Job::Act(act, peer, tx) => {
                let r = self.do_act(vessel, entry, &act);
                self.log_act(vessel.id(), &act, peer, &r);
                let _ = tx.send(r);
            }
            Job::Verdict(req, peer, tx) => {
                let r = self
                    .packs(vessel.id())
                    .map_err(|e| e.to_string())
                    .and_then(|packs| {
                        self.verdicts()
                            .handle(vessel, &packs, &req, peer)
                            .map_err(|e| e.to_string())
                    });
                eprintln!(
                    "taso-wardend[{}] {}: verdict {} on Candidate {} from uid {} pid {}: {}",
                    self.config.warden.get(),
                    id_hex(vessel.id()),
                    req.request_id,
                    req.candidate_id,
                    peer.uid,
                    peer.pid,
                    match &r {
                        Ok(a) => format!("{a:?}"),
                        Err(e) => format!("failed: {e}"),
                    }
                );
                let committed = matches!(r, Ok(VerdictAnswer::Committed { .. }));
                let _ = tx.send(r);
                // Step 5, right after the commit (the answer is sent: the
                // finish is the Warden's, and the restart rule's).
                if committed {
                    let label = id_hex(vessel.id());
                    let log = |m: String| {
                        eprintln!("taso-wardend[{}] {label}: {m}", self.config.warden.get())
                    };
                    if (self.attempt_failpoint)("sanction.after_commit_accept") {
                        log("stopped at failpoint sanction.after_commit_accept: the sanction stays committed".into());
                    } else {
                        self.finish_sanctions(vessel, &log);
                    }
                }
            }
        }
    }

    /// Whether this Warden holds `id` and has its local log here: why not.
    fn mine_here(&self, id: ChronicleId) -> Result<(), String> {
        if !self.host().dir_for(id).exists() {
            return Err(format!(
                "Vessel {} has no local log on this node",
                id_hex(id)
            ));
        }
        match self.coord.ownership(id) {
            Ok(o) if o.holder == self.config.warden => Ok(()),
            Ok(o) => Err(format!(
                "Vessel {} is held by Warden {}",
                id_hex(id),
                o.holder.get()
            )),
            Err(e) => Err(format!("Vessel {}: coordinator: {e}", id_hex(id))),
        }
    }

    /// The Vessels whose local logs are on this node.  A state directory
    /// that cannot be read is an error, never an empty node: the callers
    /// (pending work, the TTL pass, the relaunch pass) would otherwise
    /// take "I cannot see my Vessels" for "I have none".  One entry that
    /// cannot be read is logged by name and skipped; the rest proceed.
    fn local_vessels(&self) -> Result<Vec<ChronicleId>, String> {
        let host = self.host();
        vessels_in(
            &self.config.state_dir,
            |id| host.dir_for(id),
            |m| eprintln!("taso-wardend[{}] {m}", self.config.warden.get()),
        )
    }

    /// Nominate `vessel`'s Seal for `vc` (§3.1): the answer for the
    /// agent, or why this Vessel cannot nominate.
    fn nominate(
        &self,
        vc: &VesselConf,
        vessel: &mut Vessel<BlkLayers>,
        seal: Option<Lsn>,
        exclude: std::collections::BTreeSet<PathClass>,
        by: NominatedBy,
    ) -> NominateResult {
        let (Some(n), Some(vf)) = (self.nominator.as_ref(), vc.verifier.as_deref()) else {
            return NominateResult::NoVerifier;
        };
        let retry = |why: String| NominateResult::Retry { why };
        // A verifier runs on its Template's layer: a node with no layers
        // could only end every attempt LaunchFailed, deciding Candidates
        // by its own setup (review fix T-a).  Nothing is made here.
        if self.layers.is_none() {
            return retry(
                "this node runs no verifiers: runtime.template_slot is not set".to_string(),
            );
        }
        let verifier = match self.resolve_template(&vf.template) {
            Ok((t, _)) => t,
            Err(e) => return retry(format!("the verifier Template: {e}")),
        };
        let vconf = match read_object_file(&vf.config, taso_core::contract::ObjectKind::Vconf) {
            Ok(b) => b,
            Err(e) => return retry(format!("reading {}: {e}", vf.config.display())),
        };
        let ask = crate::nominate::Ask {
            seal,
            exclude,
            verifier,
            vconf,
            version: vf.version,
            by,
        };
        let packs = match self.packs(vessel.id()) {
            Ok(p) => p,
            Err(e) => return retry(format!("packs: {e}")),
        };
        let ds = vessel.dataset().clone();
        let view = |lsn: Lsn| Pool::seal_view(&self.storage, &ds, lsn);
        let hex = |h: taso_core::envelope::HashVal| h.to_string();
        let answer = match n.nominate(vessel, &packs, &ask, &view) {
            Ok(crate::nominate::Answer::Nominated(c)) => {
                NominateResult::Nominated { candidate: hex(c) }
            }
            Ok(crate::nominate::Answer::Pending(c)) => {
                NominateResult::Pending { candidate: hex(c) }
            }
            Ok(crate::nominate::Answer::Refused(r)) => NominateResult::Refused {
                reason: format!("{r:?}"),
            },
            Ok(crate::nominate::Answer::Retry(why)) => retry(why),
            Err(e) => retry(format!("nothing accepted: {e}")),
        };
        self.log(vc, format_args!("nomination ({by:?}): {answer:?}"));
        answer
    }

    /// Birth `vc` from its Template (§5.6): resolve it, receive its layer
    /// (building it first if no node has), then [`Host::born_from_template`].
    fn template_birth(
        &self,
        vc: &VesselConf,
        t: &TemplateRef,
    ) -> Result<Vessel<BlkLayers>, DaemonError> {
        let layers = self.layers.as_ref().ok_or_else(|| {
            DaemonError::Refused("a Template birth needs runtime.template_slot".into())
        })?;
        let (template_id, asked) = self.resolve_template(t)?;
        let layer = layers.ensure(template_id).map_err(|e| {
            DaemonError::Refused(format!(
                "the layer of Template {}: {e}",
                id_hex(template_id)
            ))
        })?;
        for n in &layer.notes {
            self.log(vc, n);
        }
        let birth = TemplateBirth {
            template_id,
            layer_key: layer.layer_key,
            asked,
        };
        let v = self
            .host()
            .born_from_template(
                vc.namespace,
                vc.subject.as_bytes(),
                &birth,
                &self.packs(vc.id())?,
                &|p| self.birth_failpoint(p),
            )
            .map_err(|e| {
                DaemonError::Refused(format!("birth from Template {}: {e}", id_hex(template_id)))
            })?;
        self.log(
            vc,
            format_args!(
                "Born from Template {}{} (layer {})",
                id_hex(template_id),
                birth
                    .asked
                    .as_ref()
                    .map(|a| format!(", asked as {}@{}", a.name, a.version))
                    .unwrap_or_default(),
                birth.layer_key
            ),
        );
        Ok(v)
    }

    /// Whether a run of the Vessel `key` got past its start in this
    /// Warden's life ([`crate::supervisor::RunVessel::started`]): its
    /// dataset is settled and the publish of its last Seal was tried.
    pub fn has_started(&self, key: &[u8; 16]) -> bool {
        self.started
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(key)
    }

    /// The children asked for over the Field (see [`ForksConf`]).
    pub fn requested(&self) -> &Requested {
        &self.requested
    }

    /// What the pool held of each Vessel when the node started: the seed of
    /// a guard ([`crate::source::Guard::seeded`]).
    pub fn held(&self) -> &[Held] {
        &self.held
    }

    /// The run directory's lock file.
    pub fn run_lock(&self) -> &Path {
        self.run_lock.path()
    }

    fn host(&self) -> Host<BlkPool> {
        Host {
            coord: self.coord.clone(),
            pool: Clone::clone(&self.storage),
            root: self.config.root.clone(),
            state_dir: self.config.state_dir.clone(),
            warden: self.config.warden,
        }
    }

    fn packs(&self, id: ChronicleId) -> Result<Packs<SharedStore, BlkSend>, DaemonError> {
        Packs::new(
            self.store.clone(),
            self.storage.sender(),
            &self.config.prefix,
            id,
        )
        .map_err(io("packs"))
    }

    fn log(&self, vc: &VesselConf, msg: impl fmt::Display) {
        eprintln!(
            "taso-wardend[{}] {}: {msg}",
            self.config.warden.get(),
            vc.subject
        );
    }

    /// The layer of Template `t` on this node, received here first if it
    /// is not (§5.6), for a Template-born Vessel that is reborn or rebuilt
    /// over it: it must be the layer `key` its Lineage names.
    fn template_layer(
        &self,
        t: ChronicleId,
        key: taso_core::envelope::HashVal,
        log: &dyn Fn(String),
    ) -> Result<(), VesselError> {
        let layers = self.layers.as_ref().ok_or_else(|| {
            VesselError::LocalState(
                "a Template-born Vessel is reborn over its layer: runtime.template_slot is not set"
                    .into(),
            )
        })?;
        let l = layers.ensure(t).map_err(|e| {
            VesselError::LocalState(format!("the layer of Template {}: {e}", id_hex(t)))
        })?;
        for n in &l.notes {
            log(n.to_string());
        }
        if l.layer_key != key {
            return Err(VesselError::LocalState(format!(
                "its Lineage names layer {key} of Template {}, but the layer settled for it is {}: a Vessel is not reborn over another layer",
                id_hex(t),
                l.layer_key
            )));
        }
        Ok(())
    }

    /// The Warden looks at the Vessel `id`, which it holds and whose state
    /// directory is on this node, before it opens it (P4 spec rev. 38,
    /// D99).  If the Vessel's files here are behind its log, the Warden
    /// says so in its own log, rebuilds the Vessel on this node from the
    /// store as on a takeover, and says what it did: `Some`, the Vessel
    /// open.  `None`: not behind, nothing changed, the caller opens it.
    /// `Err`: behind and not rebuilt (the store unreachable, nothing
    /// shipped, a layer in use); the Vessel is not opened.
    fn rebuild_if_behind(
        &self,
        id: ChronicleId,
        log: &dyn Fn(String),
    ) -> Result<Option<(Vessel<BlkLayers>, Rebuilt)>, DaemonError> {
        let host = self.host();
        let Some(behind) = host.behind(id).map_err(DaemonError::Vessel)? else {
            return Ok(None);
        };
        log(format!(
            "BEHIND ITS LOG on this node: {behind}. Rebuilding it here from the store; what was not shipped is lost, as on a takeover (D99)"
        ));
        let packs = self.packs(id)?;
        let layer =
            |t: ChronicleId, key: taso_core::envelope::HashVal| self.template_layer(t, key, log);
        let (vessel, rebuilt) = host
            .rebuild_here(id, &packs, &layer)
            .map_err(|e| match e {
                // Forks are node-bound (2026-10-23, option c).
                VesselError::ParentMissing(p) => DaemonError::Refused(format!(
                    "behind its log and not rebuilt: a fork is rebuilt only where its parent's Seal is, and the Seal at lsn {} of its parent {} is not on this node; the parent is rebuilt first",
                    p.seal.get(),
                    id_hex(p.chronicle)
                )),
                e => DaemonError::Refused(format!("behind its log and not rebuilt: {e}")),
            })?;
        log(format!(
            "rebuilt here: {}; {}{}; the state directory it had is kept at {} (the Warden never deletes it)",
            rebuilt.reborn,
            match rebuilt.stood_on {
                Some(at) => format!(
                    "its dataset was put back at the Seal at lsn {} and the sections after it were received",
                    at.lsn.get()
                ),
                None => "every section was received".to_string(),
            },
            // D93 (i): what the rebuild discarded, in the words of a
            // reset's line (the agent's writes add no record, so the
            // block count is their only mention).
            match rebuilt.discarded_blocks {
                Some(n) => format!("; {n} block(s) of the Vessel's filesystem discarded"),
                None => String::new(),
            },
            rebuilt.kept.display()
        ));
        Ok(Some((vessel, rebuilt)))
    }

    /// Find, open or rebirth the Vessel (step 1).
    ///
    /// The last value says whether the Vessel was rebuilt here from the
    /// store on the way (D99): its start kind is still `Open`.
    fn start(
        &self,
        vc: &VesselConf,
    ) -> Result<(Vessel<BlkLayers>, Start, Verdict, bool), DaemonError> {
        let host = self.host();
        let id = vc.id();
        // A purged Vessel is never started again (§6.5).
        if let Some(why) = self.purged_at(id)? {
            return Err(DaemonError::Refused(why));
        }
        // What was read is what may be claimed (fencing review F1): a
        // takeover claims the ownership the config names, which `decide`
        // has checked against the read; one stale by the time it acts is
        // refused by the coordinator instead of taking the Vessel back
        // from whoever took it over in between.
        let known = match self.coord.ownership(id) {
            Ok(o) => match self.coord.head(id).map_err(DaemonError::Coord)? {
                h if h.lsn.get() == 0 => Known::Unborn,
                _ => Known::Held(o.holder, o.epoch),
            },
            Err(CoordError::UnknownChronicle(_)) => Known::No,
            Err(e) => return Err(DaemonError::Coord(e)),
        };
        let claim = match (known, vc.takeover) {
            (Known::Held(holder, _), Some(t)) if holder != self.config.warden => Claim::TakeOver {
                from: t.holder,
                epoch: t.epoch,
            },
            _ => Claim::Mine,
        };
        let local = host.dir_for(id).exists();
        let start = decide(known, local, self.config.warden, vc.takeover);
        let mut rebuilt = if start == Start::Open && claim == Claim::Mine {
            self.rebuild_if_behind(id, &|m| self.log(vc, m))?
        } else {
            None
        };
        let mut rebuilt_here = rebuilt.is_some();
        let (vessel, verdict) = match &start {
            Start::Refuse(why) => return Err(DaemonError::Refused(why.clone())),
            Start::Birth if vc.fork.is_some() => {
                let f = vc.fork.as_ref().expect("matched");
                let parent = vessel_id(vc.namespace, f.parent.as_bytes());
                let v = host
                    .fork_from_log(parent, f.seal, vc.subject.as_bytes())
                    .map_err(|e| {
                        DaemonError::Refused(format!(
                            "fork from {:?} ({:?}): {e}",
                            f.parent, f.seal
                        ))
                    })?;
                let at = v
                    .lineage()
                    .origin
                    .parent()
                    .map(|p| p.seal.get())
                    .unwrap_or(0);
                self.log(
                    vc,
                    format_args!("Forked from {:?} at Seal lsn {at}", f.parent),
                );
                (v, Verdict::Clean)
            }
            Start::Birth if vc.template.is_some() => {
                let t = vc.template.as_ref().expect("matched");
                (self.template_birth(vc, t)?, Verdict::Clean)
            }
            // A Vessel this Warden holds, with its state here: rebuilt
            // first if its files are behind its log (D99).  A takeover
            // onto old local state is the next arm's (D&D 5-a).
            Start::Open if rebuilt.is_some() => {
                let (v, r) = rebuilt.take().expect("matched");
                (v, verdict_after_rebirth(&r.reborn))
            }
            // A takeover onto this node's old state of the Vessel (D&D 5-a,
            // 5-b (a)): opened as it is only if it holds the coordinator's
            // head and is not behind; else the state of an earlier holding,
            // kept aside, put back and reborn, all before the holder is
            // fenced (the maturity review's finding 5).
            Start::Open if claim != Claim::Mine => {
                let layer = |t: ChronicleId, key: taso_core::envelope::HashVal| {
                    self.template_layer(t, key, &|m| self.log(vc, m))
                };
                let (v, how) = host
                    .take_over_here(id, &self.packs(id)?, claim, &layer)
                    .map_err(|e| match e {
                        VesselError::ParentMissing(p) => DaemonError::Refused(format!(
                            "taking it over onto the old state here: a fork is reborn only where its parent's Seal is, and the Seal at lsn {} of its parent {} is not on this node; nothing was claimed",
                            p.seal.get(),
                            id_hex(p.chronicle)
                        )),
                        e => DaemonError::Refused(format!(
                            "taking it over onto the old state here: {e}"
                        )),
                    })?;
                match how {
                    crate::rebirth::TakenOver::Opened(r) => {
                        self.log(vc, "taken over onto its state on this node, which holds the coordinator's head: opened as it is");
                        (v, verdict_after_open(&r))
                    }
                    crate::rebirth::TakenOver::Rebuilt {
                        reborn,
                        stood_on,
                        kept,
                        discarded_blocks,
                    } => {
                        rebuilt_here = true;
                        self.log(
                            vc,
                            format_args!(
                                "taken over onto old state of an earlier holding on this node, reborn from the store: {reborn}; {}{}; the state directory it had is kept at {} (the Warden never deletes it)",
                                match stood_on {
                                    Some(at) => format!(
                                        "its dataset was put back at the Seal at lsn {} and the sections after it were received",
                                        at.lsn.get()
                                    ),
                                    None => "every section was received".to_string(),
                                },
                                match discarded_blocks {
                                    Some(n) => format!(
                                        "; {n} block(s) of the Vessel's filesystem discarded"
                                    ),
                                    None => String::new(),
                                },
                                kept.as_deref()
                                    .map_or("(none)".into(), |k| k.display().to_string())
                            ),
                        );
                        (v, verdict_after_rebirth(&reborn))
                    }
                }
            }
            Start::Birth | Start::Open => {
                let (v, how) = host.ensure_as(vc.namespace, vc.subject.as_bytes(), claim)?;
                let verdict = match &how {
                    Ensured::Opened(r) => verdict_after_open(r),
                    Ensured::Born | Ensured::BirthFinished => Verdict::Clean,
                };
                self.log(vc, format_args!("{how:?}"));
                if let Ensured::Opened(r) = &how {
                    if !r.missing_layers.is_empty() {
                        let at: Vec<String> = r
                            .missing_layers
                            .iter()
                            .map(|p| p.lsn.get().to_string())
                            .collect();
                        self.log(
                            vc,
                            format_args!(
                                "Seal(s) at lsn {} have no layer on this node and were never shipped: their files are lost (a fork from one is refused); the state is at the last Seal",
                                at.join(", ")
                            ),
                        );
                    }
                    if !r.orphan_layers.is_empty() {
                        // As PostgreSQL logs its crash recovery: plainly, once.
                        let at: Vec<String> = r
                            .orphan_layers
                            .iter()
                            .map(|l| l.get().to_string())
                            .collect();
                        self.log(
                            vc,
                            format_args!(
                                "orphan Seal layer(s) at lsn {} destroyed: taken, their records never accepted; what they held was never sealed",
                                at.join(", ")
                            ),
                        );
                    }
                }
                (v, verdict)
            }
            Start::Rebirth => {
                // A Template-born Vessel: its layer received here first
                // (§5.6), the one settled for the Template.
                let layer = |t: ChronicleId, key: taso_core::envelope::HashVal| {
                    self.template_layer(t, key, &|m| self.log(vc, m))
                };
                let (v, reborn) = host
                    .rebirth_with(id, &self.packs(id)?, claim, &layer)
                    .map_err(|e| match e {
                        // Forks are node-bound (2026-10-23, option c).
                        VesselError::ParentMissing(p) => DaemonError::Refused(format!(
                            "a fork is reborn only where its parent's Seal is: the Seal at lsn {} of its parent {} is not on this node; rebirth the parent here first (a parent listed with it is started first), or keep its Seal here as a Template",
                            p.seal.get(),
                            id_hex(p.chronicle)
                        )),
                        e => DaemonError::Vessel(e),
                    })?;
                self.log(vc, &reborn);
                let verdict = verdict_after_rebirth(&reborn);
                (v, verdict)
            }
        };
        // An entry that says it is a fork must agree with the Chronicle: one
        // that names another parent (or a Vessel born from the void) is a
        // wrong entry, not a reason to run it.
        if let Some(f) = &vc.fork {
            let want = vessel_id(vc.namespace, f.parent.as_bytes());
            if vessel.lineage().origin.parent().map(|p| p.chronicle) != Some(want) {
                return Err(DaemonError::Refused(format!(
                    "the entry forks it from {:?}, but its Lineage record says otherwise",
                    f.parent
                )));
            }
        }
        // Likewise an entry that names a Template: the Lineage must name
        // that Template, asked by that name (D50).
        if let Some(t) = &vc.template {
            let agrees = match (&vessel.lineage().origin, &**t) {
                (Origin::Template { template_id, .. }, TemplateRef::Id(id)) => template_id == id,
                (Origin::Template { asked: Some(a), .. }, TemplateRef::Named { name, version }) => {
                    a.name == *name && a.version == *version
                }
                _ => false,
            };
            if !agrees {
                return Err(DaemonError::Refused(format!(
                    "the entry names Template {t:?}, but its Lineage record says otherwise"
                )));
            }
        }
        // A Template-born Vessel runs only once its Birth is accepted
        // (§5.6): an interrupted birth is finished here, on any start.
        if matches!(vessel.lineage().origin, Origin::Template { .. }) {
            let mut vessel = vessel;
            self.host()
                .finish_birth(&mut vessel, &self.packs(id)?, &|p| self.birth_failpoint(p))
                .map_err(|e| DaemonError::Refused(format!("finishing its Birth: {e}")))?;
            return Ok((vessel, start, verdict, rebuilt_here));
        }
        Ok((vessel, start, verdict, rebuilt_here))
    }

    /// The parent's Seal snapshot, for a forked Vessel with no `fs`
    /// section shipped yet.
    fn origin(&self, vessel: &Vessel<BlkLayers>) -> Result<Option<Snapshot>, DaemonError> {
        if has_fs_shipped(vessel)? {
            return Ok(None);
        }
        let info = Pool::info(&self.storage, vessel.dataset())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        match info.and_then(|i| i.origin_seal()) {
            None => Ok(None),
            Some((ds, lsn)) => self
                .storage
                .snapshot(&ds, lsn)
                .map_err(|e| DaemonError::Io(e.to_string())),
        }
    }

    /// The forks of `vc` that an earlier life of this Warden left
    /// waiting for their senders are run again, for their senders only
    /// (the proposals inbox design §1f).
    ///
    /// A fork an agent asked for is run in the Warden's life that made
    /// it and never again ([`Requested`] starts empty).  If that life
    /// ended while one of its released actions had no outcome, its
    /// sender would have nowhere to report: the action stayed open for
    /// good, and with it the fork (not promoted, not purged).  So at
    /// each start of a Vessel that may fork, every fork slot of its is
    /// looked at: a fork with a log on this node and a released action
    /// without a terminal outcome is opened by its owner
    /// ([`Job::Wake`]), which serves its sender and keeps it open until
    /// each action is answered ([`WardenHold::keep`], S5-b (a)).  No
    /// agent is run and no run is made (before step 5 of the Warden as a
    /// service it was run again with a stand-in for its agent, "for its
    /// sender only").
    ///
    /// A fork that is open here already is left alone.  A log that cannot
    /// be read is logged, and looked at again at the Vessel's next start.
    fn reopen_waiting_forks(&self, vc: &VesselConf) {
        let Some(forks) = &vc.forks else {
            return;
        };
        for &slot in &forks.slots {
            let name = ForksConf::child_name(&vc.subject, slot);
            let id = vessel_id(vc.namespace, name.as_bytes());
            // Open already (made in this life of the Warden, listed by a
            // source, or opened by an earlier start of this parent).
            if self
                .owners()
                .get(id.as_bytes())
                .is_some_and(|e| e.owner.state() != owner::State::Closed)
            {
                continue;
            }
            match self.host().waiting_fork(id) {
                Ok(Some((ops, _seal))) if !ops.is_empty() => {
                    let list: Vec<String> = ops.iter().map(|o| o.get().to_string()).collect();
                    // Not waited for: the fork's owner opens it on its own
                    // thread, after this start if it needs this parent.
                    let asked = match self.owner_of(id, None) {
                        Ok(owner) => match owner.ask_within(Job::Wake, Duration::ZERO) {
                            Ok(None) => Err("its owner has ended".to_string()),
                            Ok(Some(Err(why))) => Err(why),
                            Ok(Some(Ok(()))) | Err(owner::TimedOut) => Ok(()),
                        },
                        Err(e) => Err(e),
                    };
                    match asked {
                        Ok(()) => self.log(
                            vc,
                            format_args!(
                                "its fork {name:?} still waits for its sender's answer to {} released action(s) (op {}): opened here for its sender",
                                ops.len(),
                                list.join(", ")
                            ),
                        ),
                        Err(e) => self.log(
                            vc,
                            format_args!(
                                "its fork {name:?} still waits for its sender's answer to {} released action(s) (op {}), and could not be opened for its sender ({e}): looked at again at the next start",
                                ops.len(),
                                list.join(", ")
                            ),
                        ),
                    }
                }
                Ok(_) => {}
                Err(e) => self.log(
                    vc,
                    format_args!(
                        "whether its fork {name:?} waits for its sender cannot be read ({e}): looked at again at the next start"
                    ),
                ),
            }
        }
    }

    /// The one opening and recovery step (D115 step 5, spec rev. 42), the
    /// same for every caller: a run, the decider, the verifiers' waiting
    /// list and the TTL pass.  Found (`vc`: as a start finds it, born,
    /// rebuilt or taken over; `None`: by id, a Vessel this Warden holds
    /// with its state here, rebuilt first if behind its log), then settled
    /// at its last Seal, its last Seal published, old Seal layers folded,
    /// open attempts closed, committed sanctions finished, its ledger
    /// opened (which reconciles), a recorded promotion finished and the
    /// child's files adopted.  What only a config entry asks for (a
    /// configured Candidate or promotion, forks waiting for their sender)
    /// is done only with `vc`.  Before rev. 42 the decider, a waiting
    /// verifier and the TTL pass each did a part of this.  A Vessel whose
    /// purge is committed is refused, but to `Opener::FinishPurge`: the TTL
    /// pass opens it to finish that purge (§6.3, §6.7).
    fn open_and_recover(
        &self,
        id: ChronicleId,
        vc: Option<&VesselConf>,
        who: &Who<'_>,
        opener: Opener,
    ) -> Result<Opened, DaemonError> {
        let (mut vessel, start, verdict, rebuilt_here) = match vc {
            Some(vc) => {
                let _t = crate::timing::span("start.open");
                self.start(vc)?
            }
            None => self.open_by_id(id, who, opener)?,
        };
        self.say(who, format_args!("dataset {}", vessel.dataset()));
        let Recovered {
            effects,
            publisher,
            unpublished,
            settled,
        } = self.recover(id, &mut vessel, None, vc, who, rebuilt_here)?;
        let effects = effects.expect("a recovery given no engine opens one");
        Ok(Opened {
            vessel,
            effects,
            publisher,
            unpublished,
            start,
            verdict,
            settled,
        })
    }

    /// The recovery of an open Vessel: D115 step 5 from "take the birth
    /// Seal and reset to the last Seal" on.  Done at its opening, and again
    /// on the same opening before each later start of its agent (S4-c (a),
    /// 2026-11-30): the Vessel stays open under its one epoch (A-4 (a)),
    /// and what a new opening used to do for a restarted agent is done
    /// here: its files put back at the last Seal, the held actions of the
    /// turn that was lost withdrawn (the ledger's opening), a recorded
    /// promotion finished and the child's files adopted.  Nothing of it
    /// needs a new opening.
    fn recover(
        &self,
        id: ChronicleId,
        vessel: &mut Vessel<BlkLayers>,
        engine: Option<&mut Effects>,
        vc: Option<&VesselConf>,
        who: &Who<'_>,
        rebuilt_here: bool,
    ) -> Result<Recovered, DaemonError> {
        let birth_turn = match vessel.last_seal() {
            None => self.host().birth_turn(&*vessel)?,
            Some(_) => BIRTH_TURN,
        };
        let settled = settle_at(&mut *vessel, birth_turn)?;
        if let Some(vc) = vc {
            self.reopen_waiting_forks(vc);
        }
        if let Some(b) = settled.birth {
            self.say(
                who,
                format_args!(
                    "birth Seal at lsn {} (turn {})",
                    b.lsn.get(),
                    birth_turn.get()
                ),
            );
        }
        // D93 class (i): a reset from past the last Seal is a loss the Warden
        // can see, so it is named: where the state was, where it is now, how
        // many records stay in the log without being in the filesystem, and
        // how many blocks of the filesystem went — the agent's own writes
        // after the Seal add no record, so the block count is their only
        // mention (E3 [seal write], the test VM 2026-10-28).
        let blocks = match settled.discarded_blocks {
            Some(n) => format!("; {n} block(s) of the Vessel's filesystem discarded"),
            None => String::new(),
        };
        match (settled.rolled_back_to, settled.was_at) {
            // After a rebuild here the "rebuilt here" line has said where
            // the Vessel stands, what was lost and what was discarded:
            // the lines below would read as a second, ordinary reset
            // (D&D R5-b (a)).  Never silent about blocks, though: if this
            // settle discarded any, it is said as always.
            _ if rebuilt_here && settled.discarded_blocks.unwrap_or(0) == 0 => {}
            (Some(s), Some(at)) if settled.discarded() > 0 || settled.discarded_blocks.unwrap_or(0) > 0 => self.say(who,
                format_args!(
                    "state at lsn {} reset to the Seal at lsn {}: {} record(s) after the Seal stay in the log and are not in the Vessel's filesystem{blocks}",
                    at.lsn.get(),
                    s.lsn.get(),
                    settled.discarded()
                ),
            ),
            (Some(s), _) => self.say(who,
                format_args!("state at its last Seal (lsn {}): nothing reset{blocks}", s.lsn.get()),
            ),
            // No Seal to put the state at: not reached, a start takes the
            // birth Seal first, and a Seal without its layer is refused
            // by the settle above (C-a (a)).
            (None, _) => {}
        }
        let mut publisher = SealPublisher {
            storage: Clone::clone(&self.storage),
            packs: self.packs(id)?,
            origin: self.origin(&*vessel)?,
            published: 0,
            pruned: 0,
            prune_failures: 0,
            prune_error: None,
            local_seals: self.config.storage.local_seals,
            folded: 0,
            fold_failures: (0, None),
            shipped: Arc::default(),
        };
        // A crash between taking a Seal and publishing it, or the birth
        // Seal just taken: publish now.  Counted only if this shipped it (a
        // Seal published before the restart is not published again).
        // A failure is retried before the agent's first effect and
        // counted, as a turn's (round 2, R2-05).
        let mut unpublished: Option<(Position, String)> = None;
        if let Some(seal) = vessel.last_seal() {
            match publisher.publish(&mut *vessel, seal) {
                Ok(true) => publisher.published += 1,
                Ok(false) => {}
                Err(e) => {
                    self.say(
                        who,
                        format_args!(
                            "publishing the last Seal (lsn {}) failed: {e}",
                            seal.lsn.get()
                        ),
                    );
                    unpublished = Some((seal, e.to_string()));
                }
            }
        }
        // Its dataset is settled here and its last Seal has been
        // published, or the publish has failed and said so: a fork of it
        // may start (C6).  After the publish, not before it (D101, C-b
        // (a)): a fork starts only from a shipped Seal, so one let go
        // before the publish would find the newest Seal unshipped and be
        // refused.  If the publish failed, the fork is refused by name
        // until the Seal is shipped.
        self.started
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(*id.as_bytes());
        // Old Seal layers this node no longer needs, a bounded number per
        // start (S-c, R-d (a)): an upgraded node's backlog goes over a few
        // starts.  A failure is logged and the run goes on.
        match vessel.fold_old_seals(self.config.storage.local_seals, FOLDS_AT_START) {
            Ok(0) => {}
            Ok(n) => self.say(
                who,
                format_args!(
                    "folded {n} old Seal layer(s) into newer ones (in the bucket only now)"
                ),
            ),
            Err(e) => self.say(who, format_args!("folding old Seal layers failed: {e}")),
        }
        // Open attempts closed, leftovers destroyed (D69, D66).
        self.settle_attempts_with(&mut *vessel, &|m| self.say(who, m))?;
        // Sanctions committed and not completed are finished (§5.3 step 6).
        self.finish_sanctions(&mut *vessel, &|m| self.say(who, m));
        // The entry's Candidate (§3.1), nominated at each start; the same
        // request answers from the log (D61).
        if let Some((vc, c)) = vc.and_then(|vc| vc.candidate.as_deref().map(|c| (vc, c))) {
            let seal = match c.seal {
                SealAt::Last => None,
                SealAt::At(l) => Some(l),
            };
            self.nominate(
                vc,
                &mut *vessel,
                seal,
                c.exclude.clone(),
                NominatedBy::Config,
            );
        }
        // Who may release effects: the entry's say, else the node's
        // default (c-e), else by origin (a fork holds).
        let mode = EffectsConf::mode(
            vc.or_else(|| self.config.vessels.iter().find(|c| c.id() == id))
                .and_then(|c| c.effects)
                .or(self.config.effects),
            &vessel.lineage().origin,
        );
        // At an opening the ledger is opened, which reconciles.  Before a
        // later start of the agent the open Vessel's engine does only the
        // agent's part (S5-a (a)): its sender is served meanwhile and may
        // be acting on a released action now.
        let mut opened_here = None;
        let effects: &mut Effects = match engine {
            None => {
                let effects_publisher =
                    PackPublisher::new(self.packs(id)?, self.coord.clone(), self.config.warden);
                let (fx, reconciled) =
                    Effects::open(mode, Box::new(effects_publisher), &mut *vessel)?;
                self.say(
                    who,
                    format_args!("effects ({mode:?}) reconciled: {reconciled:?}"),
                );
                opened_here.insert(fx)
            }
            Some(fx) => {
                let withdrawn = fx.agent_start(mode, &mut *vessel)?;
                self.say(
                    who,
                    format_args!(
                        "effects ({mode:?}): its ledger stayed open; {} held action(s) of the turn that did not end withdrawn{}; {} released action(s) wait for their outcome, as before",
                        withdrawn.len(),
                        if withdrawn.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " (op {})",
                                withdrawn
                                    .iter()
                                    .map(|o| o.get().to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        },
                        fx.unanswered()
                    ),
                );
                fx
            }
        };
        // A promotion recorded but not adopted (the Warden died in
        // between): finished before the agent runs, from the child's log
        // on this node.  Without that log the Vessel does not start: it
        // would run with the futures it chose not yet released.
        if let Some(p) = effects.pending_promotion() {
            let child = self.host().read_log_of(p.child).map_err(|e| {
                DaemonError::Refused(format!(
                    "a promotion of {} at its Seal lsn {} is recorded but not adopted, and its log cannot be read here: {e}",
                    id_hex(p.child),
                    p.seal.get()
                ))
            })?;
            let adopted = match effects.finish_promotion(&mut *vessel, &child) {
                Ok(a) => a,
                // Done; listed once a ship succeeds.
                Err(crate::effects::PromoteError::AdoptionNotShipped {
                    adopted, error, ..
                }) => {
                    self.say(who,
                        format_args!("the adoption is recorded but not shipped yet ({error}): not listed until it is"),
                    );
                    adopted
                }
                Err(e) => {
                    return Err(DaemonError::Refused(format!(
                        "finishing the promotion of {} at its Seal lsn {}: {e:?}",
                        id_hex(p.child),
                        p.seal.get()
                    )))
                }
            };
            self.say(
                who,
                format_args!(
                    "finished the promotion of {} at its Seal lsn {}: {} effect(s) adopted",
                    id_hex(p.child),
                    p.seal.get(),
                    adopted.len()
                ),
            );
        }
        // A config-driven promotion: the child is a fork of this Vessel,
        // on this node, whose agent has already run and sealed.  Used by
        // the no-trace gate (P3 file 10).
        //
        // Skipped when the child was already promoted (a previous start
        // with the same config completed the promotion, or crash recovery
        // above finished it): [`promoted_before`].
        if let Some((vc, pc)) = vc.and_then(|vc| vc.promote.as_ref().map(|pc| (vc, pc))) {
            let child_id = taso_core::record::vessel_id(vc.namespace, pc.child.as_bytes());
            let frames = vessel
                .chronicle()
                .frames()
                .map_err(|e| DaemonError::Io(format!("reading frames for promotion check: {e}")))?;
            // The child's log names the Seal it was forked at: where the
            // records pruning took from this Vessel's log are looked for
            // in its shipped packs.  Without it only the local log speaks.
            let fork = self
                .host()
                .read_log_of(child_id)
                .ok()
                .and_then(|c| c.lineage.origin.parent().map(|p| p.seal));
            let packs = self.packs(vessel.id())?;
            let already = promoted_before(&frames, child_id, fork, |from, to| {
                packs.shipped_frames(from, to)
            })
            .map_err(|e| {
                DaemonError::Refused(format!(
                    "promote: whether {:?} was promoted before cannot be read from this Vessel's shipped log: {e}",
                    pc.child
                ))
            })?;
            if already {
                self.say(
                    who,
                    format_args!("promote: {} already promoted, skipping", pc.child),
                );
            } else {
                let child = self.host().read_log_of(child_id).map_err(|e| {
                    DaemonError::Refused(format!(
                        "promote: the child {:?} ({})'s log cannot be read here: {e}",
                        pc.child,
                        id_hex(child_id)
                    ))
                })?;
                let (record, adopted) = match effects.promote(&mut *vessel, &child, pc.seal) {
                    Ok(r) => r,
                    // Done; listed once a ship succeeds.
                    Err(crate::effects::PromoteError::AdoptionNotShipped {
                        promotion,
                        adopted,
                        error,
                    }) => {
                        self.say(who,
                            format_args!("the adoption is recorded but not shipped yet ({error}): not listed until it is"),
                        );
                        (promotion, adopted)
                    }
                    Err(e) => {
                        return Err(DaemonError::Refused(format!(
                            "promote: {} at {:?}: {e:?}",
                            pc.child, pc.seal
                        )))
                    }
                };
                self.say(
                    who,
                    format_args!(
                        "promoted {} at Seal lsn {}: {} effect(s) adopted",
                        id_hex(record.child),
                        record.seal.get(),
                        adopted.len()
                    ),
                );
            }
        }

        // The promoted child's files (C7): the adoption Seal, before the
        // agent runs, from the child's log on this node (forks are
        // node-bound), then published at once.
        if let Some(p) = vessel.adoption_pending()? {
            let refused = |e: VesselError| {
                DaemonError::Refused(format!(
                    "adopting the files of {} promoted at its Seal lsn {}: {e}",
                    id_hex(p.child),
                    p.seal.get()
                ))
            };
            let child = self.host().read_log_of(p.child).map_err(refused)?;
            let seal = self
                .host()
                .adopt_files(&mut *vessel, &p, &child, &self.storage.sender())
                .map_err(refused)?;
            self.say(
                who,
                format_args!(
                    "adopted the files of {} at its Seal lsn {}: the adoption Seal at lsn {}",
                    id_hex(p.child),
                    p.seal.get(),
                    seal.lsn.get()
                ),
            );
            match publisher.publish(&mut *vessel, seal) {
                // It covers the start's Seal: the log ships through both.
                Ok(true) => {
                    publisher.published += 1;
                    unpublished = None;
                }
                Ok(false) => unpublished = None,
                Err(e) => {
                    self.say(
                        who,
                        format_args!(
                            "publishing the adoption Seal (lsn {}) failed: {e}",
                            seal.lsn.get()
                        ),
                    );
                    unpublished = Some((seal, e.to_string()));
                }
            }
        }

        Ok(Recovered {
            effects: opened_here,
            publisher,
            unpublished,
            settled,
        })
    }

    /// Open a Vessel by id (D115's find step without an entry): never a
    /// purged one (§6.5) but to finish its purge; only one this Warden
    /// holds with its state here;
    /// rebuilt first if behind its log (D99); a Template-born one's
    /// interrupted Birth finished (§5.6).
    fn open_by_id(
        &self,
        id: ChronicleId,
        who: &Who<'_>,
        opener: Opener,
    ) -> Result<(Vessel<BlkLayers>, Start, Verdict, bool), DaemonError> {
        if opener != Opener::FinishPurge {
            if let Some(why) = self.purged_at(id)? {
                return Err(DaemonError::Refused(why));
            }
        }
        self.mine_here(id).map_err(DaemonError::Refused)?;
        let (mut vessel, verdict, rebuilt) =
            match self.rebuild_if_behind(id, &|m| self.say(who, m))? {
                Some((v, r)) => (v, verdict_after_rebirth(&r.reborn), true),
                None => {
                    let (v, r) = self.host().open(id).map_err(DaemonError::Vessel)?;
                    (v, verdict_after_open(&r), false)
                }
            };
        if matches!(vessel.lineage().origin, Origin::Template { .. }) {
            self.host()
                .finish_birth(&mut vessel, &self.packs(id)?, &|p| self.birth_failpoint(p))
                .map_err(|e| DaemonError::Refused(format!("finishing its Birth: {e}")))?;
        }
        Ok((vessel, Start::Open, verdict, rebuilt))
    }

    /// Log a line for `who`: as the run of its entry logs, or by id.
    fn say(&self, who: &Who<'_>, msg: impl fmt::Display) {
        match who {
            Who::Entry(vc) => self.log(vc, msg),
            Who::Id(label) => {
                eprintln!("taso-wardend[{}] {label}: {msg}", self.config.warden.get())
            }
        }
    }

    /// Run one Vessel until its agent exits (see the module docs).
    pub fn run_vessel(&self, vc: &VesselConf) -> Result<Report, DaemonError> {
        self.run_vessel_until(vc, &Stop::new())
    }

    /// Run one Vessel until its agent exits or `stop` is requested.  A stop
    /// before the agent starts returns without starting it; a stop while it
    /// runs kills its container (right away, also in the middle of a Field
    /// session), and the run ends as on an agent exit, with
    /// [`Report::stopped`] set.
    ///
    /// A promotion the agent asks for over the Field ends the run (its
    /// files are adopted before it runs again, C7 Q1): the Vessel is started
    /// again at once, within this run and whatever its restart policy, and
    /// the agent comes back on the child's files.
    ///
    /// The run is its owner's (D115): the Vessel is opened for it if it is
    /// not open, and stays open after it.
    pub fn run_vessel_until(&self, vc: &VesselConf, stop: &Stop) -> Result<Report, DaemonError> {
        let id = vc.id();
        // At most twice.  A Vessel that was open here and is found held
        // elsewhere when its run is asked for is closed by its owner
        // (fenced, S4-a); a new owner then starts it as any start does:
        // refused naming its holder, or taken over as its entry says.
        for again in [true, false] {
            let owner = self.owner_of(id, Some(vc)).map_err(DaemonError::Io)?;
            return match owner.run(stop.clone()) {
                Ok(out) => out,
                Err(NotRun::OpenFailed(e) | NotRun::HoldingUnknown(e)) => Err(e),
                Err(NotRun::Fenced) if again => continue,
                Err(NotRun::Fenced) => {
                    Err(DaemonError::Refused("another Warden holds it now".into()))
                }
                Err(NotRun::Running) => Err(DaemonError::Refused(
                    "its agent runs already on this node".into(),
                )),
                Err(NotRun::Closed) => {
                    self.forget_owner(id, &owner);
                    Err(DaemonError::Io(
                        "its owner on this node ended under its run (a panic, or this Warden is stopping)"
                            .into(),
                    ))
                }
            };
        }
        unreachable!("the second pass returns")
    }

    /// The owner's side of a run ([`WardenHold`]): the Vessel's agent run
    /// once on the open Vessel, until it exits or `stop` is requested.
    /// What the opening's recovery left is used if this run caused the
    /// opening; else the recovery is done again first ([`Node::recover`],
    /// S4-c).  The requests its owner is asked meanwhile are in `jobs`:
    /// the session does them between two of its agent's requests.
    fn run_open(
        &self,
        vc: &VesselConf,
        open: &mut OpenVessel,
        stop: &Stop,
        promoted: &Stop,
        jobs: &Jobs<'_, WardenHold>,
    ) -> Result<Report, DaemonError> {
        // Before anything touches the coordinator or the dataset (at an
        // opening for this run, [`WardenHold`] has checked it before).
        let rt = vc
            .effective(&self.config.runtime, &self.config.quiescence)
            .map_err(DaemonError::Runtime)?;
        // What a start costs, for the bench's table: `start.total` from
        // the owner taking the run to the agent's thread being started
        // (runc's own start is not in it); `start.open` is step 1 alone
        // (found, opened, born or reborn; in `open_and_recover`).  A start
        // that ends before its agent (refused, stopped) is recorded up to
        // where it ended.
        let start_total = open
            .start_total
            .take()
            .unwrap_or_else(|| crate::timing::span("start.total"));
        let id = vc.id();
        let Ready {
            mut publisher,
            mut unpublished,
            start,
            settled,
        } = match open.ready.take() {
            Some(r) => r,
            None => {
                self.log(
                    vc,
                    "open here already: recovered again for its agent's start, on the same epoch",
                );
                // Said at each start of the agent, as at an opening.
                self.log(vc, format_args!("dataset {}", open.vessel.dataset()));
                let r = self.recover(
                    id,
                    &mut open.vessel,
                    Some(&mut open.effects),
                    Some(vc),
                    &Who::Entry(vc),
                    false,
                )?;
                Ready {
                    publisher: r.publisher,
                    unpublished: r.unpublished,
                    start: Start::Open,
                    settled: r.settled,
                }
            }
        };
        // The first Seal after an opening says what that opening's
        // recovery lost; a later start of the agent on the same opening
        // lost its reset only, which the Warden's log names (D93).
        let verdict = open.verdict.take().unwrap_or(Verdict::Clean);
        let vessel = &mut open.vessel;
        // The open Vessel's engine: its sender is served by the owner
        // before, during and after this run (step 5).
        let effects = &mut open.effects;
        // The holding this run is: another one at the coordinator is a
        // fence (finding 6).
        let held_at = vessel.chronicle().epoch();
        // Its TTL starts at its first run here, if it has not (D81).
        if self.config.purge.is_some() {
            if let Err(e) = self.ttl_start(id) {
                self.log(vc, format_args!("its TTL start: {e}"));
            }
        }
        // A reborn (or adopting) dataset was received unmounted.
        self.storage
            .ensure_mounted(vessel.dataset())
            .map_err(|e| DaemonError::Io(format!("mount: {e}")))?;
        let mount = Pool::info(&self.storage, vessel.dataset())
            .map_err(|e| DaemonError::Io(e.to_string()))?
            .and_then(|i| i.mountpoint)
            .ok_or_else(|| DaemonError::Io(format!("{} is not mounted", vessel.dataset())))?;
        let uid = vc
            .host_uid(&self.config.runtime)
            .ok_or_else(|| DaemonError::Io(format!("uid_slot {} does not fit", vc.uid_slot)))?;
        // The range its files are owned by on disk (F6): its own, or for a
        // fork or succession its lineage's, which the top directory has
        // carried since it was first prepared; the mount is then idmapped.
        // Which lineage a range may belong to on this node is the source
        // guard's to check (`held_on`, `Guard::seeded`).
        let inherited = match vessel.lineage().origin.parent() {
            // Born from a Template: the Template range (D53), which the
            // layer's top directory carries.
            None if matches!(vessel.lineage().origin, Origin::Template { .. }) => {
                Some(self.config.runtime.template_base().ok_or_else(|| {
                    DaemonError::Refused(
                        "a Template-born Vessel runs over the Template range: runtime.template_slot is not set".into(),
                    )
                })?)
            }
            None => None,
            Some(parent) => {
                use std::os::unix::fs::MetadataExt;
                let base = self.config.runtime.host_uid_base;
                let m = std::fs::symlink_metadata(&mount).map_err(io("reading the dataset"))?;
                match inherited_range((m.uid(), m.gid()), base) {
                    Some(d) => Some(d),
                    // Fresh (0:0): a fork of its parent's birth Seal, taken
                    // before the parent's dataset was first prepared.  D95:
                    // it inherits its parent's disk range all the same, read
                    // from the parent's dataset here (forks are node-bound),
                    // so a promotion brings nothing of another range back.
                    None if (m.uid(), m.gid()) == (0, 0) => {
                        let pds = self.host().dataset_for(parent.chronicle);
                        let pmount = Pool::info(&self.storage, &pds)
                            .map_err(|e| DaemonError::Io(e.to_string()))?
                            .and_then(|i| i.mountpoint)
                            .ok_or_else(|| {
                                DaemonError::Io(format!(
                                    "the parent's dataset {pds} is not mounted here: its range, which this fork inherits (D95), cannot be read"
                                ))
                            })?;
                        let pm = std::fs::symlink_metadata(&pmount)
                            .map_err(io("reading the parent's dataset"))?;
                        Some(inherited_range((pm.uid(), pm.gid()), base).ok_or_else(|| {
                            DaemonError::Io(format!(
                                "the parent's dataset {pds} is owned by {}:{}, not a range this fork can inherit (D95)",
                                pm.uid(),
                                pm.gid()
                            ))
                        })?)
                    }
                    None => None, // refused below, with the owner named
                }
            }
        };
        let disk = work_dir_range(&mount, uid, inherited).map_err(io("preparing the dataset"))?;
        if disk != uid {
            self.log(
                vc,
                format_args!("its files are its lineage's range ({disk}): /work is idmapped"),
            );
        }

        let dir = self.config.run_dir.join(format!("v-{}", id_hex(id)));
        std::fs::create_dir_all(&dir).map_err(io("run dir"))?;
        let socket = FieldSocket::bind(dir.join("field.sock")).map_err(io("field socket"))?;
        std::os::unix::fs::chown(socket.path(), Some(uid), Some(uid))
            .map_err(io("field socket owner"))?;

        let spec = VesselSpec {
            id: container_id(id, self.config.warden),
            rootfs: rt.rootfs.clone(),
            work: mount.clone(),
            socket: socket.path().to_path_buf(),
            host_uid_base: uid,
            disk_uid_base: Some(disk),
            args: rt.args.clone(),
            env: rt.env.clone(),
            landlock_shim: rt.landlock_shim.clone(),
            memory_bytes: rt.memory_bytes,
            pids: rt.pids,
        };
        let bundle = write_bundle(&dir.join("bundle"), &spec)
            .map_err(|e| DaemonError::Io(format!("bundle: {e:?}")))?;
        let bundle_dir = bundle
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(dir.join("bundle"));
        let runc = Runc::new(RuncCli::new(self.config.run_dir.join("runc")));
        if runc.state(&spec.id).map_err(io("runc state"))?.is_some() {
            self.log(vc, "deleting a stale container");
            runc.delete(&spec.id).map_err(io("runc delete"))?;
        }

        if stop.requested() {
            self.log(vc, "stopped before the agent started");
            return Ok(Report {
                subject: vc.subject.clone(),
                start,
                connections: 0,
                published: publisher.published,
                publish_failures: u64::from(unpublished.is_some()),
                pruned: publisher.pruned,
                prune_failures: (publisher.prune_failures, publisher.prune_error.clone()),
                agent: None,
                settled,
                stopped: true,
                fenced: false,
            });
        }

        let exited = Arc::new(AtomicBool::new(false));
        let agent = {
            let (exited, id) = (exited.clone(), spec.id.clone());
            let runc = Runc::new(RuncCli::new(self.config.run_dir.join("runc")));
            // The OS may refuse a thread (`std::thread::spawn` panics
            // then: audit 2026-11-09, thread spawn).  Without this thread
            // no container was started: the run ends here with the error.
            std::thread::Builder::new()
                .spawn(move || {
                    let r = runc.run(&bundle_dir, &id);
                    let _ = runc.delete(&id);
                    exited.store(true, Ordering::SeqCst);
                    r
                })
                .map_err(io("a thread to run the agent"))?
        };
        drop(start_total);

        // A stop kills the container from here, whatever the Field loop is
        // doing; the agent's connection then closes and the loop ends as on
        // an exit.  It keeps trying until the agent is gone (a kill can fail
        // while the container is still being created).
        // A promotion asked for over the Field ends the run too, after a
        // grace for the agent to exit by itself (C7).
        // A request refused as fenced ends the run the same way, after
        // FENCED_GRACE for the agent to read its refusal (finding 6).
        let fenced_end = Stop::new();
        let stopper = {
            let (stop, promoted, fenced_end, exited, id) = (
                stop.clone(),
                promoted.clone(),
                fenced_end.clone(),
                exited.clone(),
                spec.id.clone(),
            );
            let runc = Runc::new(RuncCli::new(self.config.run_dir.join("runc")));
            std::thread::Builder::new().spawn(move || {
                let mut killed = false;
                let mut since: Option<std::time::Instant> = None;
                let mut fenced_since: Option<std::time::Instant> = None;
                while !exited.load(Ordering::SeqCst) {
                    if promoted.requested() {
                        since.get_or_insert_with(std::time::Instant::now);
                    }
                    if fenced_end.requested() {
                        fenced_since.get_or_insert_with(std::time::Instant::now);
                    }
                    let now = std::time::Instant::now();
                    if kill_due(stop.requested(), since, fenced_since, now) {
                        killed |= runc.kill(&id).is_ok();
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                stop.requested() || (killed && !promoted.requested())
            })
        };
        // No thread to stop the agent (audit 2026-11-09, thread spawn):
        // an agent nothing can stop is not served.  Its container, which
        // the thread above is starting or has started, is killed from
        // here and that thread joined, so the run ends with the error and
        // leaves no container and no thread.
        let stopper = match stopper {
            Ok(s) => s,
            Err(e) => {
                let runc = Runc::new(RuncCli::new(self.config.run_dir.join("runc")));
                end_agent(&runc, &spec.id, &exited, agent);
                return Err(DaemonError::Io(format!(
                    "a thread to stop the agent: {e}; the agent's container was killed and the run ends"
                )));
            }
        };
        // From here to the end of the run an error must not leave the
        // agent running (audit 2026-11-09, container left running).
        let running = RunningAgent {
            runc: Runc::new(RuncCli::new(self.config.run_dir.join("runc"))),
            id: spec.id.clone(),
            exited: exited.clone(),
            threads: Some((agent, stopper)),
        };

        // The agent's socket, every connection on its own thread, every
        // request handled here, one at a time (C5).  The sender's socket
        // is the open Vessel's, not the run's ([`SenderService`]): its
        // requests come to this run as its owner's (the tick below).
        let mut connections = 0;
        // Fenced: another Warden holds the Vessel now (the maturity
        // review's finding 6; D&D 6 (a) + (d), 2026-11-27).  Its agent is
        // stopped and the run says so: the supervisor does not start it
        // again here.  Learnt from the first request refused as fenced,
        // which tells the agent and stops it after FENCED_GRACE (E-1 (b),
        // 2026-11-29), or by the watch below, which stops it at once:
        // no request is waiting for a reply there.
        let fenced: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
        let holding = {
            let (coord, exited, stop, fenced) = (
                self.coord.clone(),
                exited.clone(),
                stop.clone(),
                fenced.clone(),
            );
            let (me, said) = (
                self.config.warden,
                format!("taso-wardend[{}] {}", self.config.warden.get(), vc.subject),
            );
            std::thread::Builder::new()
                .name("ownership".into())
                .spawn(move || {
                    if let Some(why) =
                        watch_ownership(&*coord, id, me, held_at, OWNERSHIP_EVERY, &exited)
                    {
                        eprintln!(
                            "{said}: fenced: {why}: its agent is stopped, and the Vessel is not started again here"
                        );
                        fenced
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get_or_insert(why);
                        stop.request();
                    }
                })
        };
        if let Err(e) = &holding {
            // Not a reason to refuse the run: a fence is still learnt from
            // the first request it refuses.
            self.log(
                vc,
                format_args!("no thread to watch who holds it ({e}): a fence is learnt from the first request it refuses"),
            );
        }
        let (run_fenced_end, run_fenced) = (fenced_end.clone(), fenced.clone());
        let stop = || exited.load(Ordering::SeqCst);
        let watch = if rt.quiescence.is_empty() {
            None
        } else {
            let dbs: Vec<&str> = rt.quiescence.iter().map(String::as_str).collect();
            Some(Watch::new(&mount, &dbs).map_err(io("quiescence watch"))?)
        };
        // Verification attempts run on their own threads within this scope
        // (D68); their records go through the session's thread.
        let (failures, last) = std::thread::scope(
            |scope| -> Result<(u64, Option<String>), DaemonError> {
                let verif =
                    std::cell::RefCell::new(Verifications::new(scope, self, vc.subject.clone()));
                let mut branches = NodeBranches {
                    node: self,
                    vc,
                    promoted,
                };
                let mut nominations = NodeNominations {
                    node: self,
                    vc,
                    verif: &verif,
                };
                let mut ticker = NodeTick {
                    node: self,
                    vc,
                    verif: &verif,
                    jobs,
                    shipped: publisher.shipped.clone(),
                    noted: None,
                };
                let mut session = Session::new(&mut *vessel, verdict)?
                    .with_effects(&mut *effects)
                    .with_after_seal(&mut publisher)
                    .with_branches(&mut branches)
                    .with_nominations(&mut nominations)
                    .with_tick(&mut ticker);
                if let Some(w) = watch {
                    session = session.with_watch(w);
                }
                if let Some((seal, e)) = unpublished.take() {
                    session = session.with_unpublished(seal, e);
                }
                let served = serve_vessel(
                    &mut session,
                    &socket,
                    &stop,
                    Duration::from_millis(20),
                    &mut |e| match e {
                        ServeEvent::Ended(c) => {
                            connections += 1;
                            self.log(
                                vc,
                                format_args!("{:?} connection ended: {:?}", c.socket, c.ended),
                            );
                        }
                        // The agent is told in its reply; the operator learns it here.
                        ServeEvent::Fenced { request, message } => {
                            self.log(
                                vc,
                                format_args!(
                                    "fenced: {request} refused, another Warden holds this Vessel now: {message}; its agent is told, stopped if it has not exited within {FENCED_GRACE:?}, and the Vessel is not started again here"
                                ),
                            );
                            run_fenced
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_or_insert_with(|| message.to_string());
                            // Not at once: the refusal is on its way to
                            // the agent (FENCED_GRACE).
                            run_fenced_end.request();
                        }
                        ServeEvent::Refused {
                            socket,
                            open,
                            refused,
                        } => self.log(
                            vc,
                            format_args!(
                                "{socket:?} connection refused: {open} open (at most {}), {refused} refused so far", crate::field::MAX_CONNECTIONS_PER_SOCKET
                            ),
                        ),
                    },
                )
                .map_err(io("serving the sockets"));
                let (failures, last) = session.after_seal_failures();
                let last = last.map(str::to_string);
                drop(session);
                // The agent is done (or serving failed): the attempts still
                // running finish before the run returns, so none is left
                // open by an error here (B1).  What could not start goes
                // on the node's waiting list (N5a).  While they end (up to
                // `verifier.wall_seconds` each) the requests its owner is
                // asked are done here, as on a Vessel no agent runs: the
                // session is gone, and its sender is served as its
                // reviewer is (S4-b; before rev. 42 such a request was
                // told to ask again).
                let mut verif = verif.borrow_mut();
                while verif.step(&mut *vessel) {
                    if let Some((job, done)) = jobs.next_within(ATTEMPT_STEP) {
                        let look = job.may_leave_attempts();
                        self.do_job(&mut *vessel, &mut *effects, Some(vc), job);
                        done.send(Ok(()));
                        if look {
                            verif.want();
                        }
                    }
                }
                if let Some(t) = verif.left() {
                    self.verifiers.add(*id.as_bytes(), t);
                }
                served?;
                Ok((failures, last))
            },
        )?;
        if failures > 0 {
            self.log(
                vc,
                format_args!(
                    "{failures} Seal publishes failed, last: {}",
                    last.as_deref().unwrap_or("?")
                ),
            );
        }
        let (agent, stopper) = running.finish();
        let agent = agent.join();
        if agent.is_err() {
            // It panicked before it could say it was done: said here, so
            // the stopper, which waits for that, ends too.
            exited.store(true, Ordering::SeqCst);
            let _ = stopper.join();
            return Err(DaemonError::Io("the runc thread panicked".into()));
        }
        let agent = agent.ok().and_then(Result::ok);
        if let Some((ok, err)) = &agent {
            self.log(
                vc,
                format_args!(
                    "agent exited {}{}",
                    if *ok { "ok" } else { "with failure: " },
                    if *ok { "" } else { err.trim() }
                ),
            );
        }
        if effects.unanswered() > 0 {
            self.log(
                vc,
                format_args!(
                    "its agent is gone and {} released action(s) have no outcome yet: its sender is served while the Vessel is open here",
                    effects.unanswered()
                ),
            );
        }
        if let Ok(w) = holding {
            // It ends within a second of the agent's exit, or once a
            // call it is in returns (a remote coordinator's: within its
            // timeout, 30 s by default).
            let _ = w.join();
        }
        let was_fenced = fenced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        let stopped = stopper
            .join()
            .map_err(|_| DaemonError::Io("the stop thread panicked".into()))?;
        if stopped {
            self.log(vc, "stopped on request: the agent's container was killed");
        }
        if publisher.folded > 0 || publisher.fold_failures.0 > 0 {
            self.log(
                vc,
                format_args!(
                    "{} old Seal layer(s) folded after publishing, {} fold failure(s){}",
                    publisher.folded,
                    publisher.fold_failures.0,
                    publisher
                        .fold_failures
                        .1
                        .as_deref()
                        .map(|e| format!(" (last: {e})"))
                        .unwrap_or_default()
                ),
            );
        }
        Ok(Report {
            subject: vc.subject.clone(),
            start,
            connections,
            published: publisher.published,
            publish_failures: failures,
            pruned: publisher.pruned,
            prune_failures: (publisher.prune_failures, publisher.prune_error.clone()),
            agent,
            settled,
            stopped,
            fenced: was_fenced,
        })
    }
}

// ── A Vessel's owner in the Warden (D115) ───────────────────────────

/// A Vessel its owner holds open: opened and recovered once, under one
/// epoch, until it is closed.
pub(crate) struct OpenVessel {
    vessel: Vessel<BlkLayers>,
    /// Its effect engine, for the whole time it is open (step 5): what a
    /// reviewer decides and its sender reports goes through it whether
    /// or not the agent runs, and it knows what its sender was handed.
    effects: Effects,
    /// Its sender's socket, served for the whole time it is open.  Closed
    /// with it.
    sender: SenderService,
    /// What the opening's recovery left for the run that caused the
    /// opening.  Any other run does the recovery again first
    /// ([`Node::recover`], S4-c).
    ready: Option<Ready>,
    /// What the opening's recovery lost, for the first Seal after it.
    verdict: Option<Verdict>,
    /// The start's timing span of the run that caused the opening.
    start_total: Option<crate::timing::Span>,
    /// The request being done caused the opening: said in the log.
    opened_now: bool,
    /// The waiting list's attempts run now ([`Node::run_attempts`]).
    attempting: bool,
    /// A verdict was taken while they ran: look at the Candidates again.
    look_again: bool,
    /// Not to be used again: purged, or a run failed on it.
    spent: bool,
}

/// What a run needs of an open Vessel's recovery.
struct Ready {
    publisher: SealPublisher,
    unpublished: Option<(Position, String)>,
    start: Start,
    settled: Settled,
}

/// What a Vessel's owner does to it on this node ([`crate::owner`]).
pub(crate) struct WardenHold {
    node: std::sync::Weak<Node>,
    id: ChronicleId,
    listed: Listed,
}

impl WardenHold {
    fn node(&self) -> Result<Arc<Node>, DaemonError> {
        self.node.upgrade().ok_or_else(|| {
            DaemonError::Io("this Warden is stopping, or its node is not shared".into())
        })
    }

    fn entry(&self) -> Option<VesselConf> {
        self.listed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The opening itself ([`Hold::open`], which notes what became of it).
    fn open_inner(&self, by: Opening<'_, Job>) -> Result<OpenVessel, DaemonError> {
        let node = self.node()?;
        let (start_total, opened) = match by {
            Opening::Run => {
                let vc = self.entry().ok_or_else(|| {
                    DaemonError::Refused("a run of a Vessel no entry lists".into())
                })?;
                // Before anything touches the coordinator or the dataset.
                vc.effective(&node.config.runtime, &node.config.quiescence)
                    .map_err(DaemonError::Runtime)?;
                let span = crate::timing::span("start.total");
                let o =
                    node.open_and_recover(self.id, Some(&vc), &Who::Entry(&vc), Opener::Other)?;
                (Some(span), o)
            }
            // A takeover by request (D116): the one opening step with the
            // claim the operator read, as a start with `takeover` in its
            // entry was.
            Opening::Ask(Job::Act(Act::Takeover { holder, epoch, .. }, ..)) => {
                let mut vc = self.entry().ok_or_else(|| {
                    DaemonError::Refused("a takeover of a Vessel no entry lists".into())
                })?;
                vc.effective(&node.config.runtime, &node.config.quiescence)
                    .map_err(DaemonError::Runtime)?;
                vc.takeover = Some(TakeOver {
                    holder: WardenId::new(*holder),
                    epoch: Epoch::new(*epoch),
                });
                let o =
                    node.open_and_recover(self.id, Some(&vc), &Who::Entry(&vc), Opener::Other)?;
                (None, o)
            }
            Opening::Ask(job) => {
                // The waiting list names a Vessel as its run does.
                let (label, opener) = match job {
                    Job::Act(Act::Purge { .. }, ..) => (id_hex(self.id), Opener::FinishPurge),
                    Job::Attempts(..) => (node.subject_or_id(self.id), Opener::Other),
                    Job::Purge => (id_hex(self.id), Opener::FinishPurge),
                    _ => (id_hex(self.id), Opener::Other),
                };
                let o = node.open_and_recover(self.id, None, &Who::Id(&label), opener)?;
                (None, o)
            }
        };
        let for_run = start_total.is_some();
        // Open means its sender is served: a socket that cannot be bound
        // fails the opening, and what was opened is closed again.
        let sender = node.start_sender(self.id)?;
        eprintln!(
            "taso-wardend[{}] {}: sender socket {}",
            node.config.warden.get(),
            match self.entry() {
                Some(vc) if for_run => vc.subject,
                _ => id_hex(self.id),
            },
            sender.path().display()
        );
        Ok(OpenVessel {
            vessel: opened.vessel,
            effects: opened.effects,
            sender,
            ready: for_run.then_some(Ready {
                publisher: opened.publisher,
                unpublished: opened.unpublished,
                start: opened.start,
                settled: opened.settled,
            }),
            verdict: Some(opened.verdict),
            start_total,
            opened_now: !for_run,
            attempting: false,
            look_again: false,
            spent: false,
        })
    }

    /// Whether a source's entry lists the Vessel.
    fn is_listed(&self) -> bool {
        self.listed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }
}

impl Hold for WardenHold {
    type Vessel = OpenVessel;
    type Req = Job;
    /// Done (what the job found is in the sender it carries), or why the
    /// job was not handed to the Vessel.
    type Reply = Result<(), String>;
    type RunOut = Result<Report, DaemonError>;
    type Error = DaemonError;

    /// The one opening and recovery step (D115 step 5).  For a run: as a
    /// start finds the Vessel (born, rebuilt, taken over as its entry
    /// says).  For a request: by id, only a Vessel this Warden holds with
    /// its state here; and only the TTL pass's purge opens one whose purge
    /// is committed (§6.7).
    fn open(&self, by: Opening<'_, Job>) -> Result<OpenVessel, DaemonError> {
        let opened = self.open_inner(by);
        // Its status record (D115 item 6).  An opening for a run is noted
        // by the run, as `running`, once.
        if let Ok(node) = self.node() {
            let entry = self.entry();
            match (&opened, &entry) {
                (Ok(open), _) if open.ready.is_none() => node.note(
                    entry.as_ref(),
                    &open.vessel,
                    &open.effects,
                    VesselState::Open,
                    String::new(),
                    None,
                ),
                (Ok(_), _) => {}
                // Of a Vessel a source lists: one opened by id for a
                // request leaves no record of a request that failed.
                (Err(e), Some(vc)) => node.note_failed(self.id, vc, e.to_string()),
                (Err(_), None) => {}
            }
        }
        opened
    }

    /// S4-a: the coordinator's holding against the epoch this Vessel was
    /// opened at, as a run's watch asks it ([`moved_from`]).
    fn holding(&self, open: &OpenVessel) -> Holding<DaemonError> {
        let node = match self.node() {
            Ok(n) => n,
            Err(e) => return Holding::Unknown(e),
        };
        let epoch = open.vessel.chronicle().epoch();
        match node.coord.ownership(self.id) {
            Ok(o) if (o.holder, o.epoch) == (node.config.warden, epoch) => Holding::Current,
            Ok(o) => {
                eprintln!(
                    "taso-wardend[{}] {}: fenced: Warden {} holds this Vessel now, at epoch {} (it is open here at epoch {}): closed here, and not opened again while it is listed",
                    node.config.warden.get(),
                    id_hex(self.id),
                    o.holder.get(),
                    o.epoch.get(),
                    epoch.get()
                );
                node.note_state(
                    self.id,
                    VesselState::Fenced,
                    format!(
                        "Warden {} holds it now, at epoch {}",
                        o.holder.get(),
                        o.epoch.get()
                    ),
                );
                Holding::Lost
            }
            Err(e) => Holding::Unknown(DaemonError::Coord(e)),
        }
    }

    fn serve(&self, open: &mut OpenVessel, job: Job, jobs: &Jobs<'_, Self>) -> Result<(), String> {
        let node = self.node().map_err(|e| e.to_string())?;
        let say = |label: String, m: &str| {
            eprintln!("taso-wardend[{}] {label}: {m}", node.config.warden.get())
        };
        // What a run's recovery left is not what the Vessel is after a
        // request.
        open.ready = None;
        let opened_now = std::mem::take(&mut open.opened_now);
        // For its status record: what this request changed shows in the
        // log's tail, or it was an operator's act (a fork leaves the
        // parent's log as it was).
        let (act, tail) = (matches!(job, Job::Act(..)), open.vessel.tail().lsn);
        match job {
            // A second look while its attempts run: they are being run.
            Job::Attempts(slot, tx) if open.attempting => {
                drop(slot);
                let _ = tx.send(Some(Instant::now() + QUEUE_BUSY));
            }
            Job::Attempts(slot, tx) => {
                say(
                    node.subject_or_id(self.id),
                    if opened_now {
                        "opened here to run its verifier (D88, N5a)"
                    } else {
                        "its verifier is run here by the waiting list (D88, N5a)"
                    },
                );
                open.attempting = true;
                let left = node.run_attempts(open, slot, jobs);
                open.attempting = false;
                let _ = tx.send(left);
            }
            Job::Purge if open.attempting => say(
                id_hex(self.id),
                "purge: its verifier runs: checked again at the next pass",
            ),
            Job::Purge => {
                let out = node.purge_open(open);
                say(id_hex(self.id), &out.line());
            }
            // An operator's purge (D116): now, whatever its TTL, by the
            // same steps and blockers.
            Job::Act(act @ Act::Purge { .. }, peer, tx) => {
                let r = if open.attempting {
                    Ok(Acted::NotDone(
                        "its verifier runs: purge it once the attempt has ended".into(),
                    ))
                } else {
                    match node.purge_open(open) {
                        PurgeOut::Purged(_) => Ok(Acted::Done { before: false }),
                        // The pass's words, without what is the pass's.
                        PurgeOut::NotPurged(why) => Ok(Acted::NotDone(
                            why.trim_start_matches("purge: ")
                                .replace("; checked again at the next pass", ""),
                        )),
                        PurgeOut::Stopped(e) => Err(format!(
                            "the purge stopped ({e}); nothing it did is undone: send the same request again"
                        )),
                    }
                };
                node.log_act(self.id, &act, peer, &r);
                let _ = tx.send(r);
            }
            // An operator's promotion (D116, S6-c (c)): no agent runs.
            Job::Act(act @ Act::Promote { child, at, .. }, peer, tx) => {
                let r = node.promote_open(open, child, at);
                node.log_act(self.id, &act, peer, &r);
                let _ = tx.send(r);
            }
            // The opening above took it over.
            Job::Act(act @ Act::Takeover { .. }, peer, tx) if opened_now => {
                let r = Ok(Acted::Done { before: false });
                node.log_act(self.id, &act, peer, &r);
                let _ = tx.send(r);
            }
            job => {
                if opened_now {
                    say(
                        id_hex(self.id),
                        match job {
                            Job::Proposals(_) => "opened here for a reviewer's list (4a)",
                            Job::Wake => "opened here for its sender: a released action still waits for its outcome (S5-b)",
                            Job::Sender(..) => "opened here for its sender",
                            Job::Act(..) => "opened here for a control request (D116)",
                            _ => "opened here for the decider (D74)",
                        },
                    );
                }
                let look = job.may_leave_attempts();
                let entry = self.entry();
                node.do_job(&mut open.vessel, &mut open.effects, entry.as_ref(), job);
                open.look_again |= look && open.attempting;
            }
        }
        // A request that read only writes no record again: its held
        // actions are counted from the log (S7-c (b)).
        if !open.spent && (act || open.vessel.tail().lsn != tail) {
            node.note(
                self.entry().as_ref(),
                &open.vessel,
                &open.effects,
                VesselState::Open,
                String::new(),
                None,
            );
        }
        Ok(())
    }

    /// The Vessel's agent, run until it exits or `stop` is requested
    /// ([`Node::run_open`]).  A promotion the agent asks for over the
    /// Field ends that run of it (its files are adopted before it runs
    /// again, C7 Q1): the agent is started again at once, on the same
    /// opening and whatever its restart policy, and comes back on the
    /// child's files.
    fn run(
        &self,
        open: &mut OpenVessel,
        stop: &Stop,
        jobs: &Jobs<'_, Self>,
    ) -> Result<Report, DaemonError> {
        let node = self.node()?;
        let vc = self
            .entry()
            .ok_or_else(|| DaemonError::Refused("a run of a Vessel no entry lists".into()))?;
        node.note(
            Some(&vc),
            &open.vessel,
            &open.effects,
            VesselState::Running,
            String::new(),
            None,
        );
        loop {
            let promoted = Stop::new();
            let report = node.run_open(&vc, open, stop, &promoted, jobs);
            if vc.fork.is_some() {
                node.log(&vc, fork_ended(&vc, &node.config.runtime, &report));
            }
            let report = match report {
                Ok(r) => r,
                // What a failed run left of the open Vessel is not built
                // on: it is closed, and opened anew by what needs it next,
                // as every start opened it before rev. 42.
                Err(e) => {
                    open.spent = true;
                    node.note_failed(self.id, &vc, format!("its run failed: {e}"));
                    return Err(e);
                }
            };
            if promoted.requested() && !stop.requested() {
                node.log(
                    &vc,
                    "promoted on its agent's request: starting it again to adopt the child's files",
                );
                continue;
            }
            let (state, why) = if report.fenced {
                (
                    VesselState::Fenced,
                    "another Warden holds it now: its agent was stopped (D113)".to_string(),
                )
            } else {
                (VesselState::Open, String::new())
            };
            node.note(
                Some(&vc),
                &open.vessel,
                &open.effects,
                state,
                why,
                Some(last_run_of(&report)),
            );
            return Ok(report);
        }
    }

    fn fenced(out: &Result<Report, DaemonError>) -> bool {
        matches!(out, Ok(r) if r.fenced)
    }

    /// Kept open: a Vessel a source lists (A-4 (a)), and one no source
    /// lists while a released action of its still waits for its outcome
    /// (S5-b (a), 2026-12-02: its sender is served only while it is open;
    /// this is what a fork's run staying alive for its sender was before
    /// step 5).  Not one that is spent, or whose log has failed or been
    /// fenced under a request: it is closed, and what needs it next opens
    /// it anew.  Any other Vessel no source lists is opened for each
    /// request and closed after it, as before rev. 42.
    fn keep(&self, open: &OpenVessel) -> bool {
        let log = open.vessel.chronicle();
        !open.spent
            && !log.is_fenced()
            && !log.is_poisoned()
            && (self.is_listed() || open.effects.unanswered() > 0)
    }

    /// Its sender's socket is closed first (a reply on its way still
    /// arrives, [`SenderService::close`]).  Nothing is flushed: every
    /// record was durable when it was acknowledged, and a close is as a
    /// stop (D92).
    fn close(&self, open: OpenVessel) {
        // Its status record: a Vessel a source lists is `closed` here
        // (fenced or failed, it stays that, with why); any other has no
        // record once it is closed.  A purged Vessel's is gone already.
        if let Ok(node) = self.node() {
            if !self.is_listed() {
                node.status.remove(self.id);
            } else if node
                .status
                .one(self.id)
                .is_some_and(|r| matches!(r.state, VesselState::Open | VesselState::Running))
            {
                node.note_state(self.id, VesselState::Closed, String::new());
            }
        }
        let OpenVessel { sender, .. } = open;
        sender.close();
    }

    fn refused(&self, why: Refusal<'_, DaemonError>) -> Result<(), String> {
        let id = id_hex(self.id);
        Err(match why {
            // By name, as the Warden's own check says it: no log here,
            // another Warden's, purged.
            Refusal::OpenFailed(DaemonError::Refused(why)) => why.clone(),
            Refusal::OpenFailed(e) => format!("opening Vessel {id}: {e}"),
            Refusal::Fenced => format!(
                "Vessel {id} was open on this node and another Warden holds it now (fenced, D113)"
            ),
            Refusal::HoldingUnknown(e) => format!(
                "Vessel {id}: whether this Warden still holds it could not be asked ({e}): ask again"
            ),
        })
    }
}

/// The Vessel's newest Seal and its turn (one record read); the turn is 0
/// where the Seal's record is not on this node any more.
fn last_seal_and_turn(vessel: &Vessel<BlkLayers>) -> Option<(Lsn, u64)> {
    use taso_core::record::Payload;
    let seal = vessel.last_seal()?;
    let turn = match vessel.chronicle().frame(seal.lsn) {
        Ok(Some(f)) => match Payload::decode(&f.payload) {
            Ok(Payload::Seal(s)) => s.turn.get(),
            _ => 0,
        },
        _ => 0,
    };
    Some((seal.lsn, turn))
}

/// A run's report as the status record names it.
fn last_run_of(r: &Report) -> LastRun {
    LastRun {
        start: match r.start {
            Start::Birth => HowStarted::Birth,
            Start::Rebirth => HowStarted::Rebirth,
            Start::Open | Start::Refuse(_) => HowStarted::Open,
        },
        agent_ok: r.agent.as_ref().map(|(ok, _)| *ok),
        stopped: r.stopped,
        fenced: r.fenced,
        birth_seal: r.settled.birth.map(|p| p.lsn),
        reset_to: r.settled.rolled_back_to.map(|p| p.lsn),
        discarded_blocks: r.settled.discarded_blocks,
    }
}

/// The Warden's log line when a fork's run ends (F-a (a)): its slot and
/// host uids, how the run ended, and that the slot stays taken (a fork
/// slot is never given twice: [`ForksConf`]).
fn fork_ended(vc: &VesselConf, rt: &RuntimeConf, report: &Result<Report, DaemonError>) -> String {
    let how = match report {
        Ok(r) if r.fenced => "fenced".to_string(),
        Ok(r) if r.stopped => "stopped on request".to_string(),
        Ok(r) => match &r.agent {
            Some((true, _)) => "its agent exited ok".to_string(),
            Some((false, e)) => format!("its agent failed: {}", e.trim()),
            None => "its agent did not run".to_string(),
        },
        Err(e) => format!("the run failed: {e}"),
    };
    format!(
        "fork {:?} ({}) ended: {how}; the slot stays taken",
        vc.subject,
        vc.slot_text(rt)
    )
}

/// Review fix R (a): the operator's answer for the open effect `op` of
/// an open Vessel, recorded with the peer's uid as its actor (the
/// decider socket is the authentication).
fn resolve_open<L: crate::chronicle::Layers>(
    fx: &mut Effects,
    vessel: &mut Vessel<L>,
    op: u64,
    resolution: crate::effects::Resolution,
    why: &str,
    peer: Peer,
) -> Result<crate::decidesrv::Ruled, String> {
    use crate::decidesrv::Ruled;
    use crate::effects::{Decided, ResolveError};
    let id = vessel.id();
    let authority = taso_core::record::Authority {
        actor: format!("uid {}", peer.uid),
        reason: why.to_string(),
    };
    match fx.resolve(vessel, taso_core::record::OpId::new(op), resolution, authority) {
        Ok(d) => Ok(Ruled::Done {
            before: d == Decided::Before,
        }),
        // It could not be recorded: not an answer about the effect.
        Err(ResolveError::Vessel(e)) => Err(format!("Vessel {}: {e}", id_hex(id))),
        Err(ResolveError::EmptyAuthority) => {
            Ok(Ruled::Refused("a resolution needs a reason".into()))
        }
        Err(ResolveError::NotOpen(_)) => Ok(Ruled::Refused(format!(
            "op {op} is not an open effect of Vessel {}: only an effect released to its sender whose outcome is not final can be resolved (or the same answer with another reason was given before)",
            id_hex(id)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Who holds a running Vessel (finding 6) ──────────────────────

    /// E-1 (b), 2026-11-29.  A request refused as fenced does not kill the
    /// agent at once: its refusal is on its way, and the agent has
    /// FENCED_GRACE to read it and exit by itself (E3's line F: told, and
    /// logged).  A stop asked for kills at once; a promotion's grace is
    /// unchanged.  Before, a fence asked for the stop itself: kill at once.
    #[test]
    fn a_fenced_agent_is_killed_only_after_its_grace() {
        let now = std::time::Instant::now();
        let ago = |d: Duration| now.checked_sub(d).expect("a monotonic clock this old");
        assert!(!kill_due(false, None, None, now), "nothing asked");
        assert!(
            kill_due(true, None, None, now),
            "a stop asked for kills at once"
        );
        assert!(
            !kill_due(false, None, Some(now), now),
            "a fence seen just now leaves the agent its reply"
        );
        assert!(!kill_due(false, None, Some(ago(FENCED_GRACE / 2)), now));
        assert!(
            kill_due(false, None, Some(ago(FENCED_GRACE)), now),
            "the grace is over"
        );
        assert!(!kill_due(false, Some(ago(PROMOTED_GRACE / 2)), None, now));
        assert!(
            kill_due(false, Some(ago(PROMOTED_GRACE)), None, now),
            "promotion unchanged"
        );
        assert!(
            kill_due(true, None, Some(now), now),
            "a stop asked for during a fence's grace"
        );
    }

    /// D&D 6 (d), 2026-11-27.  The watch answers a fence only: another
    /// Warden holding the Vessel, or a holding newer than the run's own.
    /// Its own holding, or a coordinator that cannot answer, is nothing:
    /// an agent is never stopped on an error.
    #[test]
    fn the_holding_watch_answers_a_fence_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let coord = crate::coordinator::Coordinator::open(tmp.path().join("c.redb")).unwrap();
        let id = ChronicleId::from_bytes([9; 16]);
        let (a, b) = (WardenId::new(1), WardenId::new(2));
        coord.register(id, a).unwrap();
        let held = coord.ownership(id).unwrap().epoch;
        assert_eq!(moved_from(&coord, id, a, held), None, "its own holding");
        assert_eq!(
            moved_from(&coord, ChronicleId::from_bytes([8; 16]), a, held),
            None,
            "an error answers nothing"
        );
        let b_at = coord.transfer_if(id, b, (a, held)).unwrap();
        let why = moved_from(&coord, id, a, held).expect("fenced");
        assert!(why.starts_with("Warden 2 holds this Vessel now"), "{why}");
        // Taken back by this Warden in another run: newer than this run's.
        coord.transfer_if(id, a, (b, b_at)).unwrap();
        assert!(moved_from(&coord, id, a, held).is_some(), "a newer holding");
    }

    /// The watch asks every interval, and ends within a second of the
    /// run (it looks at the run's end every second, not every interval).
    #[test]
    fn the_holding_watch_asks_every_interval_and_ends_with_the_run() {
        let tmp = tempfile::tempdir().unwrap();
        let coord = crate::coordinator::Coordinator::open(tmp.path().join("c.redb")).unwrap();
        let id = ChronicleId::from_bytes([9; 16]);
        let (a, b) = (WardenId::new(1), WardenId::new(2));
        coord.register(id, a).unwrap();
        let held = coord.ownership(id).unwrap().epoch;
        coord.transfer_if(id, b, (a, held)).unwrap();
        let ended = AtomicBool::new(false);
        let t = std::time::Instant::now();
        let got = watch_ownership(&coord, id, a, held, Duration::from_millis(50), &ended);
        assert!(got.is_some_and(|w| w.starts_with("Warden 2")));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        // Never fenced, the run ends: the watch ends within a second,
        // whatever its interval.
        let now = coord.ownership(id).unwrap();
        let ended = Arc::new(AtomicBool::new(false));
        let end = {
            let ended = ended.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                ended.store(true, Ordering::SeqCst);
            })
        };
        let t = std::time::Instant::now();
        assert_eq!(
            watch_ownership(&coord, id, now.holder, now.epoch, OWNERSHIP_EVERY, &ended),
            None
        );
        assert!(
            t.elapsed() < Duration::from_millis(1500),
            "{:?}",
            t.elapsed()
        );
        end.join().unwrap();
    }

    // ── Settling the state ──────────────────────────────────────────

    use crate::vessel::tests::{env as vessel_env, ns};
    use crate::vessel::Pool;
    use taso_core::envelope::{Lsn, Stream};
    use taso_core::record::{Payload, StreamCut, TurnId};

    fn turn<L: Layers>(v: &mut Vessel<L>, t: u64) -> Position {
        v.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(t),
        )
        .unwrap()
        .seal
    }

    /// A new Vessel: the birth Seal, then the state is at it.  Settling
    /// again takes no second birth Seal.
    #[test]
    fn a_new_vessel_settles_at_its_birth_seal() {
        let e = vessel_env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let s = settle(&mut v).unwrap();
        let b = s.birth.expect("a birth Seal");
        assert_eq!(b.lsn, Lsn::new(2));
        assert_eq!((s.rolled_back_to, s.last_seal), (Some(b), Some(b)));
        assert!(!s.behind());
        let again = settle(&mut v).unwrap();
        assert_eq!(
            again,
            Settled {
                birth: None,
                was_at: Some(b),
                rolled_back_to: Some(b),
                discarded_blocks: None,
                last_seal: Some(b)
            }
        );
        assert_eq!(again.discarded(), 0);
    }

    /// A Vessel with turns: no birth Seal, the state goes back to the last
    /// Seal, whatever was recorded after it.
    #[test]
    fn a_running_vessel_settles_at_its_last_seal() {
        let e = vessel_env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        settle(&mut v).unwrap();
        turn(&mut v, 1);
        let s2 = turn(&mut v, 2);
        v.append(Stream::Transcript, Payload::Raw(vec![3])).unwrap(); // turn 3, cut short
        let at = v.tail();
        let s = settle(&mut v).unwrap();
        assert_eq!(
            s,
            Settled {
                birth: None,
                was_at: Some(at),
                rolled_back_to: Some(s2),
                discarded_blocks: None,
                last_seal: Some(s2)
            }
        );
        // The cut-short turn's record is the loss the report names (D93).
        assert_eq!(s.discarded(), at.lsn.get() - s2.lsn.get());
        assert!(s.discarded() > 0);
    }

    /// No Seal but records after Lineage: no birth Seal over unsealed work.
    #[test]
    fn unsealed_work_without_a_seal_is_refused() {
        let e = vessel_env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        v.append(Stream::Transcript, Payload::Raw(vec![1])).unwrap();
        assert!(matches!(settle(&mut v), Err(VesselError::NotPristine(_))));
        assert_eq!(v.last_seal(), None);
    }

    /// The last Seal's layer gone: the Vessel is behind its log.  The
    /// state is not put at the Seal before it; the settle refuses (C-a
    /// (a)), and the Warden's start rebuilds such a Vessel first (D99).
    #[test]
    fn a_missing_last_layer_is_not_settled_at_an_older_seal() {
        let e = vessel_env();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let b = settle(&mut v).unwrap().birth.unwrap();
        let s1 = turn(&mut v, 1);
        drop(v);
        e.host
            .pool
            .layers(&e.host.dataset_for(vessel_id(ns(1), b"u")))
            .destroy(s1.lsn)
            .unwrap();
        let (mut v, _) = e.host.ensure(ns(1), b"u").unwrap();
        let err = settle(&mut v).unwrap_err();
        assert!(
            matches!(
                &err,
                VesselError::Chronicle(crate::chronicle::ChronicleError::BehindItsLog {
                    last,
                    newest_layer,
                }) if *last == s1 && *newest_layer == Some(b.lsn)
            ),
            "{err}"
        );
        assert_eq!(v.last_seal(), Some(s1));
    }

    #[test]
    fn behind_is_only_when_a_seal_exists_and_differs() {
        let p = |n| Position {
            lsn: Lsn::new(n),
            hash: taso_core::envelope::HashVal::from_bytes([n as u8; 32]),
        };
        assert!(!Settled::default().behind());
        assert!(!Settled {
            birth: None,
            was_at: Some(p(3)),
            rolled_back_to: Some(p(3)),
            discarded_blocks: None,
            last_seal: Some(p(3))
        }
        .behind());
        assert!(Settled {
            birth: None,
            was_at: Some(p(5)),
            rolled_back_to: Some(p(2)),
            discarded_blocks: Some(17),
            last_seal: Some(p(3))
        }
        .behind());
        assert!(Settled {
            birth: None,
            was_at: Some(p(3)),
            rolled_back_to: None,
            discarded_blocks: None,
            last_seal: Some(p(3))
        }
        .behind());
    }

    // ── Starting: the host (D32) ────────────────────────────────────

    #[test]
    fn a_host_with_selinux_is_refused() {
        let sys = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(sys.path().join("fs")).unwrap();
        refuse_selinux(sys.path()).expect("no SELinux: starts");
        std::fs::create_dir_all(sys.path().join("fs/selinux")).unwrap();
        refuse_selinux(sys.path()).expect("selinuxfs directory alone: not enabled");
        std::fs::write(sys.path().join(SELINUX_ENFORCE), b"0").unwrap();
        let e = refuse_selinux(sys.path()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported, "permissive (0) too");
        assert!(e.to_string().contains("SELinux is enabled"), "{e}");
        let gone = sys.path().join("nothing");
        assert!(
            refuse_selinux(&gone).is_err(),
            "no sysfs: cannot tell, refused"
        );
    }

    /// The block log's identity at the Warden's start (D102; W-b, W-c,
    /// W-f (a)): recorded at a first start, the same id says nothing, a
    /// log made anew is paired with and said loudly, and another log that
    /// holds this Warden's Vessels refuses the start and changes nothing.
    #[test]
    fn the_block_log_is_recorded_kept_replaced_or_refused() {
        use taso_blk::client::LogStart;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let root = Dataset::new("taso/vessels").unwrap();
        let start = |id: &str| LogStart {
            id: id.into(),
            cut: 0,
            set_aside: None,
        };
        let (a, b, c) = ("a".repeat(32), "b".repeat(32), "c".repeat(32));
        let none = |_: &Dataset| Ok(false);

        // First start: recorded, and said.
        let said = block_log_at_start(state, &root, &start(&a), none).unwrap();
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("recorded as this Warden's"), "{said:?}");
        assert_eq!(recorded_block_log_id(state).unwrap(), Some(a.clone()));
        // The same log: nothing to say.
        assert!(block_log_at_start(state, &root, &start(&a), none)
            .unwrap()
            .is_empty());

        // A Vessel of this Warden's, by its state directory.
        let vessel = "0123456789abcdef0123456789abcdef";
        std::fs::create_dir(state.join(vessel)).unwrap();
        let its = format!("taso/vessels/v-{vessel}");
        let holds_it = |d: &Dataset| Ok(d.as_str() == its);

        // Another log that holds it: refused, nothing written.
        let e = block_log_at_start(state, &root, &start(&b), holds_it).unwrap_err();
        let e = e.to_string();
        assert!(e.contains(&its), "{e}");
        assert!(
            e.contains(&format!("taso-ctl block-log pair --id {b}")),
            "{e}"
        );
        assert!(e.contains("Nothing was changed"), "{e}");
        assert_eq!(recorded_block_log_id(state).unwrap(), Some(a.clone()));

        // A log made anew (none of its Vessels): paired, and said loudly.
        let said = block_log_at_start(state, &root, &start(&c), none).unwrap();
        assert!(
            said[0].starts_with("THE BLOCK LOG WAS REPLACED"),
            "{said:?}"
        );
        assert!(said[0].contains(&a) && said[0].contains(&c), "{said:?}");
        assert_eq!(recorded_block_log_id(state).unwrap(), Some(c));

        // A file that holds no id is refused, not guessed.
        std::fs::write(state.join(BLOCK_LOG_ID_FILE), "junk\n").unwrap();
        assert!(block_log_at_start(state, &root, &start(&a), none).is_err());
    }

    /// What taso-blkd's start cut or set aside is said in the Warden's
    /// log (D102, D103).
    #[test]
    fn what_the_block_logs_start_found_is_said() {
        use taso_blk::client::{LogAside, LogStart};
        let dir = tempfile::tempdir().unwrap();
        let root = Dataset::new("taso/vessels").unwrap();
        let id = "d".repeat(32);
        write_block_log_id(dir.path(), &id).unwrap();
        let said = block_log_at_start(
            dir.path(),
            &root,
            &LogStart {
                id: id.clone(),
                cut: 41,
                set_aside: Some(LogAside {
                    bytes: 4096,
                    at: 8192,
                    from: 8000,
                    durable: 20000,
                    file: "blk.log.damaged-8000".into(),
                }),
            },
            |_| Ok(false),
        )
        .unwrap();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("cut 41 byte(s)") && said[0].contains("torn tail"));
        assert!(said[1].starts_with("DAMAGE IN THE BLOCK LOG"));
        assert!(said[1].contains("blk.log.damaged-8000") && said[1].contains("4096"));
        assert!(said[1].contains("rebuilt from the store"));
    }

    /// Review G-a: the state directory's generation.  Empty or missing:
    /// marked.  Marked: passes, again and again.  Holding state and no
    /// mark (a pre-break Warden's), or another generation: refused, and
    /// nothing in it changes.  `lost+found` alone is not state.
    #[test]
    fn a_state_dir_from_before_the_break_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let fresh = tmp.path().join("fresh/state");
        check_state_generation(&fresh).unwrap();
        assert_eq!(
            std::fs::read_to_string(fresh.join(STATE_GENERATION_FILE)).unwrap(),
            "3\n"
        );
        std::fs::create_dir(fresh.join("some-vessel")).unwrap();
        check_state_generation(&fresh).unwrap();
        // A pre-break Warden's state: refused by name, left as it was.
        let old = tmp.path().join("old");
        std::fs::create_dir_all(old.join("0a0a0a")).unwrap();
        std::fs::write(old.join("ttl"), b"x").unwrap();
        let e = check_state_generation(&old).unwrap_err().to_string();
        assert!(e.contains("before the format break"), "{e}");
        assert!(!old.join(STATE_GENERATION_FILE).exists(), "nothing written");
        // Another generation.
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join(STATE_GENERATION_FILE), "2\n").unwrap();
        let e = check_state_generation(&other).unwrap_err().to_string();
        assert!(e.contains("generation \"2\""), "{e}");
        // A filesystem's root: lost+found is not state.
        let root = tmp.path().join("root");
        std::fs::create_dir_all(root.join("lost+found")).unwrap();
        check_state_generation(&root).unwrap();
        // Review fix, 2026-11-07: a first start stopped after creating its
        // temporary, before the rename (empty, or partly written): the
        // next start finishes it.  Then a restart is as usual.
        for left in ["", "3"] {
            let cut = tmp.path().join(format!("cut{}", left.len()));
            std::fs::create_dir_all(&cut).unwrap();
            std::fs::write(cut.join(format!("{STATE_GENERATION_FILE}.tmp")), left).unwrap();
            check_state_generation(&cut).unwrap();
            assert_eq!(
                std::fs::read_to_string(cut.join(STATE_GENERATION_FILE)).unwrap(),
                "3\n"
            );
            assert!(!cut.join(format!("{STATE_GENERATION_FILE}.tmp")).exists());
            check_state_generation(&cut).unwrap();
        }
    }

    /// B1, B2: a slot is given back when its holder ends, a panicking
    /// thread included; and the worker hears of it at once.
    #[test]
    fn a_verifier_slot_is_given_back_by_a_panicking_thread() {
        let v = Verifiers::new(2);
        let (a, b) = (v.take().unwrap(), v.take().unwrap());
        assert!(v.take().is_none(), "both slots taken");
        let t = std::thread::spawn(move || {
            let _held = a;
            panic!("an attempt's thread panics");
        });
        assert!(t.join().is_err());
        v.wait(Instant::now() + Duration::from_secs(3600));
        let c = v.take().expect("the panicking thread's slot is back");
        assert!(v.take().is_none());
        drop((b, c));
        assert!(v.take().is_some() && v.take().is_some());
    }

    /// N5a: the waiting list gives the Vessel that has waited longest
    /// among those due and not being worked on, only with a free slot; a
    /// Vessel added again keeps its place and the earlier time; one given
    /// back goes to the end.
    #[test]
    fn the_waiting_list_takes_the_longest_waiting_due_vessel_with_a_slot() {
        let v = Verifiers::new(2);
        let t0 = Instant::now();
        let (a, b, c, d) = ([1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]);
        v.add(c, t0 + Duration::from_secs(10));
        v.add(a, t0 + Duration::from_secs(5));
        v.add(b, t0);
        v.add(a, t0); // again: its place (after c), the earlier time
        let (got, sa) = v.next(t0).unwrap();
        assert_eq!(got, a, "a came before b");
        let (got, sb) = v.next(t0).unwrap();
        assert_eq!(got, b);
        assert!(v.next(t0).is_none(), "no free slot");
        drop(sb);
        assert!(v.next(t0).is_none(), "c is not due yet");
        // b is being worked on: added again, it is not given twice.
        v.add(b, t0);
        assert!(v.next(t0 + Duration::from_secs(9)).is_none());
        v.done(b, None);
        let (got, sb) = v.next(t0).unwrap();
        assert_eq!(got, b, "added while taken: waiting once done");
        // a goes back to the end of the list, due in a second.
        v.done(a, Some(t0 + Duration::from_secs(1)));
        drop(sa);
        v.add(d, t0);
        let ten = t0 + Duration::from_secs(10);
        let (got, sc) = v.next(ten).unwrap();
        assert_eq!(got, c, "c waited longest");
        assert!(v.next(ten).is_none(), "both slots: b's and c's");
        drop((sb, sc));
        let order: Vec<[u8; 16]> = std::iter::from_fn(|| v.next(ten).map(|(id, _)| id)).collect();
        assert_eq!(order, [a, d], "a was given back before d came");
    }

    /// N5a: at the Warden's end, what is due finishes before nothing more
    /// is taken; asked to stop, only what is under way does.
    #[test]
    fn the_waiting_list_settles_due_work_or_stops_at_once() {
        let v = Verifiers::new(2);
        v.add([1; 16], Instant::now());
        let worker = {
            let v = v.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                let (id, slot) = v.next(Instant::now()).unwrap();
                drop(slot);
                v.done(id, None);
            })
        };
        v.settle(true);
        worker.join().unwrap();
        assert!(v.lock().waiting.is_empty(), "the due Vessel was worked on");
        assert!(v.next(Instant::now()).is_none(), "nothing taken after");

        let v = Verifiers::new(2);
        v.add([1; 16], Instant::now());
        v.settle(false);
        assert!(v.next(Instant::now()).is_none(), "stopped: not taken");
        assert_eq!(v.lock().waiting.len(), 1, "left for the next start");
    }

    /// N5a: an attempt that could not start is tried again by itself
    /// unless it was refused for good or stopped at a failpoint.
    #[test]
    fn only_a_start_failure_that_may_pass_is_tried_again() {
        use crate::attempt::AttemptError as A;
        use crate::submit::SubmitError as S;
        assert!(start_retries(&A::Submit(S::NotInLog)));
        assert!(start_retries(&A::Submit(S::Pack(
            crate::pack::PackError::Io(std::io::Error::other("store down"))
        ))));
        assert!(!start_retries(&A::Failpoint(
            "verify.before_started_accept"
        )));
        assert!(!start_retries(&A::Submit(S::Stopped("x"))));
        assert!(!start_retries(&A::Submit(S::Refused(
            taso_core::coordlog::Final::StaleEpoch
        ))));
    }

    /// Review fix B-a: after an attempt ends Interrupted here, the next
    /// waits 1, 5, then 25 minutes (and 25 after that); a Candidate never
    /// interrupted here does not wait.
    #[test]
    fn reruns_wait_one_five_then_twenty_five_minutes() {
        let r = Reruns::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let t0 = Instant::now();
        assert_eq!(r.not_before(a, t0), None);
        let mut now = t0;
        for minutes in [1u64, 5, 25, 25] {
            r.interrupted(a, now);
            let wait = Duration::from_secs(minutes * 60);
            assert_eq!(r.not_before(a, now), Some(now + wait), "{minutes}");
            assert_eq!(
                r.not_before(a, now + wait - Duration::from_secs(1)),
                Some(now + wait)
            );
            assert_eq!(r.not_before(a, now + wait), None, "due at {minutes}");
            now += wait;
        }
        assert_eq!(r.not_before(b, now), None, "another Candidate");
    }

    #[test]
    fn this_host_passes_the_selinux_check() {
        // The tests run on a supported host (the test VM, CI); if this
        // fails, every Node::new test fails for the same reason.
        refuse_selinux(Path::new("/sys")).unwrap();
    }

    // ── Starting: run directory and sweep ───────────────────────────

    #[test]
    fn a_run_dir_is_claimed_once_and_released_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path().join("run/taso");
        let first = claim_run_dir(&run).unwrap();
        assert_eq!(first.path(), run.join(RUN_LOCK));
        let e = claim_run_dir(&run).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(
            e.to_string().contains("held by another taso-wardend"),
            "{e}"
        );
        // Still refused while the first is held; free once it is dropped.
        assert!(claim_run_dir(&run).is_err());
        drop(first);
        let again = claim_run_dir(&run).unwrap();
        // Another run directory is independent.
        let _other = claim_run_dir(&tmp.path().join("run/other")).unwrap();
        drop(again);
    }

    /// A run directory released while another thread spawns processes may
    /// still be held for a moment by a child between fork and exec;
    /// claiming it again must not be refused for that (found on the test VM
    /// 2026-10-23: the node tests run in parallel, spawning processes,
    /// and a second Node of one test was refused its own run directory).
    #[test]
    fn a_run_dir_released_while_processes_spawn_is_claimed_again() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let tmp = tempfile::tempdir().unwrap();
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
        let (mut claims, mut refused) = (0u64, 0u64);
        let t = std::time::Instant::now();
        while spawned.load(Ordering::Relaxed) < 300 && t.elapsed() < Duration::from_secs(10) {
            match claim_run_dir(tmp.path()) {
                Ok(lock) => drop(lock),
                Err(_) => refused += 1,
            }
            claims += 1;
        }
        stop.store(true, Ordering::Relaxed);
        spawner.join().unwrap();
        assert!(spawned.load(Ordering::Relaxed) >= 300);
        assert_eq!(refused, 0, "{refused} of {claims} claims refused");
    }

    /// Audit 2026-11-09, A1: the TTL pass keeps a sanctioned Vessel on the
    /// coordinator's word.  It used to look for the commit's record in the
    /// Vessel's local log, and purged the Vessel once pruning had removed
    /// it.
    #[test]
    fn the_ttl_pass_keeps_a_sanctioned_vessel_on_the_coordinators_word() {
        use taso_core::coordlog::{ChronicleView, Head};
        let view = |retired, sanctioned| ChronicleView {
            epoch: taso_core::envelope::Epoch::FIRST,
            head: Head {
                pos: 9,
                digest: taso_core::envelope::HashVal::GENESIS,
            },
            retired,
            sanctioned,
            pending: None,
            accepted: Vec::new(),
            holds: Vec::new(),
        };
        let ttl = Duration::from_secs(30);
        let long_ago = || Ok(100);
        let never = || -> Result<u64, String> { panic!("the TTL start is not read") };
        // Past its TTL and not sanctioned: purged.
        let due = ttl_reason(false, Some(&view(false, false)), 1000, ttl, long_ago).unwrap();
        assert!(due.unwrap().contains("has passed"));
        // Sanctioned: kept, however old, and nothing local is read.
        assert_eq!(
            ttl_reason(false, Some(&view(false, true)), 1000, ttl, never).unwrap(),
            None
        );
        // A purge committed before is finished, sanctioned or not (an
        // operator's purge of a sanctioned Vessel is allowed).
        let fin = ttl_reason(false, Some(&view(true, true)), 1000, ttl, never).unwrap();
        assert!(fin.unwrap().contains("finishing"));
        // Ended: nothing to do.  Young: not yet.
        assert_eq!(ttl_reason(true, None, 1000, ttl, never).unwrap(), None);
        assert_eq!(
            ttl_reason(false, Some(&view(false, false)), 120, ttl, long_ago).unwrap(),
            None
        );
    }

    #[test]
    fn a_held_lock_is_not_stolen_by_a_leftover_file() {
        // The lock file stays after its holder exits; only the flock counts.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(RUN_LOCK), b"left by a dead daemon").unwrap();
        let held = claim_run_dir(tmp.path()).unwrap();
        assert!(claim_run_dir(tmp.path()).is_err());
        drop(held);
    }

    #[test]
    fn a_node_claims_its_run_dir_before_anything_else() {
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path().join("run");
        let store = tmp.path().join("store");
        let mut v: Value = serde_json::from_str(GOOD).unwrap();
        v["run_dir"] = run.to_string_lossy().into();
        v["store"] = store.to_string_lossy().into();
        let config = Config::parse(&v.to_string()).unwrap();
        let coord: Arc<dyn Coord> =
            Arc::new(crate::coordinator::Coordinator::open(tmp.path().join("c.redb")).unwrap());
        let _held = claim_run_dir(&run).unwrap();
        let pool = BlkPool::new("/nonexistent/blk.sock", &store, tmp.path().join("spool"));
        let e = Node::new(config, coord, pool)
            .err()
            .expect("a held run directory is refused");
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(
            e.to_string().starts_with("claiming the run directory: "),
            "{e}"
        );
        // Refused before the sweep (no runc root) and before the store.
        assert!(!run.join("runc").exists());
        assert!(!store.exists());
    }

    struct Scripted(
        std::cell::RefCell<Vec<(bool, String, String)>>,
        std::cell::RefCell<Vec<Vec<String>>>,
    );
    impl RuncRunner for Scripted {
        fn run(&self, args: &[String]) -> io::Result<(bool, String, String)> {
            self.1.borrow_mut().push(args.to_vec());
            Ok(self.0.borrow_mut().remove(0))
        }
    }
    fn scripted(replies: &[(bool, &str, &str)]) -> Runc<Scripted> {
        Runc::new(Scripted(
            std::cell::RefCell::new(
                replies
                    .iter()
                    .map(|(a, b, c)| (*a, b.to_string(), c.to_string()))
                    .collect(),
            ),
            Default::default(),
        ))
    }

    #[test]
    fn sweep_stale_removes_everything_or_refuses_naming_what_stayed() {
        let clean = scripted(&[
            (true, r#"[{"id":"taso-a","status":"running"}]"#, ""),
            (true, "", ""),
        ]);
        assert_eq!(
            sweep_stale(&clean).unwrap().deleted,
            vec!["taso-a".to_string()]
        );

        let empty = scripted(&[(true, "null", "")]);
        assert_eq!(sweep_stale(&empty).unwrap(), Swept::default());

        let stuck = scripted(&[
            (
                true,
                r#"[{"id":"taso-a","status":"running"},{"id":"taso-b","status":"running"}]"#,
                "",
            ),
            (false, "", "unable to kill: device busy\n"),
            (true, "", ""),
        ]);
        let e = sweep_stale(&stuck).unwrap_err().to_string();
        assert!(
            e.contains("taso-a (runc delete --force taso-a: unable to kill: device busy)"),
            "{e}"
        );
        assert!(!e.contains("taso-b"), "{e}");

        let unreadable = scripted(&[(false, "", "permission denied")]);
        assert!(sweep_stale(&unreadable)
            .unwrap_err()
            .to_string()
            .contains("permission denied"));
    }

    const GOOD: &str = r#"{
        "warden": 1,
        "coordinator": { "local": "/var/lib/taso/coord.redb", "serve": "/run/taso/coord.sock" },
        "root": "taso/vessel",
        "storage": { "blk": { "socket": "/run/taso-blk.sock", "mounts": "/srv/taso", "spool": "/var/lib/taso-blk/spool" } },
        "state_dir": "/var/lib/taso/state",
        "store": "/srv/taso/store",
        "run_dir": "/run/taso",
        "runtime": {
            "rootfs": "/srv/taso/rootfs",
            "host_uid_base": 200000,
            "landlock_shim": "/usr/lib/taso/landlock",
            "args": ["/usr/bin/agent", "--serve"],
            "memory_bytes": 268435456,
            "pids": 64
        },
        "quiescence": ["state.db"],
        "vessels": [
            { "namespace": "01010101010101010101010101010101", "subject": "a", "uid_slot": 0 },
            { "namespace": "01010101010101010101010101010101", "subject": "b", "takeover": {"holder": 2, "epoch": 5}, "uid_slot": 7 }
        ]
    }"#;

    /// P4 file 6c (D57, D58): the node's `"sanction"`, a Vessel's
    /// `"verifier"` and `"candidate"`, and what each needs.
    #[test]
    fn purge_entries() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            f(&mut v);
            Config::parse(&v.to_string())
        };
        assert_eq!(with(&|_| {}).unwrap().purge, None, "never, by default");
        let c = with(&|v| v["purge"] = serde_json::json!({"ttl_seconds": 30})).unwrap();
        assert_eq!(
            c.purge,
            Some(PurgeConf {
                ttl: Duration::from_secs(30),
                recheck: Duration::from_secs(3600)
            })
        );
        let c =
            with(&|v| v["purge"] = serde_json::json!({"ttl_seconds": 30, "recheck_seconds": 2}))
                .unwrap();
        assert_eq!(c.purge.unwrap().recheck, Duration::from_secs(2));
        for (bad, why) in [
            (serde_json::json!({}), "is needed"),
            (serde_json::json!({"ttl_seconds": 0}), "at least 1"),
            (serde_json::json!({"ttl": 5}), "unknown key"),
        ] {
            let e = with(&|v| v["purge"] = bad.clone()).unwrap_err();
            assert!(e.0.contains(why), "{e}");
        }
    }

    #[test]
    fn decider_entries() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            f(&mut v);
            Config::parse(&v.to_string())
        };
        let c = with(&|_| {}).unwrap();
        assert_eq!(
            c.decider,
            crate::decidesrv::DeciderConf::defaults(&c.run_dir),
            "the defaults"
        );
        assert_eq!(c.decider.socket, c.run_dir.join("decide/decide.sock"));
        assert_eq!(
            (c.decider.max_frame_bytes, c.decider.max_connections),
            (1 << 20, 8)
        );
        let c = with(&|v| {
            v["decider"] = serde_json::json!({"socket": "/run/d/s", "max_frame_bytes": 4096, "max_connections": 2})
        })
        .unwrap();
        assert_eq!(
            (
                c.decider.socket.as_path(),
                c.decider.max_frame_bytes,
                c.decider.max_connections
            ),
            (Path::new("/run/d/s"), 4096, 2)
        );
        for (bad, why) in [
            (serde_json::json!({"sock": "/x"}), "unknown key"),
            (serde_json::json!({"socket": "rel"}), "absolute"),
            (serde_json::json!({"max_connections": 0}), "at least 1"),
            (
                serde_json::json!({"max_frame_bytes": 16_777_217u64}),
                "at most",
            ),
        ] {
            let e = with(&|v| v["decider"] = bad.clone()).unwrap_err();
            assert!(e.0.contains(why), "{e}");
        }
    }

    #[test]
    fn sanction_verifier_and_candidate_entries() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            f(&mut v);
            Config::parse(&v.to_string())
        };
        let full = |v: &mut Value| {
            v["sanction"] = serde_json::json!({"classmap": "/etc/taso/map.toml"});
            v["vessels"][0]["verifier"] = serde_json::json!({"template": "checks@2", "config": "/etc/taso/v.toml", "version": 3});
            v["vessels"][0]["candidate"] =
                serde_json::json!({"seal": "last", "exclude": ["Scratch"]});
        };
        let c = with(&full).unwrap();
        let s = c.sanction.unwrap();
        assert_eq!(s.classmap, PathBuf::from("/etc/taso/map.toml"));
        assert_eq!(
            s.allowed_exclude,
            [PathClass::Scratch].into(),
            "the default"
        );
        let vf = c.vessels[0].verifier.as_deref().unwrap();
        assert_eq!(
            vf.template,
            TemplateRef::Named {
                name: "checks".into(),
                version: 2
            }
        );
        assert_eq!(
            (vf.config.as_path(), vf.version),
            (Path::new("/etc/taso/v.toml"), 3)
        );
        let k = c.vessels[0].candidate.as_deref().unwrap();
        assert_eq!(
            (k.seal, k.exclude.clone()),
            (SealAt::Last, [PathClass::Scratch].into())
        );
        // A Seal by lsn, nothing dropped.
        let c = with(&|v| {
            full(v);
            v["vessels"][0]["candidate"] = serde_json::json!({"seal": 7});
        })
        .unwrap();
        let k = c.vessels[0].candidate.as_deref().unwrap();
        assert_eq!((k.seal, k.exclude.len()), (SealAt::At(Lsn::new(7)), 0));
        let refused = |f: &dyn Fn(&mut Value), says: &str| {
            let e = with(f).unwrap_err().0;
            assert!(e.contains(says), "{says}: {e}");
        };
        refused(
            &|v| {
                full(v);
                v["vessels"][0].as_object_mut().unwrap().remove("verifier");
            },
            "needs its \"verifier\"",
        );
        refused(
            &|v| {
                full(v);
                v.as_object_mut().unwrap().remove("sanction");
            },
            "the node's \"sanction\"",
        );
        refused(
            &|v| {
                full(v);
                v["vessels"][0]["candidate"]["exclude"] = serde_json::json!(["Source"]);
            },
            "not within",
        );
        refused(
            &|v| {
                full(v);
                v["sanction"]["allowed_exclude"] = serde_json::json!(["Scratch", "Scratch"]);
            },
            "listed twice",
        );
        refused(
            &|v| {
                full(v);
                v["sanction"]["allowed_exclude"] = serde_json::json!(["Structural"]);
            },
            "is not a class",
        );
        refused(
            &|v| {
                full(v);
                v["vessels"][0]["verifier"]["template"] = "checks".into();
            },
            "verifier.template",
        );
        refused(
            &|v| {
                full(v);
                v["vessels"][0]["candidate"]["seal"] = 0.into();
            },
            "positive lsn",
        );
        refused(
            &|v| {
                full(v);
                v["sanction"]["extra"] = 1.into();
            },
            "sanction",
        );
    }

    /// Audit 2026-11-09, a Vessel entry was read without refusing the
    /// keys the Warden does not know: `"effect": "hold"` (for
    /// `"effects"`) was accepted and the Vessel did not hold.
    #[test]
    fn a_vessel_entry_refuses_a_key_it_does_not_know() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            f(&mut v);
            Config::parse(&v.to_string())
        };
        // Control: the key spelt right is read.
        let c = with(&|v| v["vessels"][0]["effects"] = "hold".into()).unwrap();
        assert_eq!(c.vessels[0].effects, Some(EffectsConf::Hold));
        let mut passed = Vec::new();
        for (key, value) in [
            ("effect", serde_json::json!("hold")),
            ("tempalte", serde_json::json!("base@1")),
            ("uid-slot", serde_json::json!(3)),
        ] {
            match with(&|v| v["vessels"][0][key] = value.clone()) {
                Ok(c) => passed.push(format!(
                    "{key:?} accepted: effects {:?}, template {:?}",
                    c.vessels[0].effects, c.vessels[0].template
                )),
                Err(e) => assert!(
                    e.0.contains(&format!("\"vessel\": unknown key {key:?}")),
                    "{}",
                    e.0
                ),
            }
        }
        assert!(passed.is_empty(), "{passed:#?}");
        // Every key the Warden does read in a Vessel entry is still read.
        let c = with(&|v| {
            v["runtime"]["template_slot"] = 9.into();
            v["sanction"] = serde_json::json!({"classmap": "/etc/taso/map.toml"});
            v["vessels"][0] = serde_json::json!({
                "namespace": "01".repeat(16), "subject": "a", "uid_slot": 0,
                "takeover": null, "restart": "always", "runtime": {"pids": 8},
                "verifier": {"template": "checks@2", "config": "/etc/taso/v.toml", "version": 3},
                "candidate": {"seal": "last"}, "template": "base@1",
                "effects": "hold", "promote": {"child": "a-fork-1"},
                "forks": {"slots": [3]}
            });
            v["vessels"][1]["fork"] = serde_json::json!({"parent": "a"});
        });
        assert!(c.is_ok(), "{:?}", c.err().map(|e| e.0));
    }

    /// A subject in the file is held to the length a Vessel resource's
    /// is: the longest fork name the session accepts in a `Promote` is
    /// made from it.
    #[test]
    fn a_subject_longer_than_a_resource_may_have_is_refused() {
        let with = |n: usize| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            v["vessels"][0]["subject"] = "s".repeat(n).into();
            Config::parse(&v.to_string())
        };
        assert!(with(MAX_SUBJECT).is_ok());
        let e = with(MAX_SUBJECT + 1).unwrap_err();
        assert!(e.0.contains("\"subject\" is 257 bytes"), "{}", e.0);
        // The longest name a fork of the longest subject is given fits
        // what the session accepts.
        let longest = format!("{}-fork-{}", "s".repeat(MAX_SUBJECT), u32::MAX);
        assert!(longest.len() <= crate::field::MAX_CHILD_NAME);
    }

    /// Audit 2026-11-09, `"sanction": null` counted as the node's
    /// sanction: a Vessel's `"candidate"` was accepted on a node that has
    /// none.
    #[test]
    fn a_candidate_needs_a_sanction_that_is_not_null() {
        let mut v: Value = serde_json::from_str(GOOD).unwrap();
        v["sanction"] = Value::Null;
        v["vessels"][0]["verifier"] =
            serde_json::json!({"template": "checks@2", "config": "/etc/taso/v.toml", "version": 3});
        v["vessels"][0]["candidate"] = serde_json::json!({"seal": "last", "exclude": []});
        match Config::parse(&v.to_string()) {
            Err(e) => assert!(e.0.contains("the node's \"sanction\""), "{}", e.0),
            Ok(c) => panic!(
                "accepted: sanction {:?}, vessel candidate {:?}",
                c.sanction, c.vessels[0].candidate
            ),
        }
    }

    /// P4 file 5f: `runtime.template_slot` is reserved and a Vessel's
    /// `"template"` names an exact Template (D50, D53).
    #[test]
    fn template_slot_and_template_entries() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            f(&mut v);
            Config::parse(&v.to_string())
        };
        let c = with(&|v| {
            v["runtime"]["template_slot"] = 9.into();
            v["vessels"][0]["template"] = "acme-base@3".into();
            v["vessels"][1]["template"] = "ab".repeat(16).into();
        })
        .unwrap();
        assert_eq!(c.runtime.template_slot, Some(9));
        assert_eq!(c.runtime.template_base(), Some(200_000 + 9 * ID_RANGE));
        assert_eq!(
            c.vessels[0].template.as_deref(),
            Some(&TemplateRef::Named {
                name: "acme-base".into(),
                version: 3
            })
        );
        assert_eq!(
            c.vessels[1].template.as_deref(),
            Some(&TemplateRef::Id(ChronicleId::from_bytes([0xab; 16])))
        );
        // Not set: no Template range, and no Template birth.
        assert_eq!(with(&|_| {}).unwrap().runtime.template_base(), None);
        let refused = |f: &dyn Fn(&mut Value), says: &str| {
            let e = with(f).unwrap_err().0;
            assert!(e.contains(says), "{e}");
        };
        refused(
            &|v| v["vessels"][0]["template"] = "acme-base@3".into(),
            "needs runtime.template_slot",
        );
        refused(
            &|v| {
                v["runtime"]["template_slot"] = 9.into();
                v["vessels"][0]["template"] = "acme-base".into();
            },
            "\"template\"",
        );
        refused(
            &|v| {
                v["runtime"]["template_slot"] = 9.into();
                v["vessels"][0]["template"] = 3.into();
            },
            "\"template\" must be",
        );
        refused(
            &|v| {
                v["runtime"]["template_slot"] = 9.into();
                v["vessels"][1]["template"] = "acme-base@3".into();
                v["vessels"][1]["fork"] = serde_json::json!({"parent": "a"});
            },
            "exclude each other",
        );
        // The Template range is no Vessel's and no fork's.
        refused(
            &|v| v["runtime"]["template_slot"] = 7.into(),
            "share uid_slot 7",
        );
        refused(
            &|v| {
                v["runtime"]["template_slot"] = 9.into();
                v["vessels"][0]["forks"] = serde_json::json!({"slots": [9]});
            },
            "fork slot 9 is also",
        );
        refused(
            &|v| v["runtime"]["template_slot"] = u64::from(u32::MAX).into(),
            "does not fit",
        );
    }

    /// A Template-born Vessel's files are the Template range's: they
    /// count for no slot in the guard's seed; another Vessel's files there
    /// count as usual; a layer's dataset is no Vessel's and no warning.
    #[test]
    fn held_on_counts_a_template_born_vessels_template_files_for_no_slot() {
        use crate::template::LAYER_LSN;
        let e = vessel_env();
        let t = ChronicleId::from_bytes([0x77; 16]);
        let key = taso_core::envelope::HashVal::from_bytes([0x1A; 32]);
        let layer = e.host.layer_dataset(t);
        e.host.pool.put_snapshot(layer.as_str(), LAYER_LSN, key);
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("store")).unwrap();
        let store: SharedStore = Arc::new(LocalStore::new(dir.path().join("store")));
        let tb = vessel_id(ns(1), b"tb");
        let packs = Packs::new(store, crate::ship::NoSend, "p", tb).unwrap();
        let birth = TemplateBirth {
            template_id: t,
            layer_key: key,
            asked: None,
        };
        // Stopped before its Birth: its local log has the Lineage.
        let r = e
            .host
            .born_from_template(ns(1), b"tb", &birth, &packs, &|p| {
                if p == "birth.before_accept" {
                    Err(VesselError::Failpoint(p))
                } else {
                    Ok(())
                }
            });
        assert!(matches!(r, Err(VesselError::Failpoint(_))), "{:?}", r.err());
        let (void, _) = e.host.ensure(ns(1), b"void").unwrap();
        let void = void.id();
        let state = e.host.dir_for(tb).parent().unwrap().to_path_buf();
        let tbase = 200_000 + 9 * ID_RANGE;
        let attempt_ds = crate::attempt::candidate_dataset(
            &e.host.root,
            taso_core::envelope::HashVal::from_bytes([3; 32]),
        );
        let pool = HoldTable(vec![
            (layer.clone(), vec![tbase]),
            (attempt_ds, vec![tbase]),
            (e.host.dataset_for(tb), vec![0, tbase, tbase + 5]),
            (e.host.dataset_for(void), vec![tbase]),
        ]);
        let root = Dataset::new("taso/vessels").unwrap();
        let (held, warnings) = held_on(&pool, &root, 200_000, Some(9), &state).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            held.len(),
            2,
            "the layer and the attempt's /candidate are no Vessel's"
        );
        let by = |k: ChronicleId| held.iter().find(|h| h.key == *k.as_bytes()).unwrap();
        assert_eq!(by(tb).slots, [].into());
        assert_eq!(by(tb).parent, None);
        assert_eq!(by(void).slots, [9].into(), "not born from a Template");
        // Without a Template range, those files are slot 9's like any.
        let (held, _) = held_on(&pool, &root, 200_000, None, &state).unwrap();
        let tbh = held.iter().find(|h| h.key == *tb.as_bytes()).unwrap();
        assert_eq!(tbh.slots, [9].into());
    }

    /// P4 file 5h (found on the test VM): a birth stopped after its clone
    /// leaves a dataset of the Template range and no Lineage yet.  Its
    /// files count for no slot, as a Template-born Vessel's, because the
    /// dataset is a clone of a layer under the root; a dataset with no
    /// Lineage that is not such a clone counts as before.
    /// F4: a fork stopped after its clone, before its Lineage record, is
    /// the interrupted fork of the Vessel whose Seal it was cloned from:
    /// one lineage with it, so the guard runs the parent (it refused both:
    /// "uid slot 1 also owns another Vessel's files ... of another lineage").
    #[test]
    fn held_on_takes_a_clone_of_a_vessels_seal_without_lineage_as_its_fork() {
        let state = tempfile::tempdir().unwrap();
        let root = Dataset::new("t/v").unwrap();
        let vc = Config::parse(GOOD).unwrap().vessels[0].clone();
        let p: String = vc
            .id()
            .as_bytes()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        let c = "cc".repeat(16);
        let range = 200_000 + vc.uid_slot * ID_RANGE;
        let vp = Dataset::new(&format!("t/v/v-{p}")).unwrap();
        let vchild = Dataset::new(&format!("t/v/v-{c}")).unwrap();
        // The child: cloned from the parent's Seal at lsn 5, files in the
        // parent's range (option b), no Lineage record (no local Chronicle).
        let pool = CloneTable(
            HoldTable(vec![
                (vp.clone(), vec![0, range]),
                (vchild.clone(), vec![0, range]),
            ]),
            vec![(vchild, (vp, Lsn::new(5)))],
        );
        let (held, warnings) = held_on(&pool, &root, 200_000, None, state.path()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let by = |k: &str| {
            held.iter()
                .find(|h| h.key == key_of_hex(k).unwrap())
                .unwrap()
        };
        assert_eq!(
            by(&c).parent,
            key_of_hex(&p),
            "the interrupted fork's parent"
        );
        assert_eq!(by(&p).parent, None);
        let rt = Config::parse(GOOD).unwrap().runtime;
        let admitted = crate::source::Guard::seeded(rt, held).admit(vec![vc]);
        assert!(
            admitted.refused.is_empty(),
            "one lineage in its slot: the parent runs ({:?})",
            admitted.refused
        );
    }

    #[test]
    fn held_on_counts_a_clone_of_a_layer_without_lineage_as_template_born() {
        let state = tempfile::tempdir().unwrap();
        let root = Dataset::new("t/v").unwrap();
        let tbase = 200_000 + 9 * ID_RANGE;
        let (a, b) = ("aa".repeat(16), "bb".repeat(16));
        let va = Dataset::new(&format!("t/v/v-{a}")).unwrap();
        let vb = Dataset::new(&format!("t/v/v-{b}")).unwrap();
        let layer = Dataset::new(&format!("t/v/t-{}", "77".repeat(16))).unwrap();
        let elsewhere = Dataset::new(&format!("t/w/t-{}", "77".repeat(16))).unwrap();
        let pool = |origin_of_b: Dataset| {
            CloneTable(
                HoldTable(vec![
                    (va.clone(), vec![0, tbase]),
                    (vb.clone(), vec![0, tbase]),
                ]),
                vec![
                    (va.clone(), (layer.clone(), Lsn::new(1))),
                    (vb.clone(), (origin_of_b, Lsn::new(1))),
                ],
            )
        };
        let (held, warnings) =
            held_on(&pool(elsewhere), &root, 200_000, Some(9), state.path()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let by = |k: &str| {
            held.iter()
                .find(|h| h.key == key_of_hex(k).unwrap())
                .unwrap()
        };
        assert_eq!(by(&a).slots, [].into(), "a clone of a layer under the root");
        assert_eq!(by(&b).slots, [9].into(), "a clone of something else");
        // Without a Template range, those files are slot 9's like any.
        let (held, _) = held_on(&pool(layer.clone()), &root, 200_000, None, state.path()).unwrap();
        assert!(held.iter().all(|h| h.slots == [9].into()));
        let layer = Dataset::new(&format!("t/v/t-{}", "77".repeat(16))).unwrap();
        // The guard then admits that Vessel's entry in its own slot (12),
        // where before it was "fixed" to slot 9 and refused.
        let mut vc = Config::parse(GOOD).unwrap().vessels[0].clone();
        vc.uid_slot = 12;
        let id_hex: String = vc
            .id()
            .as_bytes()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        let leftover = Dataset::new(&format!("t/v/v-{id_hex}")).unwrap();
        let pool = CloneTable(
            HoldTable(vec![(leftover.clone(), vec![0, tbase])]),
            vec![(leftover, (layer, Lsn::new(1)))],
        );
        let (held, _) = held_on(&pool, &root, 200_000, Some(9), state.path()).unwrap();
        assert_eq!(held[0].slots, [].into());
        let rt = RuntimeConf {
            template_slot: Some(9),
            ..Config::parse(GOOD).unwrap().runtime
        };
        let admitted = crate::source::Guard::seeded(rt, held).admit(vec![vc]);
        assert!(admitted.refused.is_empty(), "{:?}", admitted.refused);
    }

    /// The failpoints a node may stop a Template birth at are §10.2's.
    #[test]
    fn birth_failpoints_are_the_specs() {
        assert_eq!(
            BIRTH_FAILPOINTS,
            [
                "layer.after_build_put",
                "layer.before_shipped_accept",
                "layer.after_shipped_accept",
                "layer.after_receive",
                "birth.after_clone",
                "birth.after_lineage_append",
                "birth.before_accept",
            ]
        );
    }

    /// V4b (V-c (ii)): the block log is the one storage.  The retired
    /// storage's value is refused like any other, and so is its
    /// `batched_snapshots` key, so an old config stops at parse instead
    /// of running on the wrong storage.
    #[test]
    fn storage_is_the_block_log_and_zfs_is_refused() {
        let with = |storage: Value| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            v["storage"] = storage;
            Config::parse(&v.to_string())
        };
        let blk = serde_json::json!({"blk": {"socket": "/run/b.sock", "mounts": "/srv/b", "spool": "/var/lib/b"}});
        assert_eq!(
            with(blk).unwrap().storage,
            StorageConf {
                socket: "/run/b.sock".into(),
                mounts: "/srv/b".into(),
                spool: "/var/lib/b".into(),
                local_seals: DEFAULT_LOCAL_SEALS,
            }
        );
        // S-c, R-b (a): local_seals, at least 4.
        let n = |k: Value| {
            let mut b = serde_json::json!({"blk": {"socket": "/run/b.sock", "mounts": "/srv/b", "spool": "/var/lib/b"}});
            b["blk"]["local_seals"] = k;
            with(b).map(|c| c.storage.local_seals)
        };
        assert_eq!(n(serde_json::json!(4)).unwrap(), 4);
        assert_eq!(n(serde_json::json!(64)).unwrap(), 64);
        for bad in [
            serde_json::json!(3),
            serde_json::json!(0),
            serde_json::json!("16"),
        ] {
            assert!(n(bad.clone()).is_err(), "{bad}");
        }
        let mut none: Value = serde_json::from_str(GOOD).unwrap();
        none.as_object_mut().unwrap().remove("storage");
        let e = Config::parse(&none.to_string()).unwrap_err().to_string();
        assert!(
            e.contains("\"storage\" is required"),
            "no default storage: {e}"
        );
        let e = with(serde_json::json!("zfs")).unwrap_err().to_string();
        assert!(e.contains("\"storage\" must be {\"blk\""), "{e}");
        for bad in [
            serde_json::json!("blk"),
            serde_json::json!("btrfs"),
            serde_json::json!({"zfs": {}}),
            serde_json::json!({"blk": {"socket": "/s", "mounts": "/", "spool": "/p"}}),
            serde_json::json!({"blk": {"socket": "s", "mounts": "/m", "spool": "/p"}}),
            serde_json::json!({"blk": {"socket": "/s", "mounts": "/m"}}),
            serde_json::json!({"blk": {"socket": "/s", "mounts": "/m", "spool": "/p", "extra": 1}}),
            serde_json::json!({"blk": {}, "zfs": {}}),
        ] {
            assert!(with(bad.clone()).is_err(), "{bad}");
        }
        for batched in [true, false] {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            v["batched_snapshots"] = batched.into();
            let e = Config::parse(&v.to_string()).unwrap_err().to_string();
            assert!(
                e.contains("unknown key \"batched_snapshots\""),
                "{batched}: {e}"
            );
        }
    }

    /// `store.orphan_grace`: 24 h unless set, at least an hour.
    #[test]
    fn the_orphan_grace_is_a_day_or_at_least_an_hour() {
        let with = |s: Option<u64>| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            if let Some(s) = s {
                v["orphan_grace_seconds"] = s.into();
            }
            Config::parse(&v.to_string())
        };
        assert_eq!(
            with(None).unwrap().orphan_grace,
            Duration::from_secs(86_400)
        );
        assert_eq!(
            with(Some(3600)).unwrap().orphan_grace,
            Duration::from_secs(3600)
        );
        let e = with(Some(3599)).unwrap_err().to_string();
        assert!(
            e.contains("\"orphan_grace_seconds\" must be at least 3600"),
            "{e}"
        );
    }

    /// R2a: the quarantine is set on a local coordinator, within its
    /// bounds; a remote one is configured where it runs, so what only a
    /// local coordinator uses is refused, never ignored.
    #[test]
    fn the_quarantine_is_a_local_coordinators_within_its_bounds() {
        let with = |c: Value| {
            let mut v: Value = serde_json::from_str(GOOD).unwrap();
            v["coordinator"] = c;
            Config::parse(&v.to_string())
        };
        let q = |c: Config| match c.coordinator {
            CoordConf::Local {
                deleted_quarantine, ..
            } => deleted_quarantine,
            other => panic!("{other:?}"),
        };
        let local = |s: u64| serde_json::json!({"local": "/var/lib/taso/c.redb", "deleted_quarantine_seconds": s});
        assert_eq!(q(with(local(600)).unwrap()), 600);
        assert_eq!(q(with(local(30 * 86400)).unwrap()), 30 * 86400);
        // R3-01: 60 s was the old minimum, twice a request's timeout.
        for s in [0, 59, 60, 599, 30 * 86400 + 1] {
            let e = with(local(s)).unwrap_err().to_string();
            assert!(e.contains("store.deleted_quarantine must be"), "{s}: {e}");
        }
        for (k, val) in [
            ("serve", serde_json::json!("/run/c.sock")),
            ("deleted_quarantine_seconds", serde_json::json!(600)),
        ] {
            let mut c = serde_json::json!({"remote": "/run/c.sock"});
            c[k] = val;
            let e = with(c).unwrap_err().to_string();
            assert!(e.contains("for a local coordinator only"), "{k}: {e}");
        }
    }

    #[test]
    fn a_good_config_parses() {
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.warden, WardenId::new(1));
        assert_eq!(
            c.coordinator,
            CoordConf::Local {
                path: "/var/lib/taso/coord.redb".into(),
                serve: Some("/run/taso/coord.sock".into()),
                deleted_quarantine: crate::coordinator::DELETED_QUARANTINE,
            }
        );
        assert_eq!(c.storage.mounts, Path::new("/srv/taso"));
        assert_eq!(c.prefix, "vessels");
        assert_eq!(
            c.runtime.landlock_shim.as_deref(),
            Some("/usr/lib/taso/landlock")
        );
        assert_eq!(
            (c.runtime.memory_bytes, c.runtime.pids),
            (Some(256 << 20), Some(64))
        );
        assert_eq!(c.vessels.len(), 2);
        assert_eq!(c.vessels[0].namespace, Namespace::from_bytes([1; 16]));
        assert_eq!(c.vessels[0].takeover, None);
        assert_eq!(
            c.vessels[1].takeover,
            Some(TakeOver {
                holder: WardenId::new(2),
                epoch: Epoch::new(5)
            })
        );
        let uids: Vec<_> = c.vessels.iter().map(|v| v.host_uid(&c.runtime)).collect();
        assert_eq!(
            uids,
            vec![Some(200_000), Some(200_000 + 7 * 65_536)],
            "one 65536-id range per slot"
        );
        assert_eq!(c.quiescence, vec!["state.db".to_string()]);
        assert_eq!(c.store, StoreConf::Local("/srv/taso/store".into()));
        let s3 = with(|v| {
            v["store"] = serde_json::json!({ "s3": {
                "endpoint": "http://10.0.0.2:3900", "bucket": "taso",
                "access_key_id": "GK1", "secret_key_file": "/etc/taso/s3.secret" } })
        })
        .unwrap();
        assert_eq!(
            s3.store,
            StoreConf::S3 {
                endpoint: "http://10.0.0.2:3900".into(),
                region: "garage".into(),
                bucket: "taso".into(),
                access_key_id: "GK1".into(),
                secret_key_file: "/etc/taso/s3.secret".into(),
                ca_file: None,
                plaintext: false,
            }
        );
        // Review fix M4: "plaintext" read as given.
        let yes = with(|v| {
            v["store"] = serde_json::json!({ "s3": {
                "endpoint": "http://10.0.0.2:3900", "bucket": "taso", "plaintext": true,
                "access_key_id": "GK1", "secret_key_file": "/etc/taso/s3.secret" } })
        })
        .unwrap();
        assert!(matches!(
            yes.store,
            StoreConf::S3 {
                plaintext: true,
                ..
            }
        ));
    }

    #[test]
    fn stores_open_and_secrets_come_from_their_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(StoreConf::Local(dir.path().into()).open().is_ok());
        let s3 = |file: PathBuf| StoreConf::S3 {
            endpoint: "http://127.0.0.1:1".into(),
            region: "garage".into(),
            bucket: "taso".into(),
            access_key_id: "GK1".into(),
            secret_key_file: file,
            ca_file: None,
            plaintext: true,
        };
        assert!(
            s3(dir.path().join("missing")).open().is_err(),
            "no secret file, no store"
        );
        std::fs::write(dir.path().join("secret"), "s3cr3t\n").unwrap();
        assert!(s3(dir.path().join("secret")).open().is_ok());
    }

    fn with(edit: impl FnOnce(&mut Value)) -> Result<Config, ConfigError> {
        let mut v: Value = serde_json::from_str(GOOD).unwrap();
        edit(&mut v);
        Config::parse(&v.to_string())
    }

    // ── fork entries (F6 step 3c) ────────────────────────────────────

    #[test]
    fn a_fork_entry_is_parsed_and_defaults_to_the_last_seal() {
        let c = Config::parse(GOOD).unwrap();
        assert!(
            c.vessels.iter().all(|v| v.fork.is_none()),
            "no \"fork\": a birth"
        );
        for (fork, want) in [
            (serde_json::json!({"parent": "a"}), SealAt::Last),
            (
                serde_json::json!({"parent": "a", "seal": "last"}),
                SealAt::Last,
            ),
            (
                serde_json::json!({"parent": "a", "seal": 7}),
                SealAt::At(Lsn::new(7)),
            ),
        ] {
            let c = with(|v| v["vessels"][1]["fork"] = fork.clone()).unwrap();
            assert_eq!(
                c.vessels[1].fork,
                Some(ForkConf {
                    parent: "a".into(),
                    seal: want
                }),
                "{fork}"
            );
        }
        // null is no fork, as for "takeover".
        let c = with(|v| v["vessels"][1]["fork"] = Value::Null).unwrap();
        assert_eq!(c.vessels[1].fork, None);
    }

    /// The node's `"effects"` is the default for an entry that says
    /// nothing (P5 C1, c-e); an entry's own word wins; a bad value is
    /// refused as the entry's is.  Shown to fail without the node key.
    #[test]
    fn the_nodes_effects_is_the_default_for_entries_that_say_nothing() {
        use taso_core::record::Origin;
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.effects, None, "GOOD names no node default");
        let c = with(|v| v["effects"] = "hold".into()).unwrap();
        assert_eq!(c.effects, Some(EffectsConf::Hold));
        // What the Warden applies: the entry's say, else the node's.
        let entry_says_nothing = c.vessels[0].effects.or(c.effects);
        assert_eq!(
            EffectsConf::mode(entry_says_nothing, &Origin::Void),
            Mode::Hold,
            "a void-born Vessel holds on a node that holds by default"
        );
        let c = with(|v| {
            v["effects"] = "hold".into();
            v["vessels"][0]["effects"] = "dispatch".into();
        })
        .unwrap();
        assert_eq!(
            EffectsConf::mode(c.vessels[0].effects.or(c.effects), &Origin::Void),
            Mode::Dispatch,
            "the entry's own word wins"
        );
        let e = with(|v| v["effects"] = "send".into()).unwrap_err();
        assert!(e.0.contains("\"dispatch\" or \"hold\""), "{e}");
    }

    /// `"effects"` says whether a Vessel releases or holds; absent (or
    /// null) it is by origin: a fork holds, a birth dispatches.
    #[test]
    fn an_effects_entry_is_parsed_and_defaults_by_origin() {
        use taso_core::record::{Origin, ParentSeal};
        let c = Config::parse(GOOD).unwrap();
        assert!(c.vessels.iter().all(|v| v.effects.is_none()));
        for (text, want) in [
            ("dispatch", EffectsConf::Dispatch),
            ("hold", EffectsConf::Hold),
        ] {
            let c = with(|v| v["vessels"][1]["effects"] = text.into()).unwrap();
            assert_eq!(c.vessels[1].effects, Some(want), "{text}");
        }
        let c = with(|v| v["vessels"][1]["effects"] = Value::Null).unwrap();
        assert_eq!(c.vessels[1].effects, None);
        for bad in [
            serde_json::json!("send"),
            serde_json::json!(true),
            serde_json::json!({}),
        ] {
            let e = with(|v| v["vessels"][1]["effects"] = bad.clone()).unwrap_err();
            assert!(e.0.contains("\"dispatch\" or \"hold\""), "{bad}: {e}");
        }

        let fork = Origin::Fork {
            parent: ParentSeal {
                chronicle: ChronicleId::from_bytes([1; 16]),
                seal: Lsn::new(1),
                seal_hash: taso_core::envelope::HashVal::GENESIS,
            },
        };
        assert_eq!(EffectsConf::mode(None, &Origin::Void), Mode::Dispatch);
        assert_eq!(EffectsConf::mode(None, &fork), Mode::Hold);
        assert_eq!(
            EffectsConf::mode(Some(EffectsConf::Dispatch), &fork),
            Mode::Dispatch,
            "a fork meant to be its own agent"
        );
        assert_eq!(
            EffectsConf::mode(Some(EffectsConf::Hold), &Origin::Void),
            Mode::Hold,
            "a birth that only proposes"
        );
    }

    #[test]
    fn bad_fork_entries_are_refused() {
        for (fork, says) in [
            (serde_json::json!("a"), "must be an object"),
            (serde_json::json!({"seal": "last"}), "missing \"parent\""),
            (serde_json::json!({"parent": ""}), "must not be empty"),
            (serde_json::json!({"parent": 1}), "must be a string"),
            (serde_json::json!({"parent": "a", "seal": 0}), "at least 1"),
            (
                serde_json::json!({"parent": "a", "seal": "first"}),
                "\"last\" or an lsn",
            ),
            (
                serde_json::json!({"parent": "a", "seal": -3}),
                "\"last\" or an lsn",
            ),
            (
                serde_json::json!({"parent": "a", "sael": 3}),
                "unknown key \"sael\"",
            ),
            (
                serde_json::json!({"parent": "b"}),
                "cannot be forked from itself",
            ),
        ] {
            let e = with(|v| v["vessels"][1]["fork"] = fork.clone()).unwrap_err();
            assert!(e.0.contains(says), "{fork}: {}", e.0);
        }
    }

    // ── forks asked for over the Field (P3 file 11, D1) ──────────────

    /// `"forks": {"slots": [...]}` gives the agent's forks their slots, in
    /// order; absent or null: none.  A child's entry is the Warden's own:
    /// named after the slot, forked from the Seal asked for, held, never
    /// restarted, no forks of its own, the parent's namespace and runtime.
    #[test]
    fn a_forks_entry_is_parsed_and_makes_held_children() {
        let c = Config::parse(GOOD).unwrap();
        assert!(c.vessels.iter().all(|v| v.forks.is_none()));
        let c = with(|v| v["vessels"][1]["forks"] = Value::Null).unwrap();
        assert_eq!(c.vessels[1].forks, None);
        let c = with(|v| v["vessels"][0]["forks"] = serde_json::json!({"slots": [9, 8]})).unwrap();
        assert_eq!(
            c.vessels[0].forks,
            Some(Box::new(ForksConf { slots: vec![9, 8] }))
        );

        let parent = &c.vessels[0];
        let child = ForksConf::child(parent, 9, Lsn::new(4));
        assert_eq!(
            child,
            VesselConf {
                candidate: None,
                verifier: None,
                template: None,
                namespace: parent.namespace,
                subject: "a-fork-9".into(),
                takeover: None,
                uid_slot: 9,
                restart: Restart::Never,
                runtime: parent.runtime.clone(),
                fork: Some(ForkConf {
                    parent: "a".into(),
                    seal: SealAt::At(Lsn::new(4)),
                }),
                effects: Some(EffectsConf::Hold),
                promote: None,
                forks: None,
            }
        );
        // Held whatever its origin says.
        assert_eq!(
            EffectsConf::mode(child.effects, &taso_core::record::Origin::Void),
            Mode::Hold
        );
    }

    /// Every slot is named once in a config (a Vessel's, or one fork
    /// slot), fits the node, and a child's name is not a listed Vessel.
    #[test]
    fn bad_forks_entries_are_refused() {
        for (vessel, forks, says) in [
            (0, serde_json::json!([9]), "must be an object"),
            (0, serde_json::json!({}), "missing \"slots\""),
            (0, serde_json::json!({"slots": []}), "is empty"),
            (0, serde_json::json!({"slots": 9}), "must be an array"),
            (0, serde_json::json!({"slots": [-1]}), "must be an integer"),
            (0, serde_json::json!({"slots": ["9"]}), "must be an integer"),
            (0, serde_json::json!({"slots": [9, 9]}), "listed twice"),
            (
                0,
                serde_json::json!({"slots": [9], "max": 1}),
                "unknown key \"max\"",
            ),
            (0, serde_json::json!({"slots": [70000]}), "does not fit"),
            (0, serde_json::json!({"slots": [7]}), "also \"b\"'s"),
            (0, serde_json::json!({"slots": [0]}), "also \"a\"'s"),
        ] {
            let e = with(|v| v["vessels"][vessel]["forks"] = forks.clone()).unwrap_err();
            assert!(e.0.contains(says), "{forks}: {}", e.0);
        }
        // Two Vessels' forks sharing a slot.
        let e = with(|v| {
            v["vessels"][0]["forks"] = serde_json::json!({"slots": [9]});
            v["vessels"][1]["forks"] = serde_json::json!({"slots": [10, 9]});
        })
        .unwrap_err();
        assert!(e.0.contains("fork slot 9 is also \"a\"'s"), "{}", e.0);
        // A listed Vessel named like a child.
        let e = with(|v| {
            v["vessels"][0]["forks"] = serde_json::json!({"slots": [9]});
            v["vessels"][1]["subject"] = "a-fork-9".into();
        })
        .unwrap_err();
        assert!(e.0.contains("is listed as a vessel too"), "{}", e.0);
    }

    #[test]
    fn a_fork_inherits_only_a_whole_slots_range() {
        let base = 200_000;
        for (owner, want) in [
            ((base + ID_RANGE, base + ID_RANGE), Some(base + ID_RANGE)),
            ((base, base), Some(base)),
            (
                (base + 3 * ID_RANGE, base + 3 * ID_RANGE),
                Some(base + 3 * ID_RANGE),
            ),
            ((0, 0), None),                                 // fresh: becomes its own
            ((base + ID_RANGE, 0), None),                   // half
            ((base + ID_RANGE, base + 2 * ID_RANGE), None), // mixed
            ((base + ID_RANGE + 1000, base + ID_RANGE + 1000), None), // not a range's root
            ((1000, 1000), None),                           // below the base
        ] {
            assert_eq!(inherited_range(owner, base), want, "{owner:?}");
        }
    }

    #[test]
    fn restart_is_parsed_and_defaults_to_never() {
        let c = Config::parse(GOOD).unwrap();
        assert!(
            c.vessels.iter().all(|v| v.restart == Restart::Never),
            "no \"restart\": never"
        );
        for (text, want) in [
            ("never", Restart::Never),
            ("on-failure", Restart::OnFailure),
            ("always", Restart::Always),
        ] {
            let c = with(|v| v["vessels"][0]["restart"] = text.into()).unwrap();
            assert_eq!(c.vessels[0].restart, want, "{text}");
        }
        for bad in [
            serde_json::json!("sometimes"),
            serde_json::json!(true),
            serde_json::json!("Always"),
        ] {
            let e = with(|v| v["vessels"][0]["restart"] = bad.clone()).unwrap_err();
            assert!(e.to_string().contains("\"restart\" must be"), "{bad}: {e}");
        }
    }

    #[test]
    fn restart_policies() {
        use Restart::*;
        //                     exited ok      failed         never ran
        let table = [
            (Never, [false, false, false]),
            (OnFailure, [false, true, true]),
            (Always, [true, true, true]),
        ];
        for (policy, want) in table {
            let got = [
                policy.again(Some(true)),
                policy.again(Some(false)),
                policy.again(None),
            ];
            assert_eq!(got, want, "{policy:?}");
        }
    }

    #[test]
    fn a_stop_is_shared_by_its_clones() {
        let s = Stop::new();
        let c = s.clone();
        assert!(!s.requested() && !c.requested());
        c.request();
        assert!(s.requested() && c.requested());
        c.request();
        assert!(s.requested(), "idempotent");
        assert!(!Stop::new().requested(), "a new one is independent");
    }

    #[test]
    fn bad_configs_are_refused() {
        type Edit = Box<dyn FnOnce(&mut Value)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("warden 0", Box::new(|v| v["warden"] = 0.into())),
            (
                "both coordinators",
                Box::new(|v| v["coordinator"]["remote"] = "/x.sock".into()),
            ),
            (
                "no coordinator",
                Box::new(|v| v["coordinator"] = serde_json::json!({})),
            ),
            ("relative store", Box::new(|v| v["store"] = "store".into())),
            (
                "s3 without bucket",
                Box::new(
                    |v| v["store"] = serde_json::json!({"s3": {"endpoint": "http://x:1", "access_key_id": "a", "secret_key_file": "/s"}}),
                ),
            ),
            (
                "s3 relative secret",
                Box::new(
                    |v| v["store"] = serde_json::json!({"s3": {"endpoint": "http://x:1", "bucket": "b", "access_key_id": "a", "secret_key_file": "s"}}),
                ),
            ),
            ("store number", Box::new(|v| v["store"] = 3.into())),
            ("bad dataset", Box::new(|v| v["root"] = "taso//v".into())),
            (
                "no agent",
                Box::new(|v| v["runtime"]["args"] = serde_json::json!([])),
            ),
            (
                "short namespace",
                Box::new(|v| v["vessels"][0]["namespace"] = "0101".into()),
            ),
            (
                "non-hex namespace",
                Box::new(|v| v["vessels"][0]["namespace"] = "zz".repeat(16).into()),
            ),
            (
                "a vessel twice",
                Box::new(|v| v["vessels"][1]["subject"] = "a".into()),
            ),
            (
                "absolute db",
                Box::new(|v| v["quiescence"] = serde_json::json!(["/etc/passwd"])),
            ),
            (
                "db outside",
                Box::new(|v| v["quiescence"] = serde_json::json!(["../x.db"])),
            ),
            (
                "takeover a bool",
                Box::new(|v| v["vessels"][0]["takeover"] = true.into()),
            ),
            (
                "takeover false",
                Box::new(|v| v["vessels"][0]["takeover"] = false.into()),
            ),
            (
                "takeover without epoch",
                Box::new(|v| v["vessels"][0]["takeover"] = serde_json::json!({"holder": 2})),
            ),
            (
                "takeover epoch 0",
                Box::new(|v| {
                    v["vessels"][0]["takeover"] = serde_json::json!({"holder": 2, "epoch": 0})
                }),
            ),
            (
                "takeover extra key",
                Box::new(|v| {
                    v["vessels"][0]["takeover"] =
                        serde_json::json!({"holder": 2, "epoch": 1, "from": 3})
                }),
            ),
            (
                "huge uid base",
                Box::new(|v| v["runtime"]["host_uid_base"] = (u64::from(u32::MAX) + 1).into()),
            ),
            (
                "no uid slot",
                Box::new(|v| {
                    v["vessels"][0].as_object_mut().unwrap().remove("uid_slot");
                }),
            ),
            (
                "uid slot not a number",
                Box::new(|v| v["vessels"][0]["uid_slot"] = "1".into()),
            ),
            (
                "uid slot shared",
                Box::new(|v| v["vessels"][1]["uid_slot"] = 0.into()),
            ),
            (
                "uid slot huge",
                Box::new(|v| v["vessels"][1]["uid_slot"] = (u64::from(u32::MAX) + 1).into()),
            ),
            // 200000 + 65535·65536 overflows a u32; so does the end of the
            // last range that would start below u32::MAX.
            (
                "uid slot past u32",
                Box::new(|v| v["vessels"][1]["uid_slot"] = 65_535.into()),
            ),
            (
                "range end past u32",
                Box::new(|v| {
                    v["runtime"]["host_uid_base"] = (u64::from(u32::MAX) - 65_536).into();
                    v["vessels"][1]["uid_slot"] = 1.into();
                }),
            ),
            // A misspelt key is refused at every level, never ignored.
            (
                "top-level typo",
                Box::new(|v| v["state_dirr"] = "/x".into()),
            ),
            (
                "coordinator typo",
                Box::new(|v| v["coordinator"]["sock"] = "/x".into()),
            ),
            (
                "runtime typo leaves no bound unset",
                Box::new(|v| v["runtime"]["memory_byte"] = 1.into()),
            ),
            (
                "s3 typo",
                Box::new(
                    |v| v["store"] = serde_json::json!({"s3": {"endpoint": "http://x:1", "bucket": "b", "access_key_id": "a", "secret_key_file": "/s", "regoin": "g"}}),
                ),
            ),
            (
                "store typo beside s3",
                Box::new(
                    |v| v["store"] = serde_json::json!({"s3": {"endpoint": "http://x:1", "bucket": "b", "access_key_id": "a", "secret_key_file": "/s"}, "extra": 1}),
                ),
            ),
            // A present value of the wrong type is refused, not defaulted.
            ("prefix number", Box::new(|v| v["prefix"] = 7.into())),
            (
                "s3 region number",
                Box::new(
                    |v| v["store"] = serde_json::json!({"s3": {"endpoint": "http://x:1", "region": 1, "bucket": "b", "access_key_id": "a", "secret_key_file": "/s"}}),
                ),
            ),
        ];
        for (name, edit) in cases {
            assert!(with(edit).is_err(), "{name} was accepted");
        }
        assert!(Config::parse("not json").is_err());
        // Absent, the two still default.
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.prefix, "vessels");
        let s3 = with(
            |v| v["store"] = serde_json::json!({"s3": {"endpoint": "http://x:1", "bucket": "b", "access_key_id": "a", "secret_key_file": "/s"}}),
        )
        .unwrap();
        assert!(matches!(s3.store, StoreConf::S3 { ref region, .. } if region == "garage"));
        let remote =
            with(|v| v["coordinator"] = serde_json::json!({ "remote": "/run/taso/coord.sock" }))
                .unwrap();
        assert_eq!(
            remote.coordinator,
            CoordConf::Remote {
                socket: "/run/taso/coord.sock".into()
            }
        );
    }

    // ── Per-Vessel runtime ──────────────────────────────────────────

    fn effective_of(c: &Config, i: usize) -> Result<Effective, String> {
        c.vessels[i].effective(&c.runtime, &c.quiescence)
    }

    #[test]
    fn a_vessel_without_its_own_runtime_runs_with_the_nodes() {
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.source, SourceConf::Static, "static by default");
        assert_eq!(c.vessels[0].runtime, None);
        let e = effective_of(&c, 0).unwrap();
        assert_eq!(
            e,
            Effective {
                rootfs: "/srv/taso/rootfs".into(),
                args: vec!["/usr/bin/agent".into(), "--serve".into()],
                env: vec![],
                landlock_shim: Some("/usr/lib/taso/landlock".into()),
                memory_bytes: Some(256 << 20),
                pids: Some(64),
                quiescence: vec!["state.db".into()],
            }
        );
    }

    #[test]
    fn a_vessels_own_runtime_replaces_each_field_it_sets() {
        let c = with(|v| {
            v["vessels"][0]["runtime"] = serde_json::json!({
                "rootfs": "/srv/taso/images/a", "args": ["/bin/a"], "env": ["X=1"],
                "landlock": false, "memory_bytes": 1024, "pids": 3, "quiescence": []
            });
            v["vessels"][1]["runtime"] = serde_json::json!({ "pids": 9 });
        })
        .unwrap();
        let a = effective_of(&c, 0).unwrap();
        assert_eq!(
            a,
            Effective {
                rootfs: "/srv/taso/images/a".into(),
                args: vec!["/bin/a".into()],
                env: vec!["X=1".into()],
                landlock_shim: None,
                memory_bytes: Some(1024),
                pids: Some(3),
                quiescence: vec![],
            }
        );
        let b = effective_of(&c, 1).unwrap();
        assert_eq!(b.pids, Some(9));
        assert_eq!(
            (b.rootfs.as_path(), b.memory_bytes),
            (Path::new("/srv/taso/rootfs"), Some(256 << 20)),
            "the rest is the node's"
        );
        assert_eq!(b.landlock_shim.as_deref(), Some("/usr/lib/taso/landlock"));
    }

    #[test]
    fn landlock_asked_for_on_a_node_without_a_shim_is_refused() {
        let mut rt = Config::parse(GOOD).unwrap().runtime;
        rt.landlock_shim = None;
        let vc = |landlock| VesselConf {
            candidate: None,
            verifier: None,
            template: None,
            fork: None,
            namespace: Namespace::from_bytes([1; 16]),
            subject: "a".into(),
            takeover: None,
            uid_slot: 0,
            restart: Restart::Never,
            runtime: Some(Box::new(VesselRuntime {
                landlock,
                ..Default::default()
            })),
            effects: None,
            promote: None,
            forks: None,
        };
        let e = vc(Some(true)).effective(&rt, &[]).unwrap_err();
        assert!(e.contains("no runtime.landlock_shim"), "{e}");
        // Checked here too, not only by the parser: other sources build a
        // VesselRuntime themselves.
        for own in [
            VesselRuntime {
                memory_bytes: Some(0),
                ..Default::default()
            },
            VesselRuntime {
                pids: Some(0),
                ..Default::default()
            },
        ] {
            let e = VesselConf {
                fork: None,
                effects: None,
                runtime: Some(Box::new(own)),
                ..vc(None)
            }
            .effective(&rt, &[])
            .unwrap_err();
            assert!(e.contains("at least 1"), "{e}");
        }
        assert_eq!(vc(None).effective(&rt, &[]).unwrap().landlock_shim, None);
        assert_eq!(
            vc(Some(false)).effective(&rt, &[]).unwrap().landlock_shim,
            None
        );
    }

    #[test]
    fn a_node_without_rootfs_or_args_needs_them_from_every_vessel() {
        let bare = |v: &mut Value| {
            let r = v["runtime"].as_object_mut().unwrap();
            r.remove("rootfs");
            r.remove("args");
        };
        let e = with(bare).unwrap_err().to_string();
        assert!(e.contains("vessel \"a\"") && e.contains("no rootfs"), "{e}");
        let only_rootfs = with(|v| {
            bare(v);
            for i in 0..2 {
                v["vessels"][i]["runtime"] = serde_json::json!({ "rootfs": "/r" });
            }
        })
        .unwrap_err()
        .to_string();
        assert!(only_rootfs.contains("no agent"), "{only_rootfs}");
        let c = with(|v| {
            bare(v);
            for i in 0..2 {
                v["vessels"][i]["runtime"] = serde_json::json!({ "rootfs": "/r", "args": ["/a"] });
            }
        })
        .unwrap();
        assert_eq!(c.runtime.rootfs, None);
        assert!(effective_of(&c, 1).is_ok());
    }

    /// Finding 2.10 (K1 part 3): an environment that steers the loader is
    /// refused where it is read: a Vessel entry, the node's runtime, a
    /// Kubernetes resource (all through `check_env`).
    #[test]
    fn an_env_that_steers_the_loader_is_refused_when_read() {
        for e in [
            "LD_PRELOAD=/w/x.so",
            "LD_LIBRARY_PATH=/w",
            "LD_AUDIT=/w/a.so",
        ] {
            let err = check_env(&[e.to_string()]).unwrap_err();
            assert!(err.contains("loader"), "{e}: {err}");
            assert!(
                with(|v| v["vessels"][0]["runtime"] = serde_json::json!({ "env": [e] })).is_err(),
                "{e} in a Vessel entry"
            );
            assert!(
                with(|v| v["runtime"]["env"] = serde_json::json!([e])).is_err(),
                "{e} in the node's runtime"
            );
        }
        assert!(check_env(&["OLD_LD=1".into(), "LDX=1".into()]).is_ok());
    }

    #[test]
    fn bad_vessel_runtimes_are_refused() {
        let cases: Vec<(&str, Value)> = vec![
            (
                "relative rootfs",
                serde_json::json!({ "rootfs": "images/a" }),
            ),
            ("empty args", serde_json::json!({ "args": [] })),
            ("args not strings", serde_json::json!({ "args": [1] })),
            ("NUL in args", serde_json::json!({ "args": ["/a\0b"] })),
            ("env without =", serde_json::json!({ "env": ["X"] })),
            ("env bad name", serde_json::json!({ "env": ["1X=1"] })),
            ("env empty name", serde_json::json!({ "env": ["=1"] })),
            ("env dash", serde_json::json!({ "env": ["A-B=1"] })),
            ("NUL in env", serde_json::json!({ "env": ["X=a\0"] })),
            (
                "LD_PRELOAD",
                serde_json::json!({ "env": ["LD_PRELOAD=/w/x.so"] }),
            ),
            ("landlock not bool", serde_json::json!({ "landlock": "no" })),
            ("zero memory", serde_json::json!({ "memory_bytes": 0 })),
            ("zero pids", serde_json::json!({ "pids": 0 })),
            ("negative pids", serde_json::json!({ "pids": -1 })),
            (
                "absolute db",
                serde_json::json!({ "quiescence": ["/etc/passwd"] }),
            ),
            (
                "db outside",
                serde_json::json!({ "quiescence": ["a/../../x"] }),
            ),
            ("empty db", serde_json::json!({ "quiescence": [""] })),
            ("misspelt key", serde_json::json!({ "memory_byte": 1 })),
            ("not an object", serde_json::json!(["/r"])),
        ];
        for (name, rt) in cases {
            assert!(
                with(|v| v["vessels"][0]["runtime"] = rt.clone()).is_err(),
                "{name} was accepted"
            );
        }
        assert!(
            with(|v| v["runtime"]["env"] = serde_json::json!(["bad name=1"])).is_err(),
            "the node's env is checked too"
        );
        assert!(
            with(|v| v["runtime"]["env"] = serde_json::json!(["OK_1=a=b"])).is_ok(),
            "= in the value is fine"
        );
    }

    // ── The Kubernetes source ───────────────────────────────────────

    const TENANT_A: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
    const TENANT_B: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

    fn kube(edit: impl FnOnce(&mut Value)) -> Result<Config, ConfigError> {
        with(|v| {
            v.as_object_mut().unwrap().remove("vessels");
            v["source"] = serde_json::json!({ "kubernetes": {
                "node": "worker-3",
                "tenants": { "team-a": TENANT_A, "team-b": TENANT_B },
                "rootfs_dir": "/srv/taso/rootfs",
                "max_memory_bytes": 1u64 << 30,
                "max_pids": 512
            } });
            edit(v);
        })
    }

    #[test]
    fn a_kubernetes_source_parses_with_safe_defaults() {
        let c = kube(|_| {}).unwrap();
        let SourceConf::Kubernetes(k) = &c.source else {
            panic!("{:?}", c.source)
        };
        assert_eq!(k.node, "worker-3");
        assert_eq!(k.tenants.len(), 2);
        assert_eq!(k.tenants["team-a"], Namespace::from_bytes([0x0a; 16]));
        assert_eq!(k.tenants["team-b"], Namespace::from_bytes([0x0b; 16]));
        assert_eq!(k.rootfs_dir, PathBuf::from("/srv/taso/rootfs"));
        assert_eq!((k.max_memory_bytes, k.max_pids), (1 << 30, 512));
        assert!(
            !k.allow_without_landlock,
            "Landlock stays on unless the node allows otherwise"
        );
        assert_eq!(k.api, None, "in-cluster by default");
        assert!(c.vessels.is_empty());

        let c = kube(|v| {
            v["vessels"] = serde_json::json!([]);
            v["source"]["kubernetes"]["allow_without_landlock"] = true.into();
            v["source"]["kubernetes"]["api"] =
                serde_json::json!({ "url": "https://127.0.0.1:16443", "token_file": "/t", "ca_file": "/ca.crt" });
        })
        .unwrap();
        let SourceConf::Kubernetes(k) = &c.source else {
            panic!()
        };
        assert!(k.allow_without_landlock);
        assert_eq!(
            k.api,
            Some(KubeApiConf {
                url: "https://127.0.0.1:16443".into(),
                token_file: "/t".into(),
                ca_file: Some("/ca.crt".into())
            })
        );
        assert!(with(|v| v["source"] = "static".into()).is_ok());
    }

    #[test]
    fn bad_kubernetes_sources_are_refused() {
        type Edit = Box<dyn FnOnce(&mut Value)>;
        let k = |f: fn(&mut Value)| -> Edit {
            Box::new(move |v: &mut Value| f(&mut v["source"]["kubernetes"]))
        };
        let cases: Vec<(&str, &str, Edit)> = vec![
            (
                "vessels too",
                "exclude each other",
                Box::new(|v| {
                    v["vessels"] = serde_json::json!([{ "namespace": TENANT_A, "subject": "a", "uid_slot": 0 }])
                }),
            ),
            (
                "one tenant, two namespaces",
                "same tenant",
                k(|k| k["tenants"]["team-c"] = TENANT_A.into()),
            ),
            (
                "no tenants",
                "at least one",
                k(|k| k["tenants"] = serde_json::json!({})),
            ),
            (
                "tenants not a map",
                "at least one",
                k(|k| k["tenants"] = serde_json::json!([TENANT_A])),
            ),
            (
                "bad tenant",
                "32 hex",
                k(|k| k["tenants"]["team-a"] = "0a".into()),
            ),
            (
                "tenant not a string",
                "32 hex",
                k(|k| k["tenants"]["team-a"] = 1.into()),
            ),
            (
                "namespace upper case",
                "namespace name",
                k(|k| k["tenants"]["Team-A"] = TENANT_A.into()),
            ),
            (
                "namespace with a dot",
                "namespace name",
                k(|k| k["tenants"]["team.c"] = "0c".repeat(16).into()),
            ),
            (
                "namespace too long",
                "namespace name",
                k(|k| k["tenants"]["n".repeat(64)] = "0c".repeat(16).into()),
            ),
            (
                "no node",
                "missing \"node\"",
                k(|k| {
                    k.as_object_mut().unwrap().remove("node");
                }),
            ),
            (
                "bad node",
                "node name",
                k(|k| k["node"] = "worker/3".into()),
            ),
            (
                "relative rootfs_dir",
                "absolute",
                k(|k| k["rootfs_dir"] = "rootfs".into()),
            ),
            (
                "no memory max",
                "max_memory_bytes is required",
                k(|k| {
                    k.as_object_mut().unwrap().remove("max_memory_bytes");
                }),
            ),
            (
                "no pids max",
                "max_pids is required",
                k(|k| {
                    k.as_object_mut().unwrap().remove("max_pids");
                }),
            ),
            (
                "zero pids max",
                "at least 1",
                k(|k| k["max_pids"] = 0.into()),
            ),
            (
                "node default above max",
                "above",
                k(|k| k["max_pids"] = 63.into()),
            ),
            (
                "plain http",
                "https://",
                k(|k| {
                    k["api"] =
                        serde_json::json!({ "url": "http://10.0.0.1:6443", "token_file": "/t" })
                }),
            ),
            (
                "relative token",
                "absolute",
                k(|k| k["api"] = serde_json::json!({ "url": "https://h:1", "token_file": "t" })),
            ),
            (
                "misspelt key",
                "unknown key",
                k(|k| k["allow_without_landlok"] = true.into()),
            ),
            (
                "misspelt api key",
                "unknown key",
                k(|k| {
                    k["api"] =
                        serde_json::json!({ "url": "https://h:1", "token_file": "/t", "ca": "/c" })
                }),
            ),
            (
                "landlock not bool",
                "true or false",
                k(|k| k["allow_without_landlock"] = "yes".into()),
            ),
            (
                "no shim",
                "landlock_shim",
                Box::new(|v| {
                    v["runtime"]
                        .as_object_mut()
                        .unwrap()
                        .remove("landlock_shim");
                }),
            ),
            (
                "other source",
                "\"source\" must be",
                Box::new(|v| v["source"] = "etcd".into()),
            ),
            (
                "extra source key",
                "unknown key",
                Box::new(|v| v["source"]["static"] = true.into()),
            ),
        ];
        for (name, want, edit) in cases {
            match kube(edit) {
                Ok(_) => panic!("{name} was accepted"),
                Err(e) => assert!(
                    e.to_string().contains(want),
                    "{name}: {e} (wanted {want:?})"
                ),
            }
        }
        // Without a shim, a node that allows it may still take a cluster's Vessels.
        assert!(kube(|v| {
            v["runtime"]
                .as_object_mut()
                .unwrap()
                .remove("landlock_shim");
            v["source"]["kubernetes"]["allow_without_landlock"] = true.into();
        })
        .is_ok());
        // A static config still needs its list.
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("vessels");
        })
        .unwrap_err()
        .to_string()
        .contains("missing \"vessels\""));
    }

    #[test]
    fn kubernetes_namespace_names() {
        for ok in ["a", "team-a", "a1", "1a", &"n".repeat(63)] {
            assert!(valid_kube_namespace(ok), "{ok}");
        }
        for no in ["", "-a", "a-", "A", "a.b", "a_b", &"n".repeat(64), "a b"] {
            assert!(!valid_kube_namespace(no), "{no}");
        }
    }

    /// Holdings from a table: datasets and the uids owning files in each.
    struct HoldTable(Vec<(Dataset, Vec<u32>)>);
    impl Holdings for HoldTable {
        fn children(&self, _: &Dataset) -> Result<Vec<Dataset>, LayerError> {
            Ok(self.0.iter().map(|(d, _)| d.clone()).collect())
        }
        fn owner_uids(&self, ds: &Dataset) -> Result<std::collections::BTreeSet<u32>, LayerError> {
            Ok(self
                .0
                .iter()
                .find(|(d, _)| d == ds)
                .map(|(_, u)| u.iter().copied().collect())
                .unwrap_or_default())
        }
        fn origin(&self, _: &Dataset) -> Result<Option<(Dataset, Lsn)>, LayerError> {
            Ok(None)
        }
    }

    /// A [`HoldTable`] whose datasets may be clones.
    struct CloneTable(HoldTable, Vec<(Dataset, (Dataset, Lsn))>);
    impl Holdings for CloneTable {
        fn children(&self, r: &Dataset) -> Result<Vec<Dataset>, LayerError> {
            self.0.children(r)
        }
        fn owner_uids(&self, ds: &Dataset) -> Result<std::collections::BTreeSet<u32>, LayerError> {
            self.0.owner_uids(ds)
        }
        fn origin(&self, ds: &Dataset) -> Result<Option<(Dataset, Lsn)>, LayerError> {
            Ok(self.1.iter().find(|(d, _)| d == ds).map(|(_, o)| o.clone()))
        }
    }

    #[test]
    fn the_pool_says_which_slots_own_each_vessels_files() {
        let (a, b, c) = ("aa".repeat(16), "bb".repeat(16), "cc".repeat(16));
        let ds = |n: &str| Dataset::new(&format!("t/v/{n}")).unwrap();
        let pool = HoldTable(vec![
            (ds(&format!("v-{a}")), vec![0, 265536, 265537]),
            (ds(&format!("v-{b}")), vec![0]),
            (ds(&format!("v-{c}")), vec![331072, 265536, 1000]),
            (ds("scratch"), vec![]),
            (ds("v-XYZ"), vec![]),
        ]);
        let no_state = tempfile::tempdir().unwrap();
        let (held, warnings) = held_on(
            &pool,
            &Dataset::new("t/v").unwrap(),
            200_000,
            None,
            no_state.path(),
        )
        .unwrap();
        assert!(
            held.iter().all(|h| h.parent.is_none()),
            "no local logs: no parents"
        );
        let got: Vec<(u8, Vec<u32>)> = held
            .iter()
            .map(|h| (h.key[0], h.slots.iter().copied().collect()))
            .collect();
        assert_eq!(
            got,
            vec![(0xaa, vec![1]), (0xbb, vec![]), (0xcc, vec![1, 2])]
        );
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings
            .iter()
            .any(|w| w.contains("scratch is not a Vessel")));
        assert!(warnings.iter().any(|w| w.contains("v-XYZ is not a Vessel")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("uid 1000, below host_uid_base")));

        // A pool that cannot be read is an error, never "nothing held":
        // neither its list nor one dataset's owners.
        struct Unreadable {
            list: bool,
        }
        impl Holdings for Unreadable {
            fn children(&self, _: &Dataset) -> Result<Vec<Dataset>, LayerError> {
                if self.list {
                    return Err("the pool cannot be listed".into());
                }
                Ok(vec![
                    Dataset::new(&format!("t/v/v-{}", "aa".repeat(16))).unwrap()
                ])
            }
            fn owner_uids(
                &self,
                _: &Dataset,
            ) -> Result<std::collections::BTreeSet<u32>, LayerError> {
                Err("the walk failed".into())
            }
            fn origin(&self, _: &Dataset) -> Result<Option<(Dataset, Lsn)>, LayerError> {
                Ok(None)
            }
        }
        for list in [true, false] {
            assert!(held_on(
                &Unreadable { list },
                &Dataset::new("t/v").unwrap(),
                200_000,
                None,
                no_state.path(),
            )
            .is_err());
        }
    }

    /// F6 step 3b: the parent edge a fork's local Chronicle names reaches
    /// the guard's seed; a void birth has none; a log that cannot be read
    /// is a warning and no parent (it can only block, never let in).
    #[test]
    fn held_on_reads_each_forks_parent_from_its_local_chronicle() {
        let e = vessel_env();
        let (mut p, _) = e.host.ensure(ns(1), b"parent").unwrap();
        let s = p.seal_birth().unwrap().seal;
        crate::vessel::tests::ship_all(&e.host, p.id());
        let c = e.host.fork(&p, s, b"child").unwrap();
        let (pid, cid) = (p.id(), c.id());
        drop(c);
        drop(p);
        let state = e.host.dir_for(pid).parent().unwrap().to_path_buf();
        let range1 = 200_000 + ID_RANGE;
        let pool = HoldTable(vec![
            (e.host.dataset_for(pid), vec![0, range1]),
            (e.host.dataset_for(cid), vec![range1, range1 + 1000]),
        ]);
        let root = Dataset::new("taso/vessels").unwrap();
        let (held, warnings) = held_on(&pool, &root, 200_000, None, &state).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let by = |k: ChronicleId| held.iter().find(|h| h.key == *k.as_bytes()).unwrap();
        assert_eq!(by(pid).parent, None);
        assert_eq!(by(cid).parent, Some(*pid.as_bytes()));
        assert_eq!(by(cid).slots, [1].into());

        // A local log that cannot be read: a warning, no parent.
        let cdir = e.host.dir_for(cid);
        for f in std::fs::read_dir(&cdir).unwrap() {
            let f = f.unwrap().path();
            if f.is_file() {
                std::fs::write(&f, b"not a segment").unwrap();
            }
        }
        let (held, warnings) = held_on(&pool, &root, 200_000, None, &state).unwrap();
        let child = held.iter().find(|h| h.key == *cid.as_bytes()).unwrap();
        if child.parent.is_some() {
            panic!("an unreadable log must not name a parent");
        }
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("Lineage cannot be read")),
            "{warnings:?}"
        );
    }

    #[test]
    fn vessel_keys_from_hex() {
        assert_eq!(key_of_hex(&"0a".repeat(16)), Some([0x0a; 16]));
        for bad in [
            "0A".repeat(16),
            "0a".repeat(15),
            "0a".repeat(17),
            "zz".repeat(16),
            String::new(),
        ] {
            assert_eq!(key_of_hex(&bad), None, "{bad}");
        }
        // The name the Vessel layer gives a dataset parses back to its id.
        let id = vessel_id(Namespace::from_bytes([7; 16]), b"s");
        assert_eq!(key_of_hex(&id_hex(id)), Some(*id.as_bytes()));
    }

    #[test]
    fn an_unreadable_state_directory_is_an_error_not_an_empty_node() {
        let tmp = tempfile::tempdir().unwrap();
        let warned = std::cell::RefCell::new(Vec::new());
        let warn = |m: String| warned.borrow_mut().push(m);
        let dir_for = |id: ChronicleId| tmp.path().join(id_hex(id));
        // The directory is not there: refused, with its path.
        let missing = tmp.path().join("gone");
        let e = vessels_in(&missing, dir_for, warn).unwrap_err();
        assert!(e.contains("reading the state directory"), "{e}");
        assert!(e.contains("gone"), "{e}");
        assert!(warned.borrow().is_empty());
        // Readable: a stray file and a Vessel directory without a log are
        // not Vessels; one whose log is garbage is warned about by name
        // and skipped, and the answer is still an answer.
        std::fs::write(tmp.path().join("notes.txt"), b"x").unwrap();
        let empty = vessel_id(Namespace::from_bytes([1; 16]), b"a");
        std::fs::create_dir(tmp.path().join(id_hex(empty))).unwrap();
        let broken = vessel_id(Namespace::from_bytes([2; 16]), b"b");
        let bdir = tmp.path().join(id_hex(broken));
        std::fs::create_dir(&bdir).unwrap();
        std::fs::write(bdir.join("seg-0"), b"not a log").unwrap();
        let got = vessels_in(tmp.path(), dir_for, warn).unwrap();
        assert!(got.is_empty(), "{got:?}");
        let w = warned.borrow();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains(&id_hex(broken)), "{}", w[0]);
    }

    #[test]
    fn how_a_vessel_starts() {
        let (me, other) = (WardenId::new(1), WardenId::new(2));
        let (e3, e4) = (Epoch::new(3), Epoch::new(4));
        let exact = Some(TakeOver {
            holder: other,
            epoch: e3,
        });
        let stale = Some(TakeOver {
            holder: other,
            epoch: e4,
        });
        let wrong = Some(TakeOver {
            holder: WardenId::new(9),
            epoch: e3,
        });
        let spent = Some(TakeOver {
            holder: me,
            epoch: e3,
        });
        // Nobody holds it: born, unless a takeover expected a holder
        // (decided 2026-10-21: refused, never an empty Vessel instead).
        for local in [false, true] {
            assert_eq!(decide(Known::No, local, me, None), Start::Birth);
            assert_eq!(decide(Known::Unborn, local, me, None), Start::Birth);
            for takeover in [exact, stale, wrong, spent] {
                for (known, why_part) in [
                    (Known::No, "the coordinator does not know it"),
                    (Known::Unborn, "its birth never finished"),
                ] {
                    let Start::Refuse(why) = decide(known, local, me, takeover) else {
                        panic!("{known:?} {takeover:?}")
                    };
                    assert!(
                        why.contains("nobody holds the Vessel") && why.contains(why_part),
                        "{why}"
                    );
                }
            }
        }
        // Mine: any takeover entry is spent or irrelevant.
        for takeover in [None, exact, stale, spent] {
            assert_eq!(decide(Known::Held(me, e3), true, me, takeover), Start::Open);
            assert_eq!(
                decide(Known::Held(me, e3), false, me, takeover),
                Start::Rebirth,
                "ours, local state lost"
            );
        }
        // Another Warden's: only a takeover naming exactly what was read.
        for takeover in [None, stale, wrong, spent] {
            for local in [false, true] {
                let Start::Refuse(why) = decide(Known::Held(other, e3), local, me, takeover) else {
                    panic!("{takeover:?}")
                };
                assert!(why.contains("epoch 3") && why.contains("Warden 2"), "{why}");
                if takeover.is_some() {
                    assert!(why.contains("nothing fenced"), "{why}");
                }
            }
        }
        assert_eq!(decide(Known::Held(other, e3), true, me, exact), Start::Open);
        assert_eq!(
            decide(Known::Held(other, e3), false, me, exact),
            Start::Rebirth
        );
    }

    fn pos(n: u64) -> Position {
        Position {
            lsn: taso_core::envelope::Lsn::new(n),
            hash: taso_core::envelope::HashVal::from_bytes([n as u8; 32]),
        }
    }

    #[test]
    fn verdicts_name_what_was_lost() {
        let clean = Recovery {
            epoch: taso_core::envelope::Epoch::FIRST,
            head: taso_core::envelope::ChronicleHead {
                lsn: taso_core::envelope::Lsn::new(5),
                hash: taso_core::envelope::HashVal::GENESIS,
                epoch: taso_core::envelope::Epoch::FIRST,
            },
            segment: crate::segment::Recovery {
                unaccepted_frames: 0,
                invalid_bytes: 0,
            },
            orphan_layers: vec![taso_core::envelope::Lsn::new(4)],
            last_seal: None,
            missing_layers: vec![],
            gap: None,
        };
        assert_eq!(
            verdict_after_open(&clean),
            Verdict::Clean,
            "an orphan layer loses nothing accepted"
        );
        let mut lossy = clean.clone();
        lossy.segment = crate::segment::Recovery {
            unaccepted_frames: 2,
            invalid_bytes: 7,
        };
        lossy.gap = Some((pos(3), pos(6)));
        lossy.missing_layers = vec![pos(4)];
        let Verdict::Unverified(why) = verdict_after_open(&lossy) else {
            panic!()
        };
        for part in [
            "2 unaccepted",
            "7 bytes",
            "records 4..6",
            "1 Seal(s) with no layer on this node, never shipped",
        ] {
            assert!(why.contains(part), "{why:?} lacks {part:?}");
        }

        let reborn = Reborn {
            epoch: taso_core::envelope::Epoch::new(3),
            anchor: pos(9),
            gap: None,
            received: vec![],
            dataset_at: None,
            missing_layers: vec![],
        };
        assert_eq!(verdict_after_rebirth(&reborn), Verdict::Clean);
        let lossy = Reborn {
            gap: Some((pos(9), pos(12))),
            missing_layers: vec![pos(11)],
            ..reborn
        };
        let Verdict::Unverified(why) = verdict_after_rebirth(&lossy) else {
            panic!()
        };
        assert!(
            why.contains("records 10..12") && why.contains("1 Seals without"),
            "{why}"
        );
    }

    #[test]
    fn container_ids_are_per_vessel_and_warden() {
        let (v, w) = (ChronicleId::from_bytes([0xab; 16]), WardenId::new(1));
        let a = container_id(v, w);
        assert_eq!(a, format!("taso-{}-w1", "ab".repeat(16)));
        assert_ne!(a, container_id(ChronicleId::from_bytes([0xac; 16]), w));
        let b = container_id(v, WardenId::new(2));
        assert_ne!(
            a, b,
            "a new holder never reuses the old holder's container (cgroup)"
        );
        assert_eq!(a[..12], b[..12], "the hostname part is the Vessel's");
        assert!(a.len() <= 128 && a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    }

    /// A Node put together without its start (no runc sweep, no block
    /// log): for what reads only its config and state directory.
    fn bare_node(tmp: &Path) -> Node {
        let mut v: Value = serde_json::from_str(GOOD).unwrap();
        v["run_dir"] = tmp.join("run").to_string_lossy().into();
        v["store"] = tmp.join("store").to_string_lossy().into();
        v["state_dir"] = tmp.join("state").to_string_lossy().into();
        let config = Config::parse(&v.to_string()).unwrap();
        let coord: Arc<dyn Coord> =
            Arc::new(crate::coordinator::Coordinator::open(tmp.join("c.redb")).unwrap());
        let storage = BlkPool::new("/nonexistent/blk.sock", tmp.join("mnt"), tmp.join("spool"));
        let store = config.store.open().unwrap();
        let run_lock = claim_run_dir(&config.run_dir).unwrap();
        Node {
            config,
            coord,
            storage,
            store,
            run_lock,
            held: Vec::new(),
            requested: Requested::new(),
            started: Default::default(),
            layers: None,
            failpoint: None,
            nominator: None,
            verifiers: Verifiers::new(MAX_CONCURRENT_VERIFIERS),
            reruns: Reruns::default(),
            verifier_limits: crate::verify::VerifierLimits::default(),
            attempt_failpoint: crate::attempt::no_failpoints(),
            owners: Default::default(),
            status: Default::default(),
            this: std::sync::Weak::new(),
            sessions: Default::default(),
        }
    }

    /// Step 7: a Warden that has opened nothing has no status records;
    /// an entry its guard refused has one, `refused` with why, and so has
    /// a listed Vessel whose opening failed, `failed` with why and its
    /// uid slot.  A refusal that kept the entry before leaves a record
    /// that is there as it was.  `Status` reads what was written: the
    /// one, or all in Vessel id order; a record goes when it is removed.
    #[test]
    fn status_records_of_vessels_with_no_owner_here() {
        use crate::decidesrv::Decide;
        let tmp = tempfile::tempdir().unwrap();
        let d = NodeDecider(bare_node(tmp.path()).into_shared());
        let node = &*d.0;
        assert_eq!(d.status(None), Ok(vec![]));
        let (a, b) = (vessel_id(ns(1), b"a"), vessel_id(ns(1), b"b"));
        assert_eq!(d.status(Some(a)), Ok(vec![]));

        node.note_refused(a, "a", "its uid slot is another Vessel's", false);
        let r = node.status(Some(a)).pop().unwrap();
        assert_eq!(
            (r.state, r.why.as_str(), r.subject.as_deref(), r.uid_slot),
            (
                VesselState::Refused,
                "its uid slot is another Vessel's",
                Some("a"),
                None
            )
        );
        assert_eq!((r.holding, r.last_seal, r.last_run), (None, None, None));

        let vc = node.config.vessels[0].clone();
        node.note_failed(b, &vc, "opening: no log here".into());
        let r = node.status(Some(b)).pop().unwrap();
        assert_eq!(
            (r.state, r.why.as_str(), r.uid_slot),
            (
                VesselState::Failed,
                "opening: no log here",
                Some(vc.uid_slot)
            )
        );
        assert_eq!(r.subject.as_deref(), Some(vc.subject.as_str()));
        // The guard refuses a changed entry and the Vessel keeps its entry
        // before: the record that is there stands.
        node.note_refused(b, &vc.subject, "a changed uid slot", true);
        assert_eq!(node.status(Some(b)).pop().unwrap(), r);
        // With no record, the refusal is what there is to say.
        let c = vessel_id(ns(1), b"c");
        node.note_refused(c, "c", "a changed uid slot", true);
        assert_eq!(node.status(Some(c))[0].state, VesselState::Refused);
        // A state alone changes a record that is there, and no other.
        node.note_state(b, VesselState::Closed, String::new());
        assert_eq!(node.status(Some(b))[0].state, VesselState::Closed);
        node.note_state(vessel_id(ns(1), b"z"), VesselState::Closed, String::new());

        let mut want = vec![a, b, c];
        want.sort_by_key(|i| *i.as_bytes());
        let all: Vec<ChronicleId> = d.status(None).unwrap().iter().map(|i| i.vessel).collect();
        assert_eq!(all, want);
        assert!(node.status.remove(a));
        assert_eq!(d.status(Some(a)), Ok(vec![]));
        assert_eq!(d.status(None).unwrap().len(), 2);
    }

    /// Step 7: a run's report as its status record names it.
    #[test]
    fn a_runs_report_becomes_the_records_last_run() {
        let pos = |n| Position {
            lsn: Lsn::new(n),
            hash: taso_core::envelope::HashVal::from_bytes([0; 32]),
        };
        let mut r = Report {
            subject: "a".into(),
            start: Start::Rebirth,
            connections: 1,
            published: 2,
            publish_failures: 0,
            pruned: 0,
            prune_failures: (0, None),
            agent: Some((false, "exit 3".into())),
            settled: Settled {
                birth: None,
                was_at: Some(pos(9)),
                rolled_back_to: Some(pos(7)),
                discarded_blocks: Some(4),
                ..Settled::default()
            },
            stopped: true,
            fenced: false,
        };
        assert_eq!(
            last_run_of(&r),
            LastRun {
                start: HowStarted::Rebirth,
                agent_ok: Some(false),
                stopped: true,
                fenced: false,
                birth_seal: None,
                reset_to: Some(Lsn::new(7)),
                discarded_blocks: Some(4),
            }
        );
        r.start = Start::Birth;
        r.agent = None;
        r.fenced = true;
        r.settled.birth = Some(pos(2));
        let l = last_run_of(&r);
        assert_eq!(
            (l.start, l.agent_ok, l.fenced, l.birth_seal),
            (HowStarted::Birth, None, true, Some(Lsn::new(2)))
        );
    }

    /// 4a: whatever keeps the Warden from listing a Vessel's held
    /// proposals is an error that says so, never an empty list (rule R):
    /// a Vessel with no log here, one the coordinator does not know,
    /// another Warden's, and one that cannot be opened.  Each is its
    /// owner's refusal (D115), and its owner holds nothing open after it.
    #[test]
    fn proposals_of_a_vessel_the_warden_cannot_open_are_an_error() {
        use crate::decidesrv::Decide;
        let tmp = tempfile::tempdir().unwrap();
        let d = NodeDecider(bare_node(tmp.path()).into_shared());
        let node = &*d.0;
        let id = vessel_id(ns(1), b"u");
        let e = d.proposals(id).unwrap_err();
        assert!(e.contains("has no local log on this node"), "{e}");
        // Its directory is here, the coordinator does not know it.
        std::fs::create_dir_all(node.host().dir_for(id)).unwrap();
        let e = d.proposals(id).unwrap_err();
        assert!(e.contains("coordinator"), "{e}");
        // Another Warden's.
        let other = WardenId::new(node.config.warden.get() + 1);
        node.coord.register(id, other).unwrap();
        let e = d.proposals(id).unwrap_err();
        assert!(e.contains("is held by Warden"), "{e}");
        // This Warden's, with a log directory that holds no log.
        let mine = vessel_id(ns(1), b"w");
        std::fs::create_dir_all(node.host().dir_for(mine)).unwrap();
        node.coord.register(mine, node.config.warden).unwrap();
        let e = d.proposals(mine).unwrap_err();
        assert!(
            e.contains(&format!("opening Vessel {}", id_hex(mine))),
            "{e}"
        );
        // Each has an owner now, and none holds anything open.
        let owners = node.owners();
        assert_eq!(owners.len(), 2);
        for e in owners.values() {
            assert_eq!(e.owner.state(), owner::State::Closed);
        }
    }

    /// A node that is not shared has no owners: a request is refused,
    /// saying so, and nothing is opened.
    #[test]
    fn a_node_that_is_not_shared_opens_no_vessel() {
        use crate::decidesrv::Decide;
        let tmp = tempfile::tempdir().unwrap();
        let d = NodeDecider(Arc::new(bare_node(tmp.path())));
        let id = vessel_id(ns(1), b"u");
        std::fs::create_dir_all(d.0.host().dir_for(id)).unwrap();
        let e = d.proposals(id).unwrap_err();
        assert!(e.contains("its node is not shared"), "{e}");
    }

    /// A Vessel of the node's own config is listed from the start, one
    /// that is not becomes listed by its run's entry; and a run of a
    /// Vessel whose owner is fenced gets a new owner.
    #[test]
    fn an_owner_is_made_once_and_knows_whether_its_vessel_is_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let node = bare_node(tmp.path()).into_shared();
        let vc = node.config.vessels[0].clone();
        let listed = |id: ChronicleId| {
            node.owners()[id.as_bytes()]
                .listed
                .lock()
                .unwrap()
                .as_ref()
                .map(|vc| vc.subject.clone())
        };
        node.owner_of(vc.id(), None).unwrap();
        assert_eq!(listed(vc.id()), Some(vc.subject.clone()));
        let other = vessel_id(ns(9), b"elsewhere");
        node.owner_of(other, None).unwrap();
        assert_eq!(listed(other), None, "no entry lists it");
        let mut entry = vc.clone();
        entry.namespace = ns(9);
        entry.subject = "elsewhere".into();
        assert_eq!(entry.id(), other);
        node.owner_of(other, Some(&entry)).unwrap();
        assert_eq!(listed(other), Some("elsewhere".into()), "its run lists it");
        assert_eq!(node.owners().len(), 2, "the same two owners");
        node.close_owners();
        assert!(node.owners().is_empty());
    }

    /// Approve, Deny: a running Vessel's session takes the decision and
    /// its answer is passed on; a Vessel with no log here is an error by
    /// name, never a refusal of the action.
    #[test]
    fn a_decision_is_the_running_sessions_and_an_unreachable_vessel_is_an_error() {
        use crate::decidesrv::{Decide, Ruled, Ruling};
        let tmp = tempfile::tempdir().unwrap();
        let d = NodeDecider(bare_node(tmp.path()).into_shared());
        let id = vessel_id(ns(1), b"u");
        let peer = Peer { uid: 0, pid: 7 };
        let deny = Ruling::Deny("no".into());
        // Not running, no log here: neither can be answered.
        for r in [&Ruling::Approve, &deny] {
            let e = d.decide(id, 1, r, peer).unwrap_err();
            assert!(e.contains("has no local log on this node"), "{e}");
        }

        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        d.0.sessions.lock().unwrap().insert(*id.as_bytes(), tx);
        let want = deny.clone();
        let session = std::thread::spawn(move || {
            for (op, ruling, answer) in [
                (1, Ruling::Approve, Ok(Ruled::Done { before: false })),
                (2, want, Ok(Ruled::Refused("not held".into()))),
                (
                    3,
                    Ruling::Approve,
                    Err("its log: a torn record".to_string()),
                ),
            ] {
                match rx.recv().unwrap() {
                    Job::Decide(o, r, p, tx) => {
                        assert_eq!((o, r, p), (op, ruling, Peer { uid: 0, pid: 7 }));
                        tx.send(answer).unwrap();
                    }
                    _ => panic!("not a Decide job"),
                }
            }
        });
        assert_eq!(
            d.decide(id, 1, &Ruling::Approve, peer),
            Ok(Ruled::Done { before: false })
        );
        assert_eq!(
            d.decide(id, 2, &deny, peer),
            Ok(Ruled::Refused("not held".into()))
        );
        let e = d.decide(id, 3, &Ruling::Approve, peer).unwrap_err();
        assert!(e.contains("a torn record"), "{e}");
        session.join().unwrap();
        let e = d.decide(id, 4, &Ruling::Approve, peer).unwrap_err();
        assert!(e.contains("the Vessel's run ended"), "{e}");
    }

    /// 4a: a running Vessel's session answers, and its answer is passed
    /// on as it is (an empty list is its own: it holds nothing); its error
    /// and a run that has ended are errors.
    #[test]
    fn proposals_of_a_running_vessel_are_its_sessions_answer() {
        use crate::decidesrv::Decide;
        use taso_core::decider::ProposalItem;
        use taso_core::record::{Consequence, Dispatch, IntentRecord, OpId, RetryPolicy};
        let tmp = tempfile::tempdir().unwrap();
        let d = NodeDecider(Arc::new(bare_node(tmp.path())));
        let id = vessel_id(ns(1), b"u");
        let item = ProposalItem {
            lsn: Lsn::new(12),
            intent: IntentRecord {
                op: OpId::new(2),
                provider: "fetch".into(),
                request: b"https://example.org/".to_vec(),
                footprint: Vec::new(),
                dispatch: Dispatch::Immediate,
                retry: RetryPolicy::UnsafeToRetry,
                consequence: Consequence::Irreversible,
                authority: Vec::new(),
                barrier: None,
            },
            sealed: true,
        };
        let answers: Vec<Result<HeldProposals, String>> = vec![
            Ok((vec![item.clone()], Some(Lsn::new(20)))),
            Ok((Vec::new(), None)),
            Err("its log: a torn record".into()),
        ];
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        d.0.sessions.lock().unwrap().insert(*id.as_bytes(), tx);
        // The session's thread: one answer per job, then its run ends.
        let session = std::thread::spawn(move || {
            for a in answers {
                match rx.recv().unwrap() {
                    Job::Proposals(tx) => tx.send(a).unwrap(),
                    _ => panic!("not a Proposals job"),
                }
            }
        });
        assert_eq!(d.proposals(id), Ok((vec![item], Some(Lsn::new(20)))));
        assert_eq!(d.proposals(id), Ok((Vec::new(), None)));
        let e = d.proposals(id).unwrap_err();
        assert!(e.contains("a torn record"), "{e}");
        session.join().unwrap();
        let e = d.proposals(id).unwrap_err();
        assert!(e.contains("the Vessel's run ended"), "{e}");
    }

    /// Audit 2026-11-09, an interrupted fork used up its uid slot: the
    /// Warden took a slot as free only if no directory of its child was
    /// on the node, and a fork interrupted after the directory was made,
    /// before its Lineage was accepted, left one.  A slot is taken by a
    /// child that was born; a directory alone does not take it.
    #[test]
    fn a_fork_slot_is_taken_by_a_born_child_not_by_a_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let node = bare_node(tmp.path());
        let vc = &node.config.vessels[0];
        let child = |slot: u32| {
            vessel_id(
                vc.namespace,
                ForksConf::child_name(&vc.subject, slot).as_bytes(),
            )
        };
        // Slot 3's fork was interrupted: its directory is there.
        let host = node.host();
        std::fs::create_dir_all(host.dir_for(child(3))).unwrap();
        let none_born = |_: ChronicleId| Ok(false);
        assert_eq!(
            free_fork_slot(&node, vc, &[3, 4], none_born),
            Ok(Some(3)),
            "the slot of a fork that was never born was lost to its directory"
        );
        // A child born in slot 3 takes it.
        let three = child(3);
        let born = move |id: ChronicleId| Ok(id == three);
        assert_eq!(free_fork_slot(&node, vc, &[3, 4], born), Ok(Some(4)));
        // Every one born: none left.
        assert_eq!(free_fork_slot(&node, vc, &[3, 4], |_| Ok(true)), Ok(None));
        // Asked for in this Warden's life: taken, without asking.
        node.requested.add(ForksConf::child(vc, 3, Lsn::new(5)));
        assert_eq!(
            free_fork_slot(&node, vc, &[3, 4], |_| -> Result<bool, String> {
                Ok(false)
            }),
            Ok(Some(4))
        );
        // The coordinator cannot say: the Fork is refused, not guessed.
        let e =
            free_fork_slot(&node, vc, &[4], |_| Err("coordinator unreachable".into())).unwrap_err();
        assert!(e.contains("uid slot 4") && e.contains("unreachable"), "{e}");
        // The real question, through the coordinator: nothing of slot 4's
        // child was ever registered.
        assert!(!host.is_born(child(4)).unwrap());
    }

    /// Audit 2026-11-09 (finding 1.2), a fork submits no Birth, so the
    /// coordinator let its parent be purged while the fork lived and
    /// needed the parent's packs.  The Warden's TTL pass does not purge a
    /// parent while a fork of it lives on this node (D&D F1).
    #[test]
    fn a_parent_with_a_live_fork_on_this_node_is_not_purged() {
        use taso_core::record::{Origin, ParentSeal};
        let parent = ChronicleId::from_bytes([1; 16]);
        let lineage = |of: Option<ChronicleId>| {
            Ok(Some(taso_core::record::LineageRecord {
                origin: match of {
                    Some(chronicle) => Origin::Fork {
                        parent: ParentSeal {
                            chronicle,
                            seal: Lsn::new(4),
                            seal_hash: taso_core::envelope::HashVal::from_bytes([4; 32]),
                        },
                    },
                    None => Origin::Void,
                },
                namespace: taso_core::record::Namespace::from_bytes([1; 16]),
                ledger_pos: Lsn::new(0),
            }))
        };
        let other = ChronicleId::from_bytes([9; 16]);
        let a = ChronicleId::from_bytes([2; 16]);
        let b = ChronicleId::from_bytes([3; 16]);
        let none: Vec<(
            ChronicleId,
            Result<Option<taso_core::record::LineageRecord>, String>,
            bool,
        )> = vec![(a, lineage(None), false), (b, lineage(Some(other)), false)];
        assert_eq!(live_fork(parent, none), Ok(None));
        assert_eq!(
            live_fork(
                parent,
                vec![(a, lineage(None), false), (b, lineage(Some(parent)), false)]
            ),
            Ok(Some(b)),
            "the parent of a live fork would be purged"
        );
        // A fork whose own purge ended holds nothing.
        assert_eq!(
            live_fork(parent, vec![(b, lineage(Some(parent)), true)]),
            Ok(None)
        );
        // A Lineage that cannot be read: no guess.
        assert!(live_fork(parent, vec![(b, Err("torn".to_string()), false)]).is_err());
    }

    /// Audit 2026-11-09, a Nominate refused for an unknown class quoted the
    /// agent's name whole, Debug-escaped: a 1 MiB name of control bytes
    /// made a refusal (and a Warden log line) several MiB long.  The
    /// refusal quotes the start of it and says how long it was.
    #[test]
    fn a_nominate_refusal_quotes_only_the_start_of_a_name() {
        let huge = "\u{1}".repeat(1 << 20);
        let e = exclude_classes(&[huge]).unwrap_err();
        assert!(e.len() < 512, "a refusal of {} bytes", e.len());
        assert!(
            e.contains("(1048576 bytes)") && e.contains("is not a class"),
            "{e}"
        );
        let e = exclude_classes(&["Scratch".into(), "Scratch".into()]).unwrap_err();
        assert_eq!(e, "\"Scratch\" is listed twice");
        assert!(exclude_classes(&["Scratch".into()]).is_ok());
        // A cut never falls inside a character.
        let wide = "ä".repeat(100);
        assert!(quoted_name(&wide).contains("(200 bytes)"));
    }

    /// Audit 2026-11-09, the decider's pending list skipped every Vessel
    /// whose holder the coordinator could not say, and answered "nothing
    /// pending" while it was down.  Only a Vessel that is not this
    /// Warden's, or has no log here, is left out; the coordinator not
    /// answering fails the list.
    #[test]
    fn the_pending_list_fails_when_the_coordinator_cannot_say_who_holds_a_vessel() {
        let me = WardenId::new(1);
        let other = WardenId::new(2);
        assert_eq!(held_here(true, Ok::<_, String>(me), me), Ok(true));
        assert_eq!(held_here(true, Ok::<_, String>(other), me), Ok(false));
        assert_eq!(held_here(false, Ok::<_, String>(me), me), Ok(false));
        let down: Result<WardenId, String> = Err("connection refused".into());
        assert_eq!(
            held_here(true, down, me),
            Err("connection refused".to_string()),
            "a Vessel the coordinator could not place was left out of the list"
        );
        // No log here: nothing to ask.
        assert_eq!(
            held_here(false, Err::<WardenId, _>("connection refused"), me),
            Ok(false)
        );
    }

    /// Audit 2026-11-09, a look for Candidates that failed (the coordinator
    /// unreachable) set nothing to look again: the Vessel's open
    /// Candidates went unverified until a nomination or a restart.  After
    /// a failed look the session wants to look again, after the retry
    /// wait, and not before.
    #[test]
    fn a_failed_look_for_candidates_is_tried_again_after_a_wait() {
        let tmp = tempfile::tempdir().unwrap();
        let node = bare_node(tmp.path());
        std::thread::scope(|scope| {
            let mut v = Verifications::new(scope, &node, "u".into());
            let now = Instant::now();
            // What `launch` does first, then the failed look.
            v.looked = Some(now);
            v.want = false;
            v.look_again_later(now);
            assert_eq!(
                v.left(),
                Some(now + QUEUE_RETRY),
                "after a failed look nothing would look again"
            );
            // A nomination meanwhile looks at once.
            v.want();
            assert!(v.left().is_some_and(|t| t <= Instant::now()));
        });
    }

    /// Audit 2026-11-09, the Warden wrote a Vessel's TTL start without
    /// syncing it, so a power cut could leave the file empty; every later
    /// read then failed ("not a number") and the Vessel was never purged
    /// at its TTL.
    #[test]
    fn an_empty_ttl_start_file_does_not_stop_the_ttl_for_good() {
        let tmp = tempfile::tempdir().unwrap();
        let node = bare_node(tmp.path());
        let id = vessel_id(ns(1), b"u");
        // A first call keeps it: the file as the code writes it.
        let t0 = node.ttl_start(id).unwrap();
        assert_eq!(node.ttl_start(id).unwrap(), t0);
        // What a power cut left of an unsynced write: the name, no bytes.
        std::fs::write(node.ttl_file(id), b"").unwrap();
        // The Warden keeps the start anew, and it stays kept.
        let t1 = node.ttl_start(id).unwrap();
        assert!(t1 >= t0);
        assert_eq!(node.ttl_start(id).unwrap(), t1);
        assert_eq!(
            std::fs::read_to_string(node.ttl_file(id)).unwrap(),
            format!("{t1}\n")
        );
    }

    /// Audit 2026-11-09, the run's thread and the TTL pass wrote a
    /// Vessel's TTL start through the same temporary name: one of them
    /// could find its temporary already renamed away and fail, and the
    /// two could answer different starts.
    ///
    /// Two threads are let go together, each with its own time.  Which
    /// of them writes first is the scheduler's choice and not this
    /// test's: what it holds is that, whichever does, neither fails and
    /// both answer the one start the file keeps.  (Before the fix a few
    /// of the 600 calls failed in most runs, not in every run.)
    #[test]
    fn two_threads_keeping_one_ttl_start_both_succeed() {
        let tmp = tempfile::tempdir().unwrap();
        for round in 0..300u64 {
            let f = tmp.path().join("ttl").join(format!("{round:032x}"));
            let go = Arc::new(std::sync::Barrier::new(2));
            let ts: Vec<_> = [100 + round, 900 + round]
                .into_iter()
                .map(|now| {
                    let (f, go) = (f.clone(), go.clone());
                    std::thread::spawn(move || {
                        go.wait();
                        keep_ttl_start(&f, now).map_err(|e| e.to_string())
                    })
                })
                .collect();
            let got: Vec<_> = ts.into_iter().map(|t| t.join().unwrap()).collect();
            let kept = std::fs::read_to_string(&f).unwrap();
            let kept: u64 = kept.trim().parse().unwrap();
            assert!(
                kept == 100 + round || kept == 900 + round,
                "round {round}: the file keeps {kept}"
            );
            assert_eq!(
                got,
                [Ok(kept), Ok(kept)],
                "round {round}: both answer what the file keeps"
            );
        }
        // Nothing but the kept starts is left in the directory.
        let left = std::fs::read_dir(tmp.path().join("ttl")).unwrap().count();
        assert_eq!(left, 300, "no temporary stays behind");
    }

    /// The same without a race: the first start kept is the one every
    /// later caller is answered; an empty file is kept anew; other
    /// content that is no number is refused and left as it is.
    #[test]
    fn a_ttl_start_is_kept_once_and_junk_is_not_guessed() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("ttl").join("a");
        assert_eq!(keep_ttl_start(&f, 100).unwrap(), 100);
        assert_eq!(keep_ttl_start(&f, 900).unwrap(), 100, "the first stays");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "100\n");
        std::fs::write(&f, b"").unwrap();
        assert_eq!(keep_ttl_start(&f, 900).unwrap(), 900, "empty: kept anew");
        assert_eq!(keep_ttl_start(&f, 950).unwrap(), 900);
        for junk in ["12x\n", "\n", "\0\0\0\0"] {
            std::fs::write(&f, junk).unwrap();
            let e = keep_ttl_start(&f, 900).unwrap_err().to_string();
            assert!(e.contains("not a number"), "{junk:?}: {e}");
            assert_eq!(std::fs::read_to_string(&f).unwrap(), junk, "left as it was");
        }
    }

    /// A thread builder the OS refuses: no address space holds its stack.
    fn refused_thread() -> std::thread::Builder {
        std::thread::Builder::new().stack_size(1 << (usize::BITS - 2))
    }

    /// Audit 2026-11-09, the waiting list's worker started each look with
    /// `std::thread::spawn`, which panics when the OS gives no thread:
    /// the worker was gone for the Warden's life, the Vessel's id stayed
    /// taken, and the Warden's end (`settle`) never returned.
    #[test]
    fn the_queue_settles_after_a_thread_the_os_refused() {
        let v = Verifiers::new(2);
        let id = [7u8; 16];
        v.add(id, Instant::now());
        let (got, slot) = v.next(Instant::now()).unwrap();
        assert_eq!(got, id);
        let e = v
            .look_at(id, "test".into(), refused_thread(), move || {
                drop(slot);
                None
            })
            .expect_err("the OS gives no thread with such a stack");
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{e}");
        {
            let s = v.lock();
            assert_eq!(s.used, 0, "the slot came back");
            assert!(s.taken.is_empty(), "the Vessel is not taken any more");
            assert!(s.waiting.contains_key(&id), "it is on the list again");
        }
        // Not at once, and then it is given again.
        assert!(v.next(Instant::now()).is_none());
        let later = Instant::now() + QUEUE_RETRY + Duration::from_secs(1);
        let (got, slot) = v.next(later).unwrap();
        assert_eq!(got, id);
        v.look_at(id, "test".into(), std::thread::Builder::new(), move || {
            drop(slot);
            None
        })
        .unwrap();
        settles(&v);
        assert!(v.lock().waiting.is_empty(), "looked at: nothing is left");
    }

    /// The same when the look itself panics on its thread: the Vessel is
    /// given back for later, with its slot, and the Warden's end settles.
    #[test]
    fn the_queue_settles_after_a_look_that_panicked() {
        let v = Verifiers::new(2);
        let id = [7u8; 16];
        v.add(id, Instant::now());
        let (_, slot) = v.next(Instant::now()).unwrap();
        v.look_at(id, "test".into(), std::thread::Builder::new(), move || {
            let _slot = slot;
            panic!("a look that panics")
        })
        .unwrap();
        settles(&v);
        let s = v.lock();
        assert_eq!(s.used, 0, "the slot came back");
        assert!(s.waiting.contains_key(&id), "it is on the list again");
    }

    /// `settle` (the Warden's end) returns within three seconds.
    fn settles(v: &Arc<Verifiers>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let v2 = v.clone();
        std::thread::spawn(move || {
            v2.settle(false);
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(3)).is_ok(),
            "settle (the Warden's shutdown) never returns: {:?} stays taken",
            v.lock().taken
        );
    }

    /// A runc that knows one container: `run` returns when it was killed,
    /// and the first two kills are refused (it is still being created).
    #[derive(Clone, Default)]
    struct OneContainer {
        kills: Arc<std::sync::atomic::AtomicUsize>,
        killed: Arc<AtomicBool>,
        deleted: Arc<AtomicBool>,
    }

    impl RuncRunner for OneContainer {
        fn run(&self, args: &[String]) -> std::io::Result<(bool, String, String)> {
            match args[0].as_str() {
                "run" => {
                    while !self.killed.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok((false, String::new(), "killed".into()))
                }
                "kill" => {
                    if self.kills.fetch_add(1, Ordering::SeqCst) < 2 {
                        return Ok((false, String::new(), "container does not exist".into()));
                    }
                    self.killed.store(true, Ordering::SeqCst);
                    Ok((true, String::new(), String::new()))
                }
                "delete" => {
                    self.deleted.store(true, Ordering::SeqCst);
                    Ok((true, String::new(), String::new()))
                }
                other => panic!("runc {other}"),
            }
        }
    }

    /// Audit 2026-11-09, a run that returned an error after its agent was
    /// started (the quiescence watch, the session, serving the sockets)
    /// left the container running and its two threads alive.  What holds
    /// them now ends the agent when the run lets go of it without
    /// finishing.
    #[test]
    fn a_run_that_fails_after_its_agent_started_leaves_no_agent() {
        let one = OneContainer::default();
        let exited = Arc::new(AtomicBool::new(false));
        let agent = {
            let (exited, runc) = (exited.clone(), Runc::new(one.clone()));
            std::thread::spawn(move || {
                let r = runc.run(Path::new("/bundle"), "c1");
                let _ = runc.delete("c1");
                exited.store(true, Ordering::SeqCst);
                r
            })
        };
        // The stopper, as a run starts it, with no stop asked for.
        let stopper_done = Arc::new(AtomicBool::new(false));
        let stopper = {
            let (exited, done) = (exited.clone(), stopper_done.clone());
            std::thread::spawn(move || {
                while !exited.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                done.store(true, Ordering::SeqCst);
                false
            })
        };
        let run = || -> Result<(), DaemonError> {
            let _running = RunningAgent {
                runc: Runc::new(one.clone()),
                id: "c1".into(),
                exited: exited.clone(),
                threads: Some((agent, stopper)),
            };
            // What a run does when a step after the start fails.
            Err(DaemonError::Io("quiescence watch: no such file".into()))
        };
        assert!(run().is_err());
        assert!(
            one.killed.load(Ordering::SeqCst) && one.deleted.load(Ordering::SeqCst),
            "the run returned its error and the container is still running"
        );
        assert!(exited.load(Ordering::SeqCst), "the agent's thread is done");
        assert!(
            stopper_done.load(Ordering::SeqCst),
            "the stop thread is done"
        );
    }

    /// A run that goes to its end takes both threads back: nothing is
    /// killed.
    #[test]
    fn a_run_that_finishes_kills_nothing() {
        let one = OneContainer::default();
        let exited = Arc::new(AtomicBool::new(false));
        let running = RunningAgent {
            runc: Runc::new(one.clone()),
            id: "c1".into(),
            exited: exited.clone(),
            threads: Some((
                std::thread::spawn(|| Ok((true, String::new()))),
                std::thread::spawn(|| false),
            )),
        };
        let (agent, stopper) = running.finish();
        assert!(agent.join().unwrap().unwrap().0);
        assert!(!stopper.join().unwrap());
        assert_eq!(one.kills.load(Ordering::SeqCst), 0);
    }

    /// Audit 2026-11-09, a run started the thread that stops its agent
    /// with `std::thread::spawn`, which panics when the OS gives no
    /// thread, and left the agent's container running.  Now the run ends
    /// the agent itself: killed until its thread is done, and joined.
    #[test]
    fn an_agent_nothing_can_stop_is_ended_before_the_run_returns() {
        let one = OneContainer::default();
        let exited = Arc::new(AtomicBool::new(false));
        // The agent's thread, as a run starts it.
        let agent = {
            let (exited, runc) = (exited.clone(), Runc::new(one.clone()));
            std::thread::spawn(move || {
                let r = runc.run(Path::new("/bundle"), "c1");
                let _ = runc.delete("c1");
                exited.store(true, Ordering::SeqCst);
                r
            })
        };
        end_agent(&Runc::new(one.clone()), "c1", &exited, agent);
        assert!(exited.load(Ordering::SeqCst), "its thread is done");
        assert!(
            one.killed.load(Ordering::SeqCst),
            "the container was killed"
        );
        assert!(one.deleted.load(Ordering::SeqCst), "and deleted");
        assert!(
            one.kills.load(Ordering::SeqCst) >= 3,
            "kills refused before the container exists are sent again"
        );
    }

    /// Review fix R (a): an operator's answer for an open effect is
    /// recorded with the peer's uid as its actor and gives the Vessel back
    /// its effect authority; asked again it is answered "before"; an op
    /// that is not open, or no reason, is refused with why.
    #[test]
    fn an_open_effect_is_resolved_with_the_peers_uid_as_its_actor() {
        use crate::decidesrv::Ruled;
        use crate::effects::{Mode, Resolution};
        use crate::ledger::{Answer, Declared};
        use taso_core::canon::Canonical;
        use taso_core::record::{Consequence, Dispatch, OpId, OutcomeState, RetryPolicy};
        let e = vessel_env();
        let mut v = e.host.ensure(ns(1), b"u").unwrap().0;
        let (mut fx, _) = Effects::open(
            Mode::Dispatch,
            Box::new(crate::effects::AlwaysPublish),
            &mut v,
        )
        .unwrap();
        let pay = Declared {
            provider: "pay".into(),
            request: b"pay 1".to_vec(),
            footprint: Vec::new(),
            dispatch: Dispatch::Immediate,
            retry: RetryPolicy::ProviderDeduplicated { key: b"k".to_vec() },
            consequence: Consequence::Irreversible,
            authority: Vec::new(),
        };
        fx.ask(&mut v, &pay).unwrap();
        fx.report(&mut v, OpId::new(1), &Answer::Unknown).unwrap();
        assert!(!fx.authorized());
        let peer = Peer { uid: 1000, pid: 7 };
        let why = "the provider's console shows it was never sent";
        let r = resolve_open(&mut fx, &mut v, 1, Resolution::NotApplied, why, peer);
        assert_eq!(r, Ok(Ruled::Done { before: false }));
        assert!(fx.authorized(), "effect authority is back");
        let last = v
            .chronicle()
            .frames()
            .unwrap()
            .iter()
            .rev()
            .filter(|f| f.envelope.stream == Stream::Effect)
            .find_map(|f| match Payload::decode(&f.payload).unwrap() {
                Payload::Outcome(o) => Some(o),
                _ => None,
            })
            .unwrap();
        assert_eq!(last.state, OutcomeState::ConfirmedNotApplied);
        let want = taso_core::record::Authority {
            actor: "uid 1000".into(),
            reason: why.into(),
        };
        assert_eq!(last.evidence, Some(want.canon_bytes()));
        assert_eq!(
            resolve_open(&mut fx, &mut v, 1, Resolution::NotApplied, why, peer),
            Ok(Ruled::Done { before: true })
        );
        let Ok(Ruled::Refused(no)) =
            resolve_open(&mut fx, &mut v, 2, Resolution::Applied, why, peer)
        else {
            panic!("op 2 is not open")
        };
        assert!(no.contains("op 2 is not an open effect"), "{no}");
        fx.ask(
            &mut v,
            &Declared {
                request: b"pay 2".to_vec(),
                ..pay
            },
        )
        .unwrap();
        fx.report(&mut v, OpId::new(2), &Answer::Unknown).unwrap();
        assert_eq!(
            resolve_open(&mut fx, &mut v, 2, Resolution::Applied, " ", peer),
            Ok(Ruled::Refused("a resolution needs a reason".into()))
        );
    }

    /// F-a (a): a fork's slot and host uids in the Warden's log, at its
    /// birth (`slot_text`) and when its run ends, with how it ended.
    #[test]
    fn a_forks_log_lines_name_its_slot_and_host_uids() {
        let config = Config::parse(GOOD).unwrap();
        let rt = &config.runtime;
        let parent = &config.vessels[1];
        let child = ForksConf::child(parent, 3, Lsn::new(41));
        assert_eq!(
            child.slot_text(rt),
            "uid slot 3, host uids 396608-462143",
            "200000 + 3 x 65536, 65536 of them"
        );
        let report = |agent, stopped, fenced| Report {
            subject: child.subject.clone(),
            start: Start::Birth,
            connections: 0,
            published: 0,
            publish_failures: 0,
            pruned: 0,
            prune_failures: (0, None),
            agent,
            settled: Settled::default(),
            stopped,
            fenced,
        };
        let line = |r: &Result<Report, DaemonError>| fork_ended(&child, rt, r);
        assert_eq!(
            line(&Ok(report(Some((true, String::new())), false, false))),
            "fork \"b-fork-3\" (uid slot 3, host uids 396608-462143) ended: its agent exited ok; the slot stays taken"
        );
        assert!(
            line(&Ok(report(Some((false, "boom\n".into())), false, false)))
                .contains("ended: its agent failed: boom;")
        );
        assert!(line(&Ok(report(None, true, false))).contains("ended: stopped on request;"));
        assert!(line(&Ok(report(None, true, true))).contains("ended: fenced;"));
        assert!(line(&Err(DaemonError::Io("no disk".into()))).contains("ended: the run failed: "));
        let mut huge = child.clone();
        huge.uid_slot = u32::MAX;
        assert_eq!(
            huge.slot_text(rt),
            format!("uid slot {}, which does not fit", u32::MAX)
        );
    }
}
