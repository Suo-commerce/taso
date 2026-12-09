//! The decider socket (P4 spec rev. 22 §5.1, D72, D78; file 8b).
//!
//! A Unix socket, mode 0600 in a 0700 directory; the socket is the
//! authentication in P4 (D1a): each connection's uid and pid are read
//! with `SO_PEERCRED` and are the `peer` of what it asks. Frames are the
//! Field's, each body at most `max_frame_bytes`; at most
//! `max_connections` connections at once (one more is answered `Error`
//! and closed). Messages: [`taso_core::decider`].
//!
//! A connection says `Hello { version }` first, once (version 2:
//! `Pending` in pages; a peer speaking another version is answered
//! `Error` and closed). A malformed or
//! out-of-order request, an unknown version, or a `Verdict` whose
//! `request_id` is not the one its peer's uid, `op_kind = Verdict` and its
//! body derive, is answered `Error` and the connection is closed: nothing
//! is recorded. What a [`Decide`] cannot do (it failed) is answered
//! `Error` and the connection stays open.
//!
//! `Pending { after }` is answered with one page (review fix N3b-a): the
//! node's pending Candidates, cut by [`taso_core::decider::page`].  Each
//! page asks the node again, so a Candidate decided between two pages is
//! simply not on the next one.
//!
//! `Proposals { vessel, after }` (version 3, 4a) is a read, answered with
//! one page of that Vessel's held proposals: nothing is recorded, nothing
//! is released.  A Vessel the node cannot answer for is an `Error` that
//! says so, never an empty page.  One proposal whose reply would pass the
//! frame limit cannot be sent: the connection closes, which is an
//! unavailable answer, not a wrong one.
//!
//! `Resolve { vessel, op, resolution, reason }` (version 4, review fix R
//! (a)) is an operator's answer for one open effect, taken as a decision
//! is ([`Ruling::Resolve`]): the peer's uid is the actor recorded with
//! it, since the socket is the authentication.
//!
//! **The control requests** (version 5, spec D116: this socket is the
//! node's one control socket).  `Fork`, `Promote`, `Takeover`, `Nominate`
//! and `Purge` are each an [`Act`] handed to the Warden ([`Decide::act`]),
//! with the peer.  What the Warden answers comes back as it is: done
//! (now or before), a fork's child, not done with why, or (an `Error`)
//! not answerable now.  The connection stays open after each.
//!
//! `Status { vessel, after }` (D115 item 6; step 7) is a read of the
//! Warden's status records ([`Decide::status`]): the one of `vessel`, or
//! one page of all, cut by [`taso_core::decider::status_page`].  Each
//! page asks the Warden again, as `Pending` does.  It asks no Vessel's
//! owner (S7-a (a)).
//!
//! Normative reference: `Taso_spec_p4_contracts` rev. 22, BLAKE3
//! `f3a54561505ebef478c43426273d79c789ec60dc74d0ff9c74ae0455720bde46`.

use std::collections::HashMap;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use std::collections::BTreeSet;
use taso_core::contract::{PathClass, Peer, VerdictRequest};
use taso_core::decider::{
    PendingItem, ProposalItem, Reply, Request, Resolution, StatusItem, VerdictAnswer, VERSION,
};
use taso_core::envelope::{ChronicleId, Lsn};
use taso_core::frame::{self, FrameError};

/// The decider socket's settings (`decider.*`, §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeciderConf {
    /// The socket; its directory is made 0700.
    pub socket: PathBuf,
    /// The largest body accepted.
    pub max_frame_bytes: u32,
    /// Connections at once.
    pub max_connections: usize,
}

impl DeciderConf {
    /// The defaults under `run_dir`: `<run_dir>/decide/decide.sock`, 1 MiB,
    /// 8 connections.
    pub fn defaults(run_dir: &Path) -> Self {
        Self {
            socket: run_dir.join("decide").join("decide.sock"),
            max_frame_bytes: 1 << 20,
            max_connections: 8,
        }
    }
}

/// What the socket asks of the Warden.
pub trait Decide: Send + Sync {
    /// The pending Candidates (D73).
    fn pending(&self) -> Result<Vec<PendingItem>, String>;
    /// A verdict from `peer`, whose `request_id` has been checked (D74).
    fn verdict(&self, request: &VerdictRequest, peer: Peer) -> Result<VerdictAnswer, String>;
    /// Every held proposal of `vessel`, in any order, and its last Seal
    /// (4a).  A read: it records nothing.  A Vessel this node cannot
    /// answer for is an error, never an empty list.  A node that keeps no
    /// Vessels' logs answers as here.
    fn proposals(&self, vessel: ChronicleId) -> Result<(Vec<ProposalItem>, Option<Lsn>), String> {
        let _ = vessel;
        Err("this Warden lists no proposals".into())
    }
    /// `peer`'s decision on the held proposal `op` of `vessel` (design
    /// the proposals inbox design §1b, §1c).  `Ok`: taken, or refused
    /// with why (the action is as it was unless that says it was closed).
    /// `Err`: this node could not answer for the Vessel now; the same
    /// request may be sent again (a decision asked twice is taken once).
    fn decide(
        &self,
        vessel: ChronicleId,
        op: u64,
        ruling: &Ruling,
        peer: Peer,
    ) -> Result<Ruled, String> {
        let _ = (vessel, op, ruling, peer);
        Err("this Warden decides no proposals".into())
    }
    /// `peer`'s control request (D116).  `Ok`: done, or not done with
    /// why (nothing changed).  `Err`: this node could not answer now; the
    /// same request may be sent again.
    fn act(&self, act: &Act, peer: Peer) -> Result<Acted, String> {
        let _ = (act, peer);
        Err("this Warden takes no control requests".into())
    }
    /// The status record of `vessel` (none: the Warden has no record of
    /// it), or with `None` every record, in any order (D115 item 6).  A
    /// read of what the Warden keeps: it asks no Vessel's owner and waits
    /// for none (S7-a (a)).  A node that keeps no records answers as
    /// here.
    fn status(&self, vessel: Option<ChronicleId>) -> Result<Vec<StatusItem>, String> {
        let _ = vessel;
        Err("this Warden keeps no status records".into())
    }
}

/// An operator's act on one Vessel (D116): what a control request asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    /// Fork a child of `parent` from its shipped Seal `at` (`None`: the
    /// newest), in the first free of its fork slots.
    Fork {
        /// The parent.
        parent: ChronicleId,
        /// The Seal.
        at: Option<Lsn>,
    },
    /// Promote `child`, a fork of `parent`, at the child's Seal `at`
    /// (`None`: its newest).
    Promote {
        /// The parent.
        parent: ChronicleId,
        /// Its fork.
        child: ChronicleId,
        /// The child's Seal.
        at: Option<Lsn>,
    },
    /// Take `vessel` over from the holding `holder` at `epoch`.
    Takeover {
        /// The Vessel.
        vessel: ChronicleId,
        /// The Warden that holds it.
        holder: u64,
        /// Its epoch.
        epoch: u64,
    },
    /// Nominate `vessel`'s Seal `seal` (`None`: the newest) with the
    /// classes `exclude` dropped.
    Nominate {
        /// The Vessel.
        vessel: ChronicleId,
        /// The Seal.
        seal: Option<Lsn>,
        /// The classes dropped.
        exclude: BTreeSet<PathClass>,
    },
    /// Purge `vessel` now.
    Purge {
        /// The Vessel.
        vessel: ChronicleId,
    },
}

impl Act {
    /// The Vessel whose owner the act is handed to: the parent of a fork
    /// or a promotion, else the Vessel named.
    pub fn vessel(&self) -> ChronicleId {
        match self {
            Act::Fork { parent, .. } | Act::Promote { parent, .. } => *parent,
            Act::Takeover { vessel, .. } | Act::Nominate { vessel, .. } | Act::Purge { vessel } => {
                *vessel
            }
        }
    }

    /// Its request's name, for a log line.
    pub fn name(&self) -> &'static str {
        match self {
            Act::Fork { .. } => "Fork",
            Act::Promote { .. } => "Promote",
            Act::Takeover { .. } => "Takeover",
            Act::Nominate { .. } => "Nominate",
            Act::Purge { .. } => "Purge",
        }
    }

    fn request(&self) -> Request {
        match self.clone() {
            Act::Fork { parent, at } => Request::Fork { parent, at },
            Act::Promote { parent, child, at } => Request::Promote { parent, child, at },
            Act::Takeover {
                vessel,
                holder,
                epoch,
            } => Request::Takeover {
                vessel,
                holder,
                epoch,
            },
            Act::Nominate {
                vessel,
                seal,
                exclude,
            } => Request::Nominate {
                vessel,
                seal,
                exclude,
            },
            Act::Purge { vessel } => Request::Purge { vessel },
        }
    }
}

/// What became of an [`Act`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Acted {
    /// Done; `before`: the same act was recorded before this request,
    /// and nothing was written.
    Done {
        /// See above.
        before: bool,
    },
    /// A `Fork` is done: the child it made.
    Forked {
        /// The child.
        child: ChronicleId,
        /// Its subject, in its parent's namespace.
        subject: String,
        /// Its uid slot.
        slot: u32,
        /// The parent's Seal it was forked from.
        seal: Lsn,
    },
    /// Not done, and why; nothing changed.
    NotDone(String),
}

/// A reviewer's decision on one held proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ruling {
    /// Release it.
    Approve,
    /// Close it as not applied, with this reason.
    Deny(String),
    /// An operator's answer for an open effect (not a held proposal),
    /// with this reason; the Warden records the peer's uid as its actor.
    Resolve(Resolution, String),
}

/// What became of a [`Ruling`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ruled {
    /// Taken; `before`: the same decision was recorded before this
    /// request, and nothing was written.
    Done {
        /// See above.
        before: bool,
    },
    /// Not taken, and why.
    Refused(String),
}

/// The serving socket.  Dropping it stops it.
pub struct DeciderServer {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    conns: Arc<Mutex<HashMap<u64, UnixStream>>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept: Option<JoinHandle<()>>,
}

const ACCEPT_POLL: Duration = Duration::from_millis(10);

impl DeciderServer {
    /// Make the socket's directory (0700), bind the socket (0600) and
    /// serve `d` on it, one thread per connection.  A stale socket file
    /// is replaced; one another server answers on is refused.
    pub fn spawn(conf: &DeciderConf, d: Arc<dyn Decide>) -> io::Result<Self> {
        let path = conf.socket.clone();
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "socket has no directory")
            })?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_socket() => {
                if UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{} is served by a live Warden", path.display()),
                    ));
                }
                std::fs::remove_file(&path)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener: UnixListener = crate::coordsrv::bind_private(&path, None)?;
        listener.set_nonblocking(true)?;
        let (max_frame, max_conns) = (conf.max_frame_bytes, conf.max_connections);
        let stop = Arc::new(AtomicBool::new(false));
        let conns: Arc<Mutex<HashMap<u64, UnixStream>>> = Arc::default();
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let accept = {
            let (stop, conns, workers) = (stop.clone(), conns.clone(), workers.clone());
            let sock = path.clone();
            // A thread the system refuses is an error to the caller, not
            // a panic (audit 2026-11-09, accept loop).
            let spawned = std::thread::Builder::new().spawn(move || {
                let mut next = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let mut stream = match listener.accept() {
                        Ok((s, _)) => s,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(ACCEPT_POLL);
                            continue;
                        }
                        // Any other error (out of descriptors, say) may
                        // last: wait as for an idle listener instead of
                        // asking again at once, which kept a whole
                        // processor busy for as long as the error lasted
                        // (audit 2026-11-09, accept loop).
                        Err(_) => {
                            std::thread::sleep(ACCEPT_POLL);
                            continue;
                        }
                    };
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    // A peer that cannot be read is a dropped connection.
                    let Ok(cred) = rustix::net::sockopt::socket_peercred(&stream) else {
                        continue;
                    };
                    let peer = Peer {
                        uid: cred.uid.as_raw(),
                        pid: cred.pid.as_raw_nonzero().get() as u32,
                    };
                    if lock(&conns).len() >= max_conns {
                        let _ = send(
                            &mut stream,
                            &Reply::Error {
                                message: format!(
                                    "{max_conns} connections are open: try again later"
                                ),
                            },
                        );
                        continue;
                    }
                    let Ok(handle) = stream.try_clone() else {
                        continue;
                    };
                    let id = next;
                    next += 1;
                    lock(&conns).insert(id, handle);
                    let d = d.clone();
                    // Takes the connection out of `conns` and closes it
                    // however the worker ends.  A worker whose handler
                    // panicked used to leave it there: the decider was
                    // told nothing, and the connection went on counting
                    // against `max_connections` until the Warden
                    // restarted (audit 2026-11-09, panicking worker).
                    let guard = crate::coordsrv::ConnGuard {
                        conns: conns.clone(),
                        id,
                    };
                    let w = std::thread::Builder::new().spawn(move || {
                        let _guard = guard;
                        serve_conn(d.as_ref(), stream, peer, max_frame);
                    });
                    // The system refused a thread: that connection is
                    // closed (the closure, dropped unrun, drops its guard
                    // and its stream) and the Warden keeps accepting.
                    // `std::thread::spawn` panics here, which ended this
                    // thread: the socket stayed but nobody answered on it
                    // (audit 2026-11-09, accept loop).
                    let w = match w {
                        Ok(w) => w,
                        Err(e) => {
                            eprintln!(
                                "taso decider socket {}: no thread for a new connection \
                                 (dropped): {e}",
                                sock.display()
                            );
                            continue;
                        }
                    };
                    let mut ws = lock(&workers);
                    ws.retain(|w| !w.is_finished());
                    ws.push(w);
                }
            });
            match spawned {
                Ok(a) => a,
                Err(e) => {
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
            }
        };
        Ok(Self {
            path,
            stop,
            conns,
            workers,
            accept: Some(accept),
        })
    }

    /// The socket path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stop accepting, close every connection, wait for every thread, and
    /// remove the socket.  A verdict being handled finishes first; its
    /// reply may be lost (the same request sent again answers it).
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(accept) = self.accept.take() else {
            return;
        };
        self.stop.store(true, Ordering::SeqCst);
        let _ = accept.join();
        for (_, c) in lock(&self.conns).drain() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
        let ws: Vec<_> = lock(&self.workers).drain(..).collect();
        for w in ws {
            let _ = w.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for DeciderServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn send(s: &mut UnixStream, r: &Reply) -> Result<(), FrameError> {
    frame::write_frame(s, &r.encode())
}

/// Serve one connection until it closes, breaks or errs.
fn serve_conn(d: &dyn Decide, mut s: UnixStream, peer: Peer, max_frame: u32) {
    let mut hello = false;
    loop {
        let body = match frame::read_frame_max(&mut s, max_frame) {
            Ok(Some(b)) => b,
            Ok(None) => return,
            Err(FrameError::TooLarge(n)) => {
                let _ = send(
                    &mut s,
                    &Reply::Error {
                        message: format!("a frame of {n} bytes is over {max_frame}"),
                    },
                );
                return;
            }
            Err(_) => return,
        };
        let (reply, close) = match Request::decode(&body) {
            Err(e) => (err(format!("malformed request: {e:?}")), true),
            Ok(Request::Hello { version }) if !hello && version == VERSION => {
                hello = true;
                (Reply::Hello { version: VERSION }, false)
            }
            Ok(Request::Hello { version }) if !hello => (
                err(format!(
                    "version {version} is not spoken here: {VERSION} is"
                )),
                true,
            ),
            Ok(_) if !hello => (err("Hello comes first"), true),
            Ok(Request::Hello { .. }) => (err("Hello comes once"), true),
            Ok(Request::Pending { after }) => match d.pending() {
                Ok(all) => {
                    let (items, more) = taso_core::decider::page(all, after);
                    (Reply::Pending { items, more }, false)
                }
                Err(e) => (err(e), false),
            },
            Ok(Request::Verdict { request }) if !request.id_matches(peer) => (
                err(format!(
                    "request_id {} is not this request's from uid {}",
                    request.request_id, peer.uid
                )),
                true,
            ),
            Ok(Request::Verdict { request }) => match d.verdict(&request, peer) {
                Ok(answer) => (Reply::Verdict { answer }, false),
                Err(e) => (err(e), false),
            },
            Ok(Request::Proposals { vessel, after }) => match d.proposals(vessel) {
                Ok((all, last_seal)) => {
                    let (items, more) = taso_core::decider::proposal_page(all, after);
                    (
                        Reply::Proposals {
                            items,
                            more,
                            last_seal,
                        },
                        false,
                    )
                }
                Err(e) => (err(e), false),
            },
            Ok(Request::Deny { reason, .. } | Request::Resolve { reason, .. })
                if reason.len() > taso_core::decider::MAX_DENY_REASON =>
            {
                (
                    err(format!(
                        "a reason of {} bytes is over {}",
                        reason.len(),
                        taso_core::decider::MAX_DENY_REASON
                    )),
                    false,
                )
            }
            Ok(Request::Approve { vessel, op }) => {
                let ruling = Ruling::Approve;
                (
                    ruled(op, &ruling, d.decide(vessel, op, &ruling, peer)),
                    false,
                )
            }
            Ok(Request::Deny { vessel, op, reason }) => {
                let ruling = Ruling::Deny(reason);
                (
                    ruled(op, &ruling, d.decide(vessel, op, &ruling, peer)),
                    false,
                )
            }
            Ok(Request::Resolve {
                vessel,
                op,
                resolution,
                reason,
            }) => {
                let ruling = Ruling::Resolve(resolution, reason);
                (
                    ruled(op, &ruling, d.decide(vessel, op, &ruling, peer)),
                    false,
                )
            }
            Ok(Request::Status {
                vessel: Some(_),
                after: Some(_),
            }) => (
                err("Status of one Vessel takes no `after`: it has no pages"),
                false,
            ),
            Ok(Request::Status { vessel, after }) => match d.status(vessel) {
                Ok(all) => {
                    // One Vessel's is at most one record: a page of it is it.
                    let (items, more) = taso_core::decider::status_page(all, after);
                    (Reply::Status { items, more }, false)
                }
                Err(e) => (err(e), false),
            },
            Ok(Request::Fork { parent, at }) => {
                (acted(d.act(&Act::Fork { parent, at }, peer)), false)
            }
            Ok(Request::Promote { parent, child, at }) => (
                acted(d.act(&Act::Promote { parent, child, at }, peer)),
                false,
            ),
            Ok(Request::Takeover {
                vessel,
                holder,
                epoch,
            }) => (
                acted(d.act(
                    &Act::Takeover {
                        vessel,
                        holder,
                        epoch,
                    },
                    peer,
                )),
                false,
            ),
            Ok(Request::Nominate {
                vessel,
                seal,
                exclude,
            }) => (
                acted(d.act(
                    &Act::Nominate {
                        vessel,
                        seal,
                        exclude,
                    },
                    peer,
                )),
                false,
            ),
            Ok(Request::Purge { vessel }) => (acted(d.act(&Act::Purge { vessel }, peer)), false),
        };
        if send(&mut s, &reply).is_err() || close {
            return;
        }
    }
}

fn ruled(op: u64, ruling: &Ruling, r: Result<Ruled, String>) -> Reply {
    match r {
        Ok(Ruled::Done { before }) => match ruling {
            Ruling::Approve => Reply::Approved { op, before },
            Ruling::Deny(_) => Reply::Denied { op, before },
            Ruling::Resolve(..) => Reply::Resolved { op, before },
        },
        Ok(Ruled::Refused(why)) => Reply::Refused { op, why },
        Err(e) => err(e),
    }
}

fn acted(r: Result<Acted, String>) -> Reply {
    match r {
        Ok(Acted::Done { before }) => Reply::Done { before },
        Ok(Acted::Forked {
            child,
            subject,
            slot,
            seal,
        }) => Reply::Forked {
            child,
            subject,
            slot,
            seal,
        },
        Ok(Acted::NotDone(why)) => Reply::NotDone { why },
        Err(e) => err(e),
    }
}

fn err(message: impl Into<String>) -> Reply {
    Reply::Error {
        message: message.into(),
    }
}

/// A client of the decider socket (the `taso-decide` command, tests).
pub struct DeciderClient {
    s: UnixStream,
}

impl DeciderClient {
    /// Connect to `path` and say Hello.
    pub fn connect(path: &Path) -> io::Result<Self> {
        let mut c = Self {
            s: UnixStream::connect(path)?,
        };
        match c.call(&Request::Hello { version: VERSION })? {
            Reply::Hello { version } if version == VERSION => Ok(c),
            other => Err(io::Error::other(format!("Hello answered {other:?}"))),
        }
    }

    /// Every pending Candidate, read page by page (review fix N3b-a):
    /// `Pending { after }` with the last id of each page until a page says
    /// no more.  A Warden whose pages do not move forward (an empty page,
    /// or one that does not start after `after`, while it says more) is an
    /// error, never a loop.
    pub fn pending_all(&mut self) -> Result<Vec<PendingItem>, String> {
        let mut all: Vec<PendingItem> = Vec::new();
        let mut after = None;
        loop {
            let (items, more) = match self
                .call(&Request::Pending { after })
                .map_err(|e| e.to_string())?
            {
                Reply::Pending { items, more } => (items, more),
                Reply::Error { message } => return Err(message),
                other => return Err(format!("unexpected reply {other:?}")),
            };
            let first = items.first().map(|i| *i.candidate.candidate_id.as_bytes());
            let forward = match (first, after) {
                (Some(f), Some(a)) => f > *a.as_bytes(),
                (Some(_), None) => true,
                (None, _) => !more,
            };
            if !forward {
                return Err("the Warden's Pending pages do not move forward".into());
            }
            after = items.last().map(|i| i.candidate.candidate_id).or(after);
            all.extend(items);
            if !more {
                return Ok(all);
            }
        }
    }

    /// Approve or deny the held proposal `op` of `vessel`, or resolve its
    /// open effect `op`.  `Ok`: the Warden's answer ([`Ruled`]); `Err`: it
    /// could not answer for the Vessel now, or the socket failed: the
    /// same request may be sent again.
    pub fn decide(
        &mut self,
        vessel: ChronicleId,
        op: u64,
        ruling: &Ruling,
    ) -> Result<Ruled, String> {
        let request = match ruling {
            Ruling::Approve => Request::Approve { vessel, op },
            Ruling::Deny(reason) => Request::Deny {
                vessel,
                op,
                reason: reason.clone(),
            },
            Ruling::Resolve(resolution, reason) => Request::Resolve {
                vessel,
                op,
                resolution: *resolution,
                reason: reason.clone(),
            },
        };
        match (self.call(&request).map_err(|e| e.to_string())?, ruling) {
            (Reply::Approved { op: o, before }, Ruling::Approve)
            | (Reply::Denied { op: o, before }, Ruling::Deny(_))
            | (Reply::Resolved { op: o, before }, Ruling::Resolve(..))
                if o == op =>
            {
                Ok(Ruled::Done { before })
            }
            (Reply::Refused { op: o, why }, _) if o == op => Ok(Ruled::Refused(why)),
            (Reply::Error { message }, _) => Err(message),
            (other, _) => Err(format!("unexpected reply {other:?}")),
        }
    }

    /// Ask for `act` (D116).  `Ok`: the Warden's answer ([`Acted`]);
    /// `Err`: it could not answer now, or the socket failed: the same
    /// request may be sent again.  A reply that is not the act's own (a
    /// child for an act that forks nothing, say) is an error.
    pub fn act(&mut self, act: &Act) -> Result<Acted, String> {
        match (self.call(&act.request()).map_err(|e| e.to_string())?, act) {
            (
                Reply::Forked {
                    child,
                    subject,
                    slot,
                    seal,
                },
                Act::Fork { .. },
            ) => Ok(Acted::Forked {
                child,
                subject,
                slot,
                seal,
            }),
            (
                Reply::Done { before },
                Act::Promote { .. }
                | Act::Takeover { .. }
                | Act::Nominate { .. }
                | Act::Purge { .. },
            ) => Ok(Acted::Done { before }),
            (Reply::NotDone { why }, _) => Ok(Acted::NotDone(why)),
            (Reply::Error { message }, _) => Err(message),
            (other, _) => Err(format!("unexpected reply {other:?}")),
        }
    }

    /// The status record of `vessel`; `None`: the Warden has no record
    /// of it.
    pub fn status(&mut self, vessel: ChronicleId) -> Result<Option<StatusItem>, String> {
        match self
            .call(&Request::Status {
                vessel: Some(vessel),
                after: None,
            })
            .map_err(|e| e.to_string())?
        {
            Reply::Status { mut items, more } => match (items.pop(), items.is_empty(), more) {
                (None, _, false) => Ok(None),
                (Some(i), true, false) if i.vessel == vessel => Ok(Some(i)),
                _ => Err("the Warden's answer is not that Vessel's one record".into()),
            },
            Reply::Error { message } => Err(message),
            other => Err(format!("unexpected reply {other:?}")),
        }
    }

    /// Every status record, read page by page, in Vessel id order.  Pages
    /// that do not move forward are an error, never a loop.  Each page is
    /// the records as they were when it was asked.
    pub fn status_all(&mut self) -> Result<Vec<StatusItem>, String> {
        let mut all: Vec<StatusItem> = Vec::new();
        let mut after = None;
        loop {
            let (items, more) = match self
                .call(&Request::Status {
                    vessel: None,
                    after,
                })
                .map_err(|e| e.to_string())?
            {
                Reply::Status { items, more } => (items, more),
                Reply::Error { message } => return Err(message),
                other => return Err(format!("unexpected reply {other:?}")),
            };
            let forward = match (items.first().map(|i| i.vessel), after) {
                (Some(f), Some(a)) => f.as_bytes() > a.as_bytes(),
                (Some(_), None) => true,
                (None, _) => !more,
            };
            if !forward {
                return Err("the Warden's Status pages do not move forward".into());
            }
            after = items.last().map(|i| i.vessel).or(after);
            all.extend(items);
            if !more {
                return Ok(all);
            }
        }
    }

    /// Every held proposal of `vessel`, read page by page, and the last
    /// Seal the final page named.  Pages that do not move forward are an
    /// error, never a loop.  The Vessel may seal between two pages, so a
    /// caller that needs one consistent view reads again until two reads
    /// name the same Seal.
    pub fn proposals_all(
        &mut self,
        vessel: ChronicleId,
    ) -> Result<(Vec<ProposalItem>, Option<Lsn>), String> {
        let mut all: Vec<ProposalItem> = Vec::new();
        let mut after = None;
        loop {
            let (items, more, last_seal) = match self
                .call(&Request::Proposals { vessel, after })
                .map_err(|e| e.to_string())?
            {
                Reply::Proposals {
                    items,
                    more,
                    last_seal,
                } => (items, more, last_seal),
                Reply::Error { message } => return Err(message),
                other => return Err(format!("unexpected reply {other:?}")),
            };
            let forward = match (items.first().map(|i| i.intent.op.get()), after) {
                (Some(f), Some(a)) => f > a,
                (Some(_), None) => true,
                (None, _) => !more,
            };
            if !forward {
                return Err("the Warden's Proposals pages do not move forward".into());
            }
            after = items.last().map(|i| i.intent.op.get()).or(after);
            all.extend(items);
            if !more {
                return Ok((all, last_seal));
            }
        }
    }

    /// Send `req`, read the reply.
    pub fn call(&mut self, req: &Request) -> io::Result<Reply> {
        frame::write_frame(&mut self.s, &req.encode()).map_err(frame_io)?;
        let body = frame::read_frame(&mut self.s)
            .map_err(frame_io)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        Reply::decode(&body).map_err(|e| io::Error::other(format!("malformed reply: {e:?}")))
    }
}

fn frame_io(e: FrameError) -> io::Error {
    match e {
        FrameError::Io(e) => e,
        e => io::Error::other(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use taso_core::contract::{request_id, Decision, OpKind, Refusal};
    use taso_core::envelope::HashVal;

    mod support {
        include!("../tests/support/pending.rs");
    }

    #[derive(Default)]
    struct Fake {
        seen: Mutex<Vec<(VerdictRequest, Peer)>>,
        /// What `pending` gives; `None`: it fails.
        items: Option<Vec<PendingItem>>,
        /// The one Vessel `proposals` knows, its held proposals and its
        /// last Seal; any other Vessel is unknown.
        held: Option<(ChronicleId, Vec<ProposalItem>, Option<Lsn>)>,
    }

    impl Decide for Fake {
        fn pending(&self) -> Result<Vec<PendingItem>, String> {
            self.items.clone().ok_or_else(|| "no Vessels here".into())
        }
        fn verdict(&self, r: &VerdictRequest, peer: Peer) -> Result<VerdictAnswer, String> {
            lock(&self.seen).push((r.clone(), peer));
            Ok(VerdictAnswer::Retry(taso_core::decider::RetryReason::Rule(
                Refusal::OpenAttempt,
            )))
        }
        fn proposals(
            &self,
            vessel: ChronicleId,
        ) -> Result<(Vec<ProposalItem>, Option<Lsn>), String> {
            match &self.held {
                Some((v, items, seal)) if *v == vessel => Ok((items.clone(), *seal)),
                _ => Err(format!("no Vessel {vessel:?} here")),
            }
        }
    }

    /// A Decide that says nothing of proposals: the trait's own answer.
    struct NoProposals;

    impl Decide for NoProposals {
        fn pending(&self) -> Result<Vec<PendingItem>, String> {
            Ok(Vec::new())
        }
        fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
            Err("no verdicts here".into())
        }
    }

    fn proposal(op: u64) -> ProposalItem {
        use taso_core::record::{Consequence, Dispatch, IntentRecord, OpId, RetryPolicy};
        ProposalItem {
            lsn: Lsn::new(10 + op),
            intent: IntentRecord {
                op: OpId::new(op),
                provider: "mail".into(),
                request: format!("to: a{op}").into_bytes(),
                footprint: b"inbox:a".to_vec(),
                dispatch: Dispatch::Immediate,
                retry: RetryPolicy::UnsafeToRetry,
                consequence: Consequence::Irreversible,
                authority: Vec::new(),
                barrier: None,
            },
            sealed: op <= 100,
        }
    }

    fn request(uid: u32) -> VerdictRequest {
        let mut r = VerdictRequest {
            request_id: HashVal::from_bytes([0; 32]),
            candidate_id: HashVal::from_bytes([1; 32]),
            facts_hash: HashVal::from_bytes([2; 32]),
            artifact_key: HashVal::from_bytes([3; 32]),
            requirement: taso_core::contract::VerifierRequirement {
                template: taso_core::envelope::ChronicleId::from_bytes([4; 16]),
                vconf_key: HashVal::from_bytes([5; 32]),
                version: 1,
            },
            exclude: Default::default(),
            attempt_id: HashVal::from_bytes([6; 32]),
            result_digest: HashVal::from_bytes([7; 32]),
            decision: Decision::Hold,
            authority: taso_core::record::Authority {
                actor: "operator".into(),
                reason: "test".into(),
            },
            policy_digest: None,
        };
        r.request_id = request_id(uid, OpKind::Verdict, &r.body());
        r
    }

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    fn server(dir: &Path, max_conns: usize) -> (DeciderServer, Arc<Fake>, DeciderConf) {
        server_with(dir, max_conns, Fake::default())
    }

    fn server_with(
        dir: &Path,
        max_conns: usize,
        fake: Fake,
    ) -> (DeciderServer, Arc<Fake>, DeciderConf) {
        let conf = DeciderConf {
            socket: dir.join("d").join("decide.sock"),
            max_frame_bytes: 4096,
            max_connections: max_conns,
        };
        let fake = Arc::new(fake);
        (
            DeciderServer::spawn(&conf, fake.clone()).unwrap(),
            fake,
            conf,
        )
    }

    #[test]
    fn the_socket_is_private_and_the_peer_is_the_connections() {
        let dir = tempfile::tempdir().unwrap();
        let (srv, fake, conf) = server(dir.path(), 8);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(conf.socket.parent().unwrap()), 0o700);
        assert_eq!(mode(&conf.socket), 0o600);
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        assert!(matches!(
            c.call(&Request::Pending { after: None }).unwrap(),
            Reply::Error { message } if message == "no Vessels here"
        ));
        let r = request(me());
        assert_eq!(
            c.call(&Request::Verdict {
                request: Box::new(r.clone())
            })
            .unwrap(),
            Reply::Verdict {
                answer: VerdictAnswer::Retry(taso_core::decider::RetryReason::Rule(
                    Refusal::OpenAttempt
                ))
            }
        );
        let seen = lock(&fake.seen).clone();
        assert_eq!(
            seen,
            vec![(
                r,
                Peer {
                    uid: me(),
                    pid: std::process::id()
                }
            )]
        );
        // A second server on a live socket is refused.
        assert!(DeciderServer::spawn(&conf, fake.clone()).is_err());
        srv.stop();
        assert!(!conf.socket.exists());
    }

    #[test]
    fn what_is_out_of_order_or_not_the_peers_is_an_error_and_closes() {
        let dir = tempfile::tempdir().unwrap();
        let (_srv, fake, conf) = server(dir.path(), 8);
        let raw = |req: &Request| -> (Reply, bool) {
            let mut s = UnixStream::connect(&conf.socket).unwrap();
            frame::write_frame(&mut s, &req.encode()).unwrap();
            let r = Reply::decode(&frame::read_frame(&mut s).unwrap().unwrap()).unwrap();
            // Closed after: the next read ends.
            let closed = frame::read_frame(&mut s).unwrap().is_none();
            (r, closed)
        };
        // Not Hello first; a version not spoken (1, before pages).
        assert!(matches!(
            raw(&Request::Pending { after: None }),
            (Reply::Error { .. }, true)
        ));
        assert!(matches!(
            raw(&Request::Hello { version: 1 }),
            (Reply::Error { message }, true) if message.contains("version 1 is not spoken")
        ));
        // Hello twice.
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        assert!(matches!(
            c.call(&Request::Hello { version: VERSION }).unwrap(),
            Reply::Error { .. }
        ));
        // A request id of another uid's.
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let other = request(me() + 1);
        assert!(matches!(
            c.call(&Request::Verdict { request: Box::new(other) }).unwrap(),
            Reply::Error { message } if message.contains("is not this request's")
        ));
        assert!(lock(&fake.seen).is_empty(), "nothing reached the Warden");
        // Garbage, and a frame over the limit.
        let mut s = UnixStream::connect(&conf.socket).unwrap();
        frame::write_frame(&mut s, &[9, 9]).unwrap();
        let r = Reply::decode(&frame::read_frame(&mut s).unwrap().unwrap()).unwrap();
        assert!(matches!(r, Reply::Error { message } if message.starts_with("malformed")));
        let mut s = UnixStream::connect(&conf.socket).unwrap();
        s.write_all(&5000u32.to_be_bytes()).unwrap();
        let r = Reply::decode(&frame::read_frame(&mut s).unwrap().unwrap()).unwrap();
        assert!(matches!(r, Reply::Error { message } if message.contains("over 4096")));
    }

    #[test]
    fn one_connection_over_the_limit_is_answered_and_closed() {
        let dir = tempfile::tempdir().unwrap();
        let (_srv, _fake, conf) = server(dir.path(), 1);
        let _a = DeciderClient::connect(&conf.socket).unwrap();
        let mut b = UnixStream::connect(&conf.socket).unwrap();
        let r = Reply::decode(&frame::read_frame(&mut b).unwrap().unwrap()).unwrap();
        assert!(matches!(r, Reply::Error { message } if message.contains("connections are open")));
        drop(_a);
        // Freed once the first one closes.
        let t = std::time::Instant::now();
        loop {
            if DeciderClient::connect(&conf.socket).is_ok() {
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Review fix N3b-a: 100 pending Candidates come in two pages, 64
    /// then 36, each once and in id order; the last says no more.
    #[test]
    fn pending_is_answered_page_by_page() {
        let dir = tempfile::tempdir().unwrap();
        let items: Vec<PendingItem> = (1..=100u8)
            .rev()
            .map(|n| support::item(n, support::clean(1), &[]))
            .collect();
        let (_srv, _fake, conf) = server_with(
            dir.path(),
            8,
            Fake {
                items: Some(items),
                ..Fake::default()
            },
        );
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let (mut seen, mut after, mut pages) = (Vec::new(), None, Vec::new());
        loop {
            let Reply::Pending { items, more } = c.call(&Request::Pending { after }).unwrap()
            else {
                panic!()
            };
            pages.push(items.len());
            after = items.last().map(|i| i.candidate.candidate_id);
            seen.extend(items.iter().map(|i| i.candidate.candidate_id.as_bytes()[0]));
            if !more {
                break;
            }
        }
        assert_eq!(pages, [64, 36]);
        assert_eq!(seen, (1..=100u8).collect::<Vec<_>>());
        // The client's own reader gives the same, all of it.
        let all = c.pending_all().unwrap();
        assert_eq!(
            all.iter()
                .map(|i| i.candidate.candidate_id.as_bytes()[0])
                .collect::<Vec<_>>(),
            (1..=100u8).collect::<Vec<_>>()
        );
        // A node that fails: its error, as before.
        let dir2 = tempfile::tempdir().unwrap();
        let (_srv2, _f2, conf2) = server(dir2.path(), 8);
        let mut c2 = DeciderClient::connect(&conf2.socket).unwrap();
        assert_eq!(c2.pending_all().unwrap_err(), "no Vessels here");
    }

    /// A Warden whose `pending` panics.
    struct Boom;

    impl Decide for Boom {
        fn pending(&self) -> Result<Vec<PendingItem>, String> {
            panic!("boom")
        }
        fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
            Err("not asked".into())
        }
    }

    /// Audit 2026-11-09, a connection thread whose handler panicked left its
    /// connection open in the server's list: the decider was told nothing
    /// and waited for ever, and the connection went on counting against
    /// `max_connections`, so a few panics shut every decider out until the
    /// Warden restarted.  A panicking worker closes its connection and
    /// frees its place.
    #[test]
    fn a_panicking_worker_closes_its_connection_and_frees_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let conf = DeciderConf {
            socket: dir.path().join("d").join("decide.sock"),
            max_frame_bytes: 4096,
            max_connections: 1,
        };
        let srv = DeciderServer::spawn(&conf, Arc::new(Boom)).unwrap();
        const TIMEOUT: Duration = Duration::from_secs(3);
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        c.s.set_read_timeout(Some(TIMEOUT)).unwrap();
        let t0 = std::time::Instant::now();
        let err = c.call(&Request::Pending { after: None }).unwrap_err();
        let took = t0.elapsed();
        assert!(
            took < TIMEOUT / 2,
            "the handler panicked; the decider waited {took:?} for `{err}`"
        );
        drop(c);
        // The worker is long dead; give its bookkeeping a moment anyway.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(lock(&srv.conns).len(), 0, "connections still kept");
        // The one place is free again.
        DeciderClient::connect(&conf.socket).unwrap();
    }

    /// 4a: a Vessel's held proposals are answered page by page, in op
    /// order, with the Seal that decided `sealed`; asking records nothing.
    #[test]
    fn proposals_are_answered_page_by_page_and_record_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let vessel = ChronicleId::from_bytes([5; 16]);
        let items: Vec<ProposalItem> = (1..=150u64).rev().map(proposal).collect();
        let (_srv, fake, conf) = server_with(
            dir.path(),
            8,
            Fake {
                held: Some((vessel, items, Some(Lsn::new(110)))),
                ..Fake::default()
            },
        );
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let (mut seen, mut after, mut pages) = (Vec::new(), None, Vec::new());
        loop {
            let Reply::Proposals {
                items,
                more,
                last_seal,
            } = c.call(&Request::Proposals { vessel, after }).unwrap()
            else {
                panic!()
            };
            assert_eq!(last_seal, Some(Lsn::new(110)));
            pages.push(items.len());
            after = items.last().map(|i| i.intent.op.get());
            seen.extend(items.iter().map(|i| (i.intent.op.get(), i.sealed)));
            if !more {
                break;
            }
        }
        assert_eq!(pages, [64, 64, 22]);
        let want: Vec<(u64, bool)> = (1..=150).map(|op| (op, op <= 100)).collect();
        assert_eq!(seen, want, "each once, in op order, its flag kept");
        // The client's own reader gives the same, all of it.
        let (all, last_seal) = c.proposals_all(vessel).unwrap();
        assert_eq!(all.len(), 150);
        assert_eq!(all[0].intent.request, b"to: a1");
        assert_eq!(last_seal, Some(Lsn::new(110)));
        assert!(lock(&fake.seen).is_empty(), "a read: no verdict was made");
    }

    /// 4a, rule R: a Vessel the Warden cannot answer for is an error that
    /// says so, never an empty list, and the connection stays open; a
    /// Warden that lists no proposals at all says that.
    #[test]
    fn an_unknown_vessel_is_an_error_never_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let vessel = ChronicleId::from_bytes([5; 16]);
        let other = ChronicleId::from_bytes([6; 16]);
        let (_srv, _fake, conf) = server_with(
            dir.path(),
            8,
            Fake {
                held: Some((vessel, Vec::new(), None)),
                ..Fake::default()
            },
        );
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let e = c.proposals_all(other).unwrap_err();
        assert!(e.contains("no Vessel"), "{e}");
        // The same connection still answers: a Vessel holding nothing is
        // an empty list, a different answer from the error above.
        assert_eq!(c.proposals_all(vessel).unwrap(), (Vec::new(), None));

        let dir2 = tempfile::tempdir().unwrap();
        let conf2 = DeciderConf {
            socket: dir2.path().join("d").join("decide.sock"),
            max_frame_bytes: 4096,
            max_connections: 8,
        };
        let _srv2 = DeciderServer::spawn(&conf2, Arc::new(NoProposals)).unwrap();
        let mut c2 = DeciderClient::connect(&conf2.socket).unwrap();
        let e = c2.proposals_all(vessel).unwrap_err();
        assert!(e.contains("lists no proposals"), "{e}");
    }

    /// A Decide that answers each decision by its op: 1 taken, 2 taken
    /// before, 3 refused, anything else it cannot answer now; and keeps
    /// what it was asked, with the peer.
    #[derive(Default)]
    struct Decider(Mutex<Vec<(ChronicleId, u64, Ruling, Peer)>>);

    impl Decide for Decider {
        fn pending(&self) -> Result<Vec<PendingItem>, String> {
            Ok(Vec::new())
        }
        fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
            Err("no verdicts here".into())
        }
        fn decide(
            &self,
            vessel: ChronicleId,
            op: u64,
            ruling: &Ruling,
            peer: Peer,
        ) -> Result<Ruled, String> {
            lock(&self.0).push((vessel, op, ruling.clone(), peer));
            match op {
                1 => Ok(Ruled::Done { before: false }),
                2 => Ok(Ruled::Done { before: true }),
                3 => Ok(Ruled::Refused("op 3 is held but not sealed yet".into())),
                _ => Err("the Vessel is being opened: ask again".into()),
            }
        }
    }

    /// Approve and Deny: each reaches the Warden with the Vessel, the op,
    /// the reason and the kernel's word on the peer, and its answer comes
    /// back as it is: taken, taken before, refused with why, or (an
    /// Error) not answerable now.  A reason over the limit is refused
    /// before the Warden sees it, and the connection goes on.  A Warden
    /// that decides nothing says so.
    #[test]
    fn decisions_reach_the_warden_and_its_answer_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let conf = DeciderConf {
            socket: dir.path().join("d").join("decide.sock"),
            max_frame_bytes: 64 * 1024,
            max_connections: 8,
        };
        let d = Arc::new(Decider::default());
        let _srv = DeciderServer::spawn(&conf, d.clone()).unwrap();
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let vessel = ChronicleId::from_bytes([5; 16]);
        let deny = Ruling::Deny("not on the list".into());
        assert_eq!(
            c.decide(vessel, 1, &Ruling::Approve),
            Ok(Ruled::Done { before: false })
        );
        assert_eq!(c.decide(vessel, 2, &deny), Ok(Ruled::Done { before: true }));
        assert_eq!(
            c.decide(vessel, 3, &Ruling::Approve),
            Ok(Ruled::Refused("op 3 is held but not sealed yet".into()))
        );
        let e = c.decide(vessel, 4, &deny).unwrap_err();
        assert!(e.contains("ask again"), "{e}");
        let long = Ruling::Deny("x".repeat(taso_core::decider::MAX_DENY_REASON + 1));
        let e = c.decide(vessel, 1, &long).unwrap_err();
        assert!(e.contains("is over 1024"), "{e}");
        assert_eq!(
            c.decide(vessel, 1, &Ruling::Approve),
            Ok(Ruled::Done { before: false }),
            "the connection goes on"
        );
        let seen = lock(&d.0);
        assert_eq!(seen.len(), 5, "the long reason never reached the Warden");
        assert_eq!((seen[1].0, seen[1].1, &seen[1].2), (vessel, 2, &deny));
        assert!(seen.iter().all(
            |s| s.3.uid == rustix::process::getuid().as_raw() && s.3.pid == std::process::id()
        ));
        drop(seen);

        let dir2 = tempfile::tempdir().unwrap();
        let conf2 = DeciderConf {
            socket: dir2.path().join("d").join("decide.sock"),
            max_frame_bytes: 4096,
            max_connections: 8,
        };
        let _srv2 = DeciderServer::spawn(&conf2, Arc::new(NoProposals)).unwrap();
        let mut c2 = DeciderClient::connect(&conf2.socket).unwrap();
        let e = c2.decide(vessel, 1, &Ruling::Approve).unwrap_err();
        assert!(e.contains("decides no proposals"), "{e}");
    }

    /// A Decide that keeps each act with its peer and answers by what it
    /// is: a fork's child, a promotion done, a takeover done before, a
    /// nomination not done, a purge it cannot answer now.
    #[derive(Default)]
    struct Actor(Mutex<Vec<(Act, Peer)>>);

    impl Decide for Actor {
        fn pending(&self) -> Result<Vec<PendingItem>, String> {
            Ok(Vec::new())
        }
        fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
            Err("no verdicts here".into())
        }
        fn act(&self, act: &Act, peer: Peer) -> Result<Acted, String> {
            lock(&self.0).push((act.clone(), peer));
            match act {
                Act::Fork { parent, .. } => Ok(Acted::Forked {
                    child: ChronicleId::from_bytes([9; 16]),
                    subject: format!("fork of {:02x}", parent.as_bytes()[0]),
                    slot: 3,
                    seal: Lsn::new(7),
                }),
                Act::Promote { .. } => Ok(Acted::Done { before: false }),
                Act::Takeover { .. } => Ok(Acted::Done { before: true }),
                Act::Nominate { .. } => Ok(Acted::NotDone("its entry names no verifier".into())),
                Act::Purge { .. } => Err("its owner is busy: send it again".into()),
            }
        }
    }

    struct Records(Vec<StatusItem>);

    impl Decide for Records {
        fn pending(&self) -> Result<Vec<PendingItem>, String> {
            Ok(Vec::new())
        }
        fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
            Err("no verdicts here".into())
        }
        fn status(&self, vessel: Option<ChronicleId>) -> Result<Vec<StatusItem>, String> {
            Ok(self
                .0
                .iter()
                .filter(|i| vessel.is_none_or(|v| v == i.vessel))
                .cloned()
                .collect())
        }
    }

    fn record(id: u8) -> StatusItem {
        StatusItem {
            vessel: ChronicleId::from_bytes([id; 16]),
            subject: Some(format!("v{id}")),
            uid_slot: Some(u32::from(id)),
            state: taso_core::decider::VesselState::Open,
            why: String::new(),
            holding: Some((1, 4)),
            last_seal: Some((Lsn::new(9), 3)),
            shipped: Some(Lsn::new(9)),
            last_run: None,
            forks: vec![],
            held: 0,
            unanswered: 0,
            obligations: 0,
        }
    }

    /// Step 7: `Status` of one Vessel is its record, or none where the
    /// Warden has none; of all, every record once in Vessel id order,
    /// page by page (150 records: three pages); one Vessel's with an
    /// `after` is an Error and the connection goes on.  A Warden that
    /// keeps no records says so, and one that answers one Vessel with
    /// another's record is not believed.
    #[test]
    fn status_is_one_record_or_every_record_page_by_page() {
        let dir = tempfile::tempdir().unwrap();
        let conf = DeciderConf {
            socket: dir.path().join("d").join("decide.sock"),
            max_frame_bytes: 64 * 1024,
            max_connections: 8,
        };
        let d = Arc::new(Records((0..150u8).rev().map(record).collect()));
        let srv = DeciderServer::spawn(&conf, d).unwrap();
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        assert_eq!(
            c.status(ChronicleId::from_bytes([7; 16])),
            Ok(Some(record(7)))
        );
        assert_eq!(c.status(ChronicleId::from_bytes([200; 16])), Ok(None));
        let all = c.status_all().unwrap();
        assert_eq!(all, (0..150u8).map(record).collect::<Vec<_>>());
        match c
            .call(&Request::Status {
                vessel: None,
                after: None,
            })
            .unwrap()
        {
            Reply::Status { items, more } => {
                assert_eq!(items.len(), taso_core::decider::STATUS_PAGE);
                assert!(more);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            c.call(&Request::Status {
                vessel: Some(ChronicleId::from_bytes([7; 16])),
                after: Some(ChronicleId::from_bytes([1; 16])),
            })
            .unwrap(),
            Reply::Error { message } if message.contains("no `after`")
        ));
        assert_eq!(
            c.status(ChronicleId::from_bytes([8; 16])),
            Ok(Some(record(8)))
        );
        srv.stop();

        // A Warden that keeps none.
        let conf2 = DeciderConf {
            socket: dir.path().join("e").join("decide.sock"),
            ..conf.clone()
        };
        let srv = DeciderServer::spawn(&conf2, Arc::new(Actor::default())).unwrap();
        let mut c = DeciderClient::connect(&conf2.socket).unwrap();
        assert!(c
            .status_all()
            .unwrap_err()
            .contains("keeps no status records"));
        assert!(c
            .status(ChronicleId::from_bytes([1; 16]))
            .unwrap_err()
            .contains("keeps no status records"));
        srv.stop();

        // A Warden that answers any Vessel with the same record.
        struct Same;
        impl Decide for Same {
            fn pending(&self) -> Result<Vec<PendingItem>, String> {
                Ok(Vec::new())
            }
            fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
                Err("no verdicts here".into())
            }
            fn status(&self, _: Option<ChronicleId>) -> Result<Vec<StatusItem>, String> {
                Ok(vec![record(3)])
            }
        }
        let conf3 = DeciderConf {
            socket: dir.path().join("f").join("decide.sock"),
            ..conf
        };
        let _srv = DeciderServer::spawn(&conf3, Arc::new(Same)).unwrap();
        let mut c = DeciderClient::connect(&conf3.socket).unwrap();
        assert!(c
            .status(ChronicleId::from_bytes([4; 16]))
            .unwrap_err()
            .contains("not that Vessel's one record"));
    }

    /// D116: each control request reaches the Warden as its act, with
    /// every field and the kernel's word on the peer, and the Warden's
    /// answer comes back as it is: a fork's child, done, done before, not
    /// done with why, or (an Error) not answerable now; the connection
    /// goes on after each.  The act names the Vessel whose owner it is
    /// for.  A Warden that takes none says so, and one that answers an
    /// act with another act's reply is not believed.
    #[test]
    fn control_requests_reach_the_warden_and_its_answer_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let conf = DeciderConf {
            socket: dir.path().join("d").join("decide.sock"),
            max_frame_bytes: 64 * 1024,
            max_connections: 8,
        };
        let d = Arc::new(Actor::default());
        let _srv = DeciderServer::spawn(&conf, d.clone()).unwrap();
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let (p, ch) = (
            ChronicleId::from_bytes([5; 16]),
            ChronicleId::from_bytes([6; 16]),
        );
        let acts = [
            Act::Fork {
                parent: p,
                at: Some(Lsn::new(7)),
            },
            Act::Promote {
                parent: p,
                child: ch,
                at: None,
            },
            Act::Takeover {
                vessel: ch,
                holder: 2,
                epoch: 9,
            },
            Act::Nominate {
                vessel: ch,
                seal: Some(Lsn::new(4)),
                exclude: [PathClass::Config].into(),
            },
            Act::Purge { vessel: ch },
        ];
        assert_eq!(
            c.act(&acts[0]),
            Ok(Acted::Forked {
                child: ChronicleId::from_bytes([9; 16]),
                subject: "fork of 05".into(),
                slot: 3,
                seal: Lsn::new(7),
            })
        );
        assert_eq!(c.act(&acts[1]), Ok(Acted::Done { before: false }));
        assert_eq!(c.act(&acts[2]), Ok(Acted::Done { before: true }));
        assert_eq!(
            c.act(&acts[3]),
            Ok(Acted::NotDone("its entry names no verifier".into()))
        );
        let e = c.act(&acts[4]).unwrap_err();
        assert!(e.contains("send it again"), "{e}");
        assert_eq!(
            c.act(&acts[1]),
            Ok(Acted::Done { before: false }),
            "the connection goes on"
        );
        let seen = lock(&d.0);
        let asked: Vec<&Act> = seen.iter().map(|s| &s.0).collect();
        assert_eq!(
            asked,
            [&acts[0], &acts[1], &acts[2], &acts[3], &acts[4], &acts[1]]
        );
        assert!(seen.iter().all(
            |s| s.1.uid == rustix::process::getuid().as_raw() && s.1.pid == std::process::id()
        ));
        drop(seen);
        assert_eq!(
            acts.iter().map(Act::vessel).collect::<Vec<_>>(),
            [p, p, ch, ch, ch],
            "a fork and a promotion are their parent's"
        );
        assert_eq!(
            acts.iter().map(Act::name).collect::<Vec<_>>(),
            ["Fork", "Promote", "Takeover", "Nominate", "Purge"]
        );

        let dir2 = tempfile::tempdir().unwrap();
        let conf2 = DeciderConf {
            socket: dir2.path().join("d").join("decide.sock"),
            max_frame_bytes: 4096,
            max_connections: 8,
        };
        let _srv2 = DeciderServer::spawn(&conf2, Arc::new(NoProposals)).unwrap();
        let mut c2 = DeciderClient::connect(&conf2.socket).unwrap();
        let e = c2.act(&acts[4]).unwrap_err();
        assert!(e.contains("takes no control requests"), "{e}");

        // A Warden that answers a promotion with a child.
        struct Wrong;
        impl Decide for Wrong {
            fn pending(&self) -> Result<Vec<PendingItem>, String> {
                Ok(Vec::new())
            }
            fn verdict(&self, _: &VerdictRequest, _: Peer) -> Result<VerdictAnswer, String> {
                Err("no verdicts here".into())
            }
            fn act(&self, _: &Act, _: Peer) -> Result<Acted, String> {
                Ok(Acted::Forked {
                    child: ChronicleId::from_bytes([9; 16]),
                    subject: "x".into(),
                    slot: 1,
                    seal: Lsn::new(1),
                })
            }
        }
        let dir3 = tempfile::tempdir().unwrap();
        let conf3 = DeciderConf {
            socket: dir3.path().join("d").join("decide.sock"),
            max_frame_bytes: 4096,
            max_connections: 8,
        };
        let _srv3 = DeciderServer::spawn(&conf3, Arc::new(Wrong)).unwrap();
        let mut c3 = DeciderClient::connect(&conf3.socket).unwrap();
        let e = c3.act(&acts[1]).unwrap_err();
        assert!(e.contains("unexpected reply"), "{e}");
        assert!(matches!(c3.act(&acts[0]), Ok(Acted::Forked { .. })));
    }

    /// R (a): Resolve reaches the Warden as a ruling with the answer, the
    /// reason and the kernel's word on the peer, and comes back Resolved
    /// (now or before), refused with why, or not answerable now.  A reason
    /// over the limit is refused before the Warden sees it.  Each ruling
    /// is answered with its own reply.
    #[test]
    fn a_resolution_reaches_the_warden_and_its_answer_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let conf = DeciderConf {
            socket: dir.path().join("d").join("decide.sock"),
            max_frame_bytes: 64 * 1024,
            max_connections: 8,
        };
        let d = Arc::new(Decider::default());
        let _srv = DeciderServer::spawn(&conf, d.clone()).unwrap();
        let mut c = DeciderClient::connect(&conf.socket).unwrap();
        let vessel = ChronicleId::from_bytes([5; 16]);
        let applied = Ruling::Resolve(Resolution::Applied, "seen in the console".into());
        let unknown = Ruling::Resolve(Resolution::AcceptedUnknown, "nobody can tell".into());
        assert_eq!(
            c.decide(vessel, 1, &applied),
            Ok(Ruled::Done { before: false })
        );
        assert_eq!(
            c.decide(vessel, 2, &unknown),
            Ok(Ruled::Done { before: true })
        );
        assert_eq!(
            c.decide(vessel, 3, &applied),
            Ok(Ruled::Refused("op 3 is held but not sealed yet".into()))
        );
        let e = c.decide(vessel, 4, &unknown).unwrap_err();
        assert!(e.contains("ask again"), "{e}");
        let long = Ruling::Resolve(
            Resolution::NotApplied,
            "x".repeat(taso_core::decider::MAX_DENY_REASON + 1),
        );
        let e = c.decide(vessel, 1, &long).unwrap_err();
        assert!(e.contains("is over 1024"), "{e}");
        let seen = lock(&d.0);
        assert_eq!(seen.len(), 4, "the long reason never reached the Warden");
        assert_eq!((seen[0].0, seen[0].1, &seen[0].2), (vessel, 1, &applied));
        assert_eq!(seen[1].2, unknown);
        assert!(seen.iter().all(
            |s| s.3.uid == rustix::process::getuid().as_raw() && s.3.pid == std::process::id()
        ));
        drop(seen);

        // The reply must be the one for the request sent.
        let mut s = UnixStream::connect(&conf.socket).unwrap();
        frame::write_frame(&mut s, &Request::Hello { version: VERSION }.encode()).unwrap();
        frame::read_frame(&mut s).unwrap().unwrap();
        let q = Request::Resolve {
            vessel,
            op: 1,
            resolution: Resolution::NotApplied,
            reason: "never left the outbox".into(),
        };
        frame::write_frame(&mut s, &q.encode()).unwrap();
        let body = frame::read_frame(&mut s).unwrap().unwrap();
        assert_eq!(
            Reply::decode(&body).unwrap(),
            Reply::Resolved {
                op: 1,
                before: false
            }
        );
        let done = || Ok(Ruled::Done { before: true });
        assert_eq!(
            ruled(1, &Ruling::Approve, done()),
            Reply::Approved {
                op: 1,
                before: true
            }
        );
        assert_eq!(
            ruled(1, &Ruling::Deny("no".into()), done()),
            Reply::Denied {
                op: 1,
                before: true
            }
        );
        assert_eq!(
            ruled(1, &unknown, done()),
            Reply::Resolved {
                op: 1,
                before: true
            }
        );
    }

    /// 4a: Proposals before Hello is out of order, as any request is.
    #[test]
    fn proposals_before_hello_is_refused_and_closes() {
        let dir = tempfile::tempdir().unwrap();
        let (_srv, _fake, conf) = server(dir.path(), 8);
        let mut s = UnixStream::connect(&conf.socket).unwrap();
        let q = Request::Proposals {
            vessel: ChronicleId::from_bytes([5; 16]),
            after: None,
        };
        frame::write_frame(&mut s, &q.encode()).unwrap();
        let body = frame::read_frame(&mut s).unwrap().unwrap();
        assert!(matches!(Reply::decode(&body).unwrap(), Reply::Error { .. }));
        assert!(frame::read_frame(&mut s).unwrap().is_none(), "closed");
    }
}
