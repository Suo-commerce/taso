//! The block log as the Warden's storage (adopted in step 4 of the plan
//! the block log adoption plan of 2026-10-18; the only storage since V4b).
//!
//! [`BlkPool`] and [`BlkLayers`] implement [`Pool`] and [`Layers`] over
//! `taso-blkd`.  A Vessel's dataset is a named branch, a Seal
//! layer is a block-log Seal tagged with the Seal record's lsn and hash,
//! and a fork is a branch of that Seal.
//!
//! | Trait call | Block log |
//! |---|---|
//! | `create` | a root Seal, a branch named after the dataset, a device, `mkfs.ext4`, mount |
//! | `clone` | a branch of the source's Seal bound to (lsn, hash), a device, mount |
//! | `info` | name → branch; origin and parent read from the branch's ancestry |
//! | `snapshot` | freeze ext4 (only when mounted from the branch's device), Seal with the tag, thaw |
//! | `list` | the branch's own Seals with a Taso tag, in lsn order |
//! | `destroy` | drop that Seal (refused while something stands on it) |
//! | `rollback` | only to the newest layer: unmount, detach, reset the branch to that Seal, remount |
//! | `receive`, `receive_clone` | import a shipped stream into a branch (new, the dataset's, or a clone of the base Seal), then Seal it with the tag |
//!
//! Rebirth uses the Warden's existing shipping: [`BlkSend`] is the
//! [`Sender`] that turns a Seal into a stream (`taso-blkd export`: the
//! blocks changed since the base Seal, or the full image), the pack code
//! ships it, and `receive` applies it on the new node.  A Seal's guid,
//! which the shipped record carries and the receiver must reproduce, is
//! derived from its binding ([`guid`]), so it is the same on every node.
//!
//! # Origin and parent without extra state
//!
//! A clone's origin (`source@taso-seal-<lsn>`) and parent hash are read
//! from the store, not kept beside it: walk the branch's parents past the
//! Seals the branch made itself; the first Seal that another branch made is
//! the clone's origin, and its tag holds the parent hash.  A walk that ends
//! at a root Seal means a void birth.  A dataset name that ends up there
//! comes from the origin branch's name, so the origin must still exist (a
//! dataset is not destroyed while a clone stands on one of its layers).
//!
//! # Freezing
//!
//! A Seal stands for every block before it, so a mounted ext4 must be
//! consistent first.  [`BlkLayers::snapshot`] freezes the mountpoint only
//! after checking that it is mounted from this branch's own device, never
//! anything else (the lesson of the 2026-10-18 incident: a freeze of a
//! plain directory freezes the file system holding it).  The thaw always
//! runs, also when the Seal fails.  A branch that is not mounted is sealed
//! without a freeze.
//!
//! The daemon and the mount commands are behind [`Blkd`] and [`Mounts`],
//! so the logic is tested here against the real block-log store with an
//! in-memory mount table; [`Daemon`] and [`System`] are the real ones.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use taso_blk::client::{Client, ClientError, Info, WAIT_STEP};
use taso_blk::map::LayerId;
use taso_core::envelope::{HashVal, Lsn};

use crate::chronicle::{LayerError, Layers, Thaw};
use crate::ship::{ByteStream, Sender};
use crate::storage::{CloneBase, Dataset, DatasetInfo, Snapshot, SNAP_PREFIX};
use crate::vessel::{Pool, SealView};

// ── tags ────────────────────────────────────────────────────────────

/// Length of a Taso tag: lsn (8 bytes, little-endian) and hash (32).
pub const TAG_LEN: usize = 40;

/// The tag binding a block-log Seal to the Seal record at `lsn` with `hash`.
pub fn tag(lsn: Lsn, hash: HashVal) -> [u8; TAG_LEN] {
    let mut t = [0u8; TAG_LEN];
    t[..8].copy_from_slice(&lsn.get().to_le_bytes());
    t[8..].copy_from_slice(hash.as_bytes());
    t
}

/// The binding in a tag, if it is a Taso tag.
pub fn untag(t: &[u8]) -> Option<(Lsn, HashVal)> {
    if t.len() != TAG_LEN {
        return None;
    }
    let lsn = u64::from_le_bytes(t[..8].try_into().ok()?);
    Some((Lsn::new(lsn), HashVal::from_bytes(t[8..].try_into().ok()?)))
}

/// The guid of the Seal layer bound to (`lsn`, `hash`): the same on every
/// node, since it depends on the binding only (the Warden checks it on
/// every receive).
pub fn guid(lsn: Lsn, hash: HashVal) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"taso-blk seal guid v1");
    h.update(&tag(lsn, hash));
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 bytes"))
}

/// `(dataset, lsn)` from a full Seal snapshot name `<dataset>@taso-seal-<lsn>`.
fn parse_seal_name(name: &str) -> Option<(Dataset, Lsn)> {
    let (ds, snap) = name.split_once('@')?;
    let lsn = snap.strip_prefix(SNAP_PREFIX)?.parse().ok()?;
    Some((Dataset::new(ds).ok()?, Lsn::new(lsn)))
}

// ── the daemon and the mounts ───────────────────────────────────────

/// What the pool needs from `taso-blkd` (implemented by [`Daemon`]).
pub trait Blkd {
    /// A connection of its own to the same block log, for a Vessel's Seals:
    /// the pool's shared connection serialised every Vessel's commands
    /// through one socket and one serving thread (the bare-metal node, P=64,
    /// 2026-10-26: 250 ms of queue per Seal after group commit).  `None`
    /// (the default, for in-process fakes): the shared connection is used.
    fn own_connection(&self) -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
    /// A new root Seal (zeros).
    fn root(&mut self) -> Result<LayerId, LayerError>;
    /// A branch of `seal` named `name`; a taken name makes nothing.
    fn branch(&mut self, seal: LayerId, name: &str) -> Result<LayerId, LayerError>;
    /// A block device for `branch`.
    fn attach(&mut self, branch: LayerId) -> Result<PathBuf, LayerError>;
    /// Seal `branch` with `tag`.
    fn seal(&mut self, branch: LayerId, tag: &[u8]) -> Result<LayerId, LayerError>;
    /// The live branch named `name`.
    fn find(&mut self, name: &str) -> Result<Option<LayerId>, LayerError>;
    /// The live Seals made from `branch`, oldest first, with tags.
    fn seals(&mut self, branch: LayerId) -> Result<Vec<(LayerId, Vec<u8>)>, LayerError>;
    /// What a layer is.
    fn info(&mut self, layer: LayerId) -> Result<Info, LayerError>;
    /// Drop a branch or a Seal nothing stands on.
    fn drop_layer(&mut self, layer: LayerId) -> Result<(), LayerError>;
    /// Stop `branch`'s device.
    fn detach(&mut self, branch: LayerId) -> Result<(), LayerError>;
    /// Reset a detached `branch` to the Seal it stands on.  Returns the
    /// blocks it held of its own, now discarded.
    fn reset(&mut self, branch: LayerId) -> Result<u64, LayerError>;
    /// Take away the Seal a detached `branch` alone stands on (an orphan:
    /// taken, its record never accepted); the branch stands on that Seal's
    /// parent with nothing of its own.  Returns the blocks discarded.
    fn unseal(&mut self, branch: LayerId) -> Result<u64, LayerError>;
    /// Fold `seal` into the one Seal on top of it (S-c): nothing reads
    /// differently.  `None` when the daemon refuses: the newest Seal, one
    /// a fork or a view stands on, or one no longer there.
    fn fold(&mut self, seal: LayerId) -> Result<Option<LayerId>, LayerError>;
    /// Write Seal `to` (incremental from the Seal `from`, or full) as a
    /// stream into the new file `path`.
    fn export(
        &mut self,
        to: LayerId,
        from: Option<LayerId>,
        path: &Path,
    ) -> Result<u64, LayerError>;
    /// Apply the stream in `path` to a detached, clean `branch`.
    fn import(&mut self, branch: LayerId, path: &Path) -> Result<u64, LayerError>;
    /// Every named branch.
    fn names(&mut self) -> Result<Vec<(String, LayerId)>, LayerError>;
    /// Make every change so far durable.
    fn flush(&mut self) -> Result<(), LayerError>;
    /// What the daemon's start found in its log: the log's identity, the
    /// bytes it cut as a torn tail, and a damaged part it set aside (P4
    /// spec D102, D103).  The Warden asks at its own start.
    fn recovered(&mut self) -> Result<taso_blk::client::LogStart, LayerError>;
}

/// How long an export may go without its stream file growing (the
/// maturity review's finding 7, D&D 7-e, 2026-11-27): the Warden waits
/// while taso-blkd writes the stream, however long that takes.
pub const EXPORT_IDLE: Duration = Duration::from_secs(120);

/// How long an import may take: this, and a second for every
/// [`IMPORT_PER_SECOND`] bytes of its stream ([`import_limit`]).
pub const IMPORT_BASE: Duration = Duration::from_secs(120);

/// The rate an import's limit allows for (D&D 7-d): 32 MiB/s, about a
/// thirteenth of what the test VM measured (432 MiB/s for 2 GiB,
/// 2026-11-27) and an eighth of its export.
pub const IMPORT_PER_SECOND: u64 = 32 << 20;

/// How long an import of a `bytes`-long stream may take (D&D 7-d): 184 s
/// for 2 GiB, 440 s for 10 GiB.
pub fn import_limit(bytes: u64) -> Duration {
    IMPORT_BASE + Duration::from_secs(bytes / IMPORT_PER_SECOND)
}

/// `taso-blkd` over its socket.  Connects on first use and again after a
/// socket error (an answer may have been lost; the next call starts on a
/// fresh connection).
pub struct Daemon {
    socket: PathBuf,
    client: Option<Client>,
}

impl Daemon {
    /// The daemon listening on `socket`.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            client: None,
        }
    }

    fn call<T>(
        &mut self,
        f: impl FnOnce(&mut Client) -> Result<T, ClientError>,
    ) -> Result<T, LayerError> {
        if self.client.is_none() {
            self.client = Some(Client::connect(&self.socket)?);
        }
        let c = self.client.as_mut().expect("connected above");
        match f(c) {
            Ok(v) => Ok(v),
            Err(e) => {
                if matches!(e, ClientError::Io(_)) {
                    self.client = None;
                }
                Err(e.into())
            }
        }
    }

    /// [`Blkd::export`], waited for while the stream file at `path` grows:
    /// given up after `idle` with no growth, asked every `step`.
    fn export_watching(
        &mut self,
        to: LayerId,
        from: Option<LayerId>,
        path: &Path,
        step: Duration,
        idle: Duration,
    ) -> Result<u64, LayerError> {
        let (mut size, mut since) = (0, Instant::now());
        let growing = || {
            let now = std::fs::metadata(path).map_or(0, |m| m.len());
            if now > size {
                (size, since) = (now, Instant::now());
            }
            since.elapsed() < idle
        };
        self.call(|c| c.export_while(to, from, path, step, growing))
            .map_err(|e| match timed_out(&e) {
                true => format!(
                    "taso-blkd's export of {to} stopped: its stream {} stayed at {} bytes for {idle:?} (given up; the connection is dropped)",
                    path.display(),
                    std::fs::metadata(path).map_or(0, |m| m.len())
                )
                .into(),
                false => e,
            })
    }

    /// [`Blkd::import`], waited for at most `limit`, asked every `step`.
    fn import_within(
        &mut self,
        branch: LayerId,
        path: &Path,
        step: Duration,
        limit: Duration,
    ) -> Result<u64, LayerError> {
        let t = Instant::now();
        self.call(|c| c.import_while(branch, path, step, || t.elapsed() < limit))
            .map_err(|e| match timed_out(&e) {
                true => format!(
                    "taso-blkd's import of {} into {branch} gave no answer within {limit:?} (given up; the connection is dropped)",
                    path.display()
                )
                .into(),
                false => e,
            })
    }
}

/// Whether `e` is the client giving up waiting (a socket timeout).
fn timed_out(e: &LayerError) -> bool {
    matches!(
        e.downcast_ref::<ClientError>(),
        Some(ClientError::Io(e)) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    )
}

impl Blkd for Daemon {
    fn own_connection(&self) -> Option<Self> {
        Some(Daemon::new(self.socket.clone()))
    }
    fn root(&mut self) -> Result<LayerId, LayerError> {
        self.call(|c| c.root())
    }
    fn branch(&mut self, seal: LayerId, name: &str) -> Result<LayerId, LayerError> {
        self.call(|c| c.branch(seal, Some(name)))
    }
    fn attach(&mut self, branch: LayerId) -> Result<PathBuf, LayerError> {
        self.call(|c| c.attach(branch))
    }
    fn seal(&mut self, branch: LayerId, tag: &[u8]) -> Result<LayerId, LayerError> {
        self.call(|c| c.seal(branch, tag))
    }
    fn find(&mut self, name: &str) -> Result<Option<LayerId>, LayerError> {
        self.call(|c| c.find(name))
    }
    fn seals(&mut self, branch: LayerId) -> Result<Vec<(LayerId, Vec<u8>)>, LayerError> {
        self.call(|c| c.seals(branch))
    }
    fn info(&mut self, layer: LayerId) -> Result<Info, LayerError> {
        self.call(|c| c.info(layer))
    }
    fn drop_layer(&mut self, layer: LayerId) -> Result<(), LayerError> {
        self.call(|c| c.drop_layer(layer))
    }
    fn detach(&mut self, branch: LayerId) -> Result<(), LayerError> {
        self.call(|c| c.detach(branch))
    }
    fn reset(&mut self, branch: LayerId) -> Result<u64, LayerError> {
        self.call(|c| c.reset(branch))
    }
    fn unseal(&mut self, branch: LayerId) -> Result<u64, LayerError> {
        self.call(|c| c.unseal(branch))
    }
    fn fold(&mut self, seal: LayerId) -> Result<Option<LayerId>, LayerError> {
        match self.call(|c| c.fold(seal)) {
            Ok((top, _)) => Ok(Some(top)),
            Err(e) => match e.downcast_ref::<ClientError>() {
                Some(ClientError::Daemon(_)) => Ok(None),
                _ => Err(e),
            },
        }
    }
    fn export(
        &mut self,
        to: LayerId,
        from: Option<LayerId>,
        path: &Path,
    ) -> Result<u64, LayerError> {
        // Finding 7 (D&D 7-e): as long as taso-blkd writes the stream.
        self.export_watching(to, from, path, WAIT_STEP, EXPORT_IDLE)
    }
    fn import(&mut self, branch: LayerId, path: &Path) -> Result<u64, LayerError> {
        // Finding 7 (D&D 7-d): a limit that grows with the stream.
        let bytes = std::fs::metadata(path)?.len();
        self.import_within(branch, path, WAIT_STEP, import_limit(bytes))
    }
    fn names(&mut self) -> Result<Vec<(String, LayerId)>, LayerError> {
        self.call(|c| c.names())
    }
    fn flush(&mut self) -> Result<(), LayerError> {
        self.call(|c| c.flush()).map(|_| ())
    }
    fn recovered(&mut self) -> Result<taso_blk::client::LogStart, LayerError> {
        self.call(|c| c.recovered())
    }
}

/// The file-system operations the pool needs (implemented by [`System`]).
/// Shareable between threads: a Seal's thaw runs on a thread of its own,
/// beside the Seal record's commit (bite 2).
pub trait Mounts: Send + Sync + 'static {
    /// Make an ext4 file system on `dev`.
    fn mkfs(&self, dev: &Path) -> io::Result<()>;
    /// Mount `dev` on the directory `dir` (created if missing).
    fn mount(&self, dev: &Path, dir: &Path) -> io::Result<()>;
    /// Mount `dev` read-only on the directory `dir` (created if missing).
    fn mount_ro(&self, dev: &Path, dir: &Path) -> io::Result<()>;
    /// The device mounted on exactly `dir`, if something is.
    fn source(&self, dir: &Path) -> io::Result<Option<PathBuf>>;
    /// Unmount the file system mounted on `dir`.
    fn umount(&self, dir: &Path) -> io::Result<()>;
    /// Freeze the file system mounted on `dir`.
    fn freeze(&self, dir: &Path) -> io::Result<()>;
    /// Thaw it.
    fn thaw(&self, dir: &Path) -> io::Result<()>;
    /// Whether something holds the block device `dev` (an exclusive open
    /// fails with `EBUSY`), mounted where this process can see it or not.
    fn in_use(&self, dev: &Path) -> io::Result<bool>;
}

/// The real [`Mounts`]: `mkfs.ext4`, `mount`, the kernel's freeze and thaw
/// calls, and `/proc/self/mountinfo`.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

fn run(cmd: &mut Command) -> io::Result<()> {
    let out = cmd.output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{cmd:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// A refused unmount of `dir`, naming who holds the mount as `proc` shows
/// them, read after the refusal: every mount on `dir` in any mount
/// namespace with its propagation, and every process working in it or
/// with a file open under it; or "nobody found" when they had let go.
/// How long an unmount refused as busy is tried again, and how often
/// (D&D (b), 2026-11-27).  With `/` shared, a Vessel's mount is linked to
/// copies in other mount namespaces (the host's sandboxed services, every
/// runc start), and the unmount must take them all or none: one copy
/// briefly in use refuses it, "target is busy".  On the test VM that was
/// 1 to 7 resets in a bench of 64 Vessels, gone with the mounts kept out
/// of the other namespaces; what takes the brief reference was never
/// seen held (finding of 2026-11-27).  Brief by nature, so tried again;
/// a hold past the bound is refused, naming its holder.
const BUSY_FOR: std::time::Duration = std::time::Duration::from_secs(5);
const BUSY_STEP: std::time::Duration = std::time::Duration::from_millis(10);

/// `once` (one unmount of `dir`) tried again every `step` while it is
/// refused as busy, for at most `bound`; any other failure, or busy past
/// the bound, refused naming who holds the mount as `proc` shows them
/// ([`umount_refused`]), with the tries made.
fn umount_retrying(
    mut once: impl FnMut() -> io::Result<()>,
    proc: &Path,
    dir: &Path,
    bound: std::time::Duration,
    step: std::time::Duration,
) -> io::Result<()> {
    let start = std::time::Instant::now();
    let mut tries = 0u32;
    loop {
        tries += 1;
        match once() {
            Ok(()) => return Ok(()),
            Err(e) if is_busy(&e) && start.elapsed() < bound => std::thread::sleep(step),
            Err(e) if is_busy(&e) => {
                let e = io::Error::new(
                    e.kind(),
                    format!(
                        "{e} (still busy after {tries} tries over {:?})",
                        start.elapsed()
                    ),
                );
                return Err(umount_refused(proc, dir, e));
            }
            Err(e) => return Err(umount_refused(proc, dir, e)),
        }
    }
}

/// An unmount refused because the mount is in use: umount(8)'s words for
/// `EBUSY` (the error reaches here as its message, from [`run`]).
fn is_busy(e: &io::Error) -> bool {
    e.to_string().contains("target is busy")
}

fn umount_refused(proc: &Path, dir: &Path, e: io::Error) -> io::Error {
    let held = taso_blk::holders::of_mount(proc, dir);
    io::Error::new(
        e.kind(),
        format!(
            "{e}; {}",
            taso_blk::holders::report(&held, taso_blk::holders::own_ns(proc).as_deref(), 12)
        ),
    )
}

/// `FIFREEZE` and `FITHAW` (linux/fs.h: `_IOWR('X', 119, int)` and
/// `_IOWR('X', 120, int)`): the two calls `fsfreeze -f` and `fsfreeze -u`
/// make.
const FIFREEZE: u32 = 0xC004_5877;
const FITHAW: u32 = 0xC004_5878;

/// Freeze (`FIFREEZE`) or thaw (`FITHAW`) the filesystem mounted at `dir`
/// by the kernel call itself.  The Warden used to start `fsfreeze` for each:
/// on the test VM at 64 concurrent Seals a freeze took 21 ms p50 that way and
/// 3.9 ms as the call, a thaw 9.3 and 3.3 (scripts/p5-fsfreeze-probe.sh,
/// 2026-11-02); starting a program alone cost 11 ms there.  No `PATH`
/// lookup either: a program found by name ran as root on every Seal.
///
/// `dir` is opened as a directory, never through a symlink, and closed on
/// exec; the call needs CAP_SYS_ADMIN, as `fsfreeze` did.
///
/// The crate's one exception to `deny(unsafe_code)` (lib.rs); the test
/// `one_unsafe_exception_in_the_crate` keeps it the only one.
#[allow(unsafe_code)]
fn fs_freeze_call(dir: &Path, request: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let what = if request == FIFREEZE {
        "freeze"
    } else {
        "thaw"
    };
    let say = |e: io::Error, step: &str| {
        io::Error::new(e.kind(), format!("{what} {}: {step}{e}", dir.display()))
    };
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| say(e, "open: "))?;
    // SAFETY: `f` is an open descriptor we own for the whole call; the
    // request takes an `int` argument that the kernel does not read
    // (fs/ioctl.c: ioctl_fsfreeze / ioctl_fsthaw), so no pointer is passed
    // and no memory of ours is written.
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), request as _, 0 as libc::c_int) };
    if rc == 0 {
        Ok(())
    } else {
        Err(say(io::Error::last_os_error(), ""))
    }
}

/// A Vessel's file system as the host mounts it (see `discard` in
/// [`System::mount`]).  `nosuid,nodev` (the maturity review,
/// `blk.rs:369-383`): its files are the agent's, or a genesis restore's
/// written as host uid 0, and a setuid file or a device node in it was
/// one on the host, through this mount, for anyone who could reach it
/// (the container's own bind of it was already `nosuid,nodev`).
pub const HOST_MOUNT_RW: &str = "discard,nosuid,nodev";

/// A Seal's view as the host mounts it: read-only, `nosuid,nodev` too.
pub const HOST_MOUNT_RO: &str = "ro,nosuid,nodev";

impl Mounts for System {
    fn mkfs(&self, dev: &Path) -> io::Result<()> {
        // nodiscard: a fresh branch reads zeros already; discarding the
        // whole device would only write records.
        // No journal: the Chronicle is the Vessel's journal and the Seal
        // its recovery point.  A crashed Vessel is never mounted as it
        // was: the Warden resets the branch to the last Seal, whose image
        // was taken frozen with every write complete, so ext4's journal
        // would replay nothing - and it cost ten barriers per Seal (an
        // ordered freeze: 12 log syncs; without the journal: 2; the bare-metal node,
        // scripts/archive/blk-freeze-probe.sh, 2026-10-26).
        run(Command::new("mkfs.ext4")
            .args(["-q", "-F", "-O", "^has_journal", "-E", "nodiscard"])
            .arg(dev))
    }
    fn mount(&self, dev: &Path, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        // discard: ext4 tells the device each range it frees.  On the
        // block log that is a cheap map change; without it every block
        // ext4 ever wrote stays live, so compaction cannot drop it and
        // Seals and shipped packs carry it.
        run(Command::new("mount")
            .args(["-o", HOST_MOUNT_RW])
            .arg(dev)
            .arg(dir))
    }
    fn mount_ro(&self, dev: &Path, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        run(Command::new("mount")
            .args(["-o", HOST_MOUNT_RO])
            .arg(dev)
            .arg(dir))
    }
    fn source(&self, dir: &Path) -> io::Result<Option<PathBuf>> {
        Ok(mount_source(
            &std::fs::read_to_string("/proc/self/mountinfo")?,
            dir,
        ))
    }
    fn umount(&self, dir: &Path) -> io::Result<()> {
        // A refusal names who holds the mount, read after it (the test VM,
        // 2026-11-27: "target is busy" at a Vessel's reset after birth).
        umount_retrying(
            || run(Command::new("umount").arg(dir)),
            Path::new("/proc"),
            dir,
            BUSY_FOR,
            BUSY_STEP,
        )
    }
    fn freeze(&self, dir: &Path) -> io::Result<()> {
        fs_freeze_call(dir, FIFREEZE)
    }
    fn thaw(&self, dir: &Path) -> io::Result<()> {
        fs_freeze_call(dir, FITHAW)
    }
    fn in_use(&self, dev: &Path) -> io::Result<bool> {
        use std::os::unix::fs::OpenOptionsExt;
        // O_EXCL on a block device without O_CREAT: open it only if no
        // file system or other exclusive holder has it (taso-blkd's own
        // in-use test).
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EXCL)
            .open(dev)
        {
            Ok(_) => Ok(false),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(true),
            // No device node: nothing can hold it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// `root` as the kernel lists a mount point under it: through any
/// symlink if it exists, else written plainly (no `//`, no `/./`, no
/// trailing `/`).  A mount point is matched against mountinfo as text,
/// and the kernel lists the canonical path, so a mount root written any
/// other way read every mounted Vessel as not mounted (audit 2026-11-09,
/// a non-canonical mount root; the Seal then went on without its freeze).
fn canonical_root(root: PathBuf) -> PathBuf {
    std::fs::canonicalize(&root).unwrap_or_else(|_| root.components().collect())
}

/// The source of the last mount on exactly `dir` in a mountinfo text
/// (`proc(5)`: field 5 is the mount point, the field after `-` and the
/// file-system type is the source; spaces are written as `\040`).
fn mount_source(mountinfo: &str, dir: &Path) -> Option<PathBuf> {
    let unescape = |s: &str| {
        s.replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    };
    let want = dir.to_str()?;
    mountinfo
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|x| *x == "-")?;
            let source = f.get(sep + 2)?;
            (unescape(f.get(4)?) == want).then(|| PathBuf::from(unescape(source)))
        })
        .next_back() // the last mount on the point is the one on top
}

// ── the pool ────────────────────────────────────────────────────────

/// One call's connection to `taso-blkd`.  A fresh one of its own when the
/// daemon gives one ([`Blkd::own_connection`]): no other Vessel's call
/// waits on it, nor it on theirs, and nothing is held across an attach, a
/// mount or an export (the fork probe, the test VM, 2026-10-29: forks waited
/// up to 180 ms on the shared connection while children attached and
/// mounted under it).  Else, for the in-process fakes, the shared one,
/// held for the call.
enum Conn<'a, D> {
    Own(D),
    Shared(MutexGuard<'a, D>),
}

impl<D> std::ops::Deref for Conn<'_, D> {
    type Target = D;
    fn deref(&self) -> &D {
        match self {
            Conn::Own(d) => d,
            Conn::Shared(g) => g,
        }
    }
}

impl<D> std::ops::DerefMut for Conn<'_, D> {
    fn deref_mut(&mut self) -> &mut D {
        match self {
            Conn::Own(d) => d,
            Conn::Shared(g) => g,
        }
    }
}

/// What makes fresh connections: a copy of the daemon handle, never used
/// for a command itself; `None` when the daemon gives none (the fakes).
type Maker<D> = Option<Arc<Mutex<D>>>;

/// The uids owning `top` and everything under it.  One descriptor is
/// open at a time however deep the tree is: the walk goes down with
/// `openat(dir, name)` and back up with `openat(dir, "..")`, and checks on
/// the way up that it is where it came from (nothing runs in a Vessel
/// while its tree is walked; a tree that moved under the walk is an error,
/// never a walk outside it).
fn owner_uids_under(top: &Path) -> io::Result<std::collections::BTreeSet<u32>> {
    use rustix::fs::{fstat, openat, statat, AtFlags, Dir, FileType, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut uids = std::collections::BTreeSet::new();
    let mut at = openat(rustix::fs::CWD, top, flags, Mode::empty())?;
    let st = fstat(&at)?;
    uids.insert(st.st_uid);
    let mut here = (st.st_dev, st.st_ino);
    // Per level from `top` down to `at`: that directory's identity, and
    // its subdirectories still to walk.
    let mut levels: Vec<((u64, u64), Vec<std::ffi::CString>)> = Vec::new();
    loop {
        // Everything in `at`: files counted, subdirectories listed.
        let mut subdirs = Vec::new();
        for entry in Dir::read_from(&at)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            let st = statat(&at, name, AtFlags::SYMLINK_NOFOLLOW)?;
            uids.insert(st.st_uid);
            if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                subdirs.push(name.to_owned());
            }
        }
        levels.push((here, subdirs));
        // The next directory: down into the deepest level that still has
        // one, going up a level each time one is done.
        loop {
            let pending = &mut levels.last_mut().expect("pushed above").1;
            if let Some(name) = pending.pop() {
                at = openat(&at, &name, flags, Mode::empty())?;
                let st = fstat(&at)?;
                here = (st.st_dev, st.st_ino);
                break;
            }
            levels.pop();
            let Some((parent, _)) = levels.last() else {
                return Ok(uids);
            };
            at = openat(&at, c"..", flags, Mode::empty())?;
            let st = fstat(&at)?;
            if (st.st_dev, st.st_ino) != *parent {
                return Err(io::Error::other(format!(
                    "{}: the tree moved while it was walked",
                    top.display()
                )));
            }
        }
    }
}

/// A fresh connection from `maker`, if it makes them.  Its lock is held
/// only to copy the handle (no command, no I/O).
fn fresh<D: Blkd>(maker: &Maker<D>) -> Option<D> {
    maker
        .as_ref()
        .and_then(|m| m.lock().unwrap_or_else(|e| e.into_inner()).own_connection())
}

/// One call's connection: fresh from `maker`, else `shared`, locked.
fn conn<'a, D: Blkd>(maker: &Maker<D>, shared: &'a Mutex<D>) -> Conn<'a, D> {
    match fresh(maker) {
        Some(d) => Conn::Own(d),
        None => Conn::Shared(shared.lock().unwrap()),
    }
}

/// The Seal views this process holds, by view name: how many users each
/// has and its branch (review fix G-a).  Shared by every clone of a pool,
/// so by every user in one Warden.
type Views = Arc<Mutex<BTreeMap<String, (usize, LayerId)>>>;

/// Vessel datasets as named branches of a block log.
pub struct BlkPool<D: Blkd = Daemon, M: Mounts = System> {
    blkd: Arc<Mutex<D>>,
    maker: Maker<D>,
    mounts: Arc<M>,
    mount_root: PathBuf,
    spool: PathBuf,
    views: Views,
    /// The word in this process's Seal view names: `view` for the Warden,
    /// `gview` for taso-genesis (review fix S1, [`BlkPool::for_genesis`]).
    view_kind: &'static str,
    /// The process whose views these are: in a genesis view's name.
    pid: u32,
}

impl<D: Blkd, M: Mounts> Clone for BlkPool<D, M> {
    fn clone(&self) -> Self {
        Self {
            blkd: self.blkd.clone(),
            maker: self.maker.clone(),
            mounts: self.mounts.clone(),
            mount_root: self.mount_root.clone(),
            spool: self.spool.clone(),
            views: self.views.clone(),
            view_kind: self.view_kind,
            pid: self.pid,
        }
    }
}

impl BlkPool<Daemon, System> {
    /// The pool served by the daemon on `socket`; dataset `a/b` is mounted
    /// on `<mount_root>/a/b`; shipped streams pass through files in
    /// `spool` (a directory the daemon can write and read, on this host).
    pub fn new(
        socket: impl Into<PathBuf>,
        mount_root: impl Into<PathBuf>,
        spool: impl Into<PathBuf>,
    ) -> Self {
        Self::with(Daemon::new(socket), System, mount_root, spool)
    }
}

impl<D: Blkd, M: Mounts> BlkPool<D, M> {
    /// A pool over any daemon and mounts (tests use fakes).
    pub fn with(
        blkd: D,
        mounts: M,
        mount_root: impl Into<PathBuf>,
        spool: impl Into<PathBuf>,
    ) -> Self {
        let maker = blkd.own_connection().map(|d| Arc::new(Mutex::new(d)));
        Self {
            blkd: Arc::new(Mutex::new(blkd)),
            maker,
            mounts: Arc::new(mounts),
            mount_root: canonical_root(mount_root.into()),
            spool: spool.into(),
            views: Arc::default(),
            view_kind: "view",
            pid: std::process::id(),
        }
    }

    /// Name this process's Seal views as taso-genesis's, `<dataset>.gview-
    /// <pid>-<lsn>` (review fix S1).  G-a shares a view within one
    /// process; a view's count is the process's own, so another process
    /// meeting its name would take it for a crash's and take it down
    /// under its user.  With a word per kind of process, a genesis and the
    /// Warden never meet each other's views.  One Warden runs on a node,
    /// but two taso-genesis may run at once (two geneses from one Seal):
    /// a genesis view's name carries its process, and only a view whose
    /// process is gone is a leftover (audit 2026-11-09, two genesis runs
    /// take down each other's view).
    pub fn for_genesis(mut self) -> Self {
        self.view_kind = "gview";
        self
    }

    /// The [`Sender`] for this pool's Seals.
    pub fn sender(&self) -> BlkSend<D> {
        BlkSend {
            blkd: self.blkd.clone(),
            maker: self.maker.clone(),
            spool: self.spool.clone(),
        }
    }

    /// What the daemon's start found in its log ([`Blkd::recovered`]).
    pub fn recovered(&self) -> Result<taso_blk::client::LogStart, LayerError> {
        conn(&self.maker, &self.blkd).recovered()
    }

    /// This call's connection ([`Conn`]).
    fn conn(&self) -> Conn<'_, D> {
        conn(&self.maker, &self.blkd)
    }

    /// The Seal layer of `dataset` at `lsn`, as the publisher wants it
    /// (as a [`Snapshot`]), or `None` if there is none.
    pub fn snapshot(&self, dataset: &Dataset, lsn: Lsn) -> Result<Option<Snapshot>, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let Some(b) = d.find(dataset.as_str())? else {
            return Ok(None);
        };
        Ok(seal_at(&mut *d, b, lsn)?.map(|(_, hash)| Snapshot {
            dataset: dataset.clone(),
            seal: lsn,
            guid: guid(lsn, hash),
            seal_hash: Some(hash),
        }))
    }

    /// The datasets directly under `root`.
    pub fn children(&self, root: &Dataset) -> Result<Vec<Dataset>, LayerError> {
        let prefix = format!("{root}/");
        let names = self.conn().names()?;
        Ok(names
            .into_iter()
            .filter_map(|(n, _)| {
                n.strip_prefix(&prefix)
                    .filter(|rest| !rest.contains('/'))
                    .map(|_| n.clone())
            })
            .filter_map(|n| Dataset::new(&n).ok())
            .collect())
    }

    /// The uids owning files in `dataset` (it is mounted for the walk if
    /// it is not).
    ///
    /// The tree is an agent's: it is walked by directory descriptor, one
    /// name at a time and never through a symlink, so no depth of nesting
    /// makes a path too long (audit 2026-11-09, A2: walked by absolute
    /// path, a tree nested past PATH_MAX failed the Warden's start).
    pub fn owner_uids(
        &self,
        dataset: &Dataset,
    ) -> Result<std::collections::BTreeSet<u32>, LayerError> {
        self.ensure_mounted(dataset)?;
        Ok(owner_uids_under(&self.mountpoint(dataset))?)
    }

    /// Copy `stream` into a new spool file; the file is removed when the
    /// returned guard drops.
    fn spool_in(&self, stream: &mut dyn io::Read) -> Result<SpoolFile, LayerError> {
        use std::os::unix::fs::OpenOptionsExt;
        let f = SpoolFile::new(&self.spool, "recv")?;
        // A Vessel's whole stream: its owner's only (0600; the maturity
        // review, `blk.rs:707-719`), as taso-blkd's exports are.
        let mut out = std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&f.0)?,
        );
        io::copy(stream, &mut out)?;
        let file = out.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        Ok(f)
    }

    /// Import the spooled stream into `b`, then Seal it with `to`'s tag.
    fn import_and_seal(
        d: &mut D,
        b: LayerId,
        file: &SpoolFile,
        to: (Lsn, HashVal),
    ) -> Result<u64, LayerError> {
        d.import(b, &file.0)?;
        d.seal(b, &tag(to.0, to.1))?;
        d.flush()?;
        Ok(guid(to.0, to.1))
    }

    /// Thaw every file system of `root`'s datasets that a dead Warden left
    /// frozen; the mount points thawed.  A Warden killed while it held a
    /// Seal's freeze leaves the file system frozen, and the Vessel's agent
    /// then waits in the kernel, unkillable, at its next write: the next
    /// start's sweep could not remove its container, and the Warden refused
    /// to start for good (soak, the test VM 2026-11-08: two agents in state D
    /// in `ext4_page_mkwrite`).  Only a mount exactly at a dataset's mount
    /// point, from one of the block log's devices, is thawed (never what
    /// holds a plain directory: the freeze's rule); one not frozen answers
    /// `EINVAL` and is left as it is.
    ///
    /// In a container the dead Warden's mounts went with its mount
    /// namespace, but a file system it left frozen does not: the kernel
    /// keeps it, frozen, mounted nowhere, and it holds the branch's device
    /// (C3-n: C3-d's step 4 and 5, a device busy until taso-blkd died; the
    /// same on a loop device with no Taso, the test VM 2026-11-17).  So a
    /// dataset not mounted here whose branch has a device in use is mounted
    /// at its mount point (the kernel gives back that same file system),
    /// thawed, and unmounted again; a device in use but not frozen is
    /// unmounted and left as it is (its detach then says it is in use).
    pub fn thaw_left_frozen(&self, root: &Dataset) -> Result<Vec<PathBuf>, LayerError> {
        let mut thawed = Vec::new();
        for ds in self.children(root)? {
            let dir = self.mountpoint(&ds);
            let Some(dev) = self.mounts.source(&dir).map_err(|e| e.to_string())? else {
                if self.release_unmounted_frozen(&ds, &dir)? {
                    thawed.push(dir);
                }
                continue;
            };
            if !dev.to_string_lossy().starts_with("/dev/ublkb") {
                continue;
            }
            match self.mounts.thaw(&dir) {
                Ok(()) => thawed.push(dir),
                // Not frozen: EINVAL, seen by its kind (the real call wraps
                // the error with its mount point and so loses the raw
                // number: the test VM at 1ef7531, every start refused).
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                Err(e) => return Err(format!("thawing {}: {e}", dir.display()).into()),
            }
        }
        Ok(thawed)
    }

    /// For [`thaw_left_frozen`](Self::thaw_left_frozen): `dataset`, not
    /// mounted on `dir` here, if its branch has a device that something
    /// holds, mounted on `dir`, thawed and unmounted.  Whether it was
    /// frozen (thawed).
    fn release_unmounted_frozen(&self, dataset: &Dataset, dir: &Path) -> Result<bool, LayerError> {
        let dev = {
            let mut d = self.conn();
            let Some(b) = d.find(dataset.as_str())? else {
                return Ok(false);
            };
            match d.info(b)?.dev {
                Some(dev) => dev,
                None => return Ok(false),
            }
        };
        let name = |e: io::Error| format!("releasing {} held on {}: {e}", dataset, dev.display());
        if !self.mounts.in_use(&dev).map_err(name)? {
            return Ok(false);
        }
        self.mounts.mount(&dev, dir).map_err(name)?;
        let thaw = self.mounts.thaw(dir);
        self.mounts.umount(dir).map_err(name)?;
        match thaw {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(false),
            Err(e) => Err(name(e).into()),
        }
    }

    /// Where `dataset` is mounted.
    pub fn mountpoint(&self, dataset: &Dataset) -> PathBuf {
        self.mount_root.join(dataset.as_str())
    }

    /// Give `dataset` a device and mount it, if it has none or is not
    /// mounted (after a daemon restart devices are gone: they are lazy).
    pub fn ensure_mounted(&self, dataset: &Dataset) -> Result<PathBuf, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let b = d
            .find(dataset.as_str())?
            .ok_or_else(|| format!("no dataset {dataset}"))?;
        self.mount_branch(&mut *d, b, dataset)
    }

    fn mount_branch(
        &self,
        d: &mut D,
        b: LayerId,
        dataset: &Dataset,
    ) -> Result<PathBuf, LayerError> {
        mount_branch(d, &*self.mounts, b, &self.mountpoint(dataset))
    }

    fn info_locked(&self, d: &mut D, dataset: &Dataset) -> Result<Option<DatasetInfo>, LayerError> {
        let Some(b) = d.find(dataset.as_str())? else {
            return Ok(None);
        };
        let (origin, parent) = lineage(d, b)?;
        Ok(Some(DatasetInfo {
            dataset: dataset.clone(),
            mountpoint: Some(self.mountpoint(dataset)),
            origin,
            parent,
        }))
    }
}

/// What dropping one user's view does (review fix G-a): one user
/// fewer; the last takes the view down, under the views lock.
fn release_view<D: Blkd + 'static, M: Mounts + 'static>(
    pool: &BlkPool<D, M>,
    name: String,
    at: PathBuf,
) -> Box<dyn FnOnce()> {
    let (blkd, maker, mounts, views) = (
        pool.blkd.clone(),
        pool.maker.clone(),
        pool.mounts.clone(),
        pool.views.clone(),
    );
    Box::new(move || {
        let mut views = views.lock().unwrap_or_else(|e| e.into_inner());
        let v = match views.get_mut(&name) {
            Some((users, _)) if *users > 1 => {
                *users -= 1;
                return;
            }
            Some((_, v)) => *v,
            None => return,
        };
        views.remove(&name);
        let mut d = match fresh(&maker) {
            Some(d) => Conn::Own(d),
            None => Conn::Shared(blkd.lock().unwrap_or_else(|e| e.into_inner())),
        };
        if let Err(e) = take_down(&mut *d, &*mounts, v, &at) {
            eprintln!("taso: leaving a Seal view behind at {}: {e}", at.display());
        }
    })
}

/// Unmount `mp` if branch `b`'s device is mounted there, detach `b`, and
/// drop it.
fn take_down<D: Blkd, M: Mounts + ?Sized>(
    d: &mut D,
    m: &M,
    b: LayerId,
    mp: &Path,
) -> Result<(), LayerError> {
    take_off(d, m, b, mp)?;
    d.drop_layer(b)?;
    d.flush()?;
    Ok(())
}

/// Branch `b` off its mount on `mp` and its device; its layer and name
/// stay.  Refused if `mp` is mounted from anything else.
fn take_off<D: Blkd, M: Mounts + ?Sized>(
    d: &mut D,
    m: &M,
    b: LayerId,
    mp: &Path,
) -> Result<(), LayerError> {
    let info = d.info(b)?;
    match (info.dev.as_ref(), m.source(mp)?) {
        (Some(dev), Some(src)) if &src == dev => m.umount(mp)?,
        (_, Some(src)) => {
            return Err(format!(
                "{} is mounted from {}, not from branch {b}'s device",
                mp.display(),
                src.display()
            )
            .into())
        }
        (_, None) => {}
    }
    if info.dev.is_some() {
        d.detach(b)?;
    }
    Ok(())
}

/// Give branch `b` a device if it has none and mount it on `mp` if nothing
/// is mounted there; refuse if something else is.  Returns the device.
/// Take branch `b` (described by `info`) off its mount and device, run
/// `change` on it detached, make that durable, and put it back as it was.
/// Refused, changing nothing, if the mountpoint is mounted from something
/// else or busy (the unmount fails).  Returns what `change` returned.
fn off_and_back<D: Blkd, M: Mounts>(
    d: &mut D,
    m: &M,
    mp: &Path,
    dataset: &Dataset,
    b: LayerId,
    info: &Info,
    change: impl FnOnce(&mut D) -> Result<u64, LayerError>,
) -> Result<u64, LayerError> {
    let was_mounted = match (info.dev.as_ref(), m.source(mp)?) {
        (Some(dev), Some(src)) if &src == dev => true,
        (_, Some(src)) => {
            return Err(format!(
                "{} is mounted from {}, not from {dataset}'s device",
                mp.display(),
                src.display()
            )
            .into())
        }
        (_, None) => false,
    };
    if was_mounted {
        m.umount(mp)?; // busy: refused here, nothing changed
    }
    if info.dev.is_some() {
        d.detach(b)?;
    }
    let n = change(&mut *d)?;
    d.flush()?;
    if was_mounted {
        mount_branch(d, m, b, mp)?;
    } else if info.dev.is_some() {
        d.attach(b)?;
    }
    Ok(n)
}

fn mount_branch<D: Blkd, M: Mounts>(
    d: &mut D,
    m: &M,
    b: LayerId,
    mp: &Path,
) -> Result<PathBuf, LayerError> {
    let dev = match d.info(b)?.dev {
        Some(dev) => dev,
        None => {
            let _t = crate::timing::span("blk.attach");
            d.attach(b)?
        }
    };
    match m.source(mp)? {
        Some(src) if src == dev => {}
        Some(other) => {
            return Err(format!(
                "{} is mounted from {}, not {}",
                mp.display(),
                other.display(),
                dev.display()
            )
            .into())
        }
        None => {
            let _t = crate::timing::span("blk.mount");
            m.mount(&dev, mp)?
        }
    }
    Ok(dev)
}

/// A clone's origin (`source@taso-seal-<lsn>`) and parent hash, read from
/// the ancestry of branch `b`: `(None, None)` for a void birth.
fn lineage<D: Blkd>(
    d: &mut D,
    b: LayerId,
) -> Result<(Option<String>, Option<HashVal>), LayerError> {
    let mut cur = d.info(b)?.parent;
    while let Some(l) = cur {
        let i = d.info(l)?;
        if i.origin == Some(b) {
            cur = i.parent; // a Seal this branch made: keep walking
            continue;
        }
        let Some(src) = i.origin else {
            return Ok((None, None));
        }; // a root Seal: void birth
        let (lsn, hash) = i
            .tag
            .as_deref()
            .and_then(untag)
            .ok_or_else(|| format!("{b}'s origin Seal {l} has no Taso tag"))?;
        let name = d
            .info(src)?
            .name
            .ok_or_else(|| format!("{b}'s origin branch {src} has no name"))?;
        let source = Dataset::new(&name).map_err(|e| e.to_string())?;
        return Ok((Some(source.seal_snapshot(lsn)), Some(hash)));
    }
    Err(format!("{b} has no root Seal below it").into())
}

/// The Seal of `branch` bound to `lsn`: `Ok(None)` if there is none.
fn seal_at<D: Blkd>(
    d: &mut D,
    branch: LayerId,
    lsn: Lsn,
) -> Result<Option<(LayerId, HashVal)>, LayerError> {
    Ok(d.seals(branch)?
        .into_iter()
        .find_map(|(l, t)| untag(&t).filter(|(n, _)| *n == lsn).map(|(_, h)| (l, h))))
}

impl<D: Blkd + 'static, M: Mounts + 'static> Pool for BlkPool<D, M> {
    type Layers = BlkLayers<D, M>;

    /// A throwaway branch of the Seal, given a device and mounted
    /// read-only under `<mount root>/.views/`; dropping the view unmounts
    /// it, detaches it and drops the branch.  A view left behind by a
    /// crash (same name) is taken down first.
    ///
    /// One view per Seal in this process, shared (review fix G-a): a Seal
    /// is immutable, so every user may read the same mount, and the last
    /// to drop it takes it down.  Before, the second user took the first's
    /// view for a crash's and unmounted it under a running verifier (two
    /// attempts on one verifier Template: SIGBUS, exit 135, recorded as a
    /// result about the files; the test VM, p4-verify.sh case 11,
    /// 2026-11-06).  The views lock is held while a view is made or taken
    /// down, so a user never finds one half made or half gone; a name
    /// found in the block log but not in this process's count is a
    /// crash's.
    fn seal_view(&self, dataset: &Dataset, lsn: Lsn) -> Result<SealView, LayerError> {
        let name = self.view_name(dataset, lsn);
        let dir = self.mount_root.join(".views").join(&name);
        let mut views = self.views.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((users, _)) = views.get_mut(&name) {
            *users += 1;
            drop(views);
            return Ok(SealView::new(
                dir.clone(),
                Some(release_view(self, name, dir)),
            ));
        }
        let mut d = conn(&self.maker, &self.blkd);
        let b = d
            .find(dataset.as_str())?
            .ok_or_else(|| format!("no dataset {dataset}"))?;
        let (layer, _) = seal_at(&mut *d, b, lsn)?
            .ok_or_else(|| format!("no Seal layer {}", dataset.seal_snapshot(lsn)))?;
        if let Some(stale) = d.find(&name)? {
            take_down(&mut *d, &*self.mounts, stale, &dir)?;
        }
        let v = d.branch(layer, &name)?;
        let made = (|| -> Result<(), LayerError> {
            d.flush()?;
            let dev = d.attach(v)?;
            self.mounts.mount_ro(&dev, &dir)?;
            Ok(())
        })();
        if let Err(e) = made {
            let _ = take_down(&mut *d, &*self.mounts, v, &dir);
            return Err(e);
        }
        drop(d);
        views.insert(name.clone(), (1, v));
        drop(views);
        Ok(SealView::new(
            dir.clone(),
            Some(release_view(self, name, dir)),
        ))
    }

    /// The branch's own Seals are read from the top down, as it stands on
    /// them.  The first one that is one of `ends` stays; those above it
    /// are taken from under the branch one by one (unseal), so a call cut
    /// short at any step leaves a dataset the next call finishes.  What
    /// is left is what a receive expects: no device, nothing of its own,
    /// standing on the layer answered (or on what it was born on).
    fn back_to(
        &self,
        dataset: &Dataset,
        ends: &[(Lsn, HashVal)],
    ) -> Result<(Option<(Lsn, HashVal)>, u64), LayerError> {
        // The views before the connection, as `seal_view` takes them.
        let views = self.views.lock().unwrap_or_else(|e| e.into_inner());
        let mut d = conn(&self.maker, &self.blkd);
        let b = d
            .find(dataset.as_str())?
            .ok_or_else(|| format!("no dataset {dataset}"))?;
        let tags: BTreeMap<LayerId, Vec<u8>> = d.seals(b)?.into_iter().collect();
        let mut go = Vec::new();
        let mut stays = None;
        let mut cur = d.info(b)?.parent;
        while let Some(l) = cur {
            let i = d.info(l)?;
            if i.origin != Some(b) {
                break; // what it was born on: not its own
            }
            let bound = tags.get(&l).and_then(|t| untag(t));
            if let Some((lsn, hash)) = bound {
                match ends.iter().find(|(e, _)| *e == lsn) {
                    Some((_, h)) if *h == hash => {
                        stays = Some((lsn, hash));
                        break;
                    }
                    Some(_) => {
                        return Err(format!(
                            "Seal layer {} is bound to another record",
                            dataset.seal_snapshot(lsn)
                        )
                        .into())
                    }
                    None => {}
                }
            }
            go.push(l);
            cur = i.parent;
        }
        // Refuse before touching anything if another branch stands on a
        // layer that would go.
        self.nothing_stands_on(
            &mut *d,
            &views,
            dataset,
            b,
            &go,
            "not taking that layer away",
        )?;
        take_off(&mut *d, &*self.mounts, b, &self.mountpoint(dataset))?;
        // What goes from the filesystem: each layer taken away, with what
        // stood on it, and what was written after the layer that stays.
        let mut discarded = 0u64;
        for l in go {
            if d.info(b)?.parent != Some(l) {
                return Err(format!("{dataset}: branch {b} does not stand on its Seal {l}").into());
            }
            discarded += d.unseal(b)?;
        }
        discarded += d.reset(b)?;
        d.flush()?;
        Ok((stays, discarded))
    }

    fn guid(&self, dataset: &Dataset) -> Result<Option<u64>, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        Ok(d.find(dataset.as_str())?.map(|b| b.get()))
    }

    /// Unmount and detach the branch, take its own Seals from under it
    /// (newest first), drop it and, for a dataset born from the void, its
    /// root Seal.  Refused if something stands on one of its layers (a
    /// clone, a Seal view in use); a view of this process's kind that no
    /// view of this process holds was left by a process that died, and is
    /// taken down first.
    fn destroy(&self, dataset: &Dataset, guid: u64) -> Result<bool, LayerError> {
        // The views before the connection, as `seal_view` takes them.
        let views = self.views.lock().unwrap_or_else(|e| e.into_inner());
        let mut d = conn(&self.maker, &self.blkd);
        let Some(b) = d.find(dataset.as_str())? else {
            return Ok(false);
        };
        if b.get() != guid {
            return Err(format!(
                "{dataset} is branch {}, not {guid}; not destroying it",
                b.get()
            )
            .into());
        }
        // Its own Seals, newest first, then what it was born on.
        let mut own = Vec::new();
        let mut cur = d.info(b)?.parent;
        let mut root = None;
        while let Some(l) = cur {
            let i = d.info(l)?;
            if i.origin == Some(b) {
                own.push(l);
                cur = i.parent;
                continue;
            }
            if i.parent.is_none() && i.origin.is_none() {
                root = Some(l); // a void birth's own root Seal
            }
            break;
        }
        // Refuse before touching anything if another branch (a clone, an
        // open Seal view) stands on one of its layers.
        let mut mine: Vec<LayerId> = own.clone();
        mine.extend(root);
        self.nothing_stands_on(&mut *d, &views, dataset, b, &mine, "not destroying it")?;
        // The branch keeps its name until its Seals are gone: each is
        // taken from under it (unseal), newest first, so a destroy cut
        // short at any step is found again by name and finished by the
        // next one.  The branch used to go first, and a failure after it
        // left the Seals with no name to reach them; the retry answered
        // "nothing there" (audit 2026-11-09, `destroy` cut short).
        take_off(&mut *d, &*self.mounts, b, &self.mountpoint(dataset))?;
        for l in own {
            if d.info(b)?.parent != Some(l) {
                return Err(format!("{dataset}: branch {b} does not stand on its Seal {l}").into());
            }
            d.unseal(b)?;
        }
        // What is left: the branch on what it was born on.  A void
        // birth's own root goes after the branch; between the two only
        // that root, the empty file system it was made with, can be left.
        d.drop_layer(b)?;
        if let Some(r) = root {
            d.drop_layer(r)?;
        }
        d.flush()?;
        Ok(true)
    }

    fn adopt(
        &self,
        dataset: &Dataset,
        base: (Lsn, HashVal),
        to: (Lsn, HashVal),
        child: &Dataset,
        child_seal: Lsn,
        sender: &dyn crate::ship::Sender,
    ) -> Result<u64, LayerError> {
        // Out of use first: the branch's blocks change under its ext4.
        {
            let mut d = conn(&self.maker, &self.blkd);
            let b = d
                .find(dataset.as_str())?
                .ok_or_else(|| format!("no dataset {dataset} to adopt into"))?;
            if seal_at(&mut *d, b, to.0)?.is_none() {
                if let Some(later) = d
                    .seals(b)?
                    .iter()
                    .filter_map(|(_, t)| untag(t))
                    .map(|(n, _)| n)
                    .find(|n| *n > base.0)
                {
                    return Err(format!(
                        "a later layer exists ({}); {} is not the newest",
                        dataset.seal_snapshot(later),
                        dataset.seal_snapshot(base.0)
                    )
                    .into());
                }
                let info = d.info(b)?;
                let mp = self.mountpoint(dataset);
                match (info.dev.as_ref(), self.mounts.source(&mp)?) {
                    (Some(dev), Some(src)) if &src == dev => self.mounts.umount(&mp)?,
                    (_, Some(src)) => {
                        return Err(format!(
                            "{} is mounted from {}, not from {dataset}'s device",
                            mp.display(),
                            src.display()
                        )
                        .into())
                    }
                    (_, None) => {}
                }
                if info.dev.is_some() {
                    d.detach(b)?;
                }
            }
        }
        // The fork's increment from `base`, imported as this branch's own
        // Seal layer `to` (the receive checks `base` and binds `to`).
        let from = dataset.seal_snapshot(base.0);
        let mut stream = sender.send(child, Some(&from), child_seal)?;
        Pool::receive(self, dataset, Some(base), to, &mut stream)
    }

    fn create(&self, dataset: &Dataset) -> Result<DatasetInfo, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        if d.find(dataset.as_str())?.is_some() {
            return Err(format!("dataset {dataset} already exists").into());
        }
        let root = d.root()?;
        let b = d.branch(root, dataset.as_str())?;
        let made = (|| -> Result<(), LayerError> {
            d.flush()?;
            let dev = d.attach(b)?;
            self.mounts.mkfs(&dev)?;
            self.mount_branch(&mut *d, b, dataset)?;
            Ok(())
        })();
        if let Err(e) = made {
            // Take it back so a retry starts clean (an unformatted branch
            // must not be adopted as an interrupted birth).
            let _ = d.drop_layer(b);
            let _ = d.drop_layer(root);
            let _ = d.flush();
            return Err(e);
        }
        Ok(self.info_locked(&mut *d, dataset)?.expect("just made"))
    }

    fn clone(
        &self,
        source: &Dataset,
        seal: Lsn,
        seal_hash: HashVal,
        target: &Dataset,
    ) -> Result<DatasetInfo, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let src = d
            .find(source.as_str())?
            .ok_or_else(|| format!("no dataset {source}"))?;
        let (layer, hash) = seal_at(&mut *d, src, seal)?
            .ok_or_else(|| format!("no Seal layer {}", source.seal_snapshot(seal)))?;
        if hash != seal_hash {
            return Err(format!(
                "Seal layer {} is bound to another record",
                source.seal_snapshot(seal)
            )
            .into());
        }
        if d.find(target.as_str())?.is_some() {
            return Err(format!("dataset {target} already exists").into());
        }
        let branch_span = crate::timing::span("blk.branch");
        let b = d.branch(layer, target.as_str())?;
        let made = (|| -> Result<(), LayerError> {
            d.flush()?;
            drop(branch_span);
            self.mount_branch(&mut *d, b, target)?;
            Ok(())
        })();
        if let Err(e) = made {
            let _ = d.drop_layer(b);
            let _ = d.flush();
            return Err(e);
        }
        Ok(self.info_locked(&mut *d, target)?.expect("just made"))
    }

    fn info(&self, dataset: &Dataset) -> Result<Option<DatasetInfo>, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        self.info_locked(&mut *d, dataset)
    }

    fn layers(&self, dataset: &Dataset) -> BlkLayers<D, M> {
        BlkLayers {
            own: fresh(&self.maker),
            cached: None,
            blkd: self.blkd.clone(),
            maker: self.maker.clone(),
            mounts: self.mounts.clone(),
            dataset: dataset.clone(),
            mountpoint: self.mountpoint(dataset),
            discarded: None,
            unsealed: 0,
        }
    }

    fn receive(
        &self,
        dataset: &Dataset,
        from: Option<(Lsn, HashVal)>,
        to: (Lsn, HashVal),
        stream: &mut dyn io::Read,
    ) -> Result<u64, LayerError> {
        // Already here (an interrupted rebirth got this far): bind and return.
        {
            let mut d = conn(&self.maker, &self.blkd);
            if let Some(b) = d.find(dataset.as_str())? {
                if let Some((_, h)) = seal_at(&mut *d, b, to.0)? {
                    return if h == to.1 {
                        Ok(guid(to.0, to.1))
                    } else {
                        Err(format!(
                            "Seal layer {} is bound to another record",
                            dataset.seal_snapshot(to.0)
                        )
                        .into())
                    };
                }
            }
        }
        let file = self.spool_in(stream)?; // a stream that fails as it is read leaves nothing
        let mut d = conn(&self.maker, &self.blkd);
        match from {
            None => {
                if let Some(b) = d.find(dataset.as_str())? {
                    // Left by a full receive interrupted after it made the
                    // branch (audit 2026-11-06, finding 3): finished here.
                    if !interrupted_receive(&mut *d, b, None)? {
                        return Err(format!(
                            "dataset {dataset} exists; a full stream needs a new one"
                        )
                        .into());
                    }
                    d.reset(b)?;
                    return Self::import_and_seal(&mut *d, b, &file, to).inspect_err(|_| {
                        let _ = d.reset(b);
                        let _ = d.flush();
                    });
                }
                let root = d.root()?;
                let b = d.branch(root, dataset.as_str())?;
                Self::import_and_seal(&mut *d, b, &file, to).inspect_err(|_| {
                    let _ = d.drop_layer(b);
                    let _ = d.drop_layer(root);
                    let _ = d.flush();
                })
            }
            Some((lsn, hash)) => {
                let b = d
                    .find(dataset.as_str())?
                    .ok_or_else(|| format!("no dataset {dataset} to receive into"))?;
                let (layer, bound) = seal_at(&mut *d, b, lsn)?.ok_or_else(|| {
                    format!(
                        "no Seal layer {} to receive onto",
                        dataset.seal_snapshot(lsn)
                    )
                })?;
                if bound != hash {
                    return Err(format!(
                        "Seal layer {} is bound to another record",
                        dataset.seal_snapshot(lsn)
                    )
                    .into());
                }
                let info = d.info(b)?;
                if info.parent != Some(layer) {
                    return Err(format!(
                        "{dataset} does not stand on {}",
                        dataset.seal_snapshot(lsn)
                    )
                    .into());
                }
                if info.dev.is_some() {
                    return Err(
                        format!("{dataset} is attached; a received dataset is not in use").into(),
                    );
                }
                d.reset(b)?; // whatever an interrupted receive left
                Self::import_and_seal(&mut *d, b, &file, to).inspect_err(|_| {
                    let _ = d.reset(b);
                    let _ = d.flush();
                })
            }
        }
    }

    fn receive_clone(
        &self,
        dataset: &Dataset,
        base: &CloneBase,
        to: (Lsn, HashVal),
        stream: &mut dyn io::Read,
    ) -> Result<u64, LayerError> {
        {
            let mut d = conn(&self.maker, &self.blkd);
            if let Some(b) = d.find(dataset.as_str())? {
                if let Some((_, h)) = seal_at(&mut *d, b, to.0)? {
                    return if h == to.1 {
                        Ok(guid(to.0, to.1))
                    } else {
                        Err(format!(
                            "Seal layer {} is bound to another record",
                            dataset.seal_snapshot(to.0)
                        )
                        .into())
                    };
                }
                // Without any Seal: maybe an interrupted receive, checked
                // against the base below.
                if !d.seals(b)?.is_empty() {
                    return Err(
                        format!("dataset {dataset} exists without Seal {}", to.0.get()).into(),
                    );
                }
            }
        }
        if base.guid != guid(base.seal, base.hash) {
            return Err(format!(
                "the base {} has another guid",
                base.dataset.seal_snapshot(base.seal)
            )
            .into());
        }
        let file = self.spool_in(stream)?;
        let mut d = conn(&self.maker, &self.blkd);
        let src = d
            .find(base.dataset.as_str())?
            .ok_or_else(|| format!("no base dataset {}", base.dataset))?;
        let (layer, bound) = seal_at(&mut *d, src, base.seal)?.ok_or_else(|| {
            format!(
                "no base Seal layer {}",
                base.dataset.seal_snapshot(base.seal)
            )
        })?;
        if bound != base.hash {
            return Err(format!(
                "base Seal layer {} is bound to another record",
                base.dataset.seal_snapshot(base.seal)
            )
            .into());
        }
        // Left by a clone receive interrupted after it made the branch
        // (audit 2026-11-06, finding 3): finished here, on that branch.
        if let Some(b) = d.find(dataset.as_str())? {
            if !interrupted_receive(&mut *d, b, Some(layer))? {
                return Err(format!(
                    "dataset {dataset} exists without Seal {}, not as a receive onto {} left it",
                    to.0.get(),
                    base.dataset.seal_snapshot(base.seal)
                )
                .into());
            }
            d.reset(b)?;
            return Self::import_and_seal(&mut *d, b, &file, to).inspect_err(|_| {
                let _ = d.reset(b);
                let _ = d.flush();
            });
        }
        let b = d.branch(layer, dataset.as_str())?;
        Self::import_and_seal(&mut *d, b, &file, to).inspect_err(|_| {
            let _ = d.drop_layer(b);
            let _ = d.flush();
        })
    }
}

/// Whether `branch` is exactly what a receive interrupted after making it
/// leaves (audit 2026-11-06, finding 3): no Seal made from it, no device,
/// standing on `base` (a clone's) or, for a full receive (`None`), on a
/// root Seal.  Its blocks of its own are a part of the stream at most:
/// nothing was promised of a branch without a Seal.  Anything else is
/// not a receive's to touch.
fn interrupted_receive<D: Blkd>(
    d: &mut D,
    branch: LayerId,
    base: Option<LayerId>,
) -> Result<bool, LayerError> {
    if !d.seals(branch)?.is_empty() {
        return Ok(false);
    }
    let info = d.info(branch)?;
    if info.dev.is_some() {
        return Ok(false);
    }
    Ok(match (base, info.parent) {
        (Some(base), parent) => parent == Some(base),
        (None, Some(parent)) => d.info(parent)?.parent.is_none(),
        (None, None) => false,
    })
}

// ── sending ─────────────────────────────────────────────────────────

/// The [`Sender`] of a [`BlkPool`]: a Seal as a stream of the blocks that
/// changed since the base Seal (full if there is none).
pub struct BlkSend<D: Blkd = Daemon> {
    blkd: Arc<Mutex<D>>,
    maker: Maker<D>,
    spool: PathBuf,
}

impl<D: Blkd> Sender for BlkSend<D> {
    fn send(&self, dataset: &Dataset, from: Option<&str>, to: Lsn) -> io::Result<ByteStream> {
        let err = |e: LayerError| io::Error::other(e.to_string());
        let file = SpoolFile::new(&self.spool, "send")?;
        {
            let mut d = conn(&self.maker, &self.blkd);
            let b = d
                .find(dataset.as_str())
                .map_err(err)?
                .ok_or_else(|| io::Error::other(format!("no dataset {dataset}")))?;
            let (to_layer, _) = seal_at(&mut *d, b, to).map_err(err)?.ok_or_else(|| {
                io::Error::other(format!("no Seal layer {}", dataset.seal_snapshot(to)))
            })?;
            let from_layer = match from {
                None => None,
                Some(name) => {
                    let (fds, flsn) = parse_seal_name(name).ok_or_else(|| {
                        io::Error::other(format!("{name:?} is not a Seal snapshot name"))
                    })?;
                    let fb = d
                        .find(fds.as_str())
                        .map_err(err)?
                        .ok_or_else(|| io::Error::other(format!("no dataset {fds}")))?;
                    let (l, _) = seal_at(&mut *d, fb, flsn)
                        .map_err(err)?
                        .ok_or_else(|| io::Error::other(format!("no Seal layer {name}")))?;
                    Some(l)
                }
            };
            d.export(to_layer, from_layer, &file.0).map_err(err)?;
        }
        // Opened, then the name removed: the stream lives as long as the
        // reader, and nothing is left in the spool.
        let f = std::fs::File::open(&file.0)?;
        drop(file);
        Ok(Box::new(io::BufReader::with_capacity(1 << 20, f)))
    }
}

impl<D: Blkd, M: Mounts> BlkPool<D, M> {
    /// The name of this process's view of `dataset`'s Seal at `lsn`.
    fn view_name(&self, dataset: &Dataset, lsn: Lsn) -> String {
        match self.view_kind {
            "gview" => format!("{}.gview-{}-{}", dataset.as_str(), self.pid, lsn.get()),
            kind => format!("{}.{kind}-{}", dataset.as_str(), lsn.get()),
        }
    }

    /// Refuse (the refusal ends with `so`) if another branch, a clone or a
    /// Seal view in use, stands on one of `layers`, which are layers of
    /// `dataset`'s branch `b`.  `views` is this process's views, locked
    /// by the caller before its connection, as `seal_view` takes them.
    ///
    /// A view of this dataset whose process is gone, which no process
    /// counts any more, is taken down instead: it kept the dataset from
    /// being destroyed for good (audit 2026-11-09, a Seal view left by a
    /// killed Warden).
    ///
    /// Another branch can go while this looks (another attempt's
    /// /candidate, a Seal view released: the test VM at fd7199d, p4-verify
    /// case 11, "no layer L155"): a layer that is gone stands on nothing,
    /// so a failed look is an error only while its name still names that
    /// branch.
    fn nothing_stands_on(
        &self,
        d: &mut D,
        views: &BTreeMap<String, (usize, LayerId)>,
        dataset: &Dataset,
        b: LayerId,
        layers: &[LayerId],
        so: &str,
    ) -> Result<(), LayerError> {
        for (name, x) in d.names()? {
            if x == b {
                continue;
            }
            if self.left_over(dataset, &name) && !views.contains_key(&name) {
                take_down(
                    d,
                    &*self.mounts,
                    x,
                    &self.mount_root.join(".views").join(&name),
                )?;
                continue;
            }
            let mut cur = Some(x);
            while let Some(l) = cur {
                if l != x && layers.contains(&l) {
                    return Err(format!("{name} stands on {dataset}'s layer {l}; {so}").into());
                }
                cur = match d.info(l) {
                    Ok(i) => i.parent,
                    Err(_) if d.find(&name)? != Some(x) => None, // gone meanwhile
                    Err(e) => return Err(e),
                };
            }
        }
        Ok(())
    }

    /// Whether `name` is a view of `dataset` that no running process
    /// holds, as far as this process can tell (its own views it checks
    /// against its count): the Warden's when this is the Warden (one runs
    /// on a node), a genesis's whose process is not running.
    fn left_over(&self, dataset: &Dataset, name: &str) -> bool {
        let Some(rest) = name.strip_prefix(dataset.as_str()) else {
            return false;
        };
        if rest
            .strip_prefix(".view-")
            .is_some_and(|l| l.parse::<u64>().is_ok())
        {
            return self.view_kind == "view";
        }
        let Some(rest) = rest.strip_prefix(".gview-") else {
            return false;
        };
        let mut parts = rest.split('-');
        let (Some(pid), Some(lsn), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let (Ok(pid), Ok(_)) = (pid.parse::<u32>(), lsn.parse::<u64>()) else {
            return false;
        };
        pid == self.pid || !Path::new(&format!("/proc/{pid}")).exists()
    }
}

/// A file in the spool directory, removed when dropped.
struct SpoolFile(PathBuf);

impl SpoolFile {
    /// A new, unused name in `dir` (created if missing); the file itself
    /// is made by whoever writes it.
    fn new(dir: &Path, kind: &str) -> io::Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        {
            // 0700 if made here (`init` makes it so; a layout of one's own
            // may not have).
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        sweep_spool_once(dir);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Ok(Self(dir.join(format!(
            "{kind}-{}-{n}-{nanos}.blks",
            std::process::id()
        ))))
    }
}

/// Remove the spool files of processes that are gone, the first time
/// this process spools in `dir`.  A spool file is removed when its guard
/// drops; a process killed while it held one (a Warden, a taso-genesis)
/// never dropped it, and nothing removed it after: whole Seal streams
/// stayed on the disk for good (audit 2026-11-09, spool files of a dead
/// process).  A file's name carries its process's id; one whose process
/// is not running is a leftover.  A running process's are left alone,
/// and so is anything not named as a spool file.
fn sweep_spool_once(dir: &Path) {
    static SWEPT: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    {
        let mut swept = SWEPT.lock().unwrap_or_else(|e| e.into_inner());
        if swept.iter().any(|d| d == dir) {
            return;
        }
        swept.push(dir.to_path_buf());
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = spool_pid(&name.to_string_lossy()) else {
            continue;
        };
        if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
            match std::fs::remove_file(e.path()) {
                Ok(()) => eprintln!(
                    "taso: removed {}, a spool file of process {pid}, which is gone",
                    e.path().display()
                ),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => eprintln!("taso: removing {}: {err}", e.path().display()),
            }
        }
    }
}

/// The process id in a spool file's name (`<kind>-<pid>-<n>-<nanos>.blks`).
fn spool_pid(name: &str) -> Option<u32> {
    let rest = name.strip_suffix(".blks")?;
    let mut parts = rest.split('-');
    let kind = parts.next()?;
    if kind != "recv" && kind != "send" {
        return None;
    }
    let pid = parts.next()?.parse().ok()?;
    parts.next()?.parse::<u64>().ok()?;
    parts.next()?.parse::<u128>().ok()?;
    parts.next().is_none().then_some(pid)
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ── layers ──────────────────────────────────────────────────────────

/// The Seal layers of one dataset.
pub struct BlkLayers<D: Blkd = Daemon, M: Mounts = System> {
    blkd: Arc<Mutex<D>>,
    maker: Maker<D>,
    /// This Vessel's own connection for its Seals ([`Blkd::own_connection`]).
    own: Option<D>,
    /// The branch and its device, looked up once: neither changes while
    /// the branch stays mounted from that device (checked at each Seal).
    cached: Option<(LayerId, Option<PathBuf>)>,
    mounts: Arc<M>,
    dataset: Dataset,
    mountpoint: PathBuf,
    /// Blocks the last [`Layers::rollback`] discarded from the filesystem
    /// (the branch's own, below the Seal it went back to); `None` before
    /// any.  The Warden names it (D93 class (i)).
    discarded: Option<u64>,
    /// Blocks an unseal took with an orphan (F1) since the last rollback:
    /// lost from the filesystem as a reset's are, so the next rollback
    /// counts them too.
    unsealed: u64,
}

impl<D: Blkd, M: Mounts> BlkLayers<D, M> {
    fn branch(&self, d: &mut D) -> Result<LayerId, LayerError> {
        Ok(d.find(self.dataset.as_str())?
            .ok_or_else(|| format!("no dataset {}", self.dataset))?)
    }

    /// Run `f` on this Vessel's own connection, or on the shared one.
    fn with_conn<T>(&mut self, f: impl FnOnce(&mut D) -> T) -> T {
        match self.own.as_mut() {
            Some(d) => f(d),
            None => f(&mut *self.blkd.lock().unwrap()),
        }
    }
}

impl<D: Blkd, M: Mounts> Layers for BlkLayers<D, M> {
    fn discarded_blocks(&self) -> Option<u64> {
        self.discarded
    }
    /// Fold the Seal at `lsn` into the one Seal on top of it: no flush (a
    /// fold lost to a crash is done again by the next pass), no device
    /// stopped (a fold changes no read).  The daemon refuses the newest
    /// Seal and one a fork or a view stands on: `Ok(false)`.
    fn fold(&mut self, lsn: Lsn) -> Result<bool, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let b = self.branch(&mut *d)?;
        let Some((layer, _)) = seal_at(&mut *d, b, lsn)? else {
            return Ok(false);
        };
        Ok(d.fold(layer)?.is_some())
    }
    fn snapshot(&mut self, lsn: Lsn, hash: HashVal) -> Result<Thaw, LayerError> {
        // On this Vessel's own connection, with the branch and its device
        // cached: a Seal is two commands (the Seals of the branch, to
        // refuse a repeat; the Seal), and no lock is held across the
        // freeze, which is the kernel's work on the mount.
        let lookup = crate::timing::span("seal.lookup");
        let mounted = self.mounts.source(&self.mountpoint)?;
        let fresh = match &self.cached {
            Some((_, dev)) if mounted.is_none() || mounted == *dev => false,
            _ => true, // never looked up, or the device changed (a restart)
        };
        if fresh {
            let dataset = self.dataset.clone();
            let c = self.with_conn(|d| -> Result<_, LayerError> {
                let b = d
                    .find(dataset.as_str())?
                    .ok_or_else(|| format!("no dataset {dataset}"))?;
                Ok((b, d.info(b)?.dev))
            })?;
            self.cached = Some(c);
        }
        let (b, dev) = self.cached.clone().expect("cached above");
        if self.with_conn(|d| seal_at(d, b, lsn))?.is_some() {
            return Err(format!("Seal layer {} exists", self.dataset.seal_snapshot(lsn)).into());
        }
        let t = tag(lsn, hash);
        drop(lookup);
        match (dev, mounted) {
            (Some(dev), Some(src)) if src == dev => {
                // Spans so a slow Seal names its step: the freeze (ext4's
                // sync of the Vessel) and the Seal on the log under
                // seal.snapshot; the thaw (seal.thaw) after it, beside the
                // record's commit (bite 2).
                let freeze = crate::timing::span("seal.freeze");
                self.mounts.freeze(&self.mountpoint)?;
                drop(freeze);
                let sealed = {
                    let _log = crate::timing::span("seal.log");
                    self.with_conn(|d| d.seal(b, &t))
                };
                // E3: the Seal made (or refused), the Vessel still frozen.
                taso_core::hold("seal.frozen");
                let (mounts, dir) = (Arc::clone(&self.mounts), self.mountpoint.clone());
                let thaw = Thaw::later(move || {
                    let _thaw = crate::timing::span("seal.thaw");
                    Ok(mounts.thaw(&dir)?)
                });
                match sealed {
                    // The layer exists: its thaw goes back to the Chronicle,
                    // which runs it beside the Seal record's commit.
                    Ok(_) => return Ok(thaw),
                    // No layer: thaw now.  A thaw that failed after a Seal
                    // that failed is the urgent one (the Vessel is still
                    // frozen) and must not hide behind the Seal's error.
                    Err(seal) => {
                        return Err(match thaw.run() {
                            Ok(()) => seal,
                            Err(t) => format!(
                                "seal failed ({seal}) and {} is still frozen: thaw failed ({t})",
                                self.mountpoint.display()
                            )
                            .into(),
                        })
                    }
                }
            }
            (_, Some(src)) => {
                return Err(format!(
                    "{} is mounted from {}, not from {}'s device; not freezing it",
                    self.mountpoint.display(),
                    src.display(),
                    self.dataset
                )
                .into());
            }
            (_, None) => {
                self.with_conn(|d| d.seal(b, &t))?; // nothing mounted: the device is quiet
            }
        }
        Ok(Thaw::none())
    }

    fn list(&self) -> Result<Vec<(Lsn, HashVal)>, LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let b = self.branch(&mut *d)?;
        let by_lsn: BTreeMap<Lsn, HashVal> = d
            .seals(b)?
            .into_iter()
            .filter_map(|(_, t)| untag(&t))
            .collect();
        Ok(by_lsn.into_iter().collect())
    }

    /// Drop the layer at `lsn`, fast: while the Vessel runs its branch stands
    /// on the orphan of a failed Seal, so this refuses ("has layers on top"),
    /// and the Chronicle stops until the open's [`Layers::destroy_orphan`].
    fn destroy(&mut self, lsn: Lsn) -> Result<(), LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let b = self.branch(&mut *d)?;
        if let Some((layer, _)) = seal_at(&mut *d, b, lsn)? {
            d.drop_layer(layer)?;
            d.flush()?;
        }
        Ok(())
    }

    /// At open, nothing running: an orphan the branch stands on is taken
    /// from under it (unseal), and the next rollback counts what it and the
    /// branch held, never sealed (F1, 2026-10-28).  Any other orphan is
    /// dropped as [`Layers::destroy`] drops it.
    fn destroy_orphan(&mut self, lsn: Lsn) -> Result<(), LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let b = self.branch(&mut *d)?;
        let Some((layer, _)) = seal_at(&mut *d, b, lsn)? else {
            return Ok(());
        };
        let info = d.info(b)?;
        if info.parent != Some(layer) {
            d.drop_layer(layer)?;
            d.flush()?;
            return Ok(());
        }
        let n = off_and_back(
            &mut *d,
            &*self.mounts,
            &self.mountpoint,
            &self.dataset,
            b,
            &info,
            |d| d.unseal(b),
        )?;
        self.unsealed += n;
        self.cached = None;
        Ok(())
    }

    /// Back to the layer at `lsn`, which must be bound to `hash` and be the
    /// newest one: the branch stands on it, so a reset is exactly "discard
    /// everything written after it".  Refused, changing nothing, if a later
    /// layer exists, the hash differs, or the mountpoint is mounted from
    /// something else or busy (unmount fails).
    fn rollback(&mut self, lsn: Lsn, hash: HashVal) -> Result<(), LayerError> {
        let mut d = conn(&self.maker, &self.blkd);
        let b = self.branch(&mut *d)?;
        let own = d.seals(b)?;
        let (layer, bound) = seal_at(&mut *d, b, lsn)?
            .ok_or_else(|| format!("no Seal layer {}", self.dataset.seal_snapshot(lsn)))?;
        if bound != hash {
            return Err(format!(
                "Seal layer {} is bound to another record",
                self.dataset.seal_snapshot(lsn)
            )
            .into());
        }
        if let Some(later) = own
            .iter()
            .filter_map(|(_, t)| untag(t))
            .map(|(n, _)| n)
            .find(|n| *n > lsn)
        {
            return Err(format!(
                "a later layer exists ({}); not rolling back",
                self.dataset.seal_snapshot(later)
            )
            .into());
        }
        let info = d.info(b)?;
        if info.parent != Some(layer) {
            return Err(format!(
                "{} does not stand on its newest layer; not rolling back",
                self.dataset
            )
            .into());
        }
        let n = off_and_back(
            &mut *d,
            &*self.mounts,
            &self.mountpoint,
            &self.dataset,
            b,
            &info,
            |d| d.reset(b),
        )?;
        self.discarded = Some(n + std::mem::take(&mut self.unsealed));
        Ok(())
    }
}

// ── tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    // ── Long exports and imports (finding 7) ────────────────────────

    /// A stand-in taso-blkd on a socket in `dir`: `root` is answered L3,
    /// every other line goes to `answer`, which writes what it likes.
    /// Serves every connection until the test ends.
    fn stand_in(
        dir: &std::path::Path,
        answer: fn(&str, &mut std::os::unix::net::UnixStream),
    ) -> super::Daemon {
        use std::io::BufRead;
        let sock = dir.join("blk.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(s) = s else { return };
                std::thread::spawn(move || {
                    let mut w = s.try_clone().unwrap();
                    for line in std::io::BufReader::new(s).lines() {
                        let Ok(line) = line else { return };
                        if line == "root" {
                            use std::io::Write;
                            let _ = writeln!(w, "ok L3");
                            continue;
                        }
                        answer(&line, &mut w);
                    }
                });
            }
        });
        super::Daemon::new(sock)
    }

    /// The stream path an `export L3 - PATH` line names.
    fn stream_of(line: &str) -> std::path::PathBuf {
        line.rsplit(' ').next().unwrap().into()
    }

    /// D&D 7-e (2026-11-27): an export is waited for while taso-blkd
    /// writes its stream, past the time it may go without growth; one
    /// whose stream stops growing is given up, with a reason that says
    /// so.
    #[test]
    fn an_export_is_waited_for_while_its_stream_grows() {
        use std::io::Write;
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let mut d = stand_in(dir.path(), |line, w| {
            let mut f = std::fs::File::create(stream_of(line)).unwrap();
            let rounds = if line.ends_with("/s1") { 6 } else { 1 };
            for _ in 0..rounds {
                f.write_all(&[7; 10]).unwrap();
                std::thread::sleep(Duration::from_millis(100));
            }
            if rounds == 1 {
                std::thread::sleep(Duration::from_millis(1000));
            }
            let _ = writeln!(w, "ok {rounds}");
        });
        let (step, idle) = (Duration::from_millis(20), Duration::from_millis(250));
        let l3 = super::Blkd::root(&mut d).unwrap();
        let t = Instant::now();
        let got = d.export_watching(l3, None, &dir.path().join("s1"), step, idle);
        assert_eq!(got.unwrap(), 6, "600 ms of growth, past the 250 ms");
        assert!(t.elapsed() >= Duration::from_millis(600));
        let t = Instant::now();
        let e = d
            .export_watching(l3, None, &dir.path().join("s2"), step, idle)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("taso-blkd's export of L3 stopped: its stream ")
                && e.contains("stayed at 10 bytes for 250ms"),
            "{e}"
        );
        assert!(
            t.elapsed() < Duration::from_millis(800),
            "{:?}",
            t.elapsed()
        );
    }

    /// D&D 7-d: an import is waited for within its limit, which grows
    /// with its stream (184 s for 2 GiB, 440 s for 10 GiB); past it, it is
    /// given up with a reason that says so.
    #[test]
    fn an_import_is_waited_for_within_a_limit_that_grows_with_its_stream() {
        use std::io::Write;
        use std::time::{Duration, Instant};
        assert_eq!(super::import_limit(2 << 30), Duration::from_secs(184));
        assert_eq!(super::import_limit(10 << 30), Duration::from_secs(440));
        let dir = tempfile::tempdir().unwrap();
        let mut d = stand_in(dir.path(), |_, w| {
            std::thread::sleep(Duration::from_millis(400));
            let _ = writeln!(w, "ok 9");
        });
        let (s, step) = (dir.path().join("s"), Duration::from_millis(20));
        let l3 = super::Blkd::root(&mut d).unwrap();
        let got = d.import_within(l3, &s, step, Duration::from_secs(2));
        assert_eq!(got.unwrap(), 9, "400 ms, within 2 s");
        let t = Instant::now();
        let e = d
            .import_within(l3, &s, step, Duration::from_millis(150))
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("taso-blkd's import of ")
                && e.ends_with(
                    "into L3 gave no answer within 150ms (given up; the connection is dropped)"
                ),
            "{e}"
        );
        assert!(
            t.elapsed() < Duration::from_millis(350),
            "{:?}",
            t.elapsed()
        );
    }

    /// The crate denies unsafe code with one named exception
    /// (`fs_freeze_call`).  Any other `allow` of it fails here, so a new one
    /// is a change to this test, made on purpose and seen in review.
    #[test]
    fn one_unsafe_exception_in_the_crate() {
        fn walk(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, String)>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    out.push((p, text));
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        // Spelled in two parts so this test does not count itself.
        let needle = ["allow(", "unsafe_code)"].concat();
        let found: Vec<String> = files
            .iter()
            .flat_map(|(p, t)| {
                t.lines()
                    .filter(|l| l.contains(&needle) && !l.trim_start().starts_with("//"))
                    .map(move |l| format!("{}: {}", p.display(), l.trim()))
            })
            .collect();
        assert_eq!(found.len(), 1, "allows of unsafe code: {found:#?}");
        assert!(found[0].contains("blk.rs"), "{found:#?}");
        let blk = &files.iter().find(|(p, _)| p.ends_with("blk.rs")).unwrap().1;
        let at = blk.find(&format!("#[{needle}]")).unwrap();
        assert!(
            blk[at..]
                .lines()
                .nth(1)
                .unwrap()
                .starts_with("fn fs_freeze_call("),
            "the exception is fs_freeze_call"
        );
        let lib = &files
            .iter()
            .find(|(p, _)| p.ends_with("src/lib.rs"))
            .unwrap()
            .1;
        assert!(lib.contains("#![deny(unsafe_code)]"));
    }

    /// A refused unmount names who holds the mount, or says nobody was
    /// found (the test VM, 2026-11-27: "target is busy" at a reset after
    /// birth, with every Vessel mount also in the host services' mount
    /// namespaces).
    /// D&D (b), 2026-11-27: an unmount refused as busy is tried again,
    /// briefly; past the bound it is refused with its tries and holders;
    /// another failure is not tried again.
    #[test]
    fn a_busy_unmount_is_tried_again_for_a_bounded_time() {
        let dir = tempfile::tempdir().unwrap();
        let mnt = dir.path().join("m");
        let proc = Path::new("/proc");
        let step = std::time::Duration::from_millis(1);
        let busy = || Err(io::Error::other("umount: /m: target is busy."));
        // Busy three times, then through.
        let mut n = 0;
        super::umount_retrying(
            || {
                n += 1;
                if n <= 3 {
                    busy()
                } else {
                    Ok(())
                }
            },
            proc,
            &mnt,
            std::time::Duration::from_secs(5),
            step,
        )
        .unwrap();
        assert_eq!(n, 4);
        // Busy throughout: refused once the bound has passed, saying so.
        let mut n = 0;
        let e = super::umount_retrying(
            || {
                n += 1;
                busy()
            },
            proc,
            &mnt,
            std::time::Duration::from_millis(30),
            step,
        )
        .unwrap_err()
        .to_string();
        // Tried again; how often depends on the scheduler, and under load
        // a 1 ms sleep can take 30 (taso-blkd's twin test: 2 tries once in
        // 600 loaded runs, 2026-11-29).  Without the retry: one try.
        assert!(n >= 2, "tried {n} times");
        assert!(e.contains(&format!("still busy after {n} tries")), "{e}");
        assert!(e.contains("held by: nobody found"), "{e}");
        // Anything else: once, not again.
        let mut n = 0;
        let e = super::umount_retrying(
            || {
                n += 1;
                Err(io::Error::other("umount: /m: not mounted."))
            },
            proc,
            &mnt,
            std::time::Duration::from_secs(5),
            step,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(n, 1);
        assert!(e.starts_with("umount: /m: not mounted.; held by"), "{e}");
    }

    #[test]
    fn a_refused_unmount_names_who_holds_the_mount() {
        let dir = tempfile::tempdir().unwrap();
        let e = super::umount_refused(
            Path::new("/proc"),
            &dir.path().join("not-mounted"),
            io::Error::other("umount: target is busy"),
        );
        let msg = e.to_string();
        assert!(
            msg.starts_with("umount: target is busy; held by: nobody found"),
            "{msg}"
        );
    }

    /// The freeze call refuses what `fsfreeze` would have followed: a
    /// symlink, a file, a missing path - each named in its error.  (The call
    /// on a real mount is `tests/blk_device.rs`'s, as root.)
    #[test]
    fn the_freeze_call_opens_only_a_real_directory() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let file = d.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        for (p, req) in [
            (&link, super::FIFREEZE),
            (&file, super::FITHAW),
            (&d.path().join("gone"), super::FIFREEZE),
        ] {
            let e = super::fs_freeze_call(p, req).unwrap_err().to_string();
            assert!(e.contains("open: "), "{e}");
            assert!(e.contains(&p.display().to_string()), "{e}");
        }
    }

    use super::*;
    use crate::coordinator::Coordinator;
    use crate::segment::Position;
    use crate::vessel::{Host, Vessel};

    use std::collections::HashMap;
    use taso_blk::client::LayerKind;
    use taso_blk::map::Kind;
    use taso_blk::store::Store;
    use taso_core::model::WardenId;
    use taso_core::record::{Namespace, StreamCut, TurnId, Verdict};

    /// [`Blkd`] over a real block-log store, without devices: attach
    /// hands out `/dev/fake<n>`.  `fail_seal` makes the next seal fail.
    struct StoreBlkd {
        _dir: tempfile::TempDir,
        store: Store,
        devs: HashMap<LayerId, PathBuf>,
        fail_seal: bool,
        /// Names `names` still lists after their branch went (as another
        /// connection's drop between `names` and `info`).
        ghosts: Vec<(String, LayerId)>,
        /// Taking a Seal away (an unseal, a drop) fails from the n-th on
        /// (the daemon or the connection going away between two
        /// commands); `None`: it succeeds.
        fail_unseal_after: Option<usize>,
        /// What the daemon's start says it found (cut, set aside).
        start: Option<taso_blk::client::LogStart>,
        /// Another id than the store's, as another log would give.
        id: Option<String>,
    }

    impl StoreBlkd {
        fn seal_goes(&mut self) -> Result<(), LayerError> {
            match &mut self.fail_unseal_after {
                Some(0) => Err("taso-blkd closed the connection".into()),
                Some(n) => {
                    *n -= 1;
                    Ok(())
                }
                None => Ok(()),
            }
        }

        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::create(&dir.path().join("log")).unwrap();
            Self {
                _dir: dir,
                store,
                devs: HashMap::new(),
                fail_seal: false,
                ghosts: Vec::new(),
                fail_unseal_after: None,
                start: None,
                id: None,
            }
        }
    }

    impl Blkd for StoreBlkd {
        fn root(&mut self) -> Result<LayerId, LayerError> {
            Ok(self.store.root_seal()?)
        }
        fn branch(&mut self, seal: LayerId, name: &str) -> Result<LayerId, LayerError> {
            self.store.check_name(name)?;
            let b = self.store.fork(seal)?;
            self.store.name(b, name)?;
            Ok(b)
        }
        fn attach(&mut self, branch: LayerId) -> Result<PathBuf, LayerError> {
            if self.devs.contains_key(&branch) {
                return Err("already attached".into());
            }
            let dev = PathBuf::from(format!("/dev/ublkb{}", branch.get()));
            self.devs.insert(branch, dev.clone());
            Ok(dev)
        }
        fn seal(&mut self, branch: LayerId, tag: &[u8]) -> Result<LayerId, LayerError> {
            if std::mem::take(&mut self.fail_seal) {
                return Err("injected seal failure".into());
            }
            Ok(self.store.seal_tagged(branch, tag)?)
        }
        fn find(&mut self, name: &str) -> Result<Option<LayerId>, LayerError> {
            Ok(self.store.find(name)?)
        }
        fn seals(&mut self, branch: LayerId) -> Result<Vec<(LayerId, Vec<u8>)>, LayerError> {
            Ok(self
                .store
                .seals_of(branch)?
                .into_iter()
                .map(|l| (l, self.store.tag(l).unwrap().unwrap().to_vec()))
                .collect())
        }
        fn info(&mut self, l: LayerId) -> Result<Info, LayerError> {
            let kind = self.store.map()?.kind(l)?;
            Ok(Info {
                kind: if kind == Kind::Branch {
                    LayerKind::Branch
                } else {
                    LayerKind::Seal
                },
                parent: self.store.map()?.parent(l)?,
                name: self.store.name_of(l)?.map(str::to_string),
                tag: self.store.tag(l)?.map(<[u8]>::to_vec),
                origin: self.store.origin(l)?,
                dev: self.devs.get(&l).cloned(),
            })
        }
        fn drop_layer(&mut self, l: LayerId) -> Result<(), LayerError> {
            if self.store.map()?.kind(l)? == Kind::Branch {
                self.devs.remove(&l);
                self.store.drop_branch(l)?;
            } else {
                self.seal_goes()?;
                self.store.drop_seal(l)?;
            }
            Ok(())
        }
        fn detach(&mut self, branch: LayerId) -> Result<(), LayerError> {
            self.devs
                .remove(&branch)
                .map(|_| ())
                .ok_or_else(|| format!("{branch} is not attached").into())
        }
        fn reset(&mut self, branch: LayerId) -> Result<u64, LayerError> {
            if self.devs.contains_key(&branch) {
                return Err("attached; detach first".into());
            }
            Ok(self.store.reset(branch)?)
        }
        fn unseal(&mut self, branch: LayerId) -> Result<u64, LayerError> {
            if self.devs.contains_key(&branch) {
                return Err("attached; detach first".into());
            }
            self.seal_goes()?;
            Ok(self.store.unseal(branch)?)
        }
        fn fold(&mut self, seal: LayerId) -> Result<Option<LayerId>, LayerError> {
            // As the daemon: a refusal of the map is an answer, not an error.
            match self.store.fold(seal) {
                Ok((top, _)) => Ok(Some(top)),
                Err(taso_blk::store::StoreError::Map(_)) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
        fn export(
            &mut self,
            to: LayerId,
            from: Option<LayerId>,
            path: &Path,
        ) -> Result<u64, LayerError> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            Ok(self.store.export(to, from, &mut f)?)
        }
        fn import(&mut self, branch: LayerId, path: &Path) -> Result<u64, LayerError> {
            if self.devs.contains_key(&branch) {
                return Err("attached".into());
            }
            Ok(self.store.import(branch, &mut std::fs::File::open(path)?)?)
        }
        fn names(&mut self) -> Result<Vec<(String, LayerId)>, LayerError> {
            let mut n = self.store.names()?;
            n.extend(self.ghosts.iter().cloned());
            Ok(n)
        }
        fn flush(&mut self) -> Result<(), LayerError> {
            self.store.flush()?;
            Ok(())
        }
        /// The store's own id; what a start found is set by a test
        /// ([`StoreBlkd::start`]), nothing by default.
        fn recovered(&mut self) -> Result<taso_blk::client::LogStart, LayerError> {
            let mut r = self.start.clone().unwrap_or(taso_blk::client::LogStart {
                id: String::new(),
                cut: 0,
                set_aside: None,
            });
            r.id = self
                .id
                .clone()
                .unwrap_or_else(|| self.store.id().iter().map(|b| format!("{b:02x}")).collect());
            Ok(r)
        }
    }

    /// `RefCell`'s `borrow`/`borrow_mut` over an `RwLock`: the fake's
    /// fields as before, shareable with the thread a Seal's thaw runs on.
    #[derive(Default)]
    struct Shared<T>(std::sync::RwLock<T>);

    impl<T> Shared<T> {
        fn borrow(&self) -> std::sync::RwLockReadGuard<'_, T> {
            self.0.read().unwrap()
        }
        fn borrow_mut(&self) -> std::sync::RwLockWriteGuard<'_, T> {
            self.0.write().unwrap()
        }
    }

    /// An in-memory mount table that records every call.
    #[derive(Default)]
    struct FakeMounts {
        table: Shared<HashMap<PathBuf, PathBuf>>,
        frozen: Shared<Vec<PathBuf>>,
        calls: Shared<Vec<String>>,
        fail_mkfs: Shared<bool>,
        busy: Shared<bool>,
        fail_thaw: Shared<bool>,
        /// Devices a frozen file system holds with no mount (a dead
        /// Warden's container went with its mounts): in use; a mount of one
        /// gives back that file system, frozen; its thaw lets the device go.
        held_frozen: Shared<Vec<PathBuf>>,
        /// Asked at every mkfs, mount and umount: true notes the call in
        /// `held` (the shared connection is held across it).
        probe: Shared<Option<Box<dyn Fn() -> bool + Send + Sync>>>,
        held: Shared<Vec<String>>,
    }

    impl FakeMounts {
        fn check(&self, what: &str) {
            if self.probe.borrow().as_ref().is_some_and(|f| f()) {
                self.held.borrow_mut().push(what.to_string());
            }
        }
    }

    /// [`StoreBlkd`] shared by connections of its own, as `taso-blkd`
    /// serves each connection on its own thread.
    #[derive(Clone)]
    struct SharedBlkd(Arc<Mutex<StoreBlkd>>);

    impl Blkd for SharedBlkd {
        fn own_connection(&self) -> Option<Self> {
            Some(self.clone())
        }
        fn root(&mut self) -> Result<LayerId, LayerError> {
            self.0.lock().unwrap().root()
        }
        fn branch(&mut self, seal: LayerId, name: &str) -> Result<LayerId, LayerError> {
            self.0.lock().unwrap().branch(seal, name)
        }
        fn attach(&mut self, branch: LayerId) -> Result<PathBuf, LayerError> {
            self.0.lock().unwrap().attach(branch)
        }
        fn seal(&mut self, branch: LayerId, tag: &[u8]) -> Result<LayerId, LayerError> {
            self.0.lock().unwrap().seal(branch, tag)
        }
        fn find(&mut self, name: &str) -> Result<Option<LayerId>, LayerError> {
            self.0.lock().unwrap().find(name)
        }
        fn seals(&mut self, branch: LayerId) -> Result<Vec<(LayerId, Vec<u8>)>, LayerError> {
            self.0.lock().unwrap().seals(branch)
        }
        fn info(&mut self, l: LayerId) -> Result<Info, LayerError> {
            self.0.lock().unwrap().info(l)
        }
        fn drop_layer(&mut self, l: LayerId) -> Result<(), LayerError> {
            self.0.lock().unwrap().drop_layer(l)
        }
        fn detach(&mut self, branch: LayerId) -> Result<(), LayerError> {
            self.0.lock().unwrap().detach(branch)
        }
        fn reset(&mut self, branch: LayerId) -> Result<u64, LayerError> {
            self.0.lock().unwrap().reset(branch)
        }
        fn unseal(&mut self, branch: LayerId) -> Result<u64, LayerError> {
            self.0.lock().unwrap().unseal(branch)
        }
        fn fold(&mut self, seal: LayerId) -> Result<Option<LayerId>, LayerError> {
            self.0.lock().unwrap().fold(seal)
        }
        fn export(
            &mut self,
            to: LayerId,
            from: Option<LayerId>,
            path: &Path,
        ) -> Result<u64, LayerError> {
            self.0.lock().unwrap().export(to, from, path)
        }
        fn import(&mut self, branch: LayerId, path: &Path) -> Result<u64, LayerError> {
            self.0.lock().unwrap().import(branch, path)
        }
        fn names(&mut self) -> Result<Vec<(String, LayerId)>, LayerError> {
            self.0.lock().unwrap().names()
        }
        fn flush(&mut self) -> Result<(), LayerError> {
            self.0.lock().unwrap().flush()
        }
        fn recovered(&mut self) -> Result<taso_blk::client::LogStart, LayerError> {
            self.0.lock().unwrap().recovered()
        }
    }

    impl Mounts for FakeMounts {
        fn mkfs(&self, dev: &Path) -> io::Result<()> {
            self.check("mkfs");
            self.calls
                .borrow_mut()
                .push(format!("mkfs {}", dev.display()));
            if *self.fail_mkfs.borrow() {
                return Err(io::Error::other("mkfs failed"));
            }
            Ok(())
        }
        fn mount(&self, dev: &Path, dir: &Path) -> io::Result<()> {
            self.check(&format!("mount {}", dir.display()));
            self.calls
                .borrow_mut()
                .push(format!("mount {} {}", dev.display(), dir.display()));
            self.table
                .borrow_mut()
                .insert(dir.to_path_buf(), dev.to_path_buf());
            if self.held_frozen.borrow().iter().any(|d| d == dev) {
                self.frozen.borrow_mut().push(dir.to_path_buf());
            }
            Ok(())
        }
        fn mount_ro(&self, dev: &Path, dir: &Path) -> io::Result<()> {
            self.check(&format!("mount-ro {}", dir.display()));
            self.calls
                .borrow_mut()
                .push(format!("mount-ro {} {}", dev.display(), dir.display()));
            self.table
                .borrow_mut()
                .insert(dir.to_path_buf(), dev.to_path_buf());
            Ok(())
        }
        fn source(&self, dir: &Path) -> io::Result<Option<PathBuf>> {
            Ok(self.table.borrow().get(dir).cloned())
        }
        fn umount(&self, dir: &Path) -> io::Result<()> {
            self.check(&format!("umount {}", dir.display()));
            self.calls
                .borrow_mut()
                .push(format!("umount {}", dir.display()));
            if *self.busy.borrow() {
                return Err(io::Error::other("target is busy"));
            }
            self.table
                .borrow_mut()
                .remove(dir)
                .map(|_| ())
                .ok_or_else(|| io::Error::other("not mounted"))
        }
        fn freeze(&self, dir: &Path) -> io::Result<()> {
            assert!(
                self.table.borrow().contains_key(dir),
                "froze {} which is not a mount",
                dir.display()
            );
            self.calls
                .borrow_mut()
                .push(format!("freeze {}", dir.display()));
            self.frozen.borrow_mut().push(dir.to_path_buf());
            Ok(())
        }
        fn thaw(&self, dir: &Path) -> io::Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("thaw {}", dir.display()));
            if *self.fail_thaw.borrow() {
                return Err(io::Error::other("device gone"));
            }
            // As the real call: a thaw of a file system not frozen is
            // EINVAL, wrapped with the mount point (no raw number left).
            let mut frozen = self.frozen.borrow_mut();
            if !frozen.iter().any(|d| d == dir) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("thaw {}: Invalid argument (os error 22)", dir.display()),
                ));
            }
            frozen.retain(|d| d != dir);
            if let Some(dev) = self.table.borrow().get(dir) {
                self.held_frozen.borrow_mut().retain(|d| d != dev);
            }
            Ok(())
        }
        fn in_use(&self, dev: &Path) -> io::Result<bool> {
            Ok(self.held_frozen.borrow().iter().any(|d| d == dev)
                || self.table.borrow().values().any(|d| d == dev))
        }
    }

    type TestPool = BlkPool<StoreBlkd, FakeMounts>;

    /// Audit 2026-11-09, spool files a killed process left (its guards
    /// never ran) stayed for good.  The first spool of a process in a
    /// directory removes those of processes that are gone, and leaves a
    /// running process's and anything else.
    #[test]
    fn spool_files_of_a_process_that_is_gone_are_swept() {
        let spool = tempfile::tempdir().unwrap();
        // A process id that is not running: one past the kernel's limit.
        let max: u32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .map_or(4_194_304, |s| s.trim().parse().unwrap());
        let gone = max + 1;
        let stale = [
            spool.path().join(format!("recv-{gone}-0-1.blks")),
            spool.path().join(format!("send-{gone}-1-2.blks")),
        ];
        // A running process's (pid 1), and a file that is no spool file.
        let alive = spool.path().join("send-1-0-3.blks");
        let other = spool.path().join(format!("notes-{gone}-0-1.blks"));
        for f in stale.iter().chain([&alive, &other]) {
            std::fs::write(f, vec![0u8; 4096]).unwrap();
        }
        let p: TestPool = BlkPool::with(
            StoreBlkd::new(),
            FakeMounts::default(),
            "/mnt/taso",
            spool.path(),
        );
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        drop(p.sender().send(&a, None, Lsn::new(2)).unwrap());
        let left: Vec<_> = stale.iter().filter(|f| f.exists()).collect();
        assert!(left.is_empty(), "left in the spool: {left:?}");
        assert!(alive.exists() && other.exists());
        assert_eq!(spool_pid("recv-12-3-4.blks"), Some(12));
        assert_eq!(spool_pid("recv-12-3.blks"), None);
        assert_eq!(spool_pid("recv-x-3-4.blks"), None);
    }

    /// Audit 2026-11-09, a destroy took the branch (and its name) first
    /// and then its Seals; cut short after that, it left the Seals with no
    /// name to reach them, and the retry answered "nothing there".  Cut
    /// short after each step, a retry finishes it and nothing is left.
    #[test]
    fn a_destroy_cut_short_at_any_step_is_finished_by_a_retry() {
        for cut in 0..3 {
            let p = pool();
            let a = ds("taso/v-a");
            p.create(&a).unwrap();
            for n in [2u8, 4, 6] {
                p.layers(&a)
                    .snapshot(Lsn::new(n as u64), h(n))
                    .unwrap()
                    .run()
                    .unwrap();
            }
            let g = p.guid(&a).unwrap().unwrap();
            let chain: Vec<LayerId> = {
                let mut d = p.blkd.lock().unwrap();
                let b = d.find("taso/v-a").unwrap().unwrap();
                let mut v = vec![b];
                let mut cur = d.info(b).unwrap().parent;
                while let Some(l) = cur {
                    v.push(l);
                    cur = d.info(l).unwrap().parent;
                }
                v
            };
            assert_eq!(chain.len(), 5, "the branch, three Seals, the root");
            p.blkd.lock().unwrap().fail_unseal_after = Some(cut);
            assert!(Pool::destroy(&p, &a, g).is_err(), "cut short after {cut}");
            p.blkd.lock().unwrap().fail_unseal_after = None;
            assert_eq!(
                p.guid(&a).unwrap(),
                Some(g),
                "cut short after {cut}: the name still reaches what is left"
            );
            assert!(Pool::destroy(&p, &a, g).unwrap(), "the retry finds it");
            let left: Vec<LayerId> = {
                let mut d = p.blkd.lock().unwrap();
                chain
                    .iter()
                    .copied()
                    .filter(|l| d.info(*l).is_ok())
                    .collect()
            };
            assert!(left.is_empty(), "cut short after {cut}: {left:?} are left");
            assert!(!Pool::destroy(&p, &a, g).unwrap(), "nothing there now");
        }
    }

    /// Audit 2026-11-09, the mount root was kept as written, and a mount
    /// point is matched against mountinfo as text: a root given as
    /// `/mnt//taso`, `/mnt/./taso/` or through a symlink read every
    /// mounted Vessel as not mounted.  The pool keeps the root as the
    /// kernel lists it.
    #[test]
    fn a_mount_root_written_any_way_names_the_mount_points_the_kernel_lists() {
        let spool = tempfile::tempdir().unwrap();
        let mk = |root: &str| -> TestPool {
            BlkPool::with(StoreBlkd::new(), FakeMounts::default(), root, spool.path())
        };
        for root in ["/mnt//taso/./x", "/mnt/taso/x/", "/mnt/taso/x"] {
            // As text: that is how mountinfo is matched (`Path`'s own
            // comparison would call these equal).
            assert_eq!(
                mk(root).mountpoint(&ds("taso/v-1")).to_str(),
                Some("/mnt/taso/x/taso/v-1"),
                "{root}"
            );
        }
        // Through a symlink: the path it leads to.
        let real = tempfile::tempdir().unwrap();
        let link = spool.path().join("link");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();
        let p = mk(link.to_str().unwrap());
        let want = std::fs::canonicalize(real.path()).unwrap().join("taso/v-1");
        assert_eq!(p.mountpoint(&ds("taso/v-1")), want);
        // And what mountinfo lists for it is found.
        let mi = format!(
            "90 22 259:3 / {} rw,relatime shared:50 - ext4 /dev/ublkb3 rw\n",
            want.display()
        );
        assert_eq!(
            mount_source(&mi, &p.mountpoint(&ds("taso/v-1"))),
            Some("/dev/ublkb3".into())
        );
    }

    /// The maturity review (`blk.rs:707-719`): a received stream was
    /// spooled under the default umask.  Its file is 0600, and a spool
    /// directory made here 0700.
    #[test]
    fn a_spooled_stream_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let tmp = tempfile::tempdir().unwrap();
        let spool = tmp.path().join("made/spool");
        let p: TestPool =
            BlkPool::with(StoreBlkd::new(), FakeMounts::default(), "/mnt/taso", &spool);
        let f = p.spool_in(&mut &[7u8; 4096][..]).unwrap();
        assert_eq!(mode(&f.0), 0o600);
        assert_eq!(mode(&spool), 0o700);
    }

    fn pool() -> TestPool {
        let spool = tempfile::tempdir().unwrap().keep();
        BlkPool::with(StoreBlkd::new(), FakeMounts::default(), "/mnt/taso", spool)
    }

    fn ds(n: &str) -> Dataset {
        Dataset::new(n).unwrap()
    }

    fn h(b: u8) -> HashVal {
        HashVal::from_bytes([b; 32])
    }

    fn calls(p: &TestPool) -> Vec<String> {
        std::mem::take(&mut *p.mounts.calls.borrow_mut())
    }

    #[test]
    fn tags_round_trip_and_other_tags_are_not_ours() {
        let t = tag(Lsn::new(7), h(9));
        assert_eq!(untag(&t), Some((Lsn::new(7), h(9))));
        assert_eq!(untag(&t[..39]), None);
        assert_eq!(untag(b""), None);
    }

    #[test]
    fn mountinfo_is_read_for_the_exact_mount_point() {
        let mi = "\
22 1 252:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw
90 22 259:3 / /mnt/taso/taso/v-1 rw,relatime shared:50 - ext4 /dev/ublkb3 rw
91 22 259:4 / /mnt/taso/taso/v-1/sub rw - ext4 /dev/ublkb4 rw
92 22 0:50 / /mnt/with\\040space rw - tmpfs tmp\\040fs rw
93 90 259:9 / /mnt/taso/taso/v-1 rw - ext4 /dev/ublkb9 rw
";
        assert_eq!(
            mount_source(mi, Path::new("/mnt/taso/taso/v-1")),
            Some("/dev/ublkb9".into()),
            "the last mount on top wins"
        );
        assert_eq!(
            mount_source(mi, Path::new("/mnt/with space")),
            Some("tmp fs".into())
        );
        assert_eq!(
            mount_source(mi, Path::new("/mnt/taso/taso")),
            None,
            "a directory under / is not a mount point"
        );
        assert_eq!(mount_source(mi, Path::new("/")), Some("/dev/vda2".into()));
    }

    #[test]
    fn create_makes_a_formatted_mounted_void_born_dataset() {
        let p = pool();
        let a = ds("taso/v-a");
        let info = p.create(&a).unwrap();
        assert_eq!(info.mountpoint, Some(PathBuf::from("/mnt/taso/taso/v-a")));
        assert_eq!((info.origin, info.parent), (None, None));
        let dev = {
            let mut d = p.blkd.lock().unwrap();
            let b = d.find("taso/v-a").unwrap().unwrap();
            d.info(b).unwrap().dev.unwrap()
        };
        assert_eq!(
            calls(&p),
            [
                format!("mkfs {}", dev.display()),
                format!("mount {} /mnt/taso/taso/v-a", dev.display())
            ]
        );
        assert!(p.layers(&a).list().unwrap().is_empty());
        assert!(p.create(&a).is_err(), "a dataset is created once");
        assert_eq!(p.info(&ds("taso/none")).unwrap(), None);
    }

    #[test]
    fn a_failed_create_leaves_nothing_to_adopt() {
        let p = pool();
        *p.mounts.fail_mkfs.borrow_mut() = true;
        assert!(p.create(&ds("taso/v-a")).is_err());
        assert_eq!(
            p.info(&ds("taso/v-a")).unwrap(),
            None,
            "no half-made dataset"
        );
        *p.mounts.fail_mkfs.borrow_mut() = false;
        p.create(&ds("taso/v-a")).unwrap();
    }

    /// With a daemon that gives connections of their own, no attach, mkfs,
    /// mount or unmount runs while the shared connection is held: another
    /// Vessel's call (a fork's info, an open's list) never waits on a
    /// child's attach and mount (the fork probe, the test VM, 2026-10-29).
    #[test]
    fn nothing_holds_the_shared_connection_across_a_mount() {
        let spool = tempfile::tempdir().unwrap().keep();
        let p = BlkPool::with(
            SharedBlkd(Arc::new(Mutex::new(StoreBlkd::new()))),
            FakeMounts::default(),
            "/mnt/taso",
            spool,
        );
        let shared = p.blkd.clone();
        *p.mounts.probe.borrow_mut() = Some(Box::new(move || shared.try_lock().is_err()));
        let (a, c) = (ds("taso/v-a"), ds("taso/v-c"));
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        Pool::clone(&p, &a, Lsn::new(2), h(2), &c).unwrap();
        p.mounts.table.borrow_mut().remove(&p.mountpoint(&c));
        p.ensure_mounted(&c).unwrap();
        drop(p.seal_view(&a, Lsn::new(2)).unwrap());
        let made = std::mem::take(&mut *p.mounts.calls.borrow_mut());
        for (want, at) in [
            ("mkfs ", ""),
            ("mount ", " /mnt/taso/taso/v-c"),
            ("mount-ro ", ""),
            ("umount ", ""),
        ] {
            assert!(
                made.iter().any(|m| m.starts_with(want) && m.ends_with(at)),
                "{want} ran: {made:?}"
            );
        }
        assert_eq!(*p.mounts.held.borrow(), Vec::<String>::new());
    }

    #[test]
    fn snapshots_freeze_only_their_own_mount_and_list_in_order() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        calls(&p);
        let mut l = p.layers(&a);
        l.snapshot(Lsn::new(2), h(2)).unwrap().run().unwrap();
        l.snapshot(Lsn::new(5), h(5)).unwrap().run().unwrap();
        assert_eq!(
            calls(&p),
            [
                "freeze /mnt/taso/taso/v-a",
                "thaw /mnt/taso/taso/v-a",
                "freeze /mnt/taso/taso/v-a",
                "thaw /mnt/taso/taso/v-a"
            ]
        );
        assert_eq!(
            l.list().unwrap(),
            [(Lsn::new(2), h(2)), (Lsn::new(5), h(5))]
        );
        assert!(l.snapshot(Lsn::new(5), h(6)).is_err(), "one layer per lsn");
        assert_eq!(l.list().unwrap().len(), 2);
    }

    #[test]
    fn a_mountpoint_mounted_from_elsewhere_is_never_frozen() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.mounts
            .table
            .borrow_mut()
            .insert("/mnt/taso/taso/v-a".into(), "/dev/sda1".into());
        calls(&p);
        assert!(p.layers(&a).snapshot(Lsn::new(2), h(2)).is_err());
        assert!(calls(&p).is_empty(), "no freeze, no seal");
        assert!(p.layers(&a).list().unwrap().is_empty());
    }

    #[test]
    fn the_thaw_runs_when_the_seal_fails() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        calls(&p);
        p.blkd.lock().unwrap().fail_seal = true;
        assert!(p.layers(&a).snapshot(Lsn::new(2), h(2)).is_err());
        assert_eq!(
            calls(&p),
            ["freeze /mnt/taso/taso/v-a", "thaw /mnt/taso/taso/v-a"]
        );
        assert!(p.mounts.frozen.borrow().is_empty());
    }

    #[test]
    fn a_failed_thaw_is_named_even_when_the_seal_failed_too() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        // Thaw alone fails: the Seal is made and its thaw handed back
        // (bite 2), whose run returns the error, not a false success.
        *p.mounts.fail_thaw.borrow_mut() = true;
        let thaw = p.layers(&a).snapshot(Lsn::new(2), h(2)).unwrap();
        let e = thaw.run().unwrap_err().to_string();
        assert!(e.contains("device gone"), "{e}");
        // Both fail: one error names both and the mount that is still frozen.
        p.blkd.lock().unwrap().fail_seal = true;
        let e = p
            .layers(&a)
            .snapshot(Lsn::new(3), h(3))
            .unwrap_err()
            .to_string();
        assert!(e.contains("seal failed"), "{e}");
        assert!(e.contains("device gone"), "{e}");
        assert!(e.contains("/mnt/taso/taso/v-a is still frozen"), "{e}");
    }

    #[test]
    fn an_unmounted_branch_is_sealed_without_a_freeze() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.mounts.table.borrow_mut().clear(); // as after a reboot
        calls(&p);
        p.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        assert!(calls(&p).is_empty());
        assert_eq!(p.layers(&a).list().unwrap(), [(Lsn::new(2), h(2))]);
    }

    #[test]
    fn clones_carry_origin_and_parent() {
        let p = pool();
        let (a, c) = (ds("taso/v-a"), ds("taso/v-c"));
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(4), h(4))
            .unwrap()
            .run()
            .unwrap();
        assert!(
            Pool::clone(&p, &a, Lsn::new(2), h(9), &c).is_err(),
            "bound to another record"
        );
        assert!(
            Pool::clone(&p, &a, Lsn::new(3), h(3), &c).is_err(),
            "no such layer"
        );
        assert_eq!(p.info(&c).unwrap(), None, "refusals make nothing");
        calls(&p);
        let info = Pool::clone(&p, &a, Lsn::new(2), h(2), &c).unwrap();
        assert_eq!(
            info.origin.as_deref(),
            Some(a.seal_snapshot(Lsn::new(2)).as_str())
        );
        assert_eq!(info.parent, Some(h(2)));
        assert_eq!(info.origin_seal(), Some((a.clone(), Lsn::new(2))));
        let mounted = calls(&p);
        assert_eq!(mounted.len(), 1, "mounted, not formatted: {mounted:?}");
        assert!(mounted[0].starts_with("mount ") && mounted[0].ends_with(" /mnt/taso/taso/v-c"));
        assert!(
            p.layers(&c).list().unwrap().is_empty(),
            "a clone has no layers of its own"
        );
        p.layers(&c)
            .snapshot(Lsn::new(3), h(33))
            .unwrap()
            .run()
            .unwrap();
        assert_eq!(
            p.info(&c).unwrap().unwrap().origin_seal(),
            Some((a.clone(), Lsn::new(2))),
            "own Seals do not change the origin"
        );
        assert_eq!(
            p.layers(&a).list().unwrap().len(),
            2,
            "the source keeps its layers"
        );
        assert!(
            Pool::clone(&p, &a, Lsn::new(2), h(2), &c).is_err(),
            "a target is made once"
        );
    }

    #[test]
    fn destroy_drops_orphans_and_refuses_layers_that_carry_clones() {
        let p = pool();
        let (a, c) = (ds("taso/v-a"), ds("taso/v-c"));
        p.create(&a).unwrap();
        let mut l = p.layers(&a);
        l.snapshot(Lsn::new(2), h(2)).unwrap().run().unwrap();
        l.snapshot(Lsn::new(4), h(4)).unwrap().run().unwrap();
        l.destroy(Lsn::new(9)).unwrap(); // absent: fine
        Pool::clone(&p, &a, Lsn::new(2), h(2), &c).unwrap();
        assert!(l.destroy(Lsn::new(2)).is_err(), "the clone stands on it");
        assert_eq!(l.list().unwrap().len(), 2);
    }

    #[test]
    fn the_open_takes_an_orphan_from_under_its_branch_and_the_rollback_counts_it() {
        // F1, 2026-10-28: a Seal's layer taken, its record never accepted.
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        let mut l = p.layers(&a);
        write0(&p, &a, 1);
        l.snapshot(Lsn::new(2), h(2)).unwrap().run().unwrap();
        write0(&p, &a, 2);
        l.snapshot(Lsn::new(5), h(5)).unwrap().run().unwrap(); // the orphan
        calls(&p);
        assert!(
            l.destroy(Lsn::new(5)).is_err(),
            "while running: refused at once, nothing unmounted"
        );
        assert!(calls(&p).is_empty());
        l.destroy_orphan(Lsn::new(5)).unwrap();
        assert_eq!(
            l.list().unwrap(),
            [(Lsn::new(2), h(2))],
            "the orphan is gone"
        );
        assert_eq!(block0(&p, &a), 1, "reads as the Seal at lsn 2");
        let c = calls(&p);
        assert_eq!(c[0], "umount /mnt/taso/taso/v-a", "{c:?}");
        assert!(c[1].starts_with("mount "), "remounted: {c:?}");
        l.rollback(Lsn::new(2), h(2)).unwrap();
        assert_eq!(
            l.discarded_blocks(),
            Some(1),
            "the orphan's block, lost as a reset's would be, is named (D93 (i))"
        );
        l.snapshot(Lsn::new(7), h(7)).unwrap().run().unwrap();
        assert_eq!(l.list().unwrap().len(), 2, "Seals go on as before");
    }

    // ── P4 file 4b-0: Seal views and destroying a dataset ───────────

    #[test]
    fn a_seal_view_is_a_read_only_throwaway_branch_gone_when_dropped() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(3), h(3))
            .unwrap()
            .run()
            .unwrap();
        assert!(p.seal_view(&a, Lsn::new(9)).is_err(), "no such Seal");
        calls(&p);
        let view = p.seal_view(&a, Lsn::new(3)).unwrap();
        assert_eq!(view.path(), Path::new("/mnt/taso/.views/taso/v-a.view-3"));
        let (vb, dev) = {
            let mut d = p.blkd.lock().unwrap();
            let vb = d
                .find("taso/v-a.view-3")
                .unwrap()
                .expect("the view's branch");
            (vb, d.info(vb).unwrap().dev.unwrap())
        };
        assert_eq!(
            calls(&p),
            [format!(
                "mount-ro {} /mnt/taso/.views/taso/v-a.view-3",
                dev.display()
            )]
        );
        // While the view is open the dataset cannot be destroyed.
        let g = p.guid(&a).unwrap().unwrap();
        assert!(
            Pool::destroy(&p, &a, g).is_err(),
            "the view stands on its Seal"
        );
        drop(view);
        assert_eq!(calls(&p), ["umount /mnt/taso/.views/taso/v-a.view-3"]);
        let mut d = p.blkd.lock().unwrap();
        assert_eq!(
            d.find("taso/v-a.view-3").unwrap(),
            None,
            "the branch is dropped"
        );
        assert!(d.info(vb).is_err());
    }

    /// The same daemon and mounts as `p`, as a new Warden process sees
    /// them after a crash: no view counted (review fix G-a).
    fn after_a_crash(p: &TestPool) -> TestPool {
        BlkPool {
            views: Arc::default(),
            ..Clone::clone(p)
        }
    }

    /// Audit 2026-11-09, a Seal view a killed Warden left (its branch and
    /// mount stay; the new process counts no view) kept its dataset from
    /// being destroyed for good: an attempt's leftover /candidate, a
    /// purged Vessel's dataset.  The destroy takes it down.  A view this
    /// process holds still refuses, and so does another kind's.
    #[test]
    fn a_view_left_by_a_killed_warden_does_not_block_destroy() {
        let p = pool();
        let a = ds("taso/a-1");
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(1), h(1))
            .unwrap()
            .run()
            .unwrap();
        // A view in use by this process refuses.
        let held = p.seal_view(&a, Lsn::new(1)).unwrap();
        let g = p.guid(&a).unwrap().unwrap();
        assert!(Pool::destroy(&p, &a, g).is_err(), "a view in use");
        // The process dies holding it.
        std::mem::forget(held);
        let p = after_a_crash(&p);
        // A genesis's view, held by a process that is alive (pid 1).
        let gen = BlkPool {
            pid: 1,
            ..after_a_crash(&p).for_genesis()
        };
        let gview = gen.seal_view(&a, Lsn::new(1)).unwrap();
        assert!(Pool::destroy(&p, &a, g).is_err(), "a genesis's view");
        drop(gview);
        let r = Pool::destroy(&p, &a, g);
        assert!(
            matches!(r, Ok(true)),
            "the killed Warden's view kept the dataset: {r:?}"
        );
        assert_eq!(p.guid(&a).unwrap(), None);
        let names: Vec<String> = p
            .blkd
            .lock()
            .unwrap()
            .names()
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(
            names.iter().all(|n| !n.starts_with("taso/a-1")),
            "{names:?}"
        );
    }

    /// Audit 2026-11-09, two taso-genesis processes viewing one Seal at
    /// once used one name: the second took the first's view for a
    /// crash's and took it down under it.  A genesis view's name carries
    /// its process; a view of a process that is gone is still a leftover.
    #[test]
    fn two_genesis_processes_never_take_down_each_others_views() {
        let warden = pool();
        let a = ds("taso/v-a");
        warden.create(&a).unwrap();
        warden
            .layers(&a)
            .snapshot(Lsn::new(3), h(3))
            .unwrap()
            .run()
            .unwrap();
        let process = |pid: u32| {
            BlkPool {
                views: Arc::default(),
                pid,
                ..Clone::clone(&warden)
            }
            .for_genesis()
        };
        // Two running processes (pids 1 and this test's).
        let first = process(1);
        let second = process(std::process::id());
        let held = first.seal_view(&a, Lsn::new(3)).unwrap();
        calls(&warden);
        let other = second.seal_view(&a, Lsn::new(3)).unwrap();
        let c = calls(&warden);
        assert!(
            !c.iter().any(|c| c.starts_with("umount ")),
            "the first genesis's view was taken down under it: {c:?}"
        );
        assert_ne!(held.path(), other.path());
        drop(other);
        // A genesis killed holding a view: a later one takes it down.
        std::mem::forget(held);
        let gone: u32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .map_or(4_194_304, |s| s.trim().parse().unwrap())
            + 1;
        assert!(!second.left_over(&a, "taso/v-a.gview-1-3"));
        assert!(second.left_over(&a, &format!("taso/v-a.gview-{gone}-3")));
        assert!(!second.left_over(&a, "taso/v-a.view-3"), "the Warden's");
        assert!(warden.left_over(&a, "taso/v-a.view-3"));
        assert!(!warden.left_over(&a, "taso/v-a.viewer-3"));
    }

    #[test]
    fn a_view_left_by_a_crash_is_taken_down_first() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(3), h(3))
            .unwrap()
            .run()
            .unwrap();
        std::mem::forget(p.seal_view(&a, Lsn::new(3)).unwrap());
        let p = after_a_crash(&p);
        calls(&p);
        let view = p.seal_view(&a, Lsn::new(3)).unwrap();
        let c = calls(&p);
        assert_eq!(c[0], "umount /mnt/taso/.views/taso/v-a.view-3", "{c:?}");
        assert!(c[1].starts_with("mount-ro "));
        drop(view);
    }

    /// Review fix G-a: two users of one Seal's view at once (two verifier
    /// attempts on one verifier Template, p4-verify.sh case 11).  Before
    /// the fix the second took the first's view for a crash's: it
    /// unmounted it under the first (SIGBUS in a running verifier) and
    /// then failed, its branch name taken.
    #[test]
    fn two_users_of_one_seal_share_its_view_and_the_last_takes_it_down() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(3), h(3))
            .unwrap()
            .run()
            .unwrap();
        calls(&p);
        let first = p.seal_view(&a, Lsn::new(3)).unwrap();
        assert_eq!(calls(&p).len(), 1, "one mount");
        // A clone is how the Warden's users hold the pool.
        let second = Clone::clone(&p).seal_view(&a, Lsn::new(3)).unwrap();
        assert_eq!(second.path(), first.path());
        assert_eq!(
            calls(&p),
            Vec::<String>::new(),
            "shared: no umount, no second mount"
        );
        drop(first);
        assert_eq!(calls(&p), Vec::<String>::new(), "the second still reads it");
        assert!(
            p.blkd
                .lock()
                .unwrap()
                .find("taso/v-a.view-3")
                .unwrap()
                .is_some(),
            "its branch stays"
        );
        let third = p.seal_view(&a, Lsn::new(3)).unwrap();
        drop(second);
        drop(third);
        assert_eq!(calls(&p), ["umount /mnt/taso/.views/taso/v-a.view-3"]);
        assert_eq!(
            p.blkd.lock().unwrap().find("taso/v-a.view-3").unwrap(),
            None,
            "the last user dropped the branch"
        );
        // And a new view is made again from nothing.
        drop(p.seal_view(&a, Lsn::new(3)).unwrap());
        let c = calls(&p);
        assert!(
            c[0].starts_with("mount-ro ") && c[1].starts_with("umount "),
            "{c:?}"
        );
    }

    /// Review fix S1: taso-genesis and the Warden, two processes over one
    /// daemon, view the same Seal at once (a genesis from a Vessel's Seal
    /// while the Warden nominates it).  Each has its own count, so with
    /// one name the genesis took the Warden's view for a crash's and
    /// unmounted it under its user.
    #[test]
    fn a_genesis_and_the_warden_never_take_down_each_others_views() {
        let warden = pool();
        let a = ds("taso/v-a");
        warden.create(&a).unwrap();
        warden
            .layers(&a)
            .snapshot(Lsn::new(3), h(3))
            .unwrap()
            .run()
            .unwrap();
        let held = warden.seal_view(&a, Lsn::new(3)).unwrap();
        // Another process: the same daemon and mounts, its own count.
        let genesis = BlkPool {
            views: Arc::default(),
            pid: 1,
            ..Clone::clone(&warden)
        }
        .for_genesis();
        calls(&warden);
        let g = genesis.seal_view(&a, Lsn::new(3)).unwrap();
        let c = calls(&warden);
        assert!(
            !c.iter().any(|c| c.starts_with("umount ")),
            "the Warden's view unmounted under it: {c:?}"
        );
        assert_eq!(c.len(), 1, "one mount: {c:?}");
        assert!(
            c[0].starts_with("mount-ro ") && c[0].ends_with("/taso/v-a.gview-1-3"),
            "{c:?}"
        );
        assert_eq!(g.path(), Path::new("/mnt/taso/.views/taso/v-a.gview-1-3"));
        drop(g);
        assert_eq!(
            calls(&warden),
            ["umount /mnt/taso/.views/taso/v-a.gview-1-3"]
        );
        assert!(
            warden
                .blkd
                .lock()
                .unwrap()
                .find("taso/v-a.view-3")
                .unwrap()
                .is_some(),
            "the Warden's view stands"
        );
        drop(held);
        assert_eq!(calls(&warden), ["umount /mnt/taso/.views/taso/v-a.view-3"]);
    }

    /// The test VM at fd7199d, p4-verify case 11: two attempts' /candidate
    /// datasets were destroyed at once; one destroy listed the names, the
    /// other's branch went, and the first failed on it ("no layer L155"),
    /// leaving its dataset for the next start.  A branch that goes while
    /// destroy looks stands on nothing: the destroy goes on.  One that is
    /// still there and unreadable is still an error.
    #[test]
    fn destroy_goes_on_when_another_branch_goes_while_it_looks() {
        let p = pool();
        let (a, b) = (ds("taso/a-1"), ds("taso/a-2"));
        p.create(&a).unwrap();
        p.create(&b).unwrap();
        let gone = p.blkd.lock().unwrap().find("taso/a-2").unwrap().unwrap();
        assert!(Pool::destroy(&p, &b, gone.get()).unwrap());
        // The other destroy's listing still has it.
        p.blkd
            .lock()
            .unwrap()
            .ghosts
            .push(("taso/a-2".into(), gone));
        let g = p.guid(&a).unwrap().unwrap();
        assert!(Pool::destroy(&p, &a, g).unwrap(), "a is destroyed");
        assert_eq!(p.guid(&a).unwrap(), None);
    }

    #[test]
    fn destroy_takes_a_dataset_and_its_own_layers_by_guid() {
        let p = pool();
        let (a, c) = (ds("taso/v-a"), ds("taso/v-c"));
        assert_eq!(p.guid(&a).unwrap(), None);
        assert!(!Pool::destroy(&p, &a, 1).unwrap(), "nothing to destroy");
        p.create(&a).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(4), h(4))
            .unwrap()
            .run()
            .unwrap();
        let g = p.guid(&a).unwrap().unwrap();
        // A clone on one of its layers: refused, nothing touched.
        Pool::clone(&p, &a, Lsn::new(2), h(2), &c).unwrap();
        calls(&p);
        assert!(Pool::destroy(&p, &a, g).is_err());
        assert!(calls(&p).is_empty(), "nothing unmounted");
        assert_eq!(p.layers(&a).list().unwrap().len(), 2);
        // The clone goes first (it has no layers of its own), then a.
        let gc = p.guid(&c).unwrap().unwrap();
        assert!(Pool::destroy(&p, &c, gc).unwrap());
        assert_eq!(p.layers(&a).list().unwrap().len(), 2, "a's layers stay");
        assert!(
            Pool::destroy(&p, &a, g + 1).is_err(),
            "another guid: refused"
        );
        let layers: Vec<LayerId> = {
            let mut d = p.blkd.lock().unwrap();
            let b = d.find("taso/v-a").unwrap().unwrap();
            let mut v = Vec::new();
            let mut cur = d.info(b).unwrap().parent;
            while let Some(l) = cur {
                v.push(l);
                cur = d.info(l).unwrap().parent;
            }
            v
        };
        assert_eq!(layers.len(), 3, "two Seals and the root");
        assert!(Pool::destroy(&p, &a, g).unwrap());
        {
            let mut d = p.blkd.lock().unwrap();
            for l in &layers {
                assert!(d.info(*l).is_err(), "layer {l} is dropped");
            }
        }
        assert_eq!(p.info(&a).unwrap(), None);
        assert!(calls(&p).contains(&"umount /mnt/taso/taso/v-a".to_string()));
        // Every layer it made is gone: only the store's own state is left.
        let mut d = p.blkd.lock().unwrap();
        assert!(d.names().unwrap().is_empty());
        drop(d);
        // A new dataset of the same name has another guid.
        p.create(&a).unwrap();
        assert_ne!(p.guid(&a).unwrap(), Some(g));
    }

    /// Soak, the test VM 2026-11-08: a Warden killed mid-Seal left two
    /// Vessels frozen; their agents waited in the kernel, unkillable, and
    /// every later start refused (its sweep could not remove them).  The
    /// start now thaws, first: the frozen one is thawed and named; one
    /// mounted but not frozen (EINVAL) and one not mounted are left alone;
    /// nothing outside the root is touched.
    #[test]
    fn a_start_thaws_what_a_dead_warden_left_frozen() {
        let p = pool();
        let (a, b, c) = (ds("taso/v-a"), ds("taso/v-b"), ds("taso/v-c"));
        for d in [&a, &b, &c] {
            p.create(d).unwrap();
        }
        p.mounts.freeze(&p.mountpoint(&a)).unwrap();
        p.mounts.table.borrow_mut().remove(&p.mountpoint(&c));
        calls(&p);
        assert_eq!(
            p.thaw_left_frozen(&ds("taso")).unwrap(),
            vec![p.mountpoint(&a)]
        );
        assert!(p.mounts.frozen.borrow().is_empty(), "thawed");
        assert_eq!(
            calls(&p),
            ["thaw /mnt/taso/taso/v-a", "thaw /mnt/taso/taso/v-b"],
            "a thawed; b asked and found not frozen; c not mounted"
        );
        // A thaw that fails otherwise is an error, naming the mount.
        p.mounts.freeze(&p.mountpoint(&b)).unwrap();
        *p.mounts.fail_thaw.borrow_mut() = true;
        let e = p.thaw_left_frozen(&ds("taso")).unwrap_err().to_string();
        assert!(e.contains("thawing /mnt/taso/taso/v-"), "{e}");
    }

    /// C3-n.  In a container the dead Warden's mounts went with it, but a
    /// file system it left frozen stays in the kernel, mounted nowhere,
    /// holding its device.  The start finds it by the device in use, mounts
    /// it at its mount point (the same file system, frozen), thaws it and
    /// unmounts it; one not mounted whose device is free is left alone.
    #[test]
    fn a_start_thaws_what_a_dead_wardens_container_left_frozen_and_unmounted() {
        let p = pool();
        let (a, b) = (ds("taso/v-a"), ds("taso/v-b"));
        for d in [&a, &b] {
            p.create(d).unwrap();
        }
        let dev_a = p.mounts.source(&p.mountpoint(&a)).unwrap().unwrap();
        // a: frozen, then its container gone; b: unmounted, its device free.
        p.mounts.freeze(&p.mountpoint(&a)).unwrap();
        p.mounts.table.borrow_mut().remove(&p.mountpoint(&a));
        p.mounts.frozen.borrow_mut().clear();
        p.mounts.held_frozen.borrow_mut().push(dev_a.clone());
        p.mounts.table.borrow_mut().remove(&p.mountpoint(&b));
        calls(&p);
        assert_eq!(
            p.thaw_left_frozen(&ds("taso")).unwrap(),
            vec![p.mountpoint(&a)]
        );
        assert!(
            p.mounts.held_frozen.borrow().is_empty(),
            "a's device let go"
        );
        assert!(!p.mounts.in_use(&dev_a).unwrap());
        assert_eq!(
            p.mounts.source(&p.mountpoint(&a)).unwrap(),
            None,
            "unmounted again"
        );
        assert_eq!(
            calls(&p),
            [
                format!("mount {} /mnt/taso/taso/v-a", dev_a.display()),
                "thaw /mnt/taso/taso/v-a".to_string(),
                "umount /mnt/taso/taso/v-a".to_string(),
            ],
            "a released; b left alone"
        );
    }

    /// The kernel's side, through the real [`System`] (as root, on a loop
    /// device with the Vessels' ext4): a thaw of a file system not frozen
    /// is an error of kind `InvalidInput`, which `thaw_left_frozen` takes
    /// as "not frozen"; frozen, the thaw goes through.  The test VM at 1ef7531:
    /// the fake said EINVAL by number, the real call by kind only, and
    /// every start refused.  Skipped without root, losetup or mkfs.ext4.
    #[test]
    fn the_real_thaw_of_a_file_system_not_frozen_is_invalid_input() {
        let root = std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
            s.lines()
                .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(1) == Some("0"))
        });
        let has = |c: &str| {
            Command::new("sh")
                .args(["-c", &format!("command -v {c}")])
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !root || !has("losetup") || !has("mkfs.ext4") {
            eprintln!("skipped: needs root, losetup and mkfs.ext4");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("img");
        std::fs::File::create(&img)
            .unwrap()
            .set_len(32 << 20)
            .unwrap();
        let out = |args: &[&str]| {
            let o = Command::new(args[0]).args(&args[1..]).output().unwrap();
            assert!(
                o.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        let lo = PathBuf::from(out(&["losetup", "-f", "--show", img.to_str().unwrap()]));
        System.mkfs(&lo).unwrap();
        let mnt = dir.path().join("mnt");
        System.mount(&lo, &mnt).unwrap();
        let not_frozen = System.thaw(&mnt);
        System.freeze(&mnt).unwrap();
        let frozen = System.thaw(&mnt);
        System.umount(&mnt).unwrap();
        let _ = Command::new("losetup").arg("-d").arg(&lo).status();
        assert_eq!(
            not_frozen.map_err(|e| e.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
        assert!(frozen.is_ok(), "{frozen:?}");
    }

    #[test]
    fn ensure_mounted_reattaches_after_a_restart() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        p.blkd.lock().unwrap().devs.clear(); // the daemon restarted: devices are lazy
        p.mounts.table.borrow_mut().clear();
        calls(&p);
        let dev = p.ensure_mounted(&a).unwrap();
        assert_eq!(
            calls(&p),
            [format!("mount {} /mnt/taso/taso/v-a", dev.display())]
        );
        assert_eq!(p.ensure_mounted(&a).unwrap(), dev);
        assert!(calls(&p).is_empty(), "already mounted: nothing to do");
    }

    #[test]
    fn guids_follow_the_binding_and_names_parse() {
        assert_eq!(guid(Lsn::new(3), h(1)), guid(Lsn::new(3), h(1)));
        assert_ne!(guid(Lsn::new(3), h(1)), guid(Lsn::new(4), h(1)));
        assert_ne!(guid(Lsn::new(3), h(1)), guid(Lsn::new(3), h(2)));
        let a = ds("taso/v-a");
        assert_eq!(
            parse_seal_name(&a.seal_snapshot(Lsn::new(7))),
            Some((a, Lsn::new(7)))
        );
        assert_eq!(parse_seal_name("taso/v-a@other-7"), None);
        assert_eq!(parse_seal_name("taso/v-a"), None);
    }

    #[test]
    fn snapshots_children_and_owner_uids() {
        let mounts = tempfile::tempdir().unwrap();
        let p = BlkPool::with(
            StoreBlkd::new(),
            FakeMounts::default(),
            mounts.path(),
            mounts.path().join("spool"),
        );
        let (a, c) = (ds("taso/vessels/v-a"), ds("taso/vessels/v-c"));
        p.create(&a).unwrap();
        p.create(&c).unwrap();
        p.create(&ds("taso/other")).unwrap();
        p.create(&ds("taso/vessels/v-a/deeper")).unwrap();
        p.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        let snap = p.snapshot(&a, Lsn::new(2)).unwrap().unwrap();
        assert_eq!(
            (snap.name(), snap.guid, snap.seal_hash),
            (
                a.seal_snapshot(Lsn::new(2)),
                guid(Lsn::new(2), h(2)),
                Some(h(2))
            )
        );
        assert_eq!(p.snapshot(&a, Lsn::new(3)).unwrap(), None);
        assert_eq!(p.snapshot(&ds("taso/none"), Lsn::new(2)).unwrap(), None);
        assert_eq!(
            p.children(&ds("taso/vessels")).unwrap(),
            [a.clone(), c.clone()],
            "direct children only"
        );
        // owner_uids walks the mounted tree (here a plain directory).
        let mp = p.mountpoint(&a);
        std::fs::create_dir_all(mp.join("d")).unwrap();
        std::fs::write(mp.join("d/f"), b"x").unwrap();
        let me = std::fs::metadata(&mp)
            .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
            .unwrap();
        assert_eq!(
            p.owner_uids(&a).unwrap().into_iter().collect::<Vec<_>>(),
            [me]
        );
    }

    /// Audit 2026-11-09, A2: the Warden's start walks every Vessel's tree
    /// for its owners.  Walked by absolute path, a tree an agent nested
    /// past PATH_MAX failed the walk with ENAMETOOLONG, and the Warden
    /// refused to start until someone removed the tree by hand.
    #[test]
    fn owner_uids_walks_a_tree_deeper_than_path_max() {
        use rustix::fs::{mkdirat, openat, Mode, OFlags};
        let mounts = tempfile::tempdir().unwrap();
        let p = BlkPool::with(
            StoreBlkd::new(),
            FakeMounts::default(),
            mounts.path(),
            mounts.path().join("spool"),
        );
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        let mp = p.mountpoint(&a);
        std::fs::create_dir_all(&mp).unwrap();
        // 3000 levels of "a": a path of 6000 bytes, past PATH_MAX (4096).
        // Two branches at the top, so the walk also has to come back up.
        let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut at = openat(rustix::fs::CWD, &mp, dir, Mode::empty()).unwrap();
        mkdirat(&at, "b", Mode::from_raw_mode(0o755)).unwrap();
        std::fs::write(mp.join("b/f"), b"x").unwrap();
        for _ in 0..3000 {
            mkdirat(&at, "a", Mode::from_raw_mode(0o755)).unwrap();
            at = openat(&at, "a", dir, Mode::empty()).unwrap();
        }
        let me = std::fs::metadata(&mp)
            .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
            .unwrap();
        let walked = p.owner_uids(&a);
        // tempdir's own removal walks by path too: take the tree down
        // from the bottom, by descriptor, before anything can panic.
        for _ in 0..3000 {
            at = openat(&at, "..", dir, Mode::empty()).unwrap();
            rustix::fs::unlinkat(&at, "a", rustix::fs::AtFlags::REMOVEDIR).unwrap();
        }
        assert_eq!(walked.unwrap().into_iter().collect::<Vec<_>>(), [me]);
    }

    /// A stream of `to`, from node `src` (incremental from `from`).
    fn sent(src: &TestPool, d: &Dataset, from: Option<&str>, to: Lsn) -> Vec<u8> {
        let mut out = Vec::new();
        io::copy(&mut src.sender().send(d, from, to).unwrap(), &mut out).unwrap();
        out
    }

    #[test]
    fn seals_travel_between_nodes_by_send_and_receive() {
        let (na, nb) = (pool(), pool());
        let (a, c) = (ds("taso/v-a"), ds("taso/v-c"));
        na.create(&a).unwrap();
        write0(&na, &a, 1);
        na.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        write0(&na, &a, 2);
        na.layers(&a)
            .snapshot(Lsn::new(5), h(5))
            .unwrap()
            .run()
            .unwrap();

        // Full, then incremental, as rebirth does.
        let g = nb
            .receive(
                &a,
                None,
                (Lsn::new(2), h(2)),
                &mut &sent(&na, &a, None, Lsn::new(2))[..],
            )
            .unwrap();
        assert_eq!(g, guid(Lsn::new(2), h(2)));
        assert_eq!(block0(&nb, &a), 1);
        let inc = sent(&na, &a, Some(&a.seal_snapshot(Lsn::new(2))), Lsn::new(5));
        nb.receive(
            &a,
            Some((Lsn::new(2), h(2))),
            (Lsn::new(5), h(5)),
            &mut &inc[..],
        )
        .unwrap();
        assert_eq!(block0(&nb, &a), 2);
        assert_eq!(nb.layers(&a).list().unwrap(), na.layers(&a).list().unwrap());
        // Again: already there, bound: returns the guid, changes nothing.
        assert_eq!(
            nb.receive(
                &a,
                Some((Lsn::new(2), h(2))),
                (Lsn::new(5), h(5)),
                &mut io::empty()
            )
            .unwrap(),
            guid(Lsn::new(5), h(5))
        );
        assert!(
            nb.receive(
                &a,
                Some((Lsn::new(2), h(2))),
                (Lsn::new(5), h(6)),
                &mut io::empty()
            )
            .is_err(),
            "bound to another record"
        );

        // A clone of a's first Seal, received as a clone on the other node.
        Pool::clone(&na, &a, Lsn::new(2), h(2), &c).unwrap();
        write0(&na, &c, 9);
        na.layers(&c)
            .snapshot(Lsn::new(3), h(33))
            .unwrap()
            .run()
            .unwrap();
        let first = sent(&na, &c, Some(&a.seal_snapshot(Lsn::new(2))), Lsn::new(3));
        let base = CloneBase {
            dataset: a.clone(),
            seal: Lsn::new(2),
            hash: h(2),
            guid: guid(Lsn::new(2), h(2)),
        };
        let wrong = CloneBase {
            guid: 1,
            ..base.clone()
        };
        assert!(
            nb.receive_clone(&c, &wrong, (Lsn::new(3), h(33)), &mut &first[..])
                .is_err(),
            "base guid checked"
        );
        assert_eq!(nb.info(&c).unwrap(), None);
        nb.receive_clone(&c, &base, (Lsn::new(3), h(33)), &mut &first[..])
            .unwrap();
        assert_eq!(block0(&nb, &c), 9);
        assert_eq!(
            nb.info(&c).unwrap().unwrap().origin_seal(),
            Some((a.clone(), Lsn::new(2)))
        );
        assert!(
            std::fs::read_dir(&nb.spool).unwrap().next().is_none(),
            "the spool is left empty"
        );
        assert!(
            std::fs::read_dir(&na.spool).unwrap().next().is_none(),
            "the spool is left empty"
        );
    }

    /// Audit 2026-11-06, finding 3: a receive interrupted after it made
    /// the target's branch (a Warden crash; taso-blkd lives on, or a flush
    /// made the branch durable) leaves a branch without the Seal.  The
    /// retry finishes it, full or clone, whether the branch holds nothing
    /// yet or part of the stream (mid-import, or all of it before the
    /// Seal).  It is taken as an interrupted receive only if it is exactly
    /// that: no Seal at all, not attached, standing on a root Seal (full)
    /// or on the stated base (clone).  Anything else is still refused.
    #[test]
    fn an_interrupted_receive_is_finished_by_its_retry() {
        let src = pool();
        let (a, c) = (ds("taso/v-a"), ds("taso/v-c"));
        src.create(&a).unwrap();
        write0(&src, &a, 7);
        src.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        Pool::clone(&src, &a, Lsn::new(2), h(2), &c).unwrap();
        write0(&src, &c, 9);
        src.layers(&c)
            .snapshot(Lsn::new(3), h(3))
            .unwrap()
            .run()
            .unwrap();
        let full = sent(&src, &a, None, Lsn::new(2));
        let inc = sent(&src, &c, Some(&a.seal_snapshot(Lsn::new(2))), Lsn::new(3));
        let base = CloneBase {
            dataset: a.clone(),
            seal: Lsn::new(2),
            hash: h(2),
            guid: guid(Lsn::new(2), h(2)),
        };
        for partial in [false, true] {
            let to = pool();
            // What the full receive had made: a root Seal, the named
            // branch on it, maybe some of the stream's blocks.
            {
                let mut d = to.blkd.lock().unwrap();
                let root = d.root().unwrap();
                let b = d.branch(root, a.as_str()).unwrap();
                if partial {
                    d.store.write(b, 0, &[0x55; 4096], false).unwrap();
                }
                d.flush().unwrap();
            }
            to.receive(&a, None, (Lsn::new(2), h(2)), &mut &full[..])
                .unwrap_or_else(|e| panic!("full, partial={partial}: {e}"));
            assert_eq!(block0(&to, &a), 7);
            // And the clone's, on the base it states.
            {
                let mut d = to.blkd.lock().unwrap();
                let src_b = d.find(a.as_str()).unwrap().unwrap();
                let (layer, _) = seal_at(&mut *d, src_b, Lsn::new(2)).unwrap().unwrap();
                let b = d.branch(layer, c.as_str()).unwrap();
                if partial {
                    d.store.write(b, 0, &[0x55; 4096], false).unwrap();
                }
                d.flush().unwrap();
            }
            to.receive_clone(&c, &base, (Lsn::new(3), h(3)), &mut &inc[..])
                .unwrap_or_else(|e| panic!("clone, partial={partial}: {e}"));
            assert_eq!(block0(&to, &c), 9);
            assert_eq!(
                to.info(&c).unwrap().unwrap().origin_seal(),
                Some((a.clone(), Lsn::new(2)))
            );
        }

        // Not an interrupted receive: refused, and left as it was.
        let to = pool();
        // A dataset with a Seal of its own (another Vessel's, say).
        to.create(&a).unwrap();
        write0(&to, &a, 1);
        to.layers(&a)
            .snapshot(Lsn::new(1), h(1))
            .unwrap()
            .run()
            .unwrap();
        assert!(to
            .receive(&a, None, (Lsn::new(2), h(2)), &mut &full[..])
            .is_err());
        assert_eq!(block0(&to, &a), 1);
        // A clone target standing on another base than the one stated.
        {
            let mut d = to.blkd.lock().unwrap();
            let root = d.root().unwrap();
            d.branch(root, c.as_str()).unwrap();
        }
        assert!(to
            .receive_clone(&c, &base, (Lsn::new(3), h(3)), &mut &inc[..])
            .is_err());
        // A full target attached (in use).
        let to = pool();
        {
            let mut d = to.blkd.lock().unwrap();
            let root = d.root().unwrap();
            let b = d.branch(root, a.as_str()).unwrap();
            d.attach(b).unwrap();
        }
        assert!(to
            .receive(&a, None, (Lsn::new(2), h(2)), &mut &full[..])
            .is_err());
    }

    #[test]
    fn a_bad_stream_received_leaves_nothing() {
        let (na, nb) = (pool(), pool());
        let a = ds("taso/v-a");
        na.create(&a).unwrap();
        write0(&na, &a, 1);
        na.layers(&a)
            .snapshot(Lsn::new(2), h(2))
            .unwrap()
            .run()
            .unwrap();
        write0(&na, &a, 2);
        na.layers(&a)
            .snapshot(Lsn::new(5), h(5))
            .unwrap()
            .run()
            .unwrap();
        let full = sent(&na, &a, None, Lsn::new(2));
        assert!(nb
            .receive(
                &a,
                None,
                (Lsn::new(2), h(2)),
                &mut &full[..full.len() - 1][..]
            )
            .is_err());
        assert_eq!(nb.info(&a).unwrap(), None, "no half-received dataset");
        nb.receive(&a, None, (Lsn::new(2), h(2)), &mut &full[..])
            .unwrap();
        let inc = sent(&na, &a, Some(&a.seal_snapshot(Lsn::new(2))), Lsn::new(5));
        let mut bad = inc.clone();
        bad[20] ^= 1;
        assert!(nb
            .receive(
                &a,
                Some((Lsn::new(2), h(2))),
                (Lsn::new(5), h(5)),
                &mut &bad[..]
            )
            .is_err());
        assert_eq!(
            nb.layers(&a).list().unwrap(),
            [(Lsn::new(2), h(2))],
            "no Seal from a bad stream"
        );
        assert_eq!(block0(&nb, &a), 1, "and none of its blocks");
        nb.receive(
            &a,
            Some((Lsn::new(2), h(2))),
            (Lsn::new(5), h(5)),
            &mut &inc[..],
        )
        .unwrap();
        assert_eq!(block0(&nb, &a), 2);
    }

    /// The bytes of block 0 of the dataset's branch, through the store.
    fn block0(p: &TestPool, a: &Dataset) -> u8 {
        let d = p.blkd.lock().unwrap();
        let b = d.store.find(a.as_str()).unwrap().unwrap();
        let mut buf = vec![0u8; 4096];
        d.store.read(b, 0, &mut buf).unwrap();
        buf[0]
    }

    fn write0(p: &TestPool, a: &Dataset, v: u8) {
        let mut d = p.blkd.lock().unwrap();
        let b = d.store.find(a.as_str()).unwrap().unwrap();
        d.store.write(b, 0, &[v; 4096], false).unwrap();
    }

    /// Ten Seal layers on a new dataset (layer `n` holds `n` in block 0,
    /// bound to `h(n)`), then the writes of a turn that did not end (99).
    fn ten_layers(p: &TestPool, a: &Dataset) {
        p.create(a).unwrap();
        let mut l = p.layers(a);
        for n in 1..=10u8 {
            write0(p, a, n);
            l.snapshot(Lsn::new(n.into()), h(n)).unwrap().run().unwrap();
        }
        write0(p, a, 99);
    }

    fn ends(upto: u8) -> Vec<(Lsn, HashVal)> {
        (1..=upto).map(|n| (Lsn::new(n.into()), h(n))).collect()
    }

    /// Whether the dataset's branch has a device.
    fn attached(p: &TestPool, a: &Dataset) -> bool {
        let mut d = p.blkd.lock().unwrap();
        let b = d.find(a.as_str()).unwrap().unwrap();
        d.info(b).unwrap().dev.is_some()
    }

    #[test]
    fn back_to_leaves_the_newest_section_end_and_a_dataset_ready_to_receive() {
        use std::io::Read as _;
        let p = pool();
        let a = ds("taso/v-a");
        ten_layers(&p, &a);
        // The section from Seal 8 to Seal 9, made while layer 9 is there.
        let mut section = Vec::new();
        crate::ship::Sender::send(
            &p.sender(),
            &a,
            Some(&a.seal_snapshot(Lsn::new(8))),
            Lsn::new(9),
        )
        .unwrap()
        .read_to_end(&mut section)
        .unwrap();
        assert!(attached(&p, &a));

        // The bucket's sections end at Seals 1 to 8.
        let (stays, discarded) = p.back_to(&a, &ends(8)).unwrap();
        assert_eq!(stays, Some((Lsn::new(8), h(8))));
        assert_eq!(
            discarded, 3,
            "one block each: layers 9 and 10 and the write after Seal 10 (D93)"
        );
        assert_eq!(
            p.layers(&a).list().unwrap(),
            ends(8),
            "layers 9 and 10 are gone"
        );
        assert_eq!(block0(&p, &a), 8, "the files of Seal 8");
        assert!(!attached(&p, &a), "out of use");
        // Again: nothing more to do, the same answer.
        assert_eq!(p.back_to(&a, &ends(8)).unwrap(), (stays, 0));

        // The next section is received onto it.
        p.receive(
            &a,
            Some((Lsn::new(8), h(8))),
            (Lsn::new(9), h(9)),
            &mut &section[..],
        )
        .unwrap();
        assert_eq!(p.layers(&a).list().unwrap(), ends(9));
        assert_eq!(block0(&p, &a), 9);
    }

    #[test]
    fn back_to_keeps_a_layer_below_the_one_it_stops_at_and_takes_all_if_none_is_an_end() {
        let p = pool();
        let a = ds("taso/v-a");
        ten_layers(&p, &a);
        // Sections end at Seals 1 to 6 and at 8: Seal 7 has none of its
        // own (the section of 8 covers it).  Its layer is below 8: it stays.
        let mut some = ends(6);
        some.push((Lsn::new(8), h(8)));
        assert_eq!(
            p.back_to(&a, &some).unwrap(),
            (Some((Lsn::new(8), h(8))), 3)
        );
        assert_eq!(p.layers(&a).list().unwrap(), ends(8));

        // No section ends at a layer it has: every layer goes, and the
        // dataset stands on what it was born on.
        assert_eq!(
            p.back_to(&a, &[(Lsn::new(11), h(11))]).unwrap(),
            (None, 8),
            "the eight layers left"
        );
        assert_eq!(p.layers(&a).list().unwrap(), vec![]);
        assert!(!attached(&p, &a));
    }

    /// The newest layer is a section's end: no layer goes, and what was
    /// written after it is discarded and counted.
    #[test]
    fn back_to_the_newest_layer_discards_and_counts_what_was_written_after_it() {
        let p = pool();
        let a = ds("taso/v-a");
        ten_layers(&p, &a);
        assert_eq!(
            p.back_to(&a, &ends(10)).unwrap(),
            (Some((Lsn::new(10), h(10))), 1)
        );
        assert_eq!(p.layers(&a).list().unwrap(), ends(10));
        assert_eq!(block0(&p, &a), 10, "the files of Seal 10");
    }

    #[test]
    fn back_to_refuses_and_changes_nothing() {
        let p = pool();
        let a = ds("taso/v-a");
        ten_layers(&p, &a);
        let untouched = |p: &TestPool| {
            assert_eq!(p.layers(&a).list().unwrap(), ends(10));
            assert_eq!(block0(p, &a), 99, "the turn's writes are still there");
            assert!(attached(p, &a));
        };

        // The layer at an end's lsn is bound to another record: this is
        // not the dataset those sections belong to.
        let mut other = ends(7);
        other.push((Lsn::new(8), h(80)));
        let e = p.back_to(&a, &other).unwrap_err().to_string();
        assert!(e.contains("bound to another record"), "{e}");
        untouched(&p);

        // A fork stands on layer 9, which would go.
        let child = ds("taso/v-b");
        Pool::clone(&p, &a, Lsn::new(9), h(9), &child).unwrap();
        let e = p.back_to(&a, &ends(8)).unwrap_err().to_string();
        assert!(e.contains("taso/v-b stands on taso/v-a's layer"), "{e}");
        untouched(&p);
        // Layer 9 itself may stay: then nothing the fork stands on goes.
        assert_eq!(
            p.back_to(&a, &ends(9)).unwrap(),
            (Some((Lsn::new(9), h(9))), 2)
        );
        assert_eq!(p.layers(&a).list().unwrap(), ends(9));
    }

    /// The pool asks taso-blkd what its start found: the log's id, as 32
    /// hex digits of the store's own id (D102).
    #[test]
    fn the_pool_asks_what_the_daemons_start_found() {
        let p = pool();
        let r = p.recovered().unwrap();
        let want: String = p
            .blkd
            .lock()
            .unwrap()
            .store
            .id()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(r.id, want);
        assert_eq!((r.cut, r.set_aside), (0, None));
    }

    #[test]
    fn rollback_discards_what_came_after_the_newest_layer_and_remounts() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        let mut l = p.layers(&a);
        write0(&p, &a, 1);
        l.snapshot(Lsn::new(2), h(2)).unwrap().run().unwrap();
        write0(&p, &a, 2);
        calls(&p);
        assert_eq!(l.discarded_blocks(), None, "nothing rolled back yet");
        l.rollback(Lsn::new(2), h(2)).unwrap();
        assert_eq!(block0(&p, &a), 1, "back to the layer");
        assert_eq!(
            l.discarded_blocks(),
            Some(1),
            "the one block written after the Seal is what the reset discarded (D93 (i))"
        );
        let c = calls(&p);
        assert_eq!(c.len(), 2, "{c:?}");
        assert_eq!(c[0], "umount /mnt/taso/taso/v-a");
        assert!(
            c[1].starts_with("mount ") && c[1].ends_with(" /mnt/taso/taso/v-a"),
            "{c:?}"
        );
        assert_eq!(l.list().unwrap(), [(Lsn::new(2), h(2))], "the layer stays");
        assert_eq!(p.info(&a).unwrap().unwrap().origin, None);
    }

    #[test]
    fn rollback_refuses_and_changes_nothing() {
        let p = pool();
        let a = ds("taso/v-a");
        p.create(&a).unwrap();
        let mut l = p.layers(&a);
        l.snapshot(Lsn::new(2), h(2)).unwrap().run().unwrap();
        l.snapshot(Lsn::new(4), h(4)).unwrap().run().unwrap();
        write0(&p, &a, 9);
        calls(&p);
        assert!(l
            .rollback(Lsn::new(2), h(2))
            .unwrap_err()
            .to_string()
            .contains("later layer"));
        assert!(
            l.rollback(Lsn::new(4), h(5)).is_err(),
            "bound to another record"
        );
        assert!(l.rollback(Lsn::new(3), h(3)).is_err(), "no such layer");
        *p.mounts.busy.borrow_mut() = true;
        assert!(l.rollback(Lsn::new(4), h(4)).is_err(), "busy mount");
        *p.mounts.busy.borrow_mut() = false;
        p.mounts
            .table
            .borrow_mut()
            .insert("/mnt/taso/taso/v-a".into(), "/dev/sda1".into());
        assert!(
            l.rollback(Lsn::new(4), h(4)).is_err(),
            "mounted from elsewhere"
        );
        assert_eq!(block0(&p, &a), 9, "nothing was discarded");
        assert!(
            calls(&p).iter().all(|c| c.starts_with("umount")),
            "only the refused unmount was tried"
        );
    }

    // ── Vessels on the block log ────────────────────────────────────

    fn host(dir: &Path) -> Host<TestPool> {
        Host {
            coord: Arc::new(Coordinator::open(dir.join("coord.redb")).unwrap()),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: dir.join("state"),
            warden: WardenId::new(1),
        }
    }

    fn seal<L: Layers>(v: &mut Vessel<L>, turn: u64) -> Position {
        v.seal(
            StreamCut::EMPTY,
            Verdict::Clean,
            Lsn::new(0),
            TurnId::new(turn),
        )
        .unwrap()
        .seal
    }

    /// Finding 8 (D&D 8 (a), 2026-11-27), on the block log: a Warden
    /// killed between naming a void birth's branch and making its file
    /// system left the branch, attached, with no file system.  The next
    /// birth destroys it (detached, dropped with its root) and makes the
    /// dataset again, file system and all.
    #[test]
    fn a_branch_left_unformatted_by_a_killed_birth_is_made_again() {
        let tmp = tempfile::tempdir().unwrap();
        let host = host(tmp.path());
        let ns = Namespace::from_bytes([1; 16]);
        let dataset = host.dataset_for(taso_core::record::vessel_id(ns, b"user-1"));
        // `create` up to its mkfs, then killed.
        let (left, root) = {
            let mut d = host.pool.blkd.lock().unwrap();
            let root = d.root().unwrap();
            let b = d.branch(root, dataset.as_str()).unwrap();
            d.flush().unwrap();
            d.attach(b).unwrap();
            (b, root)
        };
        calls(&host.pool);
        let (_, how) = host.ensure(ns, b"user-1").unwrap();
        assert!(matches!(how, crate::vessel::Ensured::Born));
        let mut d = host.pool.blkd.lock().unwrap();
        let now = d.find(dataset.as_str()).unwrap().unwrap();
        assert_ne!(now, left, "another branch");
        assert!(
            d.info(left).is_err() && d.info(root).is_err(),
            "the old branch and its root are gone"
        );
        let dev = d.info(now).unwrap().dev.unwrap();
        drop(d);
        let mp = host.pool.mountpoint(&dataset);
        assert_eq!(
            calls(&host.pool),
            [
                format!("mkfs {}", dev.display()),
                format!("mount {} {}", dev.display(), mp.display())
            ],
            "the new branch has its file system"
        );
    }

    #[test]
    fn vessels_are_born_sealed_forked_and_reopened_on_the_block_log() {
        let tmp = tempfile::tempdir().unwrap();
        let host = host(tmp.path());
        let ns = Namespace::from_bytes([1; 16]);
        let (mut v, _) = host.ensure(ns, b"user-1").unwrap();
        let birth = v.seal_birth().unwrap().seal;
        let s1 = seal(&mut v, 1);
        let layers = host.pool.layers(v.dataset()).list().unwrap();
        assert_eq!(
            layers,
            [(birth.lsn, birth.hash), (s1.lsn, s1.hash)],
            "a block-log Seal per Seal record"
        );

        crate::vessel::tests::ship_all(&host, v.id());
        let child = host.fork(&v, s1, b"child-1").unwrap();
        let info = host.pool.info(child.dataset()).unwrap().unwrap();
        assert_eq!(
            (info.origin_seal(), info.parent),
            (Some((v.dataset().clone(), s1.lsn)), Some(s1.hash))
        );
        drop(child);

        let id = v.id();
        drop(v);
        let (mut v, _) = host.open(id).unwrap(); // the lineage and layer checks pass on the block log
        assert_eq!(v.last_seal(), Some(s1));

        // A Vessel rollback goes back to the last Seal's blocks.
        write0(&host.pool, v.dataset(), 7);
        assert_eq!(v.rollback().unwrap(), Some(s1));
        assert_eq!(
            block0(&host.pool, v.dataset()),
            0,
            "the write after the last Seal is gone"
        );
    }

    /// S-c (soak 2026-11-13): a Vessel's old Seal is folded on the block
    /// log; it leaves the list, the Vessel reads the same, and the newest
    /// Seal (its branch on it) and a Seal a fork stands on stay.
    #[test]
    fn an_old_seal_is_folded_and_the_newest_and_a_forked_one_stay() {
        let tmp = tempfile::tempdir().unwrap();
        let host = host(tmp.path());
        let ns = Namespace::from_bytes([1; 16]);
        let (mut v, _) = host.ensure(ns, b"user-1").unwrap();
        let birth = v.seal_birth().unwrap().seal;
        write0(&host.pool, v.dataset(), 7);
        let s1 = seal(&mut v, 1);
        let s2 = seal(&mut v, 2);
        let s3 = seal(&mut v, 3);
        let mut layers = host.pool.layers(v.dataset());
        assert!(
            !layers.fold(s3.lsn).unwrap(),
            "the newest: its branch stands on it"
        );
        crate::vessel::tests::ship_all(&host, v.id());
        let child = host.fork(&v, s2, b"child-1").unwrap();
        assert!(!layers.fold(s2.lsn).unwrap(), "a fork stands on it");
        assert!(layers.fold(s1.lsn).unwrap());
        assert!(layers.fold(birth.lsn).unwrap());
        assert!(!layers.fold(s1.lsn).unwrap(), "no longer there");
        assert_eq!(
            layers.list().unwrap(),
            [(s2.lsn, s2.hash), (s3.lsn, s3.hash)]
        );
        assert_eq!(
            block0(&host.pool, v.dataset()),
            7,
            "the Vessel reads the same"
        );
        assert_eq!(block0(&host.pool, child.dataset()), 7, "so does the fork");
        drop(child);
        let id = v.id();
        drop(v);
        let (v, _) = host.open(id).unwrap();
        assert_eq!(v.last_seal(), Some(s3));
    }

    #[test]
    fn a_vessel_and_its_fork_are_reborn_on_another_block_log_node() {
        use crate::pack::Packs;
        use crate::ship::LocalStore;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("store")).unwrap();
        let coord = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
        let node = |n: u64| Host {
            coord: coord.clone(),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: tmp.path().join(format!("node-{n}")),
            warden: WardenId::new(n),
        };
        let (a, b) = (node(1), node(2));
        let packs = |h: &Host<TestPool>, id| {
            Packs::new(
                LocalStore::new(tmp.path().join("store")),
                h.pool.sender(),
                "vessels",
                id,
            )
            .unwrap()
        };
        let ns = Namespace::from_bytes([3; 16]);

        // Node A: a Vessel with two published Seals, and a fork of the first.
        let (mut v, _) = a.ensure(ns, b"user").unwrap();
        let pa = packs(&a, v.id());
        let birth = v.seal_birth().unwrap().seal;
        v.publish_seal(
            &pa,
            &a.pool.snapshot(v.dataset(), birth.lsn).unwrap().unwrap(),
            None,
        )
        .unwrap();
        write0(&a.pool, v.dataset(), 1);
        let s1 = seal(&mut v, 1);
        v.publish_seal(
            &pa,
            &a.pool.snapshot(v.dataset(), s1.lsn).unwrap().unwrap(),
            None,
        )
        .unwrap();
        write0(&a.pool, v.dataset(), 2);
        let s2 = seal(&mut v, 2);
        v.publish_seal(
            &pa,
            &a.pool.snapshot(v.dataset(), s2.lsn).unwrap().unwrap(),
            None,
        )
        .unwrap();

        crate::vessel::tests::ship_all(&a, v.id());
        let mut child = a.fork(&v, s1, b"child").unwrap();
        let pc = packs(&a, child.id());
        let cb = child.seal_birth().unwrap().seal;
        let origin = a.pool.snapshot(v.dataset(), s1.lsn).unwrap().unwrap();
        child
            .publish_seal(
                &pc,
                &a.pool.snapshot(child.dataset(), cb.lsn).unwrap().unwrap(),
                Some(&origin),
            )
            .unwrap();
        write0(&a.pool, child.dataset(), 7);
        let c1 = seal(&mut child, 1);
        child
            .publish_seal(
                &pc,
                &a.pool.snapshot(child.dataset(), c1.lsn).unwrap().unwrap(),
                None,
            )
            .unwrap();

        // Node B: rebirth from the packs alone.
        let (w, r) = b.rebirth(v.id(), &packs(&b, v.id())).unwrap();
        assert_eq!(r.received, vec![birth.lsn, s1.lsn, s2.lsn]);
        assert_eq!(w.last_seal(), Some(s2));
        assert_eq!(
            block0(&b.pool, w.dataset()),
            2,
            "the state of the last Seal"
        );
        assert_eq!(
            b.pool.layers(w.dataset()).list().unwrap(),
            a.pool.layers(v.dataset()).list().unwrap()
        );

        let (wc, rc) = b.rebirth(child.id(), &packs(&b, child.id())).unwrap();
        assert_eq!(rc.received, vec![cb.lsn, c1.lsn]);
        assert_eq!(block0(&b.pool, wc.dataset()), 7);
        let info = b.pool.info(wc.dataset()).unwrap().unwrap();
        assert_eq!(
            (info.origin_seal(), info.parent),
            (Some((w.dataset().clone(), s1.lsn)), Some(s1.hash))
        );
    }

    // ── A node's block log loses Seal layers ────────────────────────
    //
    // What the Warden does on a node whose block log was cut back at a
    // group's end (taso-blkd's start after a record no longer verifies:
    // maturity review of e4a37b2, finding 1).  The Vessel's own log in
    // the state directory is whole.  The Warden finds the Vessel behind
    // its log and rebuilds it here from the bucket (P4 spec rev. 38, D99:
    // `Host::behind`, `Host::rebuild_here`).  The tests named `today_`
    // still say what the openers do before they use that step.

    use crate::coordinator::Coord as _;

    /// The block log's length with everything so far made durable.
    fn log_len(p: &TestPool) -> u64 {
        let mut d = p.blkd.lock().unwrap();
        d.store.flush().unwrap();
        d.store.stats().log_bytes
    }

    /// The node's block log loses everything past `len` (a group's end),
    /// and taso-blkd starts again on what is left: no device, no mount.
    fn lose_block_log_after(p: &TestPool, len: u64) {
        let mut d = p.blkd.lock().unwrap();
        let path = d._dir.path().join("log");
        // The store holds its log's lock: let it go before the file is cut.
        let spare = tempfile::tempdir().unwrap();
        let other = Store::create(&spare.path().join("log")).unwrap();
        drop(std::mem::replace(&mut d.store, other));
        let _ = std::fs::remove_file(d._dir.path().join("log.ckpt"));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len)
            .unwrap();
        let (store, rec) = Store::open(&path).unwrap();
        assert_eq!(
            rec.cut, 0,
            "cut at a group's end: the open finds a whole log"
        );
        d.store = store;
        d.devs.clear();
        p.mounts.table.borrow_mut().clear();
    }

    /// A Vessel of ten turns on one node: Seals 1 to 8 published to the
    /// bucket, 9 and 10 taken and not published.  Block 0 holds the turn's
    /// number.  Returns the node, the Vessel's id, its Seals by turn (0:
    /// the birth Seal) and the block log's length after each publish.
    struct TenTurns {
        tmp: tempfile::TempDir,
        coord: Arc<Coordinator>,
        pool: TestPool,
        id: taso_core::envelope::ChronicleId,
        dataset: Dataset,
        seals: Vec<Position>,
        len_after: Vec<u64>,
        /// The block log's length when the dataset was made and no Seal
        /// taken yet.
        len_born: u64,
        shipped_at_8: Position,
        /// The action held in turn 10, if the Vessel holds its effects
        /// ([`TenTurns::holding`]).
        held: Option<taso_core::record::OpId>,
    }

    impl TenTurns {
        fn node(&self, pool: TestPool) -> Host<TestPool> {
            Host {
                coord: self.coord.clone(),
                pool,
                root: ds("taso/vessels"),
                state_dir: self.tmp.path().join("node-1"),
                warden: WardenId::new(1),
            }
        }

        fn packs(
            &self,
            h: &Host<TestPool>,
        ) -> crate::pack::Packs<crate::ship::LocalStore, BlkSend<StoreBlkd>> {
            crate::pack::Packs::new(
                crate::ship::LocalStore::new(self.tmp.path().join("store")),
                h.pool.sender(),
                "vessels",
                self.id,
            )
            .unwrap()
        }

        fn new() -> Self {
            Self::with(false)
        }

        /// The same ten turns of a Vessel that holds its effects (as a
        /// fork does): in turn 10 its agent declares one action, which is
        /// held, and Seal 10 covers it.
        fn holding() -> Self {
            Self::with(true)
        }

        fn with(hold_in_turn_10: bool) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(tmp.path().join("store")).unwrap();
            let coord = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
            let pool = pool();
            let mut t = Self {
                tmp,
                coord,
                pool: Clone::clone(&pool),
                id: taso_core::envelope::ChronicleId::from_bytes([0; 16]),
                dataset: ds("taso/none"),
                seals: Vec::new(),
                len_after: Vec::new(),
                len_born: 0,
                shipped_at_8: Position {
                    lsn: Lsn::new(0),
                    hash: h(0),
                },
                held: None,
            };
            let a = t.node(pool);
            let (mut v, _) = a.ensure(Namespace::from_bytes([3; 16]), b"user").unwrap();
            t.id = v.id();
            t.dataset = v.dataset().clone();
            t.len_born = log_len(&a.pool);
            let packs = t.packs(&a);
            for turn in 0..=10u64 {
                let s = if turn == 0 {
                    v.seal_birth().unwrap().seal
                } else if turn == 10 && hold_in_turn_10 {
                    write0(&a.pool, v.dataset(), turn as u8);
                    let publisher = crate::pack::PackPublisher::new(
                        t.packs(&a),
                        t.coord.clone(),
                        WardenId::new(1),
                    );
                    let (mut fx, _) = crate::effects::Effects::open(
                        crate::effects::Mode::Hold,
                        Box::new(publisher),
                        &mut v,
                    )
                    .unwrap();
                    let asked = fx
                        .ask(
                            &mut v,
                            &crate::ledger::Declared {
                                provider: "mail".into(),
                                request: b"send the report of turn 10".to_vec(),
                                footprint: Vec::new(),
                                dispatch: taso_core::record::Dispatch::Immediate,
                                retry: taso_core::record::RetryPolicy::ProviderDeduplicated {
                                    key: b"turn-10".to_vec(),
                                },
                                consequence: taso_core::record::Consequence::Irreversible,
                                authority: b"user".to_vec(),
                            },
                        )
                        .unwrap();
                    let crate::effects::Asked::Held { op } = asked else {
                        panic!("a holding Vessel holds: {asked:?}");
                    };
                    t.held = Some(op);
                    // Seal 10 covers the held action (its ledger position).
                    let covered = crate::effects::ledger_pos(&v).unwrap();
                    v.seal(StreamCut::EMPTY, Verdict::Clean, covered, TurnId::new(turn))
                        .unwrap()
                        .seal
                } else {
                    write0(&a.pool, v.dataset(), turn as u8);
                    seal(&mut v, turn)
                };
                t.seals.push(s);
                if turn <= 8 {
                    let snap = a.pool.snapshot(v.dataset(), s.lsn).unwrap().unwrap();
                    v.publish_seal(&packs, &snap, None).unwrap();
                }
                t.len_after.push(log_len(&a.pool));
            }
            t.shipped_at_8 = t.coord.shipped(t.id).unwrap();
            assert!(t.shipped_at_8.lsn >= t.seals[8].lsn && t.shipped_at_8.lsn < t.seals[9].lsn);
            t
        }

        /// The node as the Warden finds it at its next start, its block
        /// log now ending at `len` (a group's end).  Nothing is opened.
        fn node_with_block_log_cut_at(&self, len: u64) -> Host<TestPool> {
            lose_block_log_after(&self.pool, len);
            self.node(after_a_crash(&self.pool))
        }

        /// The Seals of turns `turns`, as [`Host::behind`] lists them.
        fn seals_of(&self, turns: std::ops::RangeInclusive<usize>) -> Vec<Position> {
            self.seals[turns].to_vec()
        }

        /// What is in the state directory's parent beside the Vessel's
        /// own directory: the directories a rebuild kept.
        fn kept_aside(&self, node: &Host<TestPool>) -> Vec<std::path::PathBuf> {
            let own = node.dir_for(self.id);
            let mut out: Vec<_> = std::fs::read_dir(&node.state_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| *p != own)
                .collect();
            out.sort();
            out
        }

        /// The Warden starts again on the node whose block log now ends
        /// after turn `kept`'s publish, as a run does before its agent
        /// starts: the Vessel is behind its log, so it is rebuilt here
        /// from the bucket (D99), and its state is put at its last Seal.
        fn restart_with_block_log_cut_after(
            &self,
            kept: usize,
        ) -> (
            Host<TestPool>,
            Vessel<BlkLayers<StoreBlkd, FakeMounts>>,
            crate::rebirth::Rebuilt,
            crate::daemon::Settled,
        ) {
            let node = self.node_with_block_log_cut_at(self.len_after[kept]);
            let (mut v, rebuilt) = node
                .rebuild_here(self.id, &self.packs(&node), NO_LAYER)
                .unwrap();
            let settled = crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap();
            (node, v, rebuilt, settled)
        }
    }

    /// An agent's session on `v` declares one effect, with the real
    /// publisher (the log shipped, then the anchor advanced, before
    /// anything is released).  `Ok(())` if it was released, else why not.
    fn declare_an_effect(
        t: &TenTurns,
        node: &Host<TestPool>,
        v: &mut Vessel<BlkLayers<StoreBlkd, FakeMounts>>,
        call: u64,
    ) -> Result<(), String> {
        use taso_field::protocol::{EffectResult, Reply, Request, VERSION};
        let publisher =
            crate::pack::PackPublisher::new(t.packs(node), t.coord.clone(), WardenId::new(1));
        let (mut fx, _) =
            crate::effects::Effects::open(crate::effects::Mode::Dispatch, Box::new(publisher), v)
                .unwrap();
        let mut s = crate::field::Session::new(v, Verdict::Clean)
            .unwrap()
            .with_effects(&mut fx);
        s.handle(Request::Hello { version: VERSION });
        let request = format!("send {call}").into_bytes();
        match s.handle(Request::Effect {
            call,
            provider: "mail".into(),
            request: request.clone(),
            footprint: Vec::new(),
            retry: taso_core::record::RetryPolicy::ProviderDeduplicated { key: request },
            consequence: taso_core::record::Consequence::Irreversible,
            authority: b"user".to_vec(),
        }) {
            Reply::Effect {
                result: EffectResult::Released { .. },
                ..
            } => Ok(()),
            Reply::Effect {
                result: EffectResult::Refused { reason },
                ..
            } => Err(reason),
            other => Err(format!("{other:?}")),
        }
    }

    /// What a run does with a rebuilt Vessel before its agent starts, and
    /// what the agent is then told and finds: the last sealed turn and
    /// block 0 (the turn's number).
    fn told_and_files(
        node: &Host<TestPool>,
        t: &TenTurns,
        v: &mut Vessel<BlkLayers<StoreBlkd, FakeMounts>>,
    ) -> (Option<u64>, u8) {
        let settled = crate::daemon::settle_at(v, crate::vessel::BIRTH_TURN).unwrap();
        assert!(!settled.behind(), "the files are the last Seal's");
        let told = crate::field::Session::new(v, Verdict::Clean)
            .unwrap()
            .last_sealed_turn();
        (told, block0(&node.pool, &t.dataset))
    }

    /// No layer was received by a rebirth.
    const NO_LAYER: &dyn Fn(
        taso_core::envelope::ChronicleId,
        HashVal,
    ) -> Result<(), crate::vessel::VesselError> = &|_, _| Ok(());

    /// Case A: the layers lost are of Seals that were never shipped (9 and
    /// 10); the newest shipped Seal's layer (8) is still on the node.  The
    /// Warden rebuilds the Vessel at Seal 8 with nothing to receive, and
    /// the Vessel works again at once.
    #[test]
    fn a_node_that_lost_only_unshipped_seal_layers_is_rebuilt_at_the_newest_shipped_seal() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[8]);
        let s = &t.seals;

        // The look: Seals 9 and 10 are in the log and have no layer.
        let behind = node.behind(t.id).unwrap().expect("behind");
        assert_eq!(
            behind,
            crate::rebirth::Behind {
                no_dataset: false,
                without_layer: t.seals_of(9..=10),
            }
        );
        assert_eq!(behind.to_string().matches("lsn").count(), 1, "{behind}");

        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(
            r.discarded_blocks,
            Some(0),
            "the node had lost those layers already: nothing left to discard"
        );
        assert_eq!(r.behind, behind);
        assert_eq!(
            r.stood_on,
            Some(s[8]),
            "the dataset stood on Seal 8: nothing was received"
        );
        assert_eq!(r.reborn.dataset_at, Some(s[8]));
        assert_eq!(r.reborn.anchor, t.shipped_at_8);
        let (kept, head) = r.reborn.gap.expect("a gap");
        assert_eq!(kept, t.shipped_at_8, "kept up to the shipped anchor");
        assert!(head.lsn >= s[10].lsn, "the lost records keep their place");
        assert_eq!(r.reborn.missing_layers, vec![]);
        // The last Seal is the bucket's, and so is what the agent is told
        // and what its files are.
        assert_eq!(v.last_seal(), Some(s[8]));
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));

        // Nothing was deleted: the state directory the Vessel had is
        // beside the new one, with Seal 10's record in it.
        assert_eq!(t.kept_aside(&node), vec![r.kept.clone()]);
        let old = crate::chronicle::read_log(&r.kept).unwrap();
        assert!(old.iter().any(|f| f.envelope.lsn == s[10].lsn));
        let new = crate::chronicle::read_log(&node.dir_for(t.id)).unwrap();
        assert!(!new.iter().any(|f| f.envelope.lsn == s[10].lsn));

        // An effect is released in the very next turn (before the rebuild
        // it was refused until a later Seal shipped), and the next Seal
        // ships as a step from Seal 8.
        declare_an_effect(&t, &node, &mut v, 1).unwrap();
        let packs = t.packs(&node);
        write0(&node.pool, v.dataset(), 11);
        let s11 = seal(&mut v, 11);
        let snap = node.pool.snapshot(v.dataset(), s11.lsn).unwrap().unwrap();
        v.publish_seal(&packs, &snap, None).unwrap();
        assert!(t.coord.shipped(t.id).unwrap().lsn >= s11.lsn);

        // At its next start the Vessel is not behind, and nothing is
        // missing.
        drop(v);
        let node = t.node(after_a_crash(&t.pool));
        assert_eq!(node.behind(t.id).unwrap(), None);
        let (_, recovery) = node.open(t.id).unwrap();
        assert_eq!(recovery.missing_layers, vec![]);
    }

    /// Case B: the layers lost include Seals that were shipped (7 and 8,
    /// with the unshipped 9 and 10); the newest layer on the node is 6.
    /// The Warden receives the sections of Seals 7 and 8 onto it.  Before
    /// the rebuild this Vessel could never ship again.
    #[test]
    fn a_node_that_lost_a_shipped_seal_layer_receives_the_sections_after_the_newest_it_has() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[6]);
        let s = &t.seals;

        let behind = node.behind(t.id).unwrap().expect("behind");
        assert_eq!(behind.without_layer, t.seals_of(7..=10));
        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(r.stood_on, Some(s[6]), "sections 7 and 8 were received");
        assert_eq!(r.reborn.dataset_at, Some(s[8]));
        assert_eq!(r.reborn.missing_layers, vec![]);
        assert_eq!(v.last_seal(), Some(s[8]));
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
        for seal in &s[7..=8] {
            assert!(
                node.pool.snapshot(v.dataset(), seal.lsn).unwrap().is_some(),
                "the layer of the Seal at lsn {} is on the node again",
                seal.lsn.get()
            );
        }

        // It ships again: an effect, and the next two Seals.
        declare_an_effect(&t, &node, &mut v, 1).unwrap();
        let packs = t.packs(&node);
        for turn in 11..=12u64 {
            write0(&node.pool, v.dataset(), turn as u8);
            let sn = seal(&mut v, turn);
            let snap = node.pool.snapshot(v.dataset(), sn.lsn).unwrap().unwrap();
            v.publish_seal(&packs, &snap, None).unwrap();
            assert!(t.coord.shipped(t.id).unwrap().lsn >= sn.lsn);
        }
    }

    /// Case B found one start later, as a node that ran before the
    /// rebuild existed: Seals 11 and 12 were taken since and have layers,
    /// so the last Seal has its layer; but the Seal the last shipped
    /// section ends at (8) has none.  The third sign finds it.
    #[test]
    fn a_vessel_whose_last_shipped_seal_has_no_layer_is_behind_though_its_last_seal_has_one() {
        let t = TenTurns::new();
        // That older Warden's start: an open, and the state reset to the
        // newest layer left (Seal 6); then one more turn.  The reset is
        // done here by hand: today's start refuses it (C-a).
        let node = t.node_with_block_log_cut_at(t.len_after[6]);
        let s = &t.seals;
        let (mut v, _) = node.open(t.id).unwrap();
        node.pool
            .layers(v.dataset())
            .rollback(s[6].lsn, s[6].hash)
            .unwrap();
        write0(&node.pool, v.dataset(), 11);
        let s11 = seal(&mut v, 11);
        drop(v);
        let node = t.node(after_a_crash(&t.pool));
        let behind = node.behind(t.id).unwrap().expect("behind");
        assert_eq!(behind.without_layer, vec![s[8]]);

        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(r.stood_on, Some(s[6]));
        assert_eq!(v.last_seal(), Some(s[8]), "Seal 11 was never shipped");
        assert!(node.pool.snapshot(v.dataset(), s11.lsn).unwrap().is_none());
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// Case C: the dataset is not on the block log at all.  Every section
    /// is received.
    #[test]
    fn a_vessel_whose_dataset_is_gone_is_rebuilt_from_every_section() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[8]);
        let guid = node.pool.guid(&t.dataset).unwrap().unwrap();
        assert!(node.pool.destroy(&t.dataset, guid).unwrap());
        let s = &t.seals;

        let behind = node.behind(t.id).unwrap().expect("behind");
        assert!(behind.no_dataset);
        assert_eq!(behind.without_layer, t.seals_of(0..=10));
        assert!(
            behind.to_string().contains("not on the block log"),
            "{behind}"
        );

        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(r.discarded_blocks, None, "no dataset: nothing to discard");
        assert_eq!(r.stood_on, None, "every section was received");
        let want: Vec<Lsn> = s[..=8].iter().map(|p| p.lsn).collect();
        assert_eq!(r.reborn.received, want);
        assert_eq!(v.last_seal(), Some(s[8]));
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// Every Seal layer is lost and the dataset is still there, with no
    /// layer a section ends at: it is put back on what it was born on,
    /// and the first section, a full one, is received onto it.
    #[test]
    fn a_dataset_that_lost_every_seal_layer_receives_every_section_onto_what_it_was_born_on() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_born);
        let s = &t.seals;
        assert!(node.pool.info(&t.dataset).unwrap().is_some());

        let behind = node.behind(t.id).unwrap().expect("behind");
        assert!(!behind.no_dataset);
        assert_eq!(behind.without_layer, t.seals_of(0..=10));
        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(r.stood_on, None);
        assert_eq!(v.last_seal(), Some(s[8]));
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// V-b (a): a Seal that was never shipped is lost with the rest, even
    /// when its own layer survived (9 is there, 10 is not).
    #[test]
    fn an_unshipped_seal_whose_layer_survived_is_lost_with_the_rest() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[9]);
        let s = &t.seals;
        assert!(node.pool.snapshot(&t.dataset, s[9].lsn).unwrap().is_some());

        let behind = node.behind(t.id).unwrap().expect("behind");
        assert_eq!(behind.without_layer, vec![s[10]]);
        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(
            r.discarded_blocks,
            Some(1),
            "the one block of Seal 9's layer, said as discarded (D93)"
        );
        assert_eq!(r.stood_on, Some(s[8]));
        assert_eq!(v.last_seal(), Some(s[8]));
        assert!(
            node.pool.snapshot(&t.dataset, s[9].lsn).unwrap().is_none(),
            "the layer of Seal 9 was taken away"
        );
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// After a bucket outage a node holds layers of Seals that are in the
    /// shipped log and have no section of their own (9 and 10: the
    /// section of 11 covers them).  Such a layer below the one the
    /// dataset is put back at stays, and a rebirth accepts it (before
    /// rev. 38 it refused any layer no section ends at).
    #[test]
    fn a_layer_the_next_section_covers_is_no_obstacle_to_a_rebuild() {
        let t = TenTurns::new();
        let node = t.node(after_a_crash(&t.pool));
        let (mut v, _) = node.open(t.id).unwrap();
        crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap();
        let packs = t.packs(&node);
        let mut later = Vec::new();
        let mut len_after_11 = 0;
        for turn in 11..=12u64 {
            write0(&node.pool, v.dataset(), turn as u8);
            let sn = seal(&mut v, turn);
            let snap = node.pool.snapshot(v.dataset(), sn.lsn).unwrap().unwrap();
            v.publish_seal(&packs, &snap, None).unwrap();
            later.push(sn);
            if turn == 11 {
                len_after_11 = log_len(&node.pool);
            }
        }
        drop(v);
        // The layer of Seal 12 is lost; 9, 10 and 11 are here.
        let node = t.node_with_block_log_cut_at(len_after_11);
        let behind = node.behind(t.id).unwrap().expect("behind");
        assert_eq!(behind.without_layer, vec![later[1]]);

        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(r.stood_on, Some(later[0]), "onto Seal 11's layer");
        assert_eq!(v.last_seal(), Some(later[1]));
        assert!(
            node.pool
                .snapshot(&t.dataset, t.seals[9].lsn)
                .unwrap()
                .is_some(),
            "the layer of Seal 9 stays"
        );
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(12), 12));
    }

    /// R2-a (a): a rebuild cut short after it renamed the state directory
    /// is finished by the next start, which finds a Vessel it holds with
    /// no state directory and runs a rebirth.
    #[test]
    fn a_rebuild_cut_short_after_the_rename_is_finished_by_the_next_starts_rebirth() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[6]);
        let s = &t.seals;
        // As the rebuild leaves it when the Warden dies right after the
        // rename: the layers of Seals 0 to 6, and no state directory.
        let dir = node.dir_for(t.id);
        std::fs::rename(&dir, dir.with_extension("superseded-1")).unwrap();

        assert_eq!(node.behind(t.id).unwrap(), None, "no log here to look at");
        let (mut v, reborn) = node.rebirth(t.id, &t.packs(&node)).unwrap();
        assert_eq!(reborn.dataset_at, Some(s[8]));
        assert_eq!(reborn.missing_layers, vec![]);
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// The same when the Warden died with layers still to take away: a
    /// rebirth of a Vessel this Warden holds takes them away itself.
    #[test]
    fn a_rebirth_of_a_vessel_this_warden_holds_takes_away_the_layers_never_shipped() {
        let t = TenTurns::new();
        // Nothing lost; only the state directory is gone (kept aside).
        let node = t.node(after_a_crash(&t.pool));
        let dir = node.dir_for(t.id);
        std::fs::rename(&dir, dir.with_extension("superseded-1")).unwrap();
        let s = &t.seals;

        let (mut v, reborn) = node.rebirth(t.id, &t.packs(&node)).unwrap();
        assert_eq!(reborn.dataset_at, Some(s[8]));
        for seal in &s[9..=10] {
            assert!(node.pool.snapshot(&t.dataset, seal.lsn).unwrap().is_none());
        }
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// A Vessel that is not behind is not rebuilt: a healthy one keeps its
    /// unshipped Seals, and its state directory stays where it is.
    #[test]
    fn a_vessel_that_is_not_behind_is_not_rebuilt() {
        let t = TenTurns::new();
        let node = t.node(after_a_crash(&t.pool));
        let s = &t.seals;
        assert_eq!(node.behind(t.id).unwrap(), None);
        let e = node
            .rebuild_here(t.id, &t.packs(&node), NO_LAYER)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("is not behind"), "{e}");
        assert_eq!(t.kept_aside(&node), Vec::<std::path::PathBuf>::new());
        let (v, recovery) = node.open(t.id).unwrap();
        assert_eq!(v.last_seal(), Some(s[10]));
        assert_eq!(recovery.missing_layers, vec![]);
    }

    /// Old Seal layers folded away after their sections were shipped are
    /// no sign of being behind (S-c).
    #[test]
    fn folded_seal_layers_are_not_behind() {
        let t = TenTurns::new();
        let node = t.node(after_a_crash(&t.pool));
        let (mut v, _) = node.open(t.id).unwrap();
        assert!(v.fold_old_seals(2, 100).unwrap() > 0);
        drop(v);
        let node = t.node(after_a_crash(&t.pool));
        assert!(node
            .pool
            .snapshot(&t.dataset, t.seals[1].lsn)
            .unwrap()
            .is_none());
        assert_eq!(node.behind(t.id).unwrap(), None);
    }

    /// Old layers were folded away, and then the newest Seal's layer is
    /// lost: the sections of the folded Seals are not received again (a
    /// rebirth used to try, and failed); the dataset stays on Seal 8.
    #[test]
    fn a_rebuild_does_not_receive_the_sections_of_seals_folded_away() {
        let t = TenTurns::new();
        let node = t.node(after_a_crash(&t.pool));
        let (mut v, _) = node.open(t.id).unwrap();
        assert!(v.fold_old_seals(2, 100).unwrap() > 0);
        let folded = log_len(&node.pool);
        crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap();
        write0(&node.pool, v.dataset(), 11);
        let s11 = seal(&mut v, 11);
        drop(v);
        let node = t.node_with_block_log_cut_at(folded);
        let s = &t.seals;
        assert!(node.pool.snapshot(&t.dataset, s[1].lsn).unwrap().is_none());
        let behind = node.behind(t.id).unwrap().expect("behind");
        assert_eq!(behind.without_layer, vec![s11]);

        let (mut v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!(r.stood_on, Some(s[8]));
        assert_eq!(v.last_seal(), Some(s[8]));
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));
    }

    /// Refused, changing nothing: the bucket cannot be read.
    #[test]
    fn a_rebuild_whose_bucket_cannot_be_read_changes_nothing() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[6]);
        let store = t.tmp.path().join("store");
        std::fs::rename(&store, t.tmp.path().join("store.away")).unwrap();
        std::fs::create_dir_all(&store).unwrap();

        let before = node.pool.layers(&t.dataset).list().unwrap();
        assert!(node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).is_err());
        assert!(node.dir_for(t.id).exists(), "the state directory stays");
        assert_eq!(t.kept_aside(&node), Vec::<std::path::PathBuf>::new());
        assert_eq!(node.pool.layers(&t.dataset).list().unwrap(), before);
        assert!(node.behind(t.id).unwrap().is_some(), "still behind");
    }

    /// Refused, changing nothing: a Seal view in use stands on a layer
    /// that would go (Seal 9's, never shipped).  The state directory the
    /// rebuild had renamed is put back.
    #[test]
    fn a_rebuild_refused_for_a_seal_view_in_use_changes_nothing() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[9]);
        let s = &t.seals;
        let view = node.pool.seal_view(&t.dataset, s[9].lsn).unwrap();

        let before = node.pool.layers(&t.dataset).list().unwrap();
        let e = node
            .rebuild_here(t.id, &t.packs(&node), NO_LAYER)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("not taking that layer away"), "{e}");
        assert!(node.dir_for(t.id).exists(), "the state directory is back");
        assert_eq!(t.kept_aside(&node), Vec::<std::path::PathBuf>::new());
        assert_eq!(node.pool.layers(&t.dataset).list().unwrap(), before);

        // With the view released the same call rebuilds it.
        drop(view);
        let (v, r) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert_eq!((r.stood_on, v.last_seal()), (Some(s[8]), Some(s[8])));
    }

    /// Refused, changing nothing: nothing of the Vessel was ever shipped.
    #[test]
    fn a_vessel_with_nothing_shipped_is_not_rebuilt() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("store")).unwrap();
        let coord = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
        let p = pool();
        let host = |pool: TestPool| Host {
            coord: coord.clone(),
            pool,
            root: ds("taso/vessels"),
            state_dir: tmp.path().join("node-1"),
            warden: WardenId::new(1),
        };
        let a = host(Clone::clone(&p));
        let (mut v, _) = a.ensure(Namespace::from_bytes([3; 16]), b"user").unwrap();
        let id = v.id();
        let born = log_len(&a.pool);
        v.seal_birth().unwrap();
        write0(&a.pool, v.dataset(), 1);
        seal(&mut v, 1);
        drop(v);
        lose_block_log_after(&p, born);
        let node = host(after_a_crash(&p));
        assert!(node.behind(id).unwrap().is_some());
        let packs = crate::pack::Packs::new(
            crate::ship::LocalStore::new(tmp.path().join("store")),
            node.pool.sender(),
            "vessels",
            id,
        )
        .unwrap();
        assert!(matches!(
            node.rebuild_here(id, &packs, NO_LAYER),
            Err(crate::vessel::VesselError::NothingShipped(_))
        ));
        assert!(node.dir_for(id).exists());
    }

    /// A Vessel with no log on this node is not behind: it is a
    /// rebirth's to start.
    #[test]
    fn a_vessel_without_a_log_here_is_not_behind() {
        let t = TenTurns::new();
        let node = Host {
            state_dir: t.tmp.path().join("node-2"),
            warden: WardenId::new(2),
            ..t.node(after_a_crash(&t.pool))
        };
        assert_eq!(node.behind(t.id).unwrap(), None);
    }

    /// C-a (a): one way to recover.  A start that meets a Vessel whose
    /// last Seal has no layer does not reset its files to an older Seal
    /// (the agent would be told turn 10 over the files of turn 8): the
    /// step that puts the state at a Seal refuses, and nothing is reset.
    /// The Warden's start rebuilds such a Vessel first (D99), so this is
    /// reached only if that was passed by.
    #[test]
    fn a_vessel_behind_its_log_is_never_reset_to_an_older_seal() {
        let t = TenTurns::new();
        let node = t.node_with_block_log_cut_at(t.len_after[8]);
        let (mut v, recovery) = node.open(t.id).unwrap();
        assert_eq!(recovery.missing_layers, vec![t.seals[9], t.seals[10]]);
        let before = block0(&node.pool, &t.dataset);
        let e = crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap_err();
        assert!(
            matches!(
                &e,
                crate::vessel::VesselError::Chronicle(crate::chronicle::ChronicleError::BehindItsLog {
                    last,
                    newest_layer,
                }) if *last == t.seals[10] && *newest_layer == Some(t.seals[8].lsn)
            ),
            "{e}"
        );
        assert_eq!(block0(&node.pool, &t.dataset), before, "nothing reset");
        assert_eq!(v.last_seal(), Some(t.seals[10]), "the log is untouched");
    }

    /// Case A for a Vessel that holds its effects: an action its agent
    /// declared in turn 10, which Seal 10 covers.  The layers of Seals 9
    /// and 10 are lost.  The Vessel is rebuilt at Seal 8, the newest one
    /// shipped, and the action goes with its turn: its records were past
    /// the shipped anchor.  No reviewer is shown it and no sender can be
    /// given it; the agent does turn 10 again and declares it again.
    /// (Before the rebuild the action stayed held over the files of turn
    /// 8, and could be approved and sent though its turn's files were on
    /// no node and in no pack.)
    #[test]
    fn a_held_action_of_a_turn_whose_files_were_lost_goes_with_its_turn() {
        let t = TenTurns::holding();
        let op = t.held.unwrap();
        let (node, mut v, rebuilt, settled) = t.restart_with_block_log_cut_after(8);
        assert!(rebuilt.reborn.gap.is_some());
        assert_eq!(settled.rolled_back_to, Some(t.seals[8]));
        assert!(!settled.behind());
        assert_eq!(told_and_files(&node, &t, &mut v), (Some(8), 8));

        let publisher =
            crate::pack::PackPublisher::new(t.packs(&node), t.coord.clone(), WardenId::new(1));
        let (mut fx, reconciled) =
            crate::effects::Effects::open(crate::effects::Mode::Hold, Box::new(publisher), &mut v)
                .unwrap();
        assert_eq!(reconciled, crate::ledger::Reconciled::default());
        let (held, _) = v.held_proposals().unwrap();
        assert!(held.is_empty(), "no held action: it went with turn 10");
        assert!(
            outcomes_of(&v, op).is_empty(),
            "the log knows no such action"
        );
        assert!(fx.released(&v).unwrap().is_empty());
        assert!(fx.approve(&mut v, op).is_err(), "nothing to approve");
        assert!(t.coord.obligations(t.id).unwrap().is_empty());
    }

    /// A Candidate of `id` nominated at `seal`, as far as an attempt's
    /// first record needs one (the record is refused before anyone checks
    /// the Candidate itself).
    fn a_candidate(
        id: taso_core::envelope::ChronicleId,
        seal: Position,
    ) -> taso_core::contract::Candidate {
        use taso_core::contract::{
            candidate_id, facts_hash, Candidate, ClassCounts, Facts, NominatedBy, SealRef,
            VerifierRequirement, TRANSFORM_VERSION,
        };
        let requirement = VerifierRequirement {
            template: taso_core::envelope::ChronicleId::from_bytes([0x5A; 16]),
            vconf_key: h(0x5B),
            version: 1,
        };
        let exclude = std::collections::BTreeSet::new();
        let facts = Facts {
            input: ClassCounts::default(),
            excluded: ClassCounts::default(),
            open_obligations: 0,
            effects_adopted: 0,
            ledger_lsn: Lsn::new(0),
            requirement,
        };
        Candidate {
            candidate_id: candidate_id(
                id,
                seal.hash,
                &exclude,
                h(0x5C),
                TRANSFORM_VERSION,
                &requirement,
            ),
            chronicle: id,
            seal: SealRef {
                lsn: seal.lsn,
                hash: seal.hash,
            },
            exclude,
            transform_version: TRANSFORM_VERSION,
            classmap_key: h(0x5C),
            input_manifest_key: h(0x5D),
            output_manifest_key: h(0x5D),
            artifact_key: h(0x5E),
            requirement,
            facts_hash: facts_hash(&facts),
            facts,
            nominated_by: NominatedBy::Agent,
            nominated_at: seal.lsn,
        }
    }

    /// Case A again: what a start does before its agent runs.  Starting
    /// (or closing) a verification attempt writes a record and ships the
    /// log up to it.  After the rebuild the log ships: its last Seal is
    /// Seal 8, which is shipped.  (Before the rebuild the log could not
    /// ship past Seal 10, which had no layer to publish, so the start
    /// ended there, on every start.)
    #[test]
    fn after_a_rebuild_the_log_ships_up_to_an_attempts_record() {
        use crate::attempt::Attempts;

        let t = TenTurns::new();
        let (node, mut v, _, _) = t.restart_with_block_log_cut_after(8);
        // The same bucket, as the Warden holds it (shared).
        let store: crate::ship::SharedStore =
            Arc::new(crate::ship::LocalStore::new(t.tmp.path().join("store")));
        let packs = crate::pack::Packs::new(store, node.pool.sender(), "vessels", t.id).unwrap();
        let at = Attempts {
            coord: t.coord.clone(),
            warden: WardenId::new(1),
            failpoint: crate::attempt::no_failpoints(),
        };
        let cand = a_candidate(t.id, t.seals[8]);
        // The record is appended and the log is shipped up to it.  The
        // coordinator then refuses this made-up Candidate (it has no such
        // artifact), which is its word on the Candidate, not on the log.
        let e = at.start(&mut v, &packs, &cand).unwrap_err();
        assert!(
            matches!(
                &e,
                crate::attempt::AttemptError::Submit(crate::submit::SubmitError::NotAccepted(_))
            ),
            "{e:?}"
        );
        assert!(t.shipped_at_8.lsn < v.tail().lsn);
        assert_eq!(
            t.coord.shipped(t.id).unwrap().lsn,
            v.tail().lsn,
            "the log is shipped up to the attempt's record"
        );
    }

    /// A release the coordinator accepted and the Warden never shipped:
    /// the Vessel of [`TenTurns`], shipped to its tail, then one action
    /// released.  Returns the Vessel, the ledger and the action's op id.
    fn released_and_not_shipped(
        t: &TenTurns,
    ) -> (
        Vessel<BlkLayers<StoreBlkd, FakeMounts>>,
        crate::ledger::Ledger,
        taso_core::record::OpId,
    ) {
        // Seals 9 and 10 shipped too: the log is shipped to its tail.
        let node = t.node(after_a_crash(&t.pool));
        let (mut v, _) = node.open(t.id).unwrap();
        crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap();
        let packs = t.packs(&node);
        let snap = node
            .pool
            .snapshot(v.dataset(), t.seals[10].lsn)
            .unwrap()
            .unwrap();
        v.publish_seal(&packs, &snap, None).unwrap();
        let shipped = t.coord.shipped(t.id).unwrap();
        assert_eq!(shipped.lsn, v.tail().lsn);
        assert!(t.coord.obligations(t.id).unwrap().is_empty());

        // The release is recorded and accepted; nothing ships it, so no
        // sender is shown it.
        let (mut ledger, r) = ledger_of(t, &node, &mut v);
        assert_eq!(r, crate::ledger::Reconciled::default());
        let released = ledger.release(&mut v, &a_mail()).unwrap();
        assert_eq!(
            t.coord.obligations(t.id).unwrap(),
            vec![released.op.get()],
            "the coordinator counts the release"
        );
        assert_eq!(t.coord.shipped(t.id).unwrap(), shipped, "nothing shipped");
        (v, ledger, released.op)
    }

    fn a_mail() -> crate::ledger::Declared {
        crate::ledger::Declared {
            provider: "mail".into(),
            request: b"send".to_vec(),
            footprint: Vec::new(),
            dispatch: taso_core::record::Dispatch::Immediate,
            retry: taso_core::record::RetryPolicy::ProviderDeduplicated { key: b"k".to_vec() },
            consequence: taso_core::record::Consequence::Irreversible,
            authority: b"user".to_vec(),
        }
    }

    /// Open the ledger of `v` as the Warden's start does.
    fn ledger_of(
        t: &TenTurns,
        host: &Host<TestPool>,
        v: &mut Vessel<BlkLayers<StoreBlkd, FakeMounts>>,
    ) -> (crate::ledger::Ledger, crate::ledger::Reconciled) {
        crate::ledger::Ledger::open(
            Box::new(crate::pack::PackPublisher::new(
                t.packs(host),
                t.coord.clone(),
                host.warden,
            )),
            v,
            |l, v, i, s| l.mark_unknown(v, i.op, s),
        )
        .unwrap()
    }

    /// The outcomes the log of `v` holds for `op`, oldest first.
    fn outcomes_of(
        v: &Vessel<BlkLayers<StoreBlkd, FakeMounts>>,
        op: taso_core::record::OpId,
    ) -> Vec<taso_core::record::OutcomeRecord> {
        v.chronicle()
            .frames()
            .unwrap()
            .iter()
            .filter(|f| f.envelope.stream == taso_core::envelope::Stream::Effect)
            .filter_map(
                |f| match taso_core::record::Payload::decode(&f.payload).unwrap() {
                    taso_core::record::Payload::Outcome(o) if o.op == op => Some(o),
                    _ => None,
                },
            )
            .collect()
    }

    /// D100.  The Warden records an action's release (the coordinator
    /// accepts it and counts an open obligation) and dies before it ships
    /// the log.  Another node takes the Vessel over: the release is past
    /// the shipped anchor, so the gap takes it, and the reborn Vessel's log
    /// does not know the action.  When that Warden opens the ledger it
    /// asks the coordinator, finds the obligation its log does not hold,
    /// and closes it as not applied.  Before this the obligation stayed
    /// open for ever and no verdict or purge of the Vessel was possible.
    ///
    /// The lost action's number is then taken by the next action, which
    /// is an obligation of its own until it is answered; and a later
    /// opening closes nothing.
    #[test]
    fn an_obligation_lost_in_a_gap_is_closed_when_the_ledger_opens() {
        let t = TenTurns::new();
        let (v, _, lost) = released_and_not_shipped(&t);
        drop(v);

        // Another node takes the Vessel over, from the bucket.
        let b = Host {
            coord: t.coord.clone(),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: t.tmp.path().join("node-2"),
            warden: WardenId::new(2),
        };
        let (mut w, reborn) = b.rebirth(t.id, &t.packs(&b)).unwrap();
        assert!(reborn.gap.is_some(), "the release is in the gap");
        assert!(
            outcomes_of(&w, lost).is_empty(),
            "its log knows no such action"
        );
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![lost.get()]);

        let (mut ledger, reconciled) = ledger_of(&t, &b, &mut w);
        assert_eq!(
            reconciled,
            crate::ledger::Reconciled {
                lost: vec![lost],
                ..Default::default()
            }
        );
        assert!(t.coord.obligations(t.id).unwrap().is_empty(), "closed");
        assert!(ledger.authorized());
        let said = outcomes_of(&w, lost);
        assert_eq!(said.len(), 1);
        assert_eq!(
            said[0].state,
            taso_core::record::OutcomeState::ConfirmedNotApplied
        );
        assert_eq!(
            said[0].evidence.as_deref(),
            Some(crate::ledger::LOST_IN_GAP.as_bytes())
        );

        // The next action takes the lost one's number: nobody was ever
        // shown that number.  It is an obligation like any other.
        assert_eq!(ledger.next_op(), lost);
        let again = ledger.release(&mut w, &a_mail()).unwrap();
        assert_eq!(again.op, lost);
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![lost.get()]);

        // An opening with that action in the log: it is the log's own, so
        // it is not closed as lost; it stays open, as any released action
        // without an answer does.
        let tail = w.tail();
        let (mut ledger, reconciled) = ledger_of(&t, &b, &mut w);
        assert_eq!(
            reconciled,
            crate::ledger::Reconciled {
                open: vec![lost],
                ..Default::default()
            }
        );
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![lost.get()]);
        assert_eq!(
            outcomes_of(&w, lost).last().unwrap().state,
            taso_core::record::OutcomeState::OutcomeUnknown
        );
        assert_eq!(
            w.tail().lsn.get(),
            tail.lsn.get() + 1,
            "only that one record"
        );

        // Answered: closed at both, and the next opening writes nothing.
        ledger
            .record(
                &mut w,
                lost,
                again.barrier,
                &crate::ledger::Answer::Applied {
                    receipt: b"r".to_vec(),
                },
            )
            .unwrap();
        assert!(t.coord.obligations(t.id).unwrap().is_empty());
        let tail = w.tail();
        let (mut ledger, reconciled) = ledger_of(&t, &b, &mut w);
        assert_eq!(reconciled, crate::ledger::Reconciled::default());
        assert!(ledger.authorized());
        assert_eq!(w.tail(), tail, "nothing written");

        // A second gap, with an action in the log before the lost one:
        // the log is shipped with the first action and its answer, a
        // second action is released and not shipped, and a third Warden
        // takes the Vessel over.  The first action is the log's; only the
        // second is closed as lost.
        ledger.ship_before_send(&mut w, &again).unwrap().unwrap();
        let second = ledger.release(&mut w, &a_mail()).unwrap().op;
        assert_eq!(second.get(), lost.get() + 1);
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![second.get()]);
        drop(w);
        let c = Host {
            coord: t.coord.clone(),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: t.tmp.path().join("node-3"),
            warden: WardenId::new(3),
        };
        let (mut x, reborn) = c.rebirth(t.id, &t.packs(&c)).unwrap();
        assert!(reborn.gap.is_some());
        let (ledger, reconciled) = ledger_of(&t, &c, &mut x);
        assert_eq!(
            reconciled,
            crate::ledger::Reconciled {
                lost: vec![second],
                ..Default::default()
            }
        );
        assert_eq!(ledger.next_op(), second);
        assert!(t.coord.obligations(t.id).unwrap().is_empty());
        assert_eq!(
            outcomes_of(&x, lost).last().unwrap().state,
            taso_core::record::OutcomeState::ConfirmedApplied,
            "the first action is as it was"
        );
    }

    /// D100 on the same node (D99): the Vessel is behind its log, it is
    /// rebuilt here from the bucket, and the release the rebuild took is
    /// closed the same way when the ledger opens.
    #[test]
    fn an_obligation_lost_in_a_rebuild_here_is_closed_when_the_ledger_opens() {
        let t = TenTurns::new();
        let (v, _, lost) = released_and_not_shipped(&t);
        drop(v);
        let node = t.node_with_block_log_cut_at(t.len_born);
        let (mut w, rebuilt) = node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).unwrap();
        assert!(rebuilt.reborn.gap.is_some());
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![lost.get()]);
        let (ledger, reconciled) = ledger_of(&t, &node, &mut w);
        assert_eq!(reconciled.lost, vec![lost]);
        assert!(ledger.authorized());
        assert!(t.coord.obligations(t.id).unwrap().is_empty());
    }

    /// An approval lost in a gap (D&D R4-d a, 2026-11-26).  A reviewer
    /// approves a held action: the coordinator accepts the release and
    /// counts the action as an obligation.  The Warden dies before it
    /// ships the release, and another node takes the Vessel over.  The
    /// log then holds the action as held, as before the approval; no
    /// sender was shown it.  The coordinator still counts it, and the
    /// opening of the ledger does not close it (the log holds the action,
    /// so it is not lost): a verdict or a purge waits until a reviewer
    /// decides the action again.  Here it is denied, which closes it.
    #[test]
    fn an_approval_lost_in_a_gap_leaves_the_action_held_and_counted_until_decided_again() {
        let t = TenTurns::holding();
        let op = t.held.unwrap();
        let node = t.node(after_a_crash(&t.pool));
        let (mut v, _) = node.open(t.id).unwrap();
        crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap();
        let snap = node
            .pool
            .snapshot(v.dataset(), t.seals[10].lsn)
            .unwrap()
            .unwrap();
        v.publish_seal(&t.packs(&node), &snap, None).unwrap();
        assert_eq!(t.coord.shipped(t.id).unwrap().lsn, v.tail().lsn);
        let (mut ledger, _) = ledger_of(&t, &node, &mut v);
        assert!(t.coord.obligations(t.id).unwrap().is_empty(), "held only");
        ledger.approve(&mut v, op).unwrap();
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![op.get()]);
        drop(v);

        let b = Host {
            coord: t.coord.clone(),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: t.tmp.path().join("node-2"),
            warden: WardenId::new(2),
        };
        let (mut w, reborn) = b.rebirth(t.id, &t.packs(&b)).unwrap();
        assert!(reborn.gap.is_some(), "the approval is in the gap");
        let (mut ledger, reconciled) = ledger_of(&t, &b, &mut w);
        assert_eq!(reconciled, crate::ledger::Reconciled::default());
        let (held, _) = w.held_proposals().unwrap();
        assert_eq!(held.len(), 1);
        assert!(held[0].intent.op == op && held[0].sealed, "held again");
        assert_eq!(
            t.coord.obligations(t.id).unwrap(),
            vec![op.get()],
            "counted until it is decided again"
        );

        ledger.deny(&mut w, op, "not this one").unwrap();
        assert!(t.coord.obligations(t.id).unwrap().is_empty());
    }

    /// An answer lost in a gap (D&D R4-c2 a, 2026-11-26).  An action is
    /// released and shipped, so a sender may act on it.  Its answer
    /// "applied" is recorded: the coordinator accepts it and stops
    /// counting the action.  The Warden dies before it ships the answer,
    /// and another node takes the Vessel over.  That log holds the
    /// release and no answer, so nobody there knows what happened: the
    /// action is an open obligation of the ledger, and effect authority
    /// is withheld.  Before this fix the coordinator went on counting
    /// nothing, so it would have allowed a verdict or a purge of the
    /// Vessel.  Now the Warden declares the action to it again when the
    /// ledger opens, and it is counted until someone answers it.
    #[test]
    fn an_answer_lost_in_a_gap_is_counted_again_when_the_ledger_opens() {
        use taso_core::record::OutcomeState as S;
        let t = TenTurns::new();
        let node = t.node(after_a_crash(&t.pool));
        let (mut v, _) = node.open(t.id).unwrap();
        crate::daemon::settle_at(&mut v, crate::vessel::BIRTH_TURN).unwrap();
        let snap = node
            .pool
            .snapshot(v.dataset(), t.seals[10].lsn)
            .unwrap()
            .unwrap();
        v.publish_seal(&t.packs(&node), &snap, None).unwrap();
        let (mut ledger, _) = ledger_of(&t, &node, &mut v);
        let a = ledger.release(&mut v, &a_mail()).unwrap();
        ledger.ship_before_send(&mut v, &a).unwrap().unwrap();
        ledger
            .record(
                &mut v,
                a.op,
                a.barrier,
                &crate::ledger::Answer::Applied {
                    receipt: b"r".to_vec(),
                },
            )
            .unwrap();
        assert!(t.coord.obligations(t.id).unwrap().is_empty(), "answered");
        drop(v);

        let b = Host {
            coord: t.coord.clone(),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: t.tmp.path().join("node-2"),
            warden: WardenId::new(2),
        };
        let (mut w, reborn) = b.rebirth(t.id, &t.packs(&b)).unwrap();
        assert!(reborn.gap.is_some(), "the answer is in the gap");
        let (ledger, reconciled) = ledger_of(&t, &b, &mut w);
        assert_eq!(
            reconciled,
            crate::ledger::Reconciled {
                open: vec![a.op],
                counted_again: vec![a.op],
                ..Default::default()
            }
        );
        assert!(!ledger.authorized());
        assert_eq!(t.coord.obligations(t.id).unwrap(), vec![a.op.get()]);
        let said = outcomes_of(&w, a.op);
        assert_eq!(
            said.iter().map(|o| o.state).collect::<Vec<_>>(),
            vec![
                S::DispatchAuthorized,
                S::DispatchAuthorized,
                S::OutcomeUnknown
            ],
            "the release again, and unknown after it"
        );
        assert_eq!(
            said[1].evidence.as_deref(),
            Some(crate::ledger::COUNTED_AGAIN.as_bytes())
        );

        // The next opening finds it open and counted: nothing is written.
        let tail = w.tail();
        let (mut ledger, reconciled) = ledger_of(&t, &b, &mut w);
        assert_eq!(
            reconciled,
            crate::ledger::Reconciled {
                open: vec![a.op],
                ..Default::default()
            }
        );
        assert_eq!(w.tail(), tail, "nothing written");

        // An operator says what happened: closed at both.
        ledger
            .resolve(
                &mut w,
                a.op,
                crate::ledger::Resolution::Applied,
                taso_core::record::Authority {
                    actor: "operator".into(),
                    reason: "the provider shows it sent".into(),
                },
            )
            .unwrap();
        assert!(ledger.authorized());
        assert!(t.coord.obligations(t.id).unwrap().is_empty());
    }

    /// A crash inside a Seal (E3 on the test VM, 2026-11-26, `[write seal]
    /// hold:seal.framed`).  The Seal's frame is in the local log, the
    /// coordinator never accepted it, and its layer was never made.  That
    /// is no sign of being behind: the open cuts the frame, and the
    /// Vessel goes on from its last Seal with everything it had.  Read as
    /// a Seal without a layer, the frame had the Vessel rebuilt from the
    /// store, which took away what it had not shipped.
    #[test]
    fn a_seal_frame_the_coordinator_never_accepted_is_no_sign_of_being_behind() {
        use taso_core::canon::Canonical;
        use taso_core::envelope::Stream;
        use taso_core::record::{
            LayerRef, Payload, Record, SealRecord, StreamCut, TurnId, Verdict,
        };
        let t = TenTurns::new();
        let node = t.node(after_a_crash(&t.pool));
        let (v, _) = node.open(t.id).unwrap();
        let (tail, epoch) = (v.tail(), v.chronicle().epoch());
        let seg_path = v.chronicle().segment().path().to_path_buf();
        drop(v);
        assert!(node.behind(t.id).unwrap().is_none());

        // What a Seal leaves when the Warden dies after its frame is
        // synced and before its layer is made or its record accepted.
        let rec = Record::new(
            t.id,
            taso_core::envelope::BranchId::TRUNK,
            epoch,
            Stream::Ctl,
            tail.lsn.next(),
            tail.hash,
            Payload::Seal(SealRecord {
                parent: Some(t.seals[10].hash),
                cut: StreamCut {
                    fs: Lsn::new(0),
                    db: Lsn::new(0),
                    transcript: Lsn::new(0),
                },
                layer: LayerRef::new(tail.lsn.next().get()),
                verdict: Verdict::Clean,
                ledger_pos: Lsn::new(0),
                turn: TurnId::new(11),
                adopted: 0,
            }),
        );
        let (mut seg, _) =
            crate::segment::Segment::open(&seg_path, t.coord.head(t.id).unwrap()).unwrap();
        seg.append(&rec.envelope, &rec.payload.canon_bytes())
            .unwrap();
        drop(seg);
        assert_eq!(
            crate::chronicle::read_log(&node.dir_for(t.id))
                .unwrap()
                .last()
                .unwrap()
                .envelope
                .lsn,
            tail.lsn.next(),
            "the frame is in the local log"
        );

        assert!(
            node.behind(t.id).unwrap().is_none(),
            "an unaccepted frame is not a Seal"
        );
        assert!(node.rebuild_here(t.id, &t.packs(&node), NO_LAYER).is_err());
        // The open cuts it and stands where it stood.
        let (v, r) = node.open(t.id).unwrap();
        assert_eq!(r.segment.unaccepted_frames, 1);
        assert_eq!(v.tail(), tail);
        assert_eq!(v.last_seal(), Some(t.seals[10]));
    }

    /// D&D R6-a (a).  Another Warden takes the Vessel over onto this
    /// node's old state of it, and that state is behind its log.  The
    /// takeover is refused before anything is claimed: the Vessel's
    /// holder is not fenced and keeps its epoch.  (Claimed first, the
    /// holder would be fenced and the new Warden could then not put the
    /// state at its last Seal: the Vessel would run on neither.)
    #[test]
    fn a_takeover_onto_old_state_that_is_behind_is_refused_before_it_claims_anything() {
        let t = TenTurns::new();
        let held = t.coord.ownership(t.id).unwrap();
        assert_eq!(held.holder, WardenId::new(1));
        let claim = crate::chronicle::Claim::TakeOver {
            from: held.holder,
            epoch: held.epoch,
        };
        let taker = Host {
            warden: WardenId::new(2),
            ..t.node_with_block_log_cut_at(t.len_after[8])
        };
        let e = taker.open_as(t.id, claim).err().expect("refused");
        assert!(
            matches!(
                &e,
                crate::vessel::VesselError::TakeoverOntoBehind { behind, .. }
                    if behind.without_layer == vec![t.seals[9], t.seals[10]]
            ),
            "{e}"
        );
        assert!(e.to_string().contains("nothing was claimed"), "{e}");
        let now = t.coord.ownership(t.id).unwrap();
        assert_eq!(
            (now.holder, now.epoch),
            (held.holder, held.epoch),
            "its holder keeps it, at its epoch"
        );
    }

    /// The Vessel's history as finding 5 meets it: node 1 held it to
    /// Seal 10 and shipped to 8; node 2 took it over from the bucket and
    /// went on to two Seals of its own, shipped.  Node 1 still has its
    /// old state.  Answers node 1 (Warden 1 again, as at its next start),
    /// the takeover it must claim, and node 2's last Seal.
    fn taken_away_and_gone_on(t: &TenTurns) -> (Host<TestPool>, crate::chronicle::Claim, Position) {
        let b = Host {
            coord: t.coord.clone(),
            pool: pool(),
            root: ds("taso/vessels"),
            state_dir: t.tmp.path().join("node-2"),
            warden: WardenId::new(2),
        };
        let (mut w, _) = b.rebirth(t.id, &t.packs(&b)).unwrap();
        let mut last = None;
        for turn in 11..=12u64 {
            write0(&b.pool, w.dataset(), turn as u8);
            let s = seal(&mut w, turn);
            let snap = b.pool.snapshot(w.dataset(), s.lsn).unwrap().unwrap();
            w.publish_seal(&t.packs(&b), &snap, None).unwrap();
            last = Some(s);
        }
        drop(w);
        let held = t.coord.ownership(t.id).unwrap();
        assert_eq!(held.holder, WardenId::new(2));
        let claim = crate::chronicle::Claim::TakeOver {
            from: held.holder,
            epoch: held.epoch,
        };
        (t.node(after_a_crash(&t.pool)), claim, last.unwrap())
    }

    /// D&D 5-a (2026-11-27), the maturity review's finding 5.  Taken
    /// back onto node 1's old state, the Vessel is reborn from the
    /// bucket: the old state directory kept aside, the dataset put back
    /// at Seal 8 (the newest layer a shipped section ends at) and node 2's
    /// Seals received.  Opened as it was, the takeover fenced node 2
    /// first and then failed: the Vessel ran on neither node.
    #[test]
    fn a_takeover_back_onto_the_state_of_an_earlier_holding_is_reborn() {
        let t = TenTurns::new();
        let (a, claim, last) = taken_away_and_gone_on(&t);
        let (v, how) = a
            .take_over_here(t.id, &t.packs(&a), claim, NO_LAYER)
            .unwrap();
        let crate::rebirth::TakenOver::Rebuilt { kept, stood_on, .. } = how else {
            panic!("rebuilt, not opened: {how:?}");
        };
        assert!(
            kept.as_ref().is_some_and(|k| k.exists()),
            "kept aside: {kept:?}"
        );
        assert_eq!(stood_on.map(|p| p.lsn), Some(t.seals[8].lsn));
        assert_eq!(v.last_seal(), Some(last), "node 2's last Seal");
        assert_eq!(block0(&a.pool, &t.dataset), 12, "node 2's files");
        assert_eq!(t.coord.ownership(t.id).unwrap().holder, WardenId::new(1));
    }

    /// The same, when the old state cannot be put back (a fork stands on
    /// a layer of node 1's own Seal 9, which would go): refused before
    /// the fence.  Node 2 keeps the Vessel at its epoch; node 1's state
    /// directory is where it was.
    #[test]
    fn a_takeover_onto_old_state_that_cannot_be_put_back_claims_nothing() {
        let t = TenTurns::new();
        let (a, claim, _) = taken_away_and_gone_on(&t);
        let held = t.coord.ownership(t.id).unwrap();
        Pool::clone(
            &a.pool,
            &t.dataset,
            t.seals[9].lsn,
            t.seals[9].hash,
            &ds("taso/a-fork"),
        )
        .unwrap();
        let e = a
            .take_over_here(t.id, &t.packs(&a), claim, NO_LAYER)
            .err()
            .expect("refused");
        assert!(e.to_string().contains("stands on"), "{e}");
        let now = t.coord.ownership(t.id).unwrap();
        assert_eq!(
            (now.holder, now.epoch),
            (held.holder, held.epoch),
            "not fenced"
        );
        assert!(a.dir_for(t.id).exists(), "the state directory put back");
    }

    /// D&D 5-b (a): a takeover onto old state that is behind (D107's
    /// case: Seals 9 and 10 without their layer) is reborn the same way,
    /// no longer refused.  Seals 9 and 10 were never shipped: lost, as on
    /// any takeover.
    #[test]
    fn a_takeover_onto_old_state_that_is_behind_is_reborn() {
        let t = TenTurns::new();
        let held = t.coord.ownership(t.id).unwrap();
        let claim = crate::chronicle::Claim::TakeOver {
            from: held.holder,
            epoch: held.epoch,
        };
        let taker = Host {
            warden: WardenId::new(2),
            ..t.node_with_block_log_cut_at(t.len_after[8])
        };
        let (v, how) = taker
            .take_over_here(t.id, &t.packs(&taker), claim, NO_LAYER)
            .unwrap();
        assert!(
            matches!(how, crate::rebirth::TakenOver::Rebuilt { .. }),
            "{how:?}"
        );
        assert_eq!(v.last_seal(), Some(t.seals[8]));
        assert_eq!(t.coord.ownership(t.id).unwrap().holder, WardenId::new(2));
    }

    /// And onto old state that holds the head and is not behind (a holder
    /// that crashed on this node): opened as it is, nothing reborn.
    #[test]
    fn a_takeover_onto_old_state_that_holds_the_head_is_opened() {
        let t = TenTurns::new();
        let held = t.coord.ownership(t.id).unwrap();
        let taker = Host {
            warden: WardenId::new(2),
            ..t.node(after_a_crash(&t.pool))
        };
        let (v, how) = taker
            .take_over_here(
                t.id,
                &t.packs(&taker),
                crate::chronicle::Claim::TakeOver {
                    from: held.holder,
                    epoch: held.epoch,
                },
                NO_LAYER,
            )
            .unwrap();
        assert!(
            matches!(how, crate::rebirth::TakenOver::Opened(_)),
            "{how:?}"
        );
        assert_eq!(v.last_seal(), Some(t.seals[10]));
    }

    /// The other side of it: onto a state that is not behind, the
    /// takeover is not held up.
    #[test]
    fn a_takeover_onto_old_state_that_is_not_behind_goes_through() {
        let t = TenTurns::new();
        let held = t.coord.ownership(t.id).unwrap();
        let taker = Host {
            warden: WardenId::new(2),
            ..t.node(after_a_crash(&t.pool))
        };
        let (v, _) = taker
            .open_as(
                t.id,
                crate::chronicle::Claim::TakeOver {
                    from: held.holder,
                    epoch: held.epoch,
                },
            )
            .unwrap();
        assert_eq!(t.coord.ownership(t.id).unwrap().holder, WardenId::new(2));
        assert_eq!(v.last_seal(), Some(t.seals[10]));
    }
}
