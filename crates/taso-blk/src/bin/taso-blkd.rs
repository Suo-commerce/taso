//! `taso-blkd`: the block log's daemon.
//!
//! Serves branches of one [`Store`] as Linux block devices over ublk, so
//! ext4 can sit on top.  One device per attached branch; one log for all.
//!
//! ```text
//!   taso-blkd LOG SOCKET [--size-gib N] [--depth N] [--queues N] [--threads N] [--io-kib N]
//!             [--checkpoint-mib N] [--compact-pct N] [--compact-min-mib N]
//!             [--durable-at flush|fua|seal]
//! ```
//!
//! Opens LOG (creating it if missing; recovery runs and is reported), then
//! takes commands on the Unix socket SOCKET, one per line, one answer line
//! each, starting `ok` or `err`:
//!
//! | command          | does                                             | answer               |
//! |------------------|--------------------------------------------------|----------------------|
//! | `root`           | a Template's first Seal (empty, zeros)           | `ok <seal>`          |
//! | `branch <seal> [name]` | a branch on the Seal, no device (lazy)     | `ok <branch>`        |
//! | `fork <seal> [name]` | `branch`, then `attach`                      | `ok <branch> <dev>`  |
//! | `attach <branch>`| a device for a branch (before mounting it)       | `ok <dev>`           |
//! | `seal <branch> [tag]` | freeze the branch as a Seal, tag in hex     | `ok <seal>`          |
//! | `name <branch> [name]` | name the branch (no name: take it away)    | `ok`                 |
//! | `find <name>`    | the live branch with that name                   | `ok <branch>`        |
//! | `seals <branch>` | the branch's own Seals, oldest first             | `ok <seal>:<tag> ...`|
//! | `info <layer>`   | what a layer is                                  | `ok key=value ...`   |
//! | `detach <branch>`| stop the branch's device                         | `ok`                 |
//! | `reset <branch>` | back to the Seal it stands on (detached only)    | `ok`                 |
//! | `unseal <branch>`| take away the Seal it alone stands on (an orphan), standing on that Seal's parent (detached only) | `ok <blocks>` |
//! | `fold <seal>`     | fold the Seal into the one Seal on top of it: nothing reads differently, the chain is one shorter; refused for the newest Seal or one with a fork or view on it | `ok <seal on top> <blocks>` |
//! | `export <seal> <base>\|- <file>` | the Seal as a stream into a new file | `ok <blocks>`  |
//! | `import <branch> <file>` | apply a stream (detached, clean branch)  | `ok <blocks>`        |
//! | `names`          | every named branch                               | `ok <name>:<branch> ...` |
//! | `checkpoint`     | flush and write `<log>.ckpt` for a fast start    | `ok <lsn>`           |
//! | `compact`        | rewrite the log with only live blocks            | `ok before=… after=… live=… records=…` |
//! | `drop <layer>`   | detach if needed, drop the branch or Seal        | `ok`                 |
//! | `flush`          | end a group                                      | `ok <lsn>`           |
//! | `stats`          | counters, for measurements                       | `ok key=value ...`   |
//! | `recovered`      | what this start found in the log (below)         | `ok key=value ...`   |
//! | `quit`           | stop every device, flush, then exit              | `ok`                 |
//!
//! SIGTERM and SIGINT do what `quit` does (C3-h: `docker stop`, a
//! Kubernetes pod's end and Ctrl-C send them): every device stopped, the
//! final checkpoint, the socket removed, exit 0 (1 if the final checkpoint
//! failed).  Refused, as `quit` is, while a device is in use, but a
//! container runtime sends one SIGTERM, and when a pod ends the Warden may
//! still be unmounting (C3-l: C3-d's step 4, a device busy for under a
//! second after the Warden's container died): so the daemon logs why, serves
//! on, and tries the same shutdown again every 250 ms until it goes through
//! or the runtime kills it.  A device in use is never forced.  `quit` and a
//! signal never run a shutdown at the same time.
//! Names are dataset names (`A-Z a-z 0-9 _ . : / -`, unique among live
//! branches); tags are opaque bytes in lowercase hex (at most 64 bytes).
//! A name given with `branch` or `fork` is checked before the branch is
//! made, so a taken name makes nothing.  Names and branches are durable at
//! the next `flush`; a Seal is durable when `seal` answers.
//!
//! `info` answers `kind=branch|seal parent=<layer>|- name=<name>|-
//! tag=<hex>|- origin=<layer>|- dev=<path>|-`.
//!
//! # Checkpoints
//!
//! A start replays the log after the last checkpoint only (see the
//! store).  The daemon writes one on `quit`, on the `checkpoint` command,
//! and by itself whenever the log has grown by `--checkpoint-mib` (256 by
//! default; 0 turns that off) since the last one.
//!
//! # Compaction
//!
//! The log only grows; overwritten, discarded and dropped blocks stay in
//! it as garbage (`stats` shows how much).  `compact` writes a new log
//! with only the live blocks and swaps it in (see the store's compaction).
//! Devices keep running: the store is held only at the start and for the
//! last records at the end.  With `--compact-pct N` (0, the default, is
//! off) the daemon compacts by itself when garbage is at least N per cent
//! of the log and at least `--compact-min-mib` (1024 by default).  One
//! compaction runs at a time.  Neither starts unless the file system has
//! room for a copy of the live blocks plus a quarter (at least 256 MiB)
//! for what arrives meanwhile; the daemon says so once and waits.  A
//! compaction stopped by `quit` or a crash leaves the old log as it was.
//!
//! # Lazy devices
//!
//! A branch is an entry in the map and costs a record in the log; a device
//! is a kernel object with threads, descriptors and kernel memory, and
//! takes milliseconds to create and remove (K2, K3, K7).  So the device is
//! separate: `branch` makes a branch only, `attach` gives it a device while
//! something mounts it, `detach` takes the device away again.  Many
//! candidate branches cost map entries; devices exist only for the ones in
//! use.  A new branch is durable at the next flush, like any map change.
//!
//! A Seal stands for every record before it, so a caller sealing a
//! mounted ext4 makes ext4 consistent first (`fsfreeze -f`, or unmount)
//! and thaws after.  The daemon does not look inside the filesystem.
//!
//! # The device
//!
//! - 4 KiB logical and physical blocks, so every request is whole blocks
//!   of the map.
//! - A **volatile write cache** and **FUA** are advertised.  Without them
//!   the kernel never sends flushes and treats every completed write as
//!   durable; with them ext4 flushes at each journal commit and the store
//!   commits a group there.  This is what makes the store's durability
//!   rule (durable at flush) the disk's.
//! - **`--durable-at seal`** (P5, the syncs design of 2026-11-04,
//!   s-g) answers a device flush and a FUA write as soon as the records
//!   are in the log, without a sync: only a Seal (and `flush`,
//!   `checkpoint`, `export`, `quit`) waits for one.  It is right only
//!   where the Warden owns the device: a crashed or stopped Vessel is
//!   never mounted as it was, its branch is reset to the last Seal
//!   (`taso-warden` `blk.rs`), and the log recovers as a prefix (a bad
//!   record ends it, `store.rs`), so a write the device answered early is
//!   either before a durable Seal, which carries it, or after it, where
//!   the reset discards it anyway.  For any other user of the device it
//!   breaks the block-device contract; `flush` keeps it.
//!   It also narrows D92: an agent's acknowledged `fsync` after the last
//!   Seal is no longer in the log after a crash, so the Warden cannot name
//!   it (D93 (i) becomes (iii)).
//! - **`--durable-at fua`**, **the default** (decided 2026-11-06, D&D-3:
//!   one production configuration, the mode E3 and B3's four power cuts
//!   passed), answers only FUA writes once appended; every
//!   flush still syncs.  In a Vessel (ext4 without a journal) an agent's
//!   `fsync` arrives as a flush, and the FUA writes are ext4's superblock
//!   at freeze and thaw, which no agent is told of: the next flush or the
//!   Seal's sync carries them (the log is a prefix).  D92 stands.
//! - **`--durable-at flush`**, the default until 2026-11-06, answers a FUA
//!   write and a flush only after a sync: the block-device contract for
//!   any user of the device, not only the Warden.
//! - Requests of up to `--io-kib` (512 KiB by default): that is the
//!   largest request (`max_sectors_kb`) and the size of each queue's
//!   buffer.  The I/O sizes the device reports are 4 KiB, minimum and
//!   optimal alike (`minimum_io_size`, `optimal_io_size`), so mkfs.ext4
//!   sets no RAID stride or stripe width and device-mapper sees a plain
//!   4 KiB disk.  (An earlier version of this comment said mkfs.ext4 built
//!   on the 512 KiB; it does not read the maximum.)
//! - Non-rotational, which it is (no seek cost).  ext4 allocates
//!   differently on non-rotational devices; one effect: xfstests
//!   generic/347 fails on any non-rotational device, ours and loop alike
//!   (the test VM, 2026-10-19), and passes on both when marked rotational.
//! - Discard and write-zeroes both become [`Store::discard`] (reads zeros),
//!   up to 1 GiB per request.  Mount ext4 with `-o discard`: without it
//!   ext4 never says which blocks it freed, so every block it ever wrote
//!   stays live for the store, compaction cannot drop it, and Seals and
//!   exports carry it (measured on the test VM 2026-10-18: live grew to
//!   4.8 GB under fsx on a 64 MiB file).
//! - **User copy** (`UBLK_F_USER_COPY`): request data moves with `pread` /
//!   `pwrite` on the device's character file into the daemon's own buffer.
//!   No buffer is shared with the kernel.
//! - One queue and one thread per device (libublk's synchronous model),
//!   plus the thread that owns the device while it runs.  K3 measures what
//!   1000 of them cost.
//!
//! # Leftover devices
//!
//! A daemon killed without `quit` or a stop signal (kill -9, a crash, a
//! container runtime's SIGKILL after a refused SIGTERM) leaves its ublk
//! devices behind in the kernel; they would pile up and count against
//! the module's `ublks_max`.  At start, before serving, the daemon deletes
//! the ones that are its kind (libublk's record says target `taso-blk`)
//! and whose owner is no longer a running `taso-blkd`.  Devices of a live
//! daemon, and of other ublk users, are left alone.
//!
//! All devices share one store behind one lock.  Simple first; the
//! measurements say whether contention matters.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use libublk::ctrl::{UblkCtrl, UblkCtrlBuilder};
use libublk::io::{BufDescList, UblkDev, UblkIOCtx, UblkQueue};
use libublk::{sys, BufDesc, UblkError, UblkFlags, UblkIORes};
use taso_blk::map::{Kind, LayerId, BLOCK};
use taso_blk::store::{Compacted, Filler, Recovered, Store, StoreError, Syncer};

/// The ublk target name of this daemon's devices; it is how a later
/// daemon recognises leftovers as its own.
const TARGET: &str = "taso-blk";

/// Write a line to stderr, the daemon's log.  Never panics: if the log
/// cannot be written (a full disk), the line is lost and the daemon goes on.
/// `eprintln!` panics on a failed write; on the test VM (2026-10-18) that
/// panicked a device thread while it held the store, poisoned the lock, and
/// left a daemon that could not quit.
macro_rules! log {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// Every write to stdout and stderr succeeds, whoever makes it (review fix
/// H-a).  [`log!`] never panics, but a library's `eprintln!` does on a
/// failed write: libublk prints with it (66 places), and on the test VM
/// (2026-11-06) its "device reload json failed", for a leftover device
/// at the start's reap, panicked the daemon before its socket opened when
/// stderr could not be written (`client_daemon.rs`, /dev/full).  So the
/// process's own fds 1 and 2 are pipes, and a thread per stream copies
/// what comes in to the real stream, ignoring a failed write: the line is
/// lost, the process goes on, as `log!` promises.  [`drained_exit`] puts
/// the real streams back and lets the copies finish before the process
/// ends, so the last lines are not lost.
mod streams {
    use std::sync::Mutex;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    /// Per stream: its fd, the real stream (a dup) and its copier.
    static GUARDED: Mutex<Vec<(i32, i32, JoinHandle<()>)>> = Mutex::new(Vec::new());

    /// Put a pipe in front of fds 1 and 2.  A stream that cannot be
    /// guarded stays as it is.
    pub fn guard() {
        let mut g = GUARDED.lock().unwrap_or_else(|e| e.into_inner());
        for fd in [1, 2] {
            // SAFETY: plain fd calls on fds this process owns; every fd
            // made here is closed on each failure path.
            unsafe {
                let real = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
                if real < 0 {
                    continue;
                }
                let mut p = [0i32; 2];
                if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                    libc::close(real);
                    continue;
                }
                if libc::dup2(p[1], fd) < 0 {
                    libc::close(p[0]);
                    libc::close(p[1]);
                    libc::close(real);
                    continue;
                }
                libc::close(p[1]);
                let r = p[0];
                let copier = std::thread::Builder::new()
                    .name(format!("taso-blkd fd {fd}"))
                    .spawn(move || copy(r, real));
                match copier {
                    Ok(h) => g.push((fd, real, h)),
                    Err(_) => {
                        // No copier: the real stream back, as it was.
                        libc::dup2(real, fd);
                        libc::close(r);
                        libc::close(real);
                    }
                }
            }
        }
    }

    /// Copy `r` to `real` until `r` ends; a failed write drops the bytes.
    fn copy(r: i32, real: i32) {
        let mut buf = [0u8; 8192];
        loop {
            // SAFETY: `buf` is ours and as long as said.
            let n = unsafe { libc::read(r, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                break;
            }
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            let mut off = 0usize;
            while off < n as usize {
                // SAFETY: as above, within the bytes read.
                let w = unsafe { libc::write(real, buf[off..].as_ptr().cast(), n as usize - off) };
                if w > 0 {
                    off += w as usize;
                } else if w < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                } else {
                    break; // lost, as log! promises
                }
            }
        }
        // SAFETY: both are this copier's.
        unsafe {
            libc::close(r);
            libc::close(real);
        }
    }

    /// The real streams back, the copies finished (at most a second: a
    /// child holding a pipe would keep it open), then exit.
    pub fn drained_exit(code: i32) -> ! {
        let guarded = std::mem::take(&mut *GUARDED.lock().unwrap_or_else(|e| e.into_inner()));
        let mut copiers = Vec::new();
        for (fd, real, h) in guarded {
            // SAFETY: `real` is open until its copier ends; dup2 closes
            // the pipe's write end on `fd`, so the copier sees the end.
            unsafe {
                libc::dup2(real, fd);
            }
            copiers.push(h);
        }
        let until = Instant::now() + Duration::from_secs(1);
        while copiers.iter().any(|h| !h.is_finished()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::process::exit(code)
    }
}

/// Where the store's lock is taken, for `stats lock=`: every hold is
/// timed by its site (P5 bite 5's probe, 2026-11-04).  At P=64 on
/// the test VM a device request waited ~2 ms for a lock the requests
/// themselves held 10-80 µs, 23 % of the time, with ten threads queued:
/// a queue that deep needs the lock busy most of the time, so the other
/// holders -- the Warden's commands, the upkeep, the checkpoints -- are
/// counted here, each by name.  `Site::N` is the count; `SITES` names
/// them in the same order (a test checks).
#[derive(Clone, Copy)]
#[repr(usize)]
enum Site {
    Read,
    Write,
    Flush,
    Discard,
    Poisoned, // serve: is the store poisoned, before and after a command
    Resolve,  // a command's layer id looked up
    Root,
    Name,
    Find,
    Seals,
    Seal,
    Unseal,
    Fold,
    Reset,
    Export,
    Import,
    Checkpoint,
    Names,
    DropKind,
    DropBranch,
    DropSeal,
    FlushCmd,
    Branch,
    Info,
    Room,
    CompactBegin,
    CompactFinish,
    AttachKind,
    Stats,
    Upkeep,
    UpkeepCheckpoint,
    Quit,
    SyncFailed,
    N,
}
const SITES: [&str; Site::N as usize] = [
    "read",
    "write",
    "flush",
    "discard",
    "poisoned",
    "resolve",
    "root",
    "name",
    "find",
    "seals",
    "seal",
    "unseal",
    "fold",
    "reset",
    "export",
    "import",
    "checkpoint",
    "names",
    "drop_kind",
    "drop_branch",
    "drop_seal",
    "flush_cmd",
    "branch",
    "info",
    "room",
    "compact_begin",
    "compact_finish",
    "attach_kind",
    "stats",
    "upkeep",
    "upkeep_checkpoint",
    "quit",
    "sync_failed",
];
/// One site's holds: how many, their µs summed, the longest.
#[derive(Default, Clone, Copy)]
struct Hold {
    count: u64,
    total_us: u64,
    max_us: u64,
}
static HELD: Mutex<[Hold; Site::N as usize]> = Mutex::new(
    [Hold {
        count: 0,
        total_us: 0,
        max_us: 0,
    }; Site::N as usize],
);

/// The store, locked, with the hold timed until the guard drops.
struct Held<'a> {
    guard: MutexGuard<'a, Store>,
    site: Site,
    since: std::time::Instant,
}
impl std::ops::Deref for Held<'_> {
    type Target = Store;
    fn deref(&self) -> &Store {
        &self.guard
    }
}
impl std::ops::DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut Store {
        &mut self.guard
    }
}
impl Drop for Held<'_> {
    fn drop(&mut self) {
        let us = self.since.elapsed().as_micros() as u64;
        let mut held = lock(&HELD);
        let h = &mut held[self.site as usize];
        h.count += 1;
        h.total_us += us;
        h.max_us = h.max_us.max(us);
    }
}

/// The store, locked.  If a thread panicked while holding it, the store
/// is not trusted any more: it is poisoned (every call fails until the log
/// is reopened, as after a failed append) and the daemon goes on answering,
/// so `quit` still works.  The hold is timed under `site`.
fn lock_store(store: &Mutex<Store>, site: Site) -> Held<'_> {
    let guard = store.lock().unwrap_or_else(|p| {
        let mut s = p.into_inner();
        s.poison();
        s
    });
    Held {
        guard,
        site,
        since: std::time::Instant::now(),
    }
}

/// A plain table, locked, whether or not a thread panicked while holding
/// it (the device table stays consistent: entries are inserted or removed
/// whole).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Largest discard or write-zeroes request the device takes: 1 GiB.
const MAX_DISCARD: u64 = 1 << 30;

/// Device geometry and queue sizes, from the command line.
#[derive(Clone, Copy)]
struct Geometry {
    size: u64,
    depth: u16,
    /// Hardware queues per device, each served by its own thread: with
    /// one, requests the kernel has in flight together (13 at a freeze,
    /// scripts/archive/blk-trace-freeze.sh, 2026-10-26) are served one
    /// after another.
    queues: u16,
    /// Serving threads per queue (the driver's `UBLK_F_PER_IO_DAEMON`,
    /// Linux 6.16+): the queue's tags are split among them, so requests
    /// the kernel has in flight together are served together; the store's
    /// mutex is then the only serialisation.
    threads: u16,
    io_bytes: u32,
    /// Log growth between automatic checkpoints, in bytes (0: none).
    checkpoint_every: u64,
    /// Compact by itself when garbage is at least this per cent of the
    /// log (0: never) ...
    compact_pct: u64,
    /// ... and at least this many bytes.
    compact_min: u64,
}

/// A running device: its ublk id and the thread that owns it.
struct Device {
    dev_id: i32,
    thread: JoinHandle<()>,
}

/// A branch's entry in the device table.  `Starting` while its device
/// starts (several ms of the kernel's work, ~8 under a storm of forks on
/// the test VM, 2026-10-29): the table is not held across that, so a call
/// about another branch (an `info`, another `attach`) never waits on it;
/// a call that needs this branch's own entry settled waits for it
/// ([`Daemon::settled`]).  `Stopping` while `detach` kills its device
/// (review fix, 2026-11-07): the entry stays in the table until the
/// kill is known to have worked, so a failed kill leaves the device
/// `Running` and tracked, and no `attach` can start a second device for
/// the branch meanwhile.
enum Slot {
    Starting,
    Running(Device),
    Stopping,
}

/// Per-operation time on the device path, for `stats`: how long a request
/// takes in `handle` altogether, how much of that inside the store's
/// lock, and how much waiting for it.  Named by lever 3 of P5
/// (2026-10-26): 1 MiB of write-back through a branch took 37 ms with two
/// syncs on the bare-metal node, and nothing in the store accounts for it.  A FUA
/// write is counted apart (`op_wfua`): its group ends and syncs at once,
/// one of a Seal's fresh syncs (the superblock, at the freeze and at the
/// thaw; bite 5).
#[derive(Default, Clone, Copy)]
struct OpTime {
    count: u64,
    total_us: u64,
    store_us: u64,
    bytes: u64,
    wait_us: u64,
}
static OPS: Mutex<[OpTime; 5]> = Mutex::new(
    [OpTime {
        count: 0,
        total_us: 0,
        store_us: 0,
        bytes: 0,
        wait_us: 0,
    }; 5],
);
const OP_READ: usize = 0;
const OP_WRITE: usize = 1;
const OP_FLUSH: usize = 2;
const OP_DISCARD: usize = 3;
const OP_WFUA: usize = 4;
/// `TASO_BLKD_OPLOG=path`: one line per device request, `op bytes start_ns
/// end_ns copy_ns wait_ns store_ns` on CLOCK_MONOTONIC (blktrace's clock),
/// for the probe of where a request's time goes
/// (scripts/archive/blk-trace-freeze.sh).
/// Run 3 on the bare-metal node (2026-10-26) put the whole write phase of a freeze in
/// our handler, 0.92 ms per 512 KiB served one after another, and four
/// threads changed nothing; the three parts name which half it is: the
/// copy between the kernel and our buffer (`copy`, outside the lock), the
/// wait for the store's lock (`wait`), the work under it (`store`).  Off
/// unless set; costs a write per request.
static OPLOG: Mutex<Option<std::io::BufWriter<File>>> = Mutex::new(None);

/// Device ids this daemon deleted without waiting (a device that ended,
/// a leftover reaped at the start) and has not seen start again: those
/// whose char device is still there are what `stats` counts as
/// `zombies=` ([`zombies`]).
static DELETED: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// `--durable-at`: what a device request waits for (the module docs say
/// when each is right); `fua` unless set.  Set once in `main`.
static DURABLE_AT: AtomicU8 = AtomicU8::new(AT_FUA);
const AT_FLUSH: u8 = 0;
const AT_FUA: u8 = 1;
const AT_SEAL: u8 = 2;

/// A FUA write is answered once appended (`fua`, `seal`).
fn fua_early() -> bool {
    DURABLE_AT.load(Ordering::Relaxed) >= AT_FUA
}

/// A device flush is answered without a sync (`seal`).
fn flush_early() -> bool {
    DURABLE_AT.load(Ordering::Relaxed) == AT_SEAL
}

fn durable_at_name() -> &'static str {
    ["flush", "fua", "seal"][DURABLE_AT.load(Ordering::Relaxed) as usize]
}
/// The three parts of one request, for the op log and the counters.
#[derive(Clone, Copy, Default)]
struct Split {
    copy: std::time::Duration,
    wait: std::time::Duration,
    store: std::time::Duration,
}
/// The store's lock, with the wait for it measured.
fn lock_store_timed<'a>(store: &'a Mutex<Store>, split: &mut Split, site: Site) -> Held<'a> {
    let t = std::time::Instant::now();
    let s = lock_store(store, site);
    split.wait = t.elapsed();
    s
}
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the struct passed by reference, nothing else.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
fn note_op(op: usize, started: std::time::Instant, split: Split, bytes: u64) {
    if let Some(w) = lock(&OPLOG).as_mut() {
        use std::io::Write;
        let end = monotonic_ns();
        let start = end - started.elapsed().as_nanos() as u64;
        let _ = writeln!(
            w,
            "{} {bytes} {start} {end} {} {} {}",
            ["read", "write", "flush", "discard", "wfua"][op],
            split.copy.as_nanos(),
            split.wait.as_nanos(),
            split.store.as_nanos()
        );
        let _ = w.flush();
    }
    let mut ops = lock(&OPS);
    let o = &mut ops[op];
    o.count += 1;
    o.total_us += started.elapsed().as_micros() as u64;
    o.store_us += split.store.as_micros() as u64;
    o.bytes += bytes;
    o.wait_us += split.wait.as_micros() as u64;
}

struct Daemon {
    store: Arc<Mutex<Store>>,
    /// The log's fdatasync, outside the store's lock, one for every group
    /// ended while the last one ran (Seals, device flushes, FUA writes).
    sync: Arc<Syncer>,
    devices: Mutex<HashMap<LayerId, Slot>>,
    /// Signalled when a `Starting` entry becomes `Running` or goes.
    settle: Condvar,
    /// How long a call waits for its branch's entry to settle
    /// ([`Daemon::settled`]); [`SETTLE_WAIT`] but in tests.
    settle_wait: std::time::Duration,
    geometry: Geometry,
    /// A compaction is running.
    compacting: AtomicBool,
    /// What this start found in the log (`recovered`).
    recovered: Recovered,
}

fn main() {
    // First, before any thread starts (the stream copiers, the devices',
    // upkeep, the connections'): every thread inherits the block, so a
    // stop signal reaches only the signal thread, never one that would
    // end the process on the spot (C3-h).
    let stop_signals = signals::block().unwrap_or_else(|e| {
        log!("taso-blkd: cannot block SIGTERM and SIGINT: {e}");
        std::process::exit(1);
    });
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: taso-blkd LOG SOCKET [--size-gib N] [--depth N] [--queues N] [--io-kib N] [--checkpoint-mib N] [--compact-pct N] [--compact-min-mib N] [--durable-at flush|fua|seal]";
    if args.len() < 3 {
        log!("{usage}");
        std::process::exit(64);
    }
    let (log, socket) = (PathBuf::from(&args[1]), PathBuf::from(&args[2]));
    let mut g = Geometry {
        size: 4 << 30,
        depth: 32,
        queues: 1,
        threads: 1,
        // 512 KiB: the geometry of common disks; on the test VM it measured
        // the same as 128 KiB (blk-bench, 2026-10-19, within run noise).
        io_bytes: 512 << 10,
        checkpoint_every: 256 << 20,
        compact_pct: 0,
        compact_min: 1 << 30,
    };
    let mut rest = args[3..].iter();
    while let Some(flag) = rest.next() {
        if flag == "--durable-at" {
            match rest.next().map(String::as_str) {
                Some("flush") => DURABLE_AT.store(AT_FLUSH, Ordering::Relaxed),
                Some("fua") => DURABLE_AT.store(AT_FUA, Ordering::Relaxed),
                Some("seal") => DURABLE_AT.store(AT_SEAL, Ordering::Relaxed),
                _ => {
                    log!("bad argument {flag}: flush, fua or seal\n{usage}");
                    std::process::exit(64);
                }
            }
            continue;
        }
        let value = rest.next().and_then(|v| v.parse::<u64>().ok());
        match (flag.as_str(), value) {
            ("--size-gib", Some(v)) if v > 0 => g.size = v << 30,
            ("--depth", Some(v)) if (1..=4096).contains(&v) => g.depth = v as u16,
            ("--queues", Some(v)) if (1..=64).contains(&v) => g.queues = v as u16,
            ("--threads", Some(v)) if (1..=64).contains(&v) => g.threads = v as u16,
            ("--io-kib", Some(v)) if v >= 4 && v % 4 == 0 && v <= 16384 => {
                g.io_bytes = (v as u32) << 10
            }
            ("--checkpoint-mib", Some(v)) if v <= 1 << 20 => g.checkpoint_every = v << 20,
            ("--compact-pct", Some(v)) if v <= 99 => g.compact_pct = v,
            ("--compact-min-mib", Some(v)) if v <= 1 << 24 => g.compact_min = v << 20,
            _ => {
                log!("bad argument {flag}\n{usage}");
                std::process::exit(64);
            }
        }
    }

    // From here on libraries may print (libublk); no write may panic.
    streams::guard();
    // Last for the out-of-memory killer (review fix, 2026-11-07): every
    // Vessel's disk is served from here, and agents run without memory
    // limits unless the operator sets them.
    if let Err(e) = std::fs::write("/proc/self/oom_score_adj", "-1000") {
        log!("taso-blkd: cannot protect itself from the out-of-memory killer: {e}");
    }

    let (store, recovered) = if log.exists() {
        match Store::open(&log) {
            Ok((s, rec)) => {
                if let Some(was) = rec.tightened {
                    log!(
                        "taso-blkd: {}: others' access taken away (was {was:o}); the log holds every Vessel's data",
                        log.display()
                    );
                }
                log!(
                    "taso-blkd: recovered {} (id {}): {} records, {} groups, {} bytes cut ({})",
                    log.display(),
                    hex(&rec.id),
                    rec.records,
                    rec.groups,
                    rec.cut,
                    match rec.checkpoint {
                        Some(lsn) => format!("from the checkpoint at record {lsn}"),
                        None => "full replay".to_string(),
                    }
                );
                if let Some(a) = &rec.set_aside {
                    log!(
                        "taso-blkd: DAMAGE in {}: the record at byte {} no longer verifies, and a later Flush record says the log was durable to byte {}. {} bytes from byte {} were set aside in {} and are not served. Seals in that part are gone from this node.",
                        log.display(),
                        a.at,
                        a.durable,
                        a.bytes,
                        a.from,
                        a.path.display()
                    );
                }
                (s, rec)
            }
            Err(e) => fail(&format!("cannot open {}: {e}", log.display())),
        }
    } else {
        let s = Store::create(&log)
            .unwrap_or_else(|e| fail(&format!("cannot create {}: {e}", log.display())));
        log!("taso-blkd: created {} (id {})", log.display(), hex(&s.id()));
        let rec = Recovered {
            id: s.id(),
            ..Recovered::default()
        };
        (s, rec)
    };

    let (removed, failed) = reap_dead_devices();
    if removed + failed > 0 {
        log!("taso-blkd: removed {removed} leftover devices of dead daemons ({failed} could not be removed)");
    }

    // Held until the process exits: while it is, no other taso-blkd
    // takes this socket.
    let (listener, socket, _socket_lock) = bind_socket(&socket)
        .unwrap_or_else(|e| fail(&format!("cannot serve on {}: {e}", socket.display())));
    log!(
        "taso-blkd: serving {} on {} (open-file limit {}, durable at {})",
        log.display(),
        socket.path.display(),
        raise_open_files(),
        durable_at_name()
    );

    let sync = Arc::new(
        store
            .syncer()
            .unwrap_or_else(|e| fail(&format!("cannot clone the log's descriptor: {e}"))),
    );
    if let Ok(path) = std::env::var("TASO_BLKD_OPLOG") {
        match File::create(&path) {
            Ok(f) => *lock(&OPLOG) = Some(std::io::BufWriter::new(f)),
            Err(e) => fail(&format!("cannot create {path}: {e}")),
        }
    }
    let daemon = Arc::new(Daemon {
        store: Arc::new(Mutex::new(store)),
        sync,
        devices: Mutex::new(HashMap::new()),
        settle: Condvar::new(),
        settle_wait: SETTLE_WAIT,
        geometry: g,
        compacting: AtomicBool::new(false),
        recovered,
    });
    if g.checkpoint_every > 0 || g.compact_pct > 0 {
        let d = daemon.clone();
        std::thread::Builder::new()
            .name("upkeep".into())
            .spawn(move || upkeep(&d))
            .unwrap_or_else(|e| fail(&format!("cannot start the upkeep thread: {e}")));
    }
    // The log's reserve, kept ahead of its tail (maturity review finding
    // 4): its own thread, outside the store's lock.
    {
        let filler = lock_store(&daemon.store, Site::Upkeep).filler();
        std::thread::Builder::new()
            .name("reserve".into())
            .spawn(move || reserve(&filler))
            .unwrap_or_else(|e| fail(&format!("cannot start the reserve thread: {e}")));
    }
    // A signal that came during the start (the log's replay) waited,
    // blocked: it is taken now, with the daemon serving.
    {
        let d = daemon.clone();
        signals::stop_on(stop_signals, socket.clone(), move || d.shutdown())
            .unwrap_or_else(|e| fail(&format!("cannot start the signal thread: {e}")));
    }
    for conn in listener.incoming() {
        let Ok(conn) = conn else {
            // An accept that fails may fail for a while (no descriptor
            // left): wait a little, so this loop does not take a whole
            // CPU from the devices meanwhile (audit 2026-11-09, accept
            // loop).
            std::thread::sleep(ACCEPT_RETRY);
            continue;
        };
        let d = daemon.clone();
        let socket = socket.clone();
        // Not `std::thread::spawn`: it panics when the system refuses a
        // thread, and a panic here, on the main thread, ends the process
        // and every Vessel's disk with it (audit 2026-11-09, accept loop).
        let spawned = std::thread::Builder::new().spawn(move || {
            if let Some(code) = serve(&d, conn) {
                socket.remove();
                log!("taso-blkd: quit");
                streams::drained_exit(code);
            }
        });
        if let Some(line) = connection_refused(spawned) {
            log!("{line}");
        }
    }
}

/// The control socket this daemon bound: its path and which file it was,
/// so that quitting removes it only while it is still this daemon's.
#[derive(Clone, Debug)]
struct OwnSocket {
    path: PathBuf,
    /// Device, inode and change time (s, ns): a freed inode number is
    /// given again at once, so the inode alone does not tell two sockets
    /// apart.
    id: (u64, u64, i64, i64),
}

/// [`OwnSocket::id`] of `m`.
fn socket_id(m: &std::fs::Metadata) -> (u64, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}

impl OwnSocket {
    /// Remove the socket if it is still the one bound: a daemon started
    /// on the same path after this one keeps its own (audit 2026-11-16,
    /// S6: quit removed whatever was at the path).
    fn remove(&self) {
        if let Ok(m) = std::fs::symlink_metadata(&self.path) {
            if socket_id(&m) == self.id {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Take the control socket at `path` for this daemon (audit 2026-11-16,
/// S6: the path was removed unconditionally, so a second daemon with
/// another log took a live daemon's control connections, and an ordinary
/// file at the path was deleted).
///
/// An exclusive lock on `<path>.lock`, held as long as the returned file
/// is (the process's life), says which daemon owns the path: a second is
/// refused while the first lives, and a crashed one's lock goes with it.
/// At the path itself only a socket nobody answers on (a dead daemon's)
/// is replaced; a live one (a daemon from before this lock) and anything
/// that is not a socket are refused, never removed.  The socket is the
/// owner's alone (0600: the Warden runs as root).
fn bind_socket(path: &Path) -> std::io::Result<(UnixListener, OwnSocket, File)> {
    use std::io::{Error, ErrorKind};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    // SAFETY: a valid descriptor, owned by `lock` for this call.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = Error::last_os_error();
        return Err(if e.kind() == ErrorKind::WouldBlock {
            Error::new(
                ErrorKind::AddrInUse,
                "another taso-blkd owns this socket (it holds its .lock)",
            )
        } else {
            e
        });
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if UnixStream::connect(path).is_ok() {
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "a live daemon answers on this socket",
                ));
            }
            std::fs::remove_file(path)?; // a dead daemon's
        }
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "it exists and is not a socket: not removed",
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let own = OwnSocket {
        path: path.to_path_buf(),
        id: socket_id(&std::fs::symlink_metadata(path)?),
    };
    Ok((listener, own, lock))
}

/// How long a call waits for a device of its branch to finish starting
/// or stopping: well under the Warden's 120 s for an answer.
const SETTLE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the accept loop waits after an accept that failed.
const ACCEPT_RETRY: std::time::Duration = std::time::Duration::from_millis(50);

/// What the accept loop says when a connection's thread could not be
/// started: the line for the log, or `None` if it runs.  The connection
/// went with the closure that held it, so its caller sees it closed and
/// can try again; the devices and the other connections are served on.
fn connection_refused(spawned: std::io::Result<std::thread::JoinHandle<()>>) -> Option<String> {
    match spawned {
        Ok(_) => None,
        Err(e) => Some(format!(
            "taso-blkd: a control connection is dropped: cannot start its thread: {e}"
        )),
    }
}

/// Raise the open-file soft limit to the hard limit and return the soft
/// limit in force.  Each live device holds about two descriptors (its
/// character device and its io_uring); the usual soft limit of 1024 stopped
/// K3 near 475 devices.
fn raise_open_files() -> u64 {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write the struct passed
    // by reference, which lives for the whole call.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return 0;
        }
        if lim.rlim_cur < lim.rlim_max {
            let want = libc::rlimit {
                rlim_cur: lim.rlim_max,
                rlim_max: lim.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &want) == 0 {
                lim = want;
            }
        }
    }
    lim.rlim_cur
}

/// Write a checkpoint whenever the log has grown by `--checkpoint-mib`
/// since the last one, and compact when garbage passes `--compact-pct`.
/// Runs for the daemon's life.
/// Keep the log's reserve ahead of its tail (`store.rs`, `RESERVE`):
/// filled when the store says it ran low, and looked at every second.
/// A full disk is said once, until there is room again; any other failure
/// has set the log's failure latch (the store refuses everything) and
/// ends this thread.
fn reserve(f: &Filler) {
    let mut first = true;
    let mut full = false;
    loop {
        match f.fill_ahead() {
            Ok(n) => {
                if first && n > 0 {
                    log!(
                        "taso-blkd: reserve: {} MiB ready ahead of the log's tail",
                        n >> 20
                    );
                }
                if full {
                    log!("taso-blkd: reserve: room again on the log's disk");
                    full = false;
                }
            }
            Err(e) if no_room(&e) => {
                if !full {
                    log!(
                        "taso-blkd: reserve: the log's disk is full ({e}): a write that does not fit is refused with ENOSPC, the rest go on"
                    );
                    full = true;
                }
            }
            Err(e) => {
                log!("taso-blkd: reserve: {e}: the store refuses everything until it is reopened");
                return;
            }
        }
        first = false;
        f.wait(std::time::Duration::from_secs(1));
    }
}

/// A store error that is a disk without room (`StorageFull`): the one
/// request is refused with ENOSPC, nothing else is affected (finding 4).
fn no_room(e: &StoreError) -> bool {
    matches!(e, StoreError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull)
}

/// The branches a write was refused for lack of room, each said once
/// until a write to it goes through again.
static FULL: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());
static ANY_FULL: AtomicBool = AtomicBool::new(false);

/// A write to `branch` refused, no room: said once per branch.
fn refused_full(branch: LayerId, lba: u64, e: &StoreError) -> i32 {
    let mut full = FULL.lock().unwrap_or_else(PoisonError::into_inner);
    if full.insert(branch.get()) {
        log!(
            "taso-blkd: {branch}: write at block {lba} refused, no room on the log's disk ({e}): ENOSPC to this device until a write goes through"
        );
    }
    ANY_FULL.store(true, Ordering::SeqCst);
    -libc::ENOSPC
}

/// A write to `branch` went through: if it was refused for room before,
/// say that it has room again.
fn wrote(branch: LayerId) {
    if !ANY_FULL.load(Ordering::SeqCst) {
        return;
    }
    let mut full = FULL.lock().unwrap_or_else(PoisonError::into_inner);
    if full.remove(&branch.get()) {
        log!("taso-blkd: {branch}: writes go through again");
    }
    if full.is_empty() {
        ANY_FULL.store(false, Ordering::SeqCst);
    }
}

fn upkeep(d: &Daemon) {
    let g = d.geometry;
    let mut last = lock_store(&d.store, Site::Upkeep).stats().log_bytes;
    // Said once until there is room again, not every 5 s.
    let mut short_of_room = false;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let stats = lock_store(&d.store, Site::Upkeep).stats();
        let due = g.compact_pct > 0
            && stats.garbage_bytes >= g.compact_min
            && stats.garbage_bytes * 100 >= stats.log_bytes * g.compact_pct;
        // While another compaction (the `compact` command) runs, nothing
        // to do this round.
        if due && !d.compacting.load(Ordering::SeqCst) {
            match d.room_to_compact() {
                Err(why) => {
                    if !short_of_room {
                        log!("taso-blkd: compaction waits: {why}");
                        short_of_room = true;
                    }
                }
                Ok(()) => {
                    short_of_room = false;
                    log!(
                        "taso-blkd: compacting: {} MiB of garbage in {} MiB of log",
                        stats.garbage_bytes >> 20,
                        stats.log_bytes >> 20
                    );
                    match d.compact() {
                        Ok(c) => log!("taso-blkd: compacted: {}", compacted(&c)),
                        Err(e) if e == BUSY => {}
                        Err(e) => {
                            log!("taso-blkd: compaction: {e}");
                            // Not again at once: what failed would likely
                            // fail the same way.
                            std::thread::sleep(std::time::Duration::from_secs(60));
                        }
                    }
                    // A compaction leaves a checkpoint of the new log.
                    last = lock_store(&d.store, Site::Upkeep).stats().log_bytes;
                    continue;
                }
            }
        }
        if g.checkpoint_every > 0 && stats.log_bytes.saturating_sub(last) >= g.checkpoint_every {
            let mut s = lock_store(&d.store, Site::UpkeepCheckpoint);
            match s.checkpoint() {
                Ok(lsn) => {
                    last = s.stats().log_bytes;
                    log!(
                        "taso-blkd: checkpoint at record {lsn} ({} MiB of log)",
                        last >> 20
                    );
                }
                Err(e) => log!("taso-blkd: checkpoint: {e}"),
            }
        }
    }
}

/// What `compact` answers while a compaction is running.
const BUSY: &str = "a compaction is already running";

/// Bytes free for an unprivileged writer on the file system holding `dir`.
fn free_bytes(dir: &std::path::Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: `c` is a valid NUL-terminated path for the whole call, and
    // statvfs only writes the struct passed by reference.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(st.f_bavail as u64 * st.f_frsize as u64)
    }
}

/// `before=… after=… live=… records=…` (bytes, bytes, bytes, count).
fn compacted(c: &Compacted) -> String {
    format!(
        "before={} after={} live={} records={}{}",
        c.before,
        c.after,
        c.live,
        c.records,
        if c.checkpoint {
            ""
        } else {
            " checkpoint=missing"
        }
    )
}

/// An absolute file path argument.
fn file_arg(w: Option<&&str>) -> Result<PathBuf, String> {
    let p = PathBuf::from(w.ok_or("missing file path")?);
    if !p.is_absolute() {
        return Err(format!("{} is not an absolute path", p.display()));
    }
    Ok(p)
}

/// The answer to `recovered`: what this start found in the log, for the
/// Warden to ask (the block log format design of 2026-11-25, 3.4).
///
/// ```text
///   id=<32 hex>   the log's identity, from its header
///   cut=<bytes>   a torn tail, cut at this start (0: none)
///   aside=<bytes> damage, set aside whole at this start (0: none); then also
///     aside_at=<offset>       where the record that no longer verified starts
///     aside_from=<offset>     where the part set aside began: the log's length after
///     aside_durable=<offset>  the durable end a later Flush record named
///     aside_file=<name>       the file beside the log that holds the part
/// ```
///
/// The Seals whose layers lay in a part set aside are gone from this
/// node's block log; the part itself is kept and is not served.
fn recovered_answer(rec: &Recovered) -> String {
    let mut a = format!("id={} cut={}", hex(&rec.id), rec.cut);
    match &rec.set_aside {
        None => a.push_str(" aside=0"),
        Some(s) => {
            let name = s.path.file_name().unwrap_or_default().as_encoded_bytes();
            a.push_str(&format!(
                " aside={} aside_at={} aside_from={} aside_durable={} aside_file={}",
                s.bytes,
                s.at,
                s.from,
                s.durable,
                one_word(name)
            ));
        }
    }
    a
}

/// `name` as one word of an answer line: every byte but letters, digits
/// and `.`, `_`, `-` as `%XX` (an answer's words are split at spaces).
fn one_word(name: &[u8]) -> String {
    name.iter()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-' => {
                (*b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Lowercase hex of `b`.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Bytes from lowercase or uppercase hex.
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("bad hex {s:?}: odd length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(s.get(i..i + 2).unwrap_or("x"), 16)
                .map_err(|_| format!("bad hex {s:?}"))
        })
        .collect()
}

fn fail(msg: &str) -> ! {
    log!("taso-blkd: {msg}");
    streams::drained_exit(1);
}

/// Serve one control connection.  `Some(exit code)` if it asked the
/// daemon to quit: by then the devices are stopped and the final
/// checkpoint written, or the answer said which failed (round 2, R2-04).
fn serve(d: &Daemon, conn: UnixStream) -> Option<i32> {
    let Ok(mut out) = conn.try_clone() else {
        return None;
    };
    for line in BufReader::new(conn).lines() {
        let Ok(line) = line else { return None };
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        let mut quit = words[0] == "quit";
        let poisoned_before = lock_store(&d.store, Site::Poisoned).is_poisoned();
        let result = if quit {
            let one_quit = lock(&QUITTING);
            match d.shutdown() {
                Quit::Done(r) => {
                    // The process exits after the answer: no other quit
                    // or signal starts a second shutdown meanwhile.
                    std::mem::forget(one_quit);
                    r
                }
                // Nothing stopped: the daemon serves on (busy devices).
                Quit::Refused(e) => {
                    quit = false;
                    Err(e)
                }
            }
        } else {
            d.command(&words)
        };
        let answer = match result {
            Ok(a) if a.is_empty() => "ok".to_string(),
            Ok(a) => format!("ok {a}"),
            Err(e) => {
                // The failure that poisoned the store is named here, once,
                // with its error: the answer carries it up to the Warden,
                // but a report that only shows the later refusals ("an
                // earlier append failed") names nothing (spec rev. 34, D93
                // class (i); E3's error-mode rounds, the test VM 2026-10-28).
                if !poisoned_before && lock_store(&d.store, Site::Poisoned).is_poisoned() {
                    log!("taso-blkd: the store is poisoned: {} failed: {e}", words[0]);
                }
                format!("err {e}")
            }
        };
        if quit {
            let _ = writeln!(out, "{answer}");
            return Some(if answer == "ok" { 0 } else { 1 });
        }
        if writeln!(out, "{answer}").is_err() {
            return None;
        }
    }
    None
}

/// Held while a shutdown runs, by `quit` and by a stop signal alike, so
/// one runs at a time; a shutdown that went through keeps it (its guard
/// forgotten) until the process exits.
static QUITTING: Mutex<()> = Mutex::new(());

/// SIGTERM and SIGINT (C3-h): blocked in every thread by [`block`], first
/// thing in `main`, and taken by one thread ([`stop_on`]) that does what
/// `quit` does.  taso-blkd runs no programs (outside its tests), so no
/// child starts with them blocked.
///
/// [`block`]: signals::block
/// [`stop_on`]: signals::stop_on
mod signals {
    use super::{lock, Quit, QUITTING};
    use std::io;
    use std::sync::MutexGuard;
    use std::time::Duration;

    /// The signals asking for a stop.
    pub const STOP: [libc::c_int; 2] = [libc::SIGTERM, libc::SIGINT];

    /// The set of [`STOP`], blocked in the calling thread (and so in every
    /// thread it starts from now on).
    pub fn block() -> io::Result<libc::sigset_t> {
        // SAFETY: sigset_t is plain data, initialised by sigemptyset before use.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut set) != 0 {
                return Err(io::Error::last_os_error());
            }
            for s in STOP {
                if libc::sigaddset(&mut set, s) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            Ok(set)
        }
    }

    fn name(sig: libc::c_int) -> &'static str {
        match sig {
            libc::SIGTERM => "SIGTERM",
            libc::SIGINT => "SIGINT",
            _ => "a stop signal",
        }
    }

    /// A thread that waits for the signals in `set` (blocked: [`block`])
    /// and runs `shutdown` until it goes through ([`until_done`]): then the
    /// socket is removed and the process exits (0, or 1 if the shutdown
    /// failed).
    pub fn stop_on(
        set: libc::sigset_t,
        socket: super::OwnSocket,
        shutdown: impl Fn() -> Quit + Send + 'static,
    ) -> io::Result<()> {
        std::thread::Builder::new()
            .name("signals".into())
            .spawn(move || loop {
                let mut sig: libc::c_int = 0;
                // SAFETY: set is a valid, initialised signal set.
                if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
                    continue; // EINTR and the like: wait again
                }
                let name = name(sig);
                let (code, one_quit) = until_done(name, &shutdown, RETRY);
                // Held until the process exits: no `quit` starts another.
                std::mem::forget(one_quit);
                socket.remove();
                log!("taso-blkd: quit ({name})");
                super::streams::drained_exit(code);
            })
            .map(|_| ())
    }

    /// How long a refused shutdown waits before it is tried again.
    pub const RETRY: Duration = Duration::from_millis(250);

    /// Runs `shutdown` until it goes through, `retry` apart, each try
    /// holding [`QUITTING`] so a socket `quit` never runs beside it (and
    /// between tries the daemon serves on).  A refusal (a device in use) is
    /// logged once, and how many tries it took when it goes through.  The
    /// exit code (0, or 1 if the shutdown failed) and [`QUITTING`], still
    /// held: the caller keeps it while the process exits.
    pub fn until_done(
        name: &str,
        shutdown: &impl Fn() -> Quit,
        retry: Duration,
    ) -> (i32, MutexGuard<'static, ()>) {
        let mut tries = 0u64;
        loop {
            tries += 1;
            let one_quit = lock(&QUITTING);
            match shutdown() {
                Quit::Refused(e) => {
                    drop(one_quit);
                    if tries == 1 {
                        log!(
                            "taso-blkd: {name}: {e}; serving on, trying again every {} ms",
                            retry.as_millis()
                        );
                    }
                    std::thread::sleep(retry);
                }
                Quit::Done(r) => {
                    if tries > 1 {
                        log!("taso-blkd: {name}: the shutdown went through at try {tries}");
                    }
                    let code = match r {
                        Ok(_) => 0,
                        Err(e) => {
                            log!("taso-blkd: {name}: {e}");
                            1
                        }
                    };
                    return (code, one_quit);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{until_done, Quit};
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;

        /// A shutdown refused for `refusals` tries, then done with `end`:
        /// the exit code until_done answers, and how many tries it took.
        fn tries(refusals: u32, end: Result<String, String>) -> (i32, u32) {
            let calls = AtomicU32::new(0);
            let code = until_done(
                "SIGTERM",
                &|| {
                    if calls.fetch_add(1, Ordering::SeqCst) < refusals {
                        Quit::Refused("not quitting, 1 device(s) in use: L1: mounted".into())
                    } else {
                        Quit::Done(end.clone())
                    }
                },
                Duration::from_millis(1),
            );
            // The lock until_done hands back is dropped: this process goes on.
            drop(code.1);
            (code.0, calls.load(Ordering::SeqCst))
        }

        /// C3-l: one SIGTERM is all a container runtime sends.  A shutdown
        /// refused while a device is still in use (the Warden unmounting)
        /// is tried again until it goes through, not dropped; its exit code
        /// is quit's: 0, or 1 if it failed.
        #[test]
        fn one_signal_retries_a_refused_shutdown_until_it_goes_through() {
            assert_eq!(tries(0, Ok(String::new())), (0, 1));
            assert_eq!(
                tries(3, Ok(String::new())),
                (0, 4),
                "refused 3 times, then through"
            );
            assert_eq!(tries(2, Err("final checkpoint: x".into())), (1, 3));
        }
    }
}

/// What `quit` did.
enum Quit {
    /// Stopped (or tried to): the daemon exits, 0 only if all went well.
    Done(Result<String, String>),
    /// Nothing stopped: the daemon serves on.
    Refused(String),
}

impl Daemon {
    fn command(&self, words: &[&str]) -> Result<String, String> {
        let number = |i: usize| -> Result<u64, String> {
            let w = words.get(i).ok_or("missing layer id")?;
            w.trim_start_matches('L')
                .parse()
                .map_err(|_| format!("bad layer id {w}"))
        };
        let layer = |i: usize| -> Result<LayerId, String> {
            let n = number(i)?;
            self.find(n)?.ok_or_else(|| format!("no layer L{n}"))
        };
        let store_err = |e: taso_blk::store::StoreError| e.to_string();
        match words[0] {
            "root" => Ok(lock_store(&self.store, Site::Root)
                .root_seal()
                .map_err(store_err)?
                .to_string()),
            "branch" => {
                let seal = layer(1)?;
                Ok(self.branch(seal, words.get(2).copied())?.to_string())
            }
            "fork" => {
                let seal = layer(1)?;
                let branch = self.branch(seal, words.get(2).copied())?;
                match self.attach(branch) {
                    Ok(dev) => Ok(format!("{branch} {dev}")),
                    // Review fix, 2026-11-07: one command, so all or none:
                    // the branch its caller never learns of is dropped
                    // (and its name with it), or the answer says it stays.
                    Err(e) => match self.unfork(branch) {
                        Ok(()) => Err(e),
                        Err(u) => Err(format!("{e}; the new branch {branch} stays: {u}")),
                    },
                }
            }
            "name" => {
                let branch = layer(1)?;
                let name = words.get(2).copied().unwrap_or("");
                lock_store(&self.store, Site::Name)
                    .name(branch, name)
                    .map_err(store_err)?;
                Ok(String::new())
            }
            "find" => {
                let name = words.get(1).ok_or("missing name")?;
                // A poisoned store refuses (audit 2026-11-09, poisoned
                // reads): its names may be ahead of the log.
                let found = lock_store(&self.store, Site::Find)
                    .find(name)
                    .map_err(store_err)?;
                found
                    .map(|b| b.to_string())
                    .ok_or_else(|| format!("no branch named {name}"))
            }
            "seals" => {
                let branch = layer(1)?;
                let s = lock_store(&self.store, Site::Seals);
                let mut list: Vec<String> = Vec::new();
                for l in s.seals_of(branch).map_err(store_err)? {
                    let tag = s.tag(l).map_err(store_err)?;
                    list.push(format!("{l}:{}", hex(tag.unwrap_or(&[]))));
                }
                Ok(list.join(" "))
            }
            "info" => {
                let l = layer(1)?;
                Ok(self.info(l)?)
            }
            "attach" => {
                let branch = layer(1)?;
                self.attach(branch)
            }
            "seal" => {
                // Resolve the id before taking the lock: `find` locks too,
                // and the store's mutex is not re-entrant.
                let branch = layer(1)?;
                let tag = unhex(words.get(2).copied().unwrap_or(""))?;
                let (seal, lsn) = lock_store(&self.store, Site::Seal)
                    .seal_pending(branch, &tag)
                    .map_err(store_err)?;
                self.durable(lsn)?;
                Ok(seal.to_string())
            }
            "unseal" => {
                // An orphan Seal, taken but its record never accepted, that the
                // branch stands on (F1, 2026-10-28).  As `reset`: detached only.
                let branch = layer(1)?;
                let devices = self.settled(branch)?;
                if devices.contains_key(&branch) {
                    return Err(format!("{branch} is attached; unmount and detach it first"));
                }
                let freed = lock_store(&self.store, Site::Unseal)
                    .unseal(branch)
                    .map_err(store_err)?;
                drop(devices);
                Ok(freed.to_string())
            }
            "fold" => {
                // No device to detach: a fold changes no layer's reads,
                // and the Seal it takes away has nothing but the Seal on
                // top standing on it (S-c, 2026-11-14).
                let seal = layer(1)?;
                let (top, freed) = lock_store(&self.store, Site::Fold)
                    .fold(seal)
                    .map_err(store_err)?;
                Ok(format!("{top} {freed}"))
            }
            "reset" => {
                let branch = layer(1)?;
                // Hold the device table so no attach can start in between;
                // the table is always taken before the store, never after.
                let devices = self.settled(branch)?;
                if devices.contains_key(&branch) {
                    return Err(format!("{branch} is attached; unmount and detach it first"));
                }
                let discarded = lock_store(&self.store, Site::Reset)
                    .reset(branch)
                    .map_err(store_err)?;
                drop(devices);
                Ok(discarded.to_string())
            }
            "export" => {
                let to = layer(1)?;
                let from = match words.get(2) {
                    Some(&"-") => None,
                    Some(_) => Some(layer(2)?),
                    None => return Err("missing base (a Seal or -)".into()),
                };
                let path = file_arg(words.get(3))?;
                // A new file only, never over an existing one.
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
                let mut w = std::io::BufWriter::new(file);
                // The store is held for the plan only (the checks, the
                // block list); the blocks are read and the pack written
                // without it (P5 bite 5: the export held the lock 1.2 ms
                // a Seal at P=64, the largest holder, the test VM 2026-11-04).
                let plan = lock_store(&self.store, Site::Export)
                    .export_plan(to, from)
                    .map_err(store_err);
                let result = plan.and_then(|p| p.write(&mut w).map_err(store_err));
                let result = result.and_then(|n| {
                    let f = w.into_inner().map_err(|e| e.to_string())?;
                    f.sync_all().map_err(|e| e.to_string())?;
                    Ok(n)
                });
                if result.is_err() {
                    let _ = std::fs::remove_file(&path);
                }
                Ok(result?.to_string())
            }
            "import" => {
                let branch = layer(1)?;
                let path = file_arg(words.get(2))?;
                let file = File::open(&path)
                    .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
                let mut r = std::io::BufReader::with_capacity(1 << 20, file);
                // As for reset: the device table first, so no attach starts.
                let devices = self.settled(branch)?;
                if devices.contains_key(&branch) {
                    return Err(format!("{branch} is attached; unmount and detach it first"));
                }
                let n = lock_store(&self.store, Site::Import)
                    .import(branch, &mut r)
                    .map_err(store_err)?;
                drop(devices);
                Ok(n.to_string())
            }
            "checkpoint" => Ok(lock_store(&self.store, Site::Checkpoint)
                .checkpoint()
                .map_err(store_err)?
                .to_string()),
            "compact" => {
                self.room_to_compact()?;
                Ok(compacted(&self.compact()?))
            }
            "names" => {
                let names = lock_store(&self.store, Site::Names)
                    .names()
                    .map_err(store_err)?;
                Ok(names
                    .into_iter()
                    .map(|(n, b)| format!("{n}:{b}"))
                    .collect::<Vec<_>>()
                    .join(" "))
            }
            "detach" => {
                // A device can still be detached from a poisoned store:
                // the store then refuses to name a layer (audit
                // 2026-11-09, poisoned reads), but the device table names
                // every attached branch, and a detach needs nothing else.
                let branch = match layer(1) {
                    Ok(b) => b,
                    Err(e) => self.attached(number(1)?).ok_or(e)?,
                };
                self.detach(branch)?;
                Ok(String::new())
            }
            "drop" => {
                self.drop_layer(layer(1)?, kill_device)?;
                Ok(String::new())
            }
            "flush" => {
                let lsn = lock_store(&self.store, Site::FlushCmd)
                    .flush_pending()
                    .map_err(store_err)?;
                self.durable(lsn)?;
                Ok(lsn.to_string())
            }
            "stats" => Ok(self.stats()),
            // This start's facts: no lock, and answered on a poisoned
            // store too (as `stats` is).
            "recovered" => Ok(recovered_answer(&self.recovered)),
            "quit" => match self.shutdown() {
                Quit::Done(r) => r,
                Quit::Refused(e) => Err(e),
            },
            other => Err(format!("unknown command {other}")),
        }
    }

    /// A new branch on `seal`, named `name` if given.  The name is checked
    /// first and the store lock is held throughout, so a bad or taken name
    /// makes no branch and appends nothing.
    fn branch(&self, seal: LayerId, name: Option<&str>) -> Result<LayerId, String> {
        let mut s = lock_store(&self.store, Site::Branch);
        if let Some(n) = name {
            s.check_name(n).map_err(|e| e.to_string())?;
        }
        let branch = s.fork(seal).map_err(|e| e.to_string())?;
        if let Some(n) = name {
            // Checked above under the same lock; only an I/O error is left.
            s.name(branch, n).map_err(|e| e.to_string())?;
        }
        Ok(branch)
    }

    /// `kind=… parent=… name=… tag=… origin=… dev=…` for a live layer.
    fn info(&self, l: LayerId) -> Result<String, String> {
        // The device table first, then the store: never both at once.
        // Settled for this layer only: a device starting for another
        // branch is not waited for.
        let dev = match self.settled(l)?.get(&l) {
            Some(Slot::Running(d)) => Some(format!("/dev/ublkb{}", d.dev_id)),
            _ => None,
        };
        let s = lock_store(&self.store, Site::Info);
        // A poisoned store refuses all of these (audit 2026-11-09,
        // poisoned reads), and so does this answer.
        let map = s.map().map_err(|e| e.to_string())?;
        let kind = map.kind(l).map_err(|e| e.to_string())?;
        let parent = map.parent(l).map_err(|e| e.to_string())?;
        let name = s.name_of(l).map_err(|e| e.to_string())?;
        let tag = s.tag(l).map_err(|e| e.to_string())?;
        let origin = s.origin(l).map_err(|e| e.to_string())?;
        let or_dash = |o: Option<String>| o.unwrap_or_else(|| "-".to_string());
        Ok(format!(
            "kind={} parent={} name={} tag={} origin={} dev={}",
            if kind == Kind::Branch {
                "branch"
            } else {
                "seal"
            },
            or_dash(parent.map(|p| p.to_string())),
            or_dash(name.map(str::to_string)),
            or_dash(tag.map(hex)),
            or_dash(origin.map(|o| o.to_string())),
            or_dash(dev),
        ))
    }

    /// Whether the log's file system has room for a compaction: a copy
    /// of the live blocks while the old log still stands, plus room for
    /// what arrives meanwhile (a quarter of the live size, at least 256
    /// MiB).  `Err` says how much is wanted and how much there is.
    fn room_to_compact(&self) -> Result<(), String> {
        let (live, path) = {
            let s = lock_store(&self.store, Site::Room);
            let st = s.stats();
            (
                st.log_bytes.saturating_sub(st.garbage_bytes),
                s.path().to_path_buf(),
            )
        };
        let want = live + (live / 4).max(256 << 20);
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let free = free_bytes(dir).map_err(|e| format!("cannot read free space: {e}"))?;
        if free < want {
            return Err(format!(
                "not enough room: wants {} MiB free, has {} MiB",
                want >> 20,
                free >> 20
            ));
        }
        Ok(())
    }

    /// Compact the log, holding the store only to begin and to finish.
    fn compact(&self) -> Result<Compacted, String> {
        if self.compacting.swap(true, Ordering::SeqCst) {
            return Err(BUSY.to_string());
        }
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _done = Done(&self.compacting);
        let e = |e: taso_blk::store::StoreError| e.to_string();
        let mut c = lock_store(&self.store, Site::CompactBegin)
            .compaction()
            .map_err(e)?;
        c.copy().map_err(e)?;
        // Catch up until a round finds little, so what finish copies with
        // the store held is short.
        for _ in 0..16 {
            if c.catch_up().map_err(e)? < 256 {
                break;
            }
        }
        let done = c
            .finish(&mut lock_store(&self.store, Site::CompactFinish))
            .map_err(e)?;
        // The store is let go of here; the caller drops `done.old_log`,
        // whose close frees the old file's space and may take a while.
        Ok(done)
    }

    /// The live layer with id number `n`, if any.  An error if the store
    /// is poisoned: its map may be ahead of the log, so it names no layer
    /// (audit 2026-11-09, poisoned reads).
    fn find(&self, n: u64) -> Result<Option<LayerId>, String> {
        Ok(lock_store(&self.store, Site::Resolve)
            .map()
            .map_err(|e| e.to_string())?
            .live(n))
    }

    /// The branch with id number `n` in the device table, if any: asked
    /// without the store.
    fn attached(&self, n: u64) -> Option<LayerId> {
        lock(&self.devices).keys().find(|l| l.get() == n).copied()
    }

    /// Drop a layer: a branch's device is detached first (`kill` stops it;
    /// a test's can fail), then the branch is dropped while the device
    /// table is held, as `reset` does, so no attach starts in between and
    /// no branch is dropped under a device (review fix, 2026-11-07: the
    /// detach's error was ignored and the table not held, so an attach
    /// that had checked the branch could start a device for it after the
    /// drop, and a failed kill left a device on a dropped branch).
    fn drop_layer(
        &self,
        l: LayerId,
        kill: impl FnOnce(i32) -> Result<(), String>,
    ) -> Result<(), String> {
        let kind = lock_store(&self.store, Site::DropKind)
            .map()
            .map_err(|e| e.to_string())?
            .kind(l)
            .map_err(|e| e.to_string())?;
        if kind != Kind::Branch {
            return lock_store(&self.store, Site::DropSeal)
                .drop_seal(l)
                .map_err(|e| e.to_string());
        }
        let attached = matches!(self.settled(l)?.get(&l), Some(Slot::Running(_)));
        if attached {
            self.detach_with(l, kill)?;
        }
        // The table, then the store, never the other way round.
        let devices = self.settled(l)?;
        if devices.contains_key(&l) {
            return Err(format!("{l} is attached; detach it first"));
        }
        lock_store(&self.store, Site::DropBranch)
            .drop_branch(l)
            .map_err(|e| e.to_string())?;
        drop(devices);
        Ok(())
    }

    /// Start a device for `branch`.  Returns its block device path.
    fn attach(&self, branch: LayerId) -> Result<String, String> {
        {
            // The kind is checked and the branch marked Starting under one
            // hold of the table (the table, then the store), so a drop
            // cannot come between them (review fix H2).
            let mut devices = lock(&self.devices);
            if lock_store(&self.store, Site::AttachKind)
                .map()
                .map_err(|e| e.to_string())?
                .kind(branch)
                .map_err(|e| e.to_string())?
                != Kind::Branch
            {
                return Err(format!("{branch} is a Seal; attach a branch"));
            }
            match devices.get(&branch) {
                Some(Slot::Running(d)) => {
                    return Err(format!(
                        "{branch} is already attached as /dev/ublkb{}",
                        d.dev_id
                    ))
                }
                Some(Slot::Starting) => {
                    return Err(format!(
                        "{branch} is already attached (its device is starting)"
                    ))
                }
                Some(Slot::Stopping) => {
                    return Err(format!(
                        "{branch} is attached (its device is being stopped)"
                    ))
                }
                None => {}
            }
            devices.insert(branch, Slot::Starting);
        }
        // The table is let go of while the device starts.
        taso_core::hold("blkd.attach");
        let started = self.start_device(branch);
        let mut devices = lock(&self.devices);
        let answer = match started {
            Ok(dev) => {
                let path = format!("/dev/ublkb{}", dev.dev_id);
                // The id is a new device's now, not a deleted one's.
                lock(&DELETED).remove(&dev.dev_id);
                devices.insert(branch, Slot::Running(dev));
                Ok(path)
            }
            Err(e) => {
                devices.remove(&branch);
                Err(e)
            }
        };
        drop(devices);
        self.settle.notify_all();
        answer
    }

    /// Start `branch`'s device and wait for it to be up (no lock held).
    fn start_device(&self, branch: LayerId) -> Result<Device, String> {
        let (tx, rx) = mpsc::channel();
        let store = self.store.clone();
        let sync = self.sync.clone();
        let g = self.geometry;
        let thread = std::thread::Builder::new()
            .name(format!("dev-{branch}"))
            .spawn(move || run_device(store, sync, branch, g, tx))
            .map_err(|e| format!("cannot start device thread: {e}"))?;
        match rx.recv() {
            Ok(Ok(dev_id)) => Ok(Device { dev_id, thread }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(format!("device for {branch} did not start: {e}"))
            }
            Err(_) => {
                let _ = thread.join();
                Err(format!("device for {branch} did not start"))
            }
        }
    }

    /// The device table, once `branch`'s entry is neither `Starting` nor
    /// `Stopping`; refused if it is still one of them after
    /// [`Daemon::settle_wait`].  A start or a stop takes milliseconds; one
    /// that never ends held every later call about its branch, each in a
    /// thread of its own, for good (soak, the test VM 2026-11-12: 482 of
    /// them, and every Warden start hung).  Refused, the caller hears why
    /// and the thread ends; the other branches are served meanwhile.
    fn settled(&self, branch: LayerId) -> Result<MutexGuard<'_, HashMap<LayerId, Slot>>, String> {
        let deadline = std::time::Instant::now() + self.settle_wait;
        let mut devices = lock(&self.devices);
        loop {
            let state = match devices.get(&branch) {
                Some(Slot::Starting) => "starting",
                Some(Slot::Stopping) => "stopping",
                _ => return Ok(devices),
            };
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(format!(
                    "{branch}'s device is still {state} after {} s",
                    self.settle_wait.as_secs()
                ));
            }
            devices = self
                .settle
                .wait_timeout(devices, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Stop `branch`'s device and wait for its thread.
    fn detach(&self, branch: LayerId) -> Result<(), String> {
        self.detach_with(branch, kill_device)
    }

    /// [`Self::detach`] with the kill given (a test's can fail).  The
    /// entry is `Stopping` while the kill runs, the table not held; a
    /// failed kill puts the device back `Running`, still tracked, and says
    /// so (review fix H3: the entry used to be gone before the kill, so a
    /// failed kill lost the device and its serving thread, a retry said
    /// "not attached", and `stop_all` never found it again).
    fn detach_with(
        &self,
        branch: LayerId,
        kill: impl FnOnce(i32) -> Result<(), String>,
    ) -> Result<(), String> {
        let d = {
            let mut devices = self.settled(branch)?;
            match devices.remove(&branch) {
                Some(Slot::Running(d)) => {
                    devices.insert(branch, Slot::Stopping);
                    d
                }
                Some(other) => {
                    // Not reachable: settled waits out Starting and Stopping.
                    devices.insert(branch, other);
                    return Err(format!("{branch} is not attached"));
                }
                None => return Err(format!("{branch} is not attached")),
            }
        };
        if let Err(e) = kill(d.dev_id) {
            lock(&self.devices).insert(branch, Slot::Running(d));
            self.settle.notify_all();
            return Err(e);
        }
        let _ = d.thread.join();
        lock(&self.devices).remove(&branch);
        self.settle.notify_all();
        Ok(())
    }

    fn stop_all_with(&self, kill: impl Fn(i32) -> Result<(), String>) -> Result<(), String> {
        let branches: Vec<LayerId> = lock(&self.devices).keys().copied().collect();
        let mut failed = Vec::new();
        for b in branches {
            if let Err(e) = self.detach_with(b, &kill) {
                log!("taso-blkd: {e}");
                failed.push(e);
            }
        }
        match failed.len() {
            0 => Ok(()),
            n => Err(format!("{n} device(s) did not stop, first: {}", failed[0])),
        }
    }

    /// `quit`: every device stopped, then the last group ended and a
    /// checkpoint left, so the next start is quick and loses nothing.
    /// Answered only after both, with what failed (round 2, R2-04): a
    /// failed final flush or checkpoint is never an "ok".  Refused, with
    /// nothing stopped and the daemon serving on, while a device is in use
    /// (mounted): its stop would wait for the unmount for good (soak,
    /// the test VM 2026-11-08).
    fn shutdown(&self) -> Quit {
        self.shutdown_with(in_use, kill_device)
    }

    fn shutdown_with(
        &self,
        in_use: impl Fn(i32) -> Option<String>,
        kill: impl Fn(i32) -> Result<(), String>,
    ) -> Quit {
        let busy: Vec<String> = lock(&self.devices)
            .iter()
            .filter_map(|(b, slot)| match slot {
                Slot::Running(d) => in_use(d.dev_id).map(|e| format!("{b}: {e}")),
                _ => None,
            })
            .collect();
        if !busy.is_empty() {
            return Quit::Refused(format!(
                "not quitting, {} device(s) in use: {}",
                busy.len(),
                busy.join("; ")
            ));
        }
        Quit::Done(self.shutdown_now(kill))
    }

    fn shutdown_now(&self, kill: impl Fn(i32) -> Result<(), String>) -> Result<String, String> {
        let stopped = self.stop_all_with(kill);
        let ckpt = lock_store(&self.store, Site::Quit)
            .checkpoint()
            .map(|_| ())
            .map_err(|e| format!("final checkpoint: {e}"));
        if let Err(e) = &ckpt {
            log!("taso-blkd: {e}");
        }
        match (stopped, ckpt) {
            (Ok(()), Ok(())) => Ok(String::new()),
            (Err(a), Ok(())) | (Ok(()), Err(a)) => Err(a),
            (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        }
    }

    /// Drop `branch`, just made by a `fork` whose device did not start
    /// (R2-03).  Never one a device runs on: under the table's hold, as
    /// `drop` does (the table, then the store).
    fn unfork(&self, branch: LayerId) -> Result<(), String> {
        let devices = self.settled(branch)?;
        if devices.contains_key(&branch) {
            return Err(format!("{branch} is attached"));
        }
        let r = lock_store(&self.store, Site::DropBranch)
            .drop_branch(branch)
            .map_err(|e| e.to_string());
        drop(devices);
        r
    }

    /// Everything up to `lsn` on the medium (group commit); a failed sync
    /// poisons the store, as a failed sync under the lock did.
    fn durable(&self, lsn: u64) -> Result<(), String> {
        durable(&self.sync, &self.store, lsn).map_err(|e| e.to_string())
    }

    fn stats(&self) -> String {
        // Never hold the store lock while waiting for the device table: a
        // call settling a branch holds the table, and a starting device's
        // first reads (the kernel's) need the store.
        let devices = lock(&self.devices).len();
        let s = lock_store(&self.store, Site::Stats);
        let st = s.stats();
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let field = |k: &str| {
            status
                .lines()
                .find(|l| l.starts_with(k))
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("?")
                .to_string()
        };
        let ops = *lock(&OPS);
        // op_NAME=COUNT:TOTAL_US:STORE_US:BYTES:WAIT_US -- the fifth field,
        // the wait for the store's lock summed, since bite 5's probe.
        let op = |name: &str, o: OpTime| {
            format!(
                " {name}={}:{}:{}:{}:{}",
                o.count, o.total_us, o.store_us, o.bytes, o.wait_us
            )
        };
        // op_wsplit: where the writes' time under the lock went, µs summed
        // over every write: map, copy, hash, pwrite (store.rs Stats).
        // sync_us: the syncs= above, timed: count, total µs, longest µs
        // (the store's and the Syncer's; P5 bite 3).
        // lock=SITE:COUNT:TOTAL_US:MAX_US,... -- every hold of the store's
        // lock by site, the sites that held it at least once (bite 5).
        // layers=? once the store is poisoned: it refuses its map then
        // (the map may be ahead of the log; audit 2026-11-09, poisoned
        // reads), and the operator still needs the rest of this line, so
        // the count is shown as unknown, as threads= and rss_kib= are
        // when they cannot be read.
        let (layers, depth_max) = match s.map() {
            Ok(map) => (map.layers().to_string(), map.depth_max().to_string()),
            Err(_) => ("?".to_string(), "?".to_string()),
        };
        let (sync_us, sync_max_us) = self.sync.sync_time();
        let held = *lock(&HELD);
        let lock_line = SITES
            .iter()
            .zip(held.iter())
            .filter(|(_, h)| h.count > 0)
            .map(|(name, h)| format!("{name}:{}:{}:{}", h.count, h.total_us, h.max_us))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "log_bytes={} garbage_bytes={} records={} syncs={} lsn={} layers={} depth_max={} devices={} zombies={} threads={} rss_kib={}{}{}{}{}{} op_wsplit={}:{}:{}:{} sync_us={}:{}:{} flushes_joined={} durable_at={} lock={}",
            st.log_bytes,
            st.garbage_bytes,
            st.records,
            st.syncs + self.sync.syncs(),
            s.lsn(),
            layers,
            depth_max,
            devices,
            zombies(&DELETED, |id| {
                std::path::Path::new(&format!("/sys/class/ublk-char/ublkc{id}")).exists()
            }),
            field("Threads:"),
            field("VmRSS:"),
            op("op_read", ops[OP_READ]),
            op("op_write", ops[OP_WRITE]),
            op("op_flush", ops[OP_FLUSH]),
            op("op_discard", ops[OP_DISCARD]),
            op("op_wfua", ops[OP_WFUA]),
            st.write_map_us,
            st.write_copy_us,
            st.write_hash_us,
            st.write_pwrite_us,
            st.syncs + self.sync.syncs(),
            st.sync_us + sync_us,
            st.sync_max_us.max(sync_max_us),
            st.flushes_joined,
            durable_at_name(),
            lock_line,
        )
    }
}

/// Delete ublk devices left behind by a `taso-blkd` that died without
/// stopping them.  Ours: libublk's json for the device names target
/// [`TARGET`].  Dead: the process that added it is not a running
/// `taso-blkd` (the kernel keeps the adder's pid in the device info from
/// the moment the device is added, so a live daemon's half-started device
/// is never taken).  Uses the asynchronous delete, which does not wait for
/// the last opener: a leftover still mounted somewhere cannot hang the
/// start.  Returns (removed, failed).
fn reap_dead_devices() -> (usize, usize) {
    let Ok(entries) = std::fs::read_dir("/sys/class/ublk-char") else {
        return (0, 0);
    };
    let mut ids: Vec<i32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_prefix("ublkc")?.parse().ok())
        .collect();
    ids.sort_unstable();
    let (mut removed, mut failed) = (0, 0);
    for id in ids {
        let Ok(ctrl) = UblkCtrl::new_simple(id) else {
            continue;
        };
        if ctrl.get_target_type_from_json().ok().as_deref() != Some(TARGET) {
            continue;
        }
        if is_taso_blkd(ctrl.dev_info().ublksrv_pid) {
            continue;
        }
        match ctrl.del_dev_async() {
            Ok(_) => {
                lock(&DELETED).insert(id);
                removed += 1
            }
            Err(e) => {
                log!("taso-blkd: cannot remove leftover device {id}: {e:?}");
                failed += 1;
            }
        }
    }
    (removed, failed)
}

/// Kill a device by id (the kernel's `kill_dev`), never one in use.
///
/// A file system mounted on the device holds it exclusively, and the
/// device's thread then waits in the kernel's delete for the last opener
/// for good: `quit` and `detach` never answered (soak, the test VM
/// 2026-11-08).  So the device is opened exclusively first (`EBUSY`: in
/// use, refused, nothing stopped), and held across the stop, so nothing
/// can mount it in between.
fn kill_device(dev_id: i32) -> Result<(), String> {
    let path = format!("/dev/ublkb{dev_id}");
    let hold = hold_exclusively_waiting(|| try_exclusive(&path), &path, FREE_WITHIN, FREE_STEP)?;
    let r = UblkCtrl::new_simple(dev_id)
        .and_then(|c| c.kill_dev())
        .map(|_| ())
        .map_err(|e| format!("cannot stop /dev/ublkb{dev_id}: {e:?}"));
    drop(hold);
    r
}

/// `/dev/ublkb<dev_id>` opened exclusively, or why it cannot be: in use
/// (mounted, or held by another exclusive opener).  `None` when the node
/// is not there (udev has not made it, or already removed it): nothing can
/// be mounted through it.
fn hold_exclusively(dev_id: i32) -> Result<Option<File>, String> {
    hold_exclusively_at(&format!("/dev/ublkb{dev_id}"))
}

/// How long a device found in use at its stop is waited for, and how
/// often it is tried again (D&D (b) and mechanism 2, 2026-11-27).  A mount
/// namespace made while a Vessel is mounted (every runc start) holds a
/// copy of its filesystem, and with it the device, until the kernel
/// releases the copy after the namespace drops it: a few milliseconds
/// (on the test VM a loop device under namespaces made in a loop was held
/// right after its unmount 409 times in 500, at most 10.4 ms, median
/// 5.8).  So the stop waits; a hold past the bound is refused, naming
/// its holder (a namespace that lives on holds it until it ends).
const FREE_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);
const FREE_STEP: std::time::Duration = std::time::Duration::from_millis(10);

/// One exclusive open of a device that is not there or in use.
enum Excl {
    /// `EBUSY`: mounted, or held by another exclusive opener.
    Busy,
    /// Any other failure, said.
    Failed(String),
}

/// `path` opened exclusively once: `None` when the node is not there.
fn try_exclusive(path: &str) -> Result<Option<File>, Excl> {
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_excl())
        .open(path)
    {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(EBUSY) => Err(Excl::Busy),
        Err(e) => Err(Excl::Failed(format!("{path}: {e}"))),
    }
}

/// `once` (an exclusive open of `path`) tried again every `step` while
/// the device is in use, for at most `bound`; in use past the bound,
/// refused naming who holds it ([`busy`]) with the tries made.
fn hold_exclusively_waiting<T>(
    mut once: impl FnMut() -> Result<Option<T>, Excl>,
    path: &str,
    bound: std::time::Duration,
    step: std::time::Duration,
) -> Result<Option<T>, String> {
    let start = std::time::Instant::now();
    let mut tries = 0u32;
    loop {
        tries += 1;
        match once() {
            Ok(held) => return Ok(held),
            Err(Excl::Failed(why)) => return Err(why),
            Err(Excl::Busy) if start.elapsed() < bound => std::thread::sleep(step),
            Err(Excl::Busy) => {
                return Err(format!(
                    "{} (still in use after {tries} tries over {:?})",
                    busy(Path::new("/proc"), path),
                    start.elapsed()
                ))
            }
        }
    }
}

fn hold_exclusively_at(path: &str) -> Result<Option<File>, String> {
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_excl())
        .open(path)
    {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // Who holds it, read after the refusal (the test VM, 2026-11-27: a
        // reset after birth refused "in use" with the host's mount gone).
        Err(e) if e.raw_os_error() == Some(EBUSY) => Err(busy(Path::new("/proc"), path)),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// The refusal of a device `path` in use, naming who holds it as `proc`
/// shows them, read after the refusal (the test VM, 2026-11-27: a reset
/// after birth refused "in use" with the host's mount already gone).
fn busy(proc: &Path, path: &str) -> String {
    let held = taso_blk::holders::of_device(proc, Path::new(path));
    format!(
        "{path} is in use (mounted?): not stopped; unmount it first; {}",
        taso_blk::holders::report(&held, taso_blk::holders::own_ns(proc).as_deref(), 12)
    )
}

/// Whether `/dev/ublkb<dev_id>` is in use, as [`hold_exclusively`] finds it.
fn in_use(dev_id: i32) -> Option<String> {
    hold_exclusively(dev_id).err()
}

const EBUSY: i32 = 16;
/// `O_EXCL`: on a block device without `O_CREAT`, an exclusive open.
const fn libc_o_excl() -> i32 {
    0o200
}

/// Whether `pid` is a running `taso-blkd`.
fn is_taso_blkd(pid: i32) -> bool {
    pid > 0
        && std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .is_ok_and(|c| c.trim_end() == "taso-blkd")
}

/// Own one ublk device for `branch` until it is stopped.  Sends the device
/// id (or why it failed) on `ready` once the device is live.
fn run_device(
    store: Arc<Mutex<Store>>,
    sync: Arc<Syncer>,
    branch: LayerId,
    g: Geometry,
    ready: mpsc::Sender<Result<i32, String>>,
) {
    let ctrl = match UblkCtrlBuilder::default()
        .name(TARGET)
        .id(-1)
        .nr_queues(g.queues)
        .depth(g.depth)
        .io_threads_per_queue(g.threads)
        .io_buf_bytes(g.io_bytes)
        // Threads per queue need the driver's UBLK_F_PER_IO_DAEMON, which
        // the driver advertises on the device itself (Linux 6.16+); it is
        // not a flag to pass (libublk refuses it: InvalidVal, 2026-10-26).
        .ctrl_flags(sys::UBLK_F_USER_COPY as u64)
        .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = ready.send(Err(format!("{e:?}")));
            return;
        }
    };
    let init = |dev: &mut UblkDev| -> Result<(), UblkError> {
        dev.tgt.dev_size = g.size;
        dev.tgt.params = sys::ublk_params {
            types: sys::UBLK_PARAM_TYPE_BASIC | sys::UBLK_PARAM_TYPE_DISCARD,
            basic: sys::ublk_param_basic {
                attrs: sys::UBLK_ATTR_VOLATILE_CACHE | sys::UBLK_ATTR_FUA,
                logical_bs_shift: 12,
                physical_bs_shift: 12,
                io_opt_shift: 12,
                io_min_shift: 12,
                max_sectors: g.io_bytes >> 9,
                dev_sectors: g.size >> 9,
                ..Default::default()
            },
            discard: sys::ublk_param_discard {
                discard_granularity: BLOCK as u32,
                // A discard costs a map change and one small record, not
                // I/O, so take large ones whole: freeing a big file is one
                // record instead of thousands (ext4 mounted -o discard).
                max_discard_sectors: (MAX_DISCARD >> 9) as u32,
                max_write_zeroes_sectors: (MAX_DISCARD >> 9) as u32,
                max_discard_segments: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        Ok(())
    };
    let q_store = store.clone();
    let q_sync = sync.clone();
    let queue = move |qid: u16, dev: &UblkDev| serve_queue(qid, dev, &q_store, &q_sync, branch);
    let started = ready.clone();
    let on_start = move |c: &UblkCtrl| {
        let _ = started.send(Ok(c.dev_info().dev_id as i32));
    };
    if let Err(e) = ctrl.run_target(init, queue, on_start) {
        let _ = ready.send(Err(format!("{e:?}")));
    }
    end_device(&ctrl, &DELETED);
}

/// What ending a device needs of its control (a test's is fake).
trait Ending {
    /// The kernel's delete that returns at once (never the one that
    /// waits until the device is freed: see [`end_device`]).
    fn delete(&self) -> Result<(), String>;
    /// The device's id.
    fn id(&self) -> i32;
    /// The control no longer deletes its device when it drops.
    fn disown(&self);
}

impl Ending for UblkCtrl {
    fn delete(&self) -> Result<(), String> {
        self.del_dev_async()
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
    fn disown(&self) {
        UblkCtrl::disown(self)
    }
    fn id(&self) -> i32 {
        self.dev_info().dev_id as i32
    }
}

/// Delete a device whose serving has ended, never waiting for the
/// kernel to free it.  The waiting delete returns only once the last
/// reference to the device is gone, and one the daemon cannot see (not
/// a descriptor, not a mapping, nothing mounted in its namespace) kept
/// it waiting for good: the device's thread never ended, `detach` never
/// returned, its branch stayed `Stopping`, and every later call that
/// settled the branch waited behind it, 482 of them (soak, the test VM
/// 2026-11-12, ublk_ctrl_del_dev).  The kernel frees the device when the
/// last reference goes; a start's reap removes one left behind.  If even
/// this delete fails, the control is disowned, so its drop does not try
/// the waiting delete instead.  Either way the id goes into `deleted`,
/// so `stats` shows the device while the kernel keeps it.
fn end_device(c: &impl Ending, deleted: &Mutex<BTreeSet<i32>>) {
    if let Err(e) = c.delete() {
        log!("taso-blkd: cannot delete a stopped device {}: {e}", c.id());
        c.disown();
    }
    lock(deleted).insert(c.id());
}

/// How many of the `deleted` ids the kernel still keeps (`still_there`:
/// its char device exists); the freed are forgotten.  A device the
/// kernel never frees is a leak to see, not a hang (soak 2026-11-12):
/// the soak checks this stays 0.
fn zombies(deleted: &Mutex<BTreeSet<i32>>, still_there: impl Fn(i32) -> bool) -> usize {
    let mut d = lock(deleted);
    d.retain(|&id| still_there(id));
    d.len()
}

/// Serve one queue: every request becomes one store call.
fn serve_queue(qid: u16, dev: &UblkDev, store: &Mutex<Store>, sync: &Syncer, branch: LayerId) {
    // SAFETY: fds[0] is the device's character file, opened by UblkDev and
    // kept open for the device's whole life, which outlasts this queue.
    // The kernel allows that file to be opened only once, so it is
    // borrowed, never closed here (ManuallyDrop).
    let cdev = ManuallyDrop::new(unsafe { File::from_raw_fd(dev.tgt.fds[0]) });
    let mut buf = vec![0u8; dev.dev_info.max_io_buf_bytes as usize];
    let handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
        let res = handle(q, tag, qid, &cdev, &mut buf, store, sync, branch);
        if let Err(e) =
            q.complete_io_cmd_unified(tag, BufDesc::Slice(&[]), Ok(UblkIORes::Result(res)))
        {
            log!("taso-blkd: {branch}: complete tag {tag}: {e:?}");
        }
    };
    match UblkQueue::new(qid, dev)
        .and_then(|q| q.submit_fetch_commands_unified(BufDescList::Slices(None)))
    {
        Ok(q) => q.wait_and_handle_io(handler),
        Err(e) => log!("taso-blkd: {branch}: queue {qid}: {e:?}"),
    }
}

/// One request.  Returns bytes moved, 0, or a negative errno.
/// Group commit for `lsn`; a failed sync poisons the store, as a failed
/// sync under the lock did, so every later call fails the same way.
fn durable(sync: &Syncer, store: &Mutex<Store>, lsn: u64) -> Result<(), StoreError> {
    match sync.durable(lsn) {
        Ok(_) => Ok(()),
        Err(e) => {
            let mut s = lock_store(store, Site::SyncFailed);
            if !s.is_poisoned() {
                // The first to learn of it names the error the Syncer kept.
                let why = sync.failure().unwrap_or_else(|| e.to_string());
                log!("taso-blkd: the store is poisoned: the sync for lsn {lsn} failed: {why}");
            }
            s.poison();
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)] // the queue's context, the store and its syncer
fn handle(
    q: &UblkQueue,
    tag: u16,
    qid: u16,
    cdev: &File,
    buf: &mut [u8],
    store: &Mutex<Store>,
    sync: &Syncer,
    branch: LayerId,
) -> i32 {
    let iod = q.get_iod(tag);
    let op = iod.op_flags & 0xff;
    let off = iod.start_sector << 9;
    let bytes = (iod.nr_sectors as u64) << 9;
    if op != sys::UBLK_IO_OP_FLUSH
        && (!off.is_multiple_of(BLOCK) || !bytes.is_multiple_of(BLOCK) || bytes == 0)
    {
        return -libc::EINVAL;
    }
    let (lba, n) = (off / BLOCK, bytes as usize);
    let pos = UblkIOCtx::ublk_user_copy_pos(qid, tag, 0);
    let started = std::time::Instant::now();
    let io = |e: &dyn std::fmt::Display| {
        log!("taso-blkd: {branch}: op {op} at block {lba}: {e}");
        -libc::EIO
    };
    match op {
        sys::UBLK_IO_OP_READ => {
            if n > buf.len() {
                return -libc::EINVAL;
            }
            // Bound first: the lock is let go of before any logging.
            let mut split = Split::default();
            let r = {
                let s = lock_store_timed(store, &mut split, Site::Read);
                let t = std::time::Instant::now();
                let r = s.read(branch, lba, &mut buf[..n]);
                split.store = t.elapsed();
                r
            };
            if let Err(e) = r {
                return io(&e);
            }
            let t = std::time::Instant::now();
            let res = match cdev.write_all_at(&buf[..n], pos) {
                Ok(()) => n as i32,
                Err(e) => io(&e),
            };
            split.copy = t.elapsed();
            note_op(OP_READ, started, split, bytes);
            res
        }
        sys::UBLK_IO_OP_WRITE => {
            if n > buf.len() {
                return -libc::EINVAL;
            }
            let mut split = Split::default();
            let t = std::time::Instant::now();
            if let Err(e) = cdev.read_exact_at(&mut buf[..n], pos) {
                return io(&e);
            }
            split.copy = t.elapsed();
            // FUA: the write's group ended under the lock, synced outside it
            // (with --durable-at fua or seal: answered once appended, no sync).
            let fua = iod.op_flags & sys::UBLK_IO_F_FUA != 0;
            let sync_fua = fua && !fua_early();
            let r = {
                let mut s = lock_store_timed(store, &mut split, Site::Write);
                let t = std::time::Instant::now();
                let r = s.write(branch, lba, &buf[..n], false).and_then(|()| {
                    if sync_fua {
                        s.flush_pending().map(Some)
                    } else {
                        Ok(None)
                    }
                });
                split.store = t.elapsed();
                r
            };
            let res = match r {
                Ok(None) => {
                    wrote(branch);
                    n as i32
                }
                Ok(Some(lsn)) => match durable(sync, store, lsn) {
                    Ok(()) => {
                        wrote(branch);
                        n as i32
                    }
                    Err(e) => io(&e),
                },
                // Refused before anything changed (finding 4): this
                // request alone, and the device is told why.
                Err(e) if no_room(&e) => refused_full(branch, lba, &e),
                Err(e) => io(&e),
            };
            note_op(if fua { OP_WFUA } else { OP_WRITE }, started, split, bytes);
            res
        }
        sys::UBLK_IO_OP_FLUSH => {
            // The barrier is this device's: a Flush record only when the
            // branch has records past the last group; else the group's
            // own sync, joined (store.rs flush_for, P5 bite 4).  With
            // --durable-at seal the completed writes are in the log already
            // and the next Seal's sync carries them: answered at once.
            if flush_early() {
                note_op(OP_FLUSH, started, Split::default(), 0);
                return 0;
            }
            let mut split = Split::default();
            let r = {
                let mut s = lock_store_timed(store, &mut split, Site::Flush);
                let t = std::time::Instant::now();
                let r = s.flush_for(branch).map(|(lsn, _)| lsn);
                split.store = t.elapsed();
                r
            };
            let res = match r.and_then(|lsn| durable(sync, store, lsn)) {
                Ok(()) => 0,
                Err(e) => io(&e),
            };
            note_op(OP_FLUSH, started, split, 0);
            res
        }
        sys::UBLK_IO_OP_DISCARD | sys::UBLK_IO_OP_WRITE_ZEROES => {
            let mut split = Split::default();
            let r = {
                let mut s = lock_store_timed(store, &mut split, Site::Discard);
                let t = std::time::Instant::now();
                let r = s.discard(branch, lba, bytes / BLOCK);
                split.store = t.elapsed();
                r
            };
            let res = match r {
                Ok(()) => 0,
                Err(e) => io(&e),
            };
            note_op(OP_DISCARD, started, split, bytes);
            res
        }
        _ => -libc::EOPNOTSUPP,
    }
}

#[cfg(test)]
mod tests {
    use super::{Site, SITES};

    /// Mechanism 2 (2026-11-27): a device in use at its stop is waited
    /// for, briefly; past the bound it is refused with its tries and
    /// holders; another failure is not tried again.
    #[test]
    fn a_device_in_use_at_its_stop_is_waited_for_a_bounded_time() {
        use super::{hold_exclusively_waiting, Excl};
        use std::time::Duration;
        let step = Duration::from_millis(1);
        let dev = "/dev/ublkb999999";
        let mut n = 0;
        let held = hold_exclusively_waiting(
            || {
                n += 1;
                if n <= 3 {
                    Err(Excl::Busy)
                } else {
                    Ok(Some(n))
                }
            },
            dev,
            Duration::from_secs(5),
            step,
        );
        assert_eq!((held, n), (Ok(Some(4)), 4));
        let mut n = 0;
        let e = hold_exclusively_waiting::<()>(
            || {
                n += 1;
                Err(Excl::Busy)
            },
            dev,
            Duration::from_millis(30),
            step,
        )
        .unwrap_err();
        // Tried again, how often depends on the scheduler: under load a
        // 1 ms sleep can take 30 (once in 600 runs under load, 2026-11-29:
        // 2 tries).  Without the wait it is tried once.
        assert!(n >= 2, "tried {n} times");
        assert!(e.starts_with(&format!("{dev} is in use (mounted?)")), "{e}");
        assert!(e.contains("held by: nobody found"), "{e}");
        assert!(e.contains(&format!("still in use after {n} tries")), "{e}");
        let mut n = 0;
        let e = hold_exclusively_waiting::<()>(
            || {
                n += 1;
                Err(Excl::Failed(format!("{dev}: permission denied")))
            },
            dev,
            Duration::from_secs(5),
            step,
        )
        .unwrap_err();
        assert_eq!((n, e.as_str()), (1, "/dev/ublkb999999: permission denied"));
    }

    /// A refusal "in use" names who holds the device, or says nobody was
    /// found (the holder had let go when it was looked for).
    #[test]
    fn a_device_in_use_names_its_holders() {
        let msg = super::busy(std::path::Path::new("/proc"), "/dev/ublkb999999");
        assert!(
            msg.starts_with("/dev/ublkb999999 is in use (mounted?): not stopped; unmount it first; held by: nobody found"),
            "{msg}"
        );
    }

    /// Finding 4: a disk without room refuses the one write with ENOSPC;
    /// every other store error stays EIO, and a write that goes through
    /// clears the branch's refusal.
    #[test]
    fn no_room_is_enospc_and_only_no_room() {
        use super::{no_room, refused_full, wrote, StoreError, FULL};
        let dir = tempfile::tempdir().unwrap();
        let mut s = taso_blk::store::Store::create(&dir.path().join("log")).unwrap();
        let root = s.root_seal().unwrap();
        let b = s.fork(root).unwrap();
        let full = StoreError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert!(no_room(&full));
        assert!(!no_room(&StoreError::Poisoned));
        assert!(!no_room(&StoreError::Io(std::io::Error::other("EIO"))));
        assert_eq!(refused_full(b, 3, &full), -libc::ENOSPC);
        assert_eq!(refused_full(b, 4, &full), -libc::ENOSPC);
        assert!(FULL.lock().unwrap().contains(&b.get()));
        wrote(b);
        assert!(!FULL.lock().unwrap().contains(&b.get()));
    }

    /// The names line up with the sites (`SITES` is indexed by `Site as usize`).
    #[test]
    fn sites_are_named_in_order() {
        assert_eq!(SITES[Site::Read as usize], "read");
        assert_eq!(SITES[Site::Poisoned as usize], "poisoned");
        assert_eq!(SITES[Site::Seal as usize], "seal");
        assert_eq!(SITES[Site::CompactFinish as usize], "compact_finish");
        assert_eq!(SITES[Site::SyncFailed as usize], "sync_failed");
        assert_eq!(SITES.len(), Site::N as usize);
    }
}

/// Review fix H-a.  The test runs itself again as a child whose stderr is
/// /dev/full: the child guards its streams, then writes with `eprintln!`,
/// as libublk does.  Unguarded, that write fails and `eprintln!` panics
/// (exit 101); guarded, the line is dropped and the child exits 0.
#[cfg(test)]
mod streams_test {
    const CHILD: &str = "TASO_BLKD_STREAMS_TEST_CHILD";
    const NAME: &str = "streams_test::a_librarys_eprintln_survives_a_stderr_that_cannot_be_written";

    #[test]
    fn a_librarys_eprintln_survives_a_stderr_that_cannot_be_written() {
        if std::env::var_os(CHILD).is_some() {
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap();
            // SAFETY: points this child's fd 2 at /dev/full.
            unsafe {
                libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&full), 2);
            }
            super::streams::guard();
            eprintln!("device reload json failed");
            super::streams::drained_exit(0);
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "the child's eprintln! to /dev/full must not panic it"
        );
    }
}

#[cfg(test)]
mod accept_test {
    use super::*;

    /// Audit 2026-11-09, the accept loop started each connection's thread
    /// with `std::thread::spawn`, which panics when the system refuses a
    /// thread: the panic, on the main thread, ended taso-blkd and every
    /// device it served.
    #[test]
    fn a_refused_connection_thread_is_logged_and_the_loop_goes_on() {
        // What the system answers when it has no thread to give (EAGAIN).
        let refused = Err(std::io::Error::from_raw_os_error(libc::EAGAIN));
        let line = connection_refused(refused).expect("a line for the log");
        assert!(
            line.starts_with("taso-blkd: a control connection is dropped"),
            "{line}"
        );
        // A thread that started says nothing.
        let started = std::thread::Builder::new().spawn(|| {});
        assert_eq!(connection_refused(started), None);
    }
}

/// Review fix, 2026-11-07: a failed kill leaves the device tracked.
#[cfg(test)]
mod detach_test {
    use super::*;

    /// A daemon over a fresh log, no device started; a branch, and an
    /// entry for it as if its device ran (a parked thread for its own).
    fn daemon_with_a_running_branch() -> (tempfile::TempDir, Daemon, LayerId, Arc<AtomicBool>) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(&dir.path().join("log")).unwrap();
        let root = store.root_seal().unwrap();
        let branch = store.fork(root).unwrap();
        let sync = Arc::new(store.syncer().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                std::thread::park_timeout(std::time::Duration::from_millis(5));
            }
        });
        let mut devices = HashMap::new();
        devices.insert(branch, Slot::Running(Device { dev_id: 7, thread }));
        let d = Daemon {
            store: Arc::new(Mutex::new(store)),
            sync,
            devices: Mutex::new(devices),
            settle: Condvar::new(),
            settle_wait: SETTLE_WAIT,
            geometry: Geometry {
                size: 1 << 30,
                depth: 1,
                queues: 1,
                threads: 1,
                io_bytes: 512 << 10,
                checkpoint_every: 0,
                compact_pct: 0,
                compact_min: 1 << 30,
            },
            compacting: AtomicBool::new(false),
            recovered: Recovered::default(),
        };
        (dir, d, branch, stop)
    }

    #[test]
    fn a_failed_kill_leaves_the_device_running_and_tracked() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        let e = d
            .detach_with(branch, |id| {
                Err(format!("cannot stop /dev/ublkb{id}: injected"))
            })
            .unwrap_err();
        assert!(e.contains("injected"), "{e}");
        assert!(
            matches!(lock(&d.devices).get(&branch), Some(Slot::Running(dev)) if dev.dev_id == 7),
            "the device is still tracked, Running"
        );
        // So a second attach is refused, and a retry finds it.
        assert!(d.attach(branch).unwrap_err().contains("already attached"));
        let mut killed = None;
        stop.store(true, Ordering::Relaxed);
        d.detach_with(branch, |id| {
            killed = Some(id);
            Ok(())
        })
        .unwrap();
        assert_eq!(killed, Some(7), "the retry kills the same device");
        assert!(lock(&d.devices).get(&branch).is_none(), "gone once killed");
    }

    /// Soak, the test VM 2026-11-08: `quit` with a Vessel still mounted on
    /// a device never answered (the device's delete waits for the last
    /// opener).  A device in use refuses the quit: nothing is stopped, the
    /// devices stay tracked and the daemon serves on; unmounted, the quit
    /// goes through.
    #[test]
    fn quit_is_refused_while_a_device_is_in_use_and_nothing_stops() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        let killed = std::cell::Cell::new(0);
        match d.shutdown_with(
            |id| Some(format!("/dev/ublkb{id} is in use (mounted?)")),
            |_| {
                killed.set(killed.get() + 1);
                Ok(())
            },
        ) {
            Quit::Refused(e) => assert!(
                e.contains("1 device(s) in use") && e.contains("ublkb7"),
                "{e}"
            ),
            Quit::Done(r) => panic!("quit went through: {r:?}"),
        }
        assert_eq!(killed.get(), 0, "nothing stopped");
        assert!(matches!(
            lock(&d.devices).get(&branch),
            Some(Slot::Running(_))
        ));
        stop.store(true, Ordering::Relaxed);
        match d.shutdown_with(|_| None, |_| Ok(())) {
            Quit::Done(r) => assert_eq!(r, Ok(String::new())),
            Quit::Refused(e) => panic!("refused: {e}"),
        }
        assert!(lock(&d.devices).is_empty(), "stopped once unmounted");
    }

    /// The kernel's side of it, on a real block device (a loop device, as
    /// root): a mounted file system holds it, so the exclusive open the
    /// stop takes first is refused; unmounted, it is taken.  Skipped
    /// without root or losetup.
    #[test]
    fn a_mounted_block_device_cannot_be_held_exclusively() {
        let root = std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
            s.lines()
                .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(1) == Some("0"))
        });
        let has = |c: &str| {
            std::process::Command::new("sh")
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
        let run = |args: &[&str]| {
            let o = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        let lo = run(&["losetup", "-f", "--show", img.to_str().unwrap()]);
        run(&["mkfs.ext4", "-q", &lo]);
        let mnt = dir.path().join("mnt");
        std::fs::create_dir(&mnt).unwrap();
        run(&["mount", &lo, mnt.to_str().unwrap()]);
        let busy = hold_exclusively_at(&lo);
        run(&["umount", mnt.to_str().unwrap()]);
        let free = hold_exclusively_at(&lo).map(|f| f.is_some());
        let _ = std::process::Command::new("losetup")
            .args(["-d", &lo])
            .status();
        assert!(
            busy.as_ref().is_err_and(|e| e.contains("in use")),
            "{busy:?}"
        );
        assert_eq!(free, Ok(true), "unmounted, it is held");
        assert!(matches!(hold_exclusively_at("/dev/ublkb-none"), Ok(None)));
    }

    /// Audit 2026-11-09, a poisoned store still answered `find`, `seals`,
    /// `names` and `info` from a map that may be ahead of its log, so the
    /// Warden could be told of a name or a layer that a restart would not
    /// have.
    #[test]
    fn a_poisoned_store_answers_err_to_find_seals_names_and_info() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        let l = branch.to_string();
        d.command(&["name", &l, "taso/a"]).unwrap();
        d.command(&["seal", &l]).unwrap();
        for words in [
            &["find", "taso/a"][..],
            &["seals", &l],
            &["names"],
            &["info", &l],
        ] {
            d.command(words).unwrap();
        }
        assert!(!d.stats().contains("layers=?"), "{}", d.stats());
        lock_store(&d.store, Site::Poisoned).poison();
        for words in [
            &["find", "taso/a"][..],
            &["seals", &l],
            &["names"],
            &["info", &l],
            &["branch", &l, "taso/b"],
        ] {
            let e = d.command(words).unwrap_err();
            assert!(e.contains("reopen the store"), "{words:?}: {e}");
        }
        // The operator's line still comes, with the layer count unknown.
        assert!(d.stats().contains(" layers=? "), "{}", d.stats());
        // And the device can still be detached: the device table names it.
        assert_eq!(d.attached(branch.get()), Some(branch));
        stop.store(true, Ordering::Relaxed);
        d.detach_with(branch, |_| Ok(())).unwrap();
        assert_eq!(d.attached(branch.get()), None);
    }

    fn alive(d: &Daemon, l: LayerId) -> bool {
        d.store.lock().unwrap().map().unwrap().kind(l).is_ok()
    }

    /// Review fix, 2026-11-07: a drop whose detach fails leaves the
    /// branch, and its device tracked; it used to ignore the error and
    /// drop the branch under the live device.
    #[test]
    fn a_drop_never_drops_a_branch_under_a_device_it_could_not_stop() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        let e = d
            .drop_layer(branch, |_| Err("injected".to_string()))
            .unwrap_err();
        assert!(e.contains("injected"), "{e}");
        assert!(alive(&d, branch), "the branch is not dropped");
        assert!(matches!(
            lock(&d.devices).get(&branch),
            Some(Slot::Running(_))
        ));
        stop.store(true, Ordering::Relaxed);
        d.drop_layer(branch, |_| Ok(())).unwrap();
        assert!(!alive(&d, branch), "dropped once its device is stopped");
        assert!(lock(&d.devices).get(&branch).is_none());
        // And no device can be started for it now.
        assert!(d.attach(branch).is_err());
    }

    /// Review fix H2: a drop meeting a device that is starting waits for
    /// it, stops it, then drops the branch; never the branch first.
    #[test]
    fn a_drop_waits_out_a_starting_device_then_stops_it_first() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        let Some(Slot::Running(dev)) = lock(&d.devices).insert(branch, Slot::Starting) else {
            unreachable!()
        };
        stop.store(true, Ordering::Relaxed);
        let mut killed = None;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                assert!(alive(&d, branch), "not dropped while the device starts");
                lock(&d.devices).insert(branch, Slot::Running(dev));
                d.settle.notify_all();
            });
            d.drop_layer(branch, |id| {
                killed = Some(id);
                Ok(())
            })
            .unwrap();
        });
        assert_eq!(killed, Some(7), "its device stopped first");
        assert!(!alive(&d, branch));
    }

    #[test]
    fn while_its_kill_runs_the_branch_cannot_be_attached_again() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        stop.store(true, Ordering::Relaxed);
        let mut during = None;
        d.detach_with(branch, |_| {
            during = Some(matches!(
                lock(&d.devices).get(&branch),
                Some(Slot::Stopping)
            ));
            Ok(())
        })
        .unwrap();
        assert_eq!(during, Some(true), "Stopping while the kill runs");
    }

    /// A device deleted without waiting is counted while the kernel
    /// keeps it, so a soak sees a leak instead of a hang; the freed are
    /// forgotten, so a reused id is never counted.
    #[test]
    fn a_deleted_device_the_kernel_keeps_is_counted_until_freed() {
        let deleted = Mutex::new(BTreeSet::new());
        end_device(&FakeEnd::default(), &deleted);
        lock(&deleted).insert(9);
        assert_eq!(zombies(&deleted, |_| true), 2, "both kept");
        assert_eq!(zombies(&deleted, |id| id == 7), 1, "9 freed");
        assert_eq!(*lock(&deleted), BTreeSet::from([7]), "9 forgotten");
        assert_eq!(zombies(&deleted, |_| true), 1, "a freed id stays forgotten");
        assert_eq!(zombies(&deleted, |_| false), 0);
    }

    /// Soak, the test VM 2026-11-12: a branch left `Stopping` for good held
    /// every later call about it, each in its own thread, until 482 of
    /// them waited and every Warden start hung.  Such a call is refused
    /// once the wait is over, naming why; nothing waits for good.
    #[test]
    fn a_device_that_never_stops_refuses_calls_instead_of_holding_them() {
        let (_dir, mut d, branch, stop) = daemon_with_a_running_branch();
        stop.store(true, Ordering::Relaxed);
        d.settle_wait = std::time::Duration::from_millis(200);
        lock(&d.devices).insert(branch, Slot::Stopping);
        let (tx, rx) = mpsc::channel();
        let answer = std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = tx.send(d.command(&["info", &branch.to_string()]));
            });
            let answer = rx.recv_timeout(std::time::Duration::from_secs(5));
            // Settle the entry, so the call ends even if it never answered.
            lock(&d.devices).remove(&branch);
            d.settle.notify_all();
            answer
        });
        let e = answer.expect("the call answered").unwrap_err();
        assert!(e.contains("still stopping"), "{e}");
    }

    /// S-c (soak 2026-11-13): `fold` takes an old Seal out of the chain
    /// while the branch's device runs; reads do not change, and `stats`
    /// shows the chain one shorter.  The newest Seal is refused.
    #[test]
    fn fold_takes_an_old_seal_out_and_stats_shows_the_shorter_chain() {
        let (_dir, d, branch, stop) = daemon_with_a_running_branch();
        stop.store(true, Ordering::Relaxed);
        let (s1, s2) = {
            let mut s = lock(&d.store);
            s.write(branch, 0, &vec![1u8; 2 * BLOCK as usize], false)
                .unwrap();
            let s1 = s.seal(branch).unwrap();
            s.write(branch, 1, &vec![2u8; BLOCK as usize], false)
                .unwrap();
            (s1, s.seal(branch).unwrap())
        };
        let depth = |d: &Daemon| {
            d.stats()
                .split(' ')
                .find_map(|w| w.strip_prefix("depth_max="))
                .unwrap()
                .to_string()
        };
        assert_eq!(depth(&d), "4");
        assert!(
            d.command(&["fold", &s2.to_string()]).is_err(),
            "the newest Seal"
        );
        assert_eq!(
            d.command(&["fold", &s1.to_string()]).unwrap(),
            format!("{s2} 1")
        );
        assert_eq!(depth(&d), "3");
        let mut buf = vec![0u8; 2 * BLOCK as usize];
        lock(&d.store).read(branch, 0, &mut buf).unwrap();
        assert!(buf[..BLOCK as usize].iter().all(|b| *b == 1));
        assert!(buf[BLOCK as usize..].iter().all(|b| *b == 2));
    }

    /// A control that records what ending its device did.
    #[derive(Default)]
    struct FakeEnd {
        fails: bool,
        calls: Mutex<Vec<&'static str>>,
    }
    impl Ending for FakeEnd {
        fn delete(&self) -> Result<(), String> {
            lock(&self.calls).push("delete");
            if self.fails {
                Err("injected".into())
            } else {
                Ok(())
            }
        }
        fn disown(&self) {
            lock(&self.calls).push("disown");
        }
        fn id(&self) -> i32 {
            7
        }
    }

    /// Soak, the test VM 2026-11-12: a device's thread ended in the
    /// waiting delete, which never returned, and the daemon stopped
    /// answering.  Ending a device returns, whatever the kernel waits
    /// for; a failed delete disowns, so the drop does not wait instead.
    #[test]
    fn ending_a_device_never_waits_for_the_kernel_to_free_it() {
        for fails in [false, true] {
            let c = Arc::new(FakeEnd {
                fails,
                ..Default::default()
            });
            let (tx, rx) = mpsc::channel();
            let c2 = c.clone();
            std::thread::spawn(move || {
                end_device(&*c2, &Mutex::new(BTreeSet::new()));
                let _ = tx.send(());
            });
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("ending the device returned");
            let want: &[&str] = if fails {
                &["delete", "disown"]
            } else {
                &["delete"]
            };
            assert_eq!(*lock(&c.calls), want);
        }
    }
}

/// Audit 2026-11-16, S6: who owns the control socket.
#[cfg(test)]
mod socket_test {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// `bind_socket(path)` once the lock this test let go is free.  Other
    /// tests of this binary start child processes at the same time, and a
    /// child holds copies of every open file, the dropped `.lock` among
    /// them, until it runs its own program: for that moment the lock reads
    /// as held (`AddrInUse`).  On the test VM's full gate (2026-11-29) the
    /// second bind was refused so; here, under load, 24 runs in 600 with
    /// every test at once and none in 300 one at a time.  The daemon
    /// itself starts no child.  Tried again for up to 1 s, which a lock
    /// really held still fails.
    fn bind_when_free(path: &Path) -> (UnixListener, OwnSocket, File) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match bind_socket(path) {
                Ok(bound) => return bound,
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse
                        && std::time::Instant::now() < until =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("the dead socket was not replaced within 1 s: {e}"),
            }
        }
    }

    /// A first daemon binds (0600); a second on the same path is refused
    /// while the first holds it, and the first's socket still answers.
    /// Once the first is gone, its dead socket is replaced.
    #[test]
    fn one_daemon_owns_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blk.sock");
        let (listener, own, lock) = bind_socket(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let e = bind_socket(&path).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
        assert!(
            UnixStream::connect(&path).is_ok(),
            "the first still answers"
        );
        // The first dies: its lock goes, its socket file stays, dead.
        drop((listener, lock));
        assert!(path.exists());
        let (_l2, own2, _k2) = bind_when_free(&path);
        assert_ne!(own.id, own2.id, "a new socket");
        assert!(UnixStream::connect(&path).is_ok());
    }

    /// A daemon from before the lock (no .lock held) answering on the
    /// path is not displaced; an ordinary file there is not removed.
    #[test]
    fn a_live_socket_or_a_file_at_the_path_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blk.sock");
        let _old = UnixListener::bind(&path).unwrap();
        let e = bind_socket(&path).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
        assert!(
            UnixStream::connect(&path).is_ok(),
            "the old one still answers"
        );
        let file = dir.path().join("notes");
        std::fs::write(&file, b"keep me").unwrap();
        let e = bind_socket(&file).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
    }

    /// Quitting removes the socket only while it is this daemon's: one a
    /// later daemon bound at the path is left to it.
    #[test]
    fn quitting_removes_only_its_own_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blk.sock");
        let (l1, own1, k1) = bind_socket(&path).unwrap();
        own1.remove();
        assert!(!path.exists(), "its own is removed");
        drop((l1, k1));
        let (_l2, own2, _k2) = bind_when_free(&path);
        own1.remove(); // a late quit of the first
        assert!(path.exists(), "the successor's socket stays");
        assert!(UnixStream::connect(&path).is_ok());
        own2.remove();
        assert!(!path.exists());
    }
}
