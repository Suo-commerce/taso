//! `taso-ctl`: the operator's view (P4 spec rev. 27 §5.8, D83; file 12),
//! and the stranger's first commands (P5 §4, C1; design
//! the C1 init design of 2026-11-04, c-a…c-h).
//!
//! ```text
//! taso-ctl init [--data DIR] [--size-gib N] [--rootfs DIR] [--force]
//! taso-ctl status [<vessel>] [--json] [--config PATH]
//! taso-ctl demo [--config PATH]
//! taso-ctl proposals <vessel> [--config PATH]
//! taso-ctl approve <vessel> <op> [--config PATH]
//! taso-ctl deny <vessel> <op> [reason…] [--config PATH]
//! taso-ctl resolve <vessel> <op> applied|not-applied|unknown <reason…> [--config PATH]
//! taso-ctl block-log pair --id <log id> [--config PATH]
//! taso-ctl <warden-config> explain <vessel or template id (32 hex) | candidate id (64 hex)>
//! ```
//!
//! # `init`
//!
//! Makes a fresh Linux host able to run a Warden on the block log, as
//! root, and starts nothing (D4-2: the processes are the operator's).
//! In order, **checks before writes**, every refusal one line with what
//! to do:
//!
//! 1. root; 2. no SELinux (`/sys/fs/selinux/enforce` absent: the README's
//!    host rule); 3. cgroup v2 (`/sys/fs/cgroup/cgroup.controllers`);
//!    4. `runc` on `PATH`; 5. the `ublk_drv` module available (`modinfo`);
//!    6. `/sys/kernel/rcu_expedited` present; 7. the data directory on a
//!    local filesystem (not tmpfs, NFS, overlay, FUSE, ramfs); 8. not set
//!    up already, unless `--force`.
//!
//! Then it sets the two things a Taso host needs (P5-14, lever 4; A1 does
//! the same on a measurement host) and keeps them at boot: `ublk_drv`
//! loaded (`/etc/modules-load.d/taso.conf`) and `rcu_expedited=1`
//! (`/etc/tmpfiles.d/taso-rcu.conf`), and the run directories under
//! `/run/taso` made at boot (`/etc/tmpfiles.d/taso-run.conf`: `/run` is
//! emptied at every boot); makes the directories; writes the
//! single-node config to `/etc/taso/warden.json` — the local coordinator,
//! the block log, `"effects": "hold"` (D4-5: a Vessel acts outward only
//! once its entry says so) — after parsing it as the Warden would, so it
//! never writes a config the Warden refuses; and prints the two commands
//! that start the block log and the Warden, in order, and the three
//! sentences a stranger must read (D91, A2, L2).  Idempotent: run again it
//! says "already set up", leaves the config as it is, and only makes the
//! run directories again if a reboot took them.
//!
//! # `status`
//!
//! Reads the config, asks the block log `stats`, and says what runs.
//! Then every uid slot of the config (F-a (a)): each Vessel's own, each
//! fork slot (a fork is `<subject>-fork-<slot>`), and the Templates', with
//! its host uid range and whether the block log holds that Vessel's
//! branch on this node ("on this node", "not made", or "?" when the block
//! log does not answer), so a host that sees a process's uid can tell
//! whose it is.
//!
//! Then it asks the Warden on its control socket for its status records
//! (spec D115 item 6; step 7 of the Warden as a service) and prints one
//! line per Vessel the Warden holds, has refused or failed to start: its
//! state (`closed`, `open`, `running`, `fenced`, `refused`, `failed`, with
//! why for the last three), who holds it and at what epoch, its newest
//! Seal and how far it is shipped, and its counts of actions.  A record
//! is what the Vessel's owner last wrote: the Warden asks no owner for
//! this.  The count of held actions is taken from the Vessel's log while
//! no agent runs, so for a `running` Vessel it is the count from the
//! run's start and the line says so (S7-c (b)): `proposals` has them as
//! they are.  A Warden that does not answer is said in one line; the rest
//! is printed as before.
//!
//! - `status <vessel>`: that Vessel's record alone, a field a line.
//!   Exit 1 if the Warden has no record of it or does not answer.
//! - `--json`: only the records, one JSON object a line, in Vessel id
//!   order (with `<vessel>`: one line, or none).  For scripts.  Its
//!   `held_at` is `"now"` or `"run_start"`.  Exit 1 if the Warden does
//!   not answer.
//! - `status <path>` (an argument with a `/` in it, or ending `.json`)
//!   is the config's path, as this command took it before.
//!
//! # `demo`
//!
//! Adds the demo Vessel to the config and starts nothing (P5 C3, K-d: the
//! Vessel entry only): subject `demo`, uid slot 1, one fork slot (2), its
//! agent `taso-sim` from the demo-agent image (Dockerfile target
//! `agent-demo`), 20 turns of small SQLite transactions at
//! `synchronous=normal` and one fork whose child seals on its own.  The
//! node's rootfs must be set (the unpacked image: `init --rootfs DIR`).
//! The new config is parsed as the Warden would before it is written, and
//! written whole to a temporary file renamed over the old one.  Run again
//! it says "already there" and changes nothing.
//!
//! # `explain`
//!
//! Rebuilds every decision about a Vessel, a Template or a Candidate from
//! the coordinator log's accepted records alone, and checks them against
//! the store ([`taso_warden::explain`]): every record intact and carried
//! by the pack the log names, every derived id what its fields derive,
//! every content object present and hashing to its key.  It uses the
//! config's coordinator and store (a `"local"` coordinator only while its
//! daemon is not running: redb locks the file).  Output: one JSON object,
//! `{"explain": {…}, "checks": {"passed": n, "failed": ["…", …]}}`.
//!
//! # `proposals`
//!
//! Asks the running Warden, on its decider socket (as root, or as the
//! Warden's uid), what one Vessel holds: the actions its agent asked for
//! that nothing has released (the proposals inbox design, 4a).
//! A read: nothing is recorded, released or refused.  `<vessel>` is its
//! `subject` in the config, a fork's name (`<subject>-fork-<n>`), or its
//! id (32 hex).  Output: one JSON object a line for each held action, in
//! the order they were asked,
//! `{"op", "lsn", "provider", "request_hex", "request_text", "footprint_hex",
//! "retry", "consequence", "sealed"}` (`request_hex` is the exact bytes;
//! `request_text` the same as text, `null` if they are not UTF-8;
//! `sealed`: the Vessel's last Seal covers it, so it survives a restart),
//! then one last line `{"vessel", "held", "last_seal"}`.  A held action
//! is what an agent asked for, not a licence to send: only the sender
//! socket's `Open` list is.
//!
//! # `approve`, `deny`
//!
//! Decide one held action, by the `op` that `proposals` printed (design
//! §1b, §1c), on the same socket.  `approve` releases it: the Warden
//! records the release and ships it before it answers, and the Vessel's
//! sender then finds it on `Open`.  Only an action that is `sealed` can
//! be approved; its Vessel need not be running (the Warden serves its
//! sender whether or not its agent runs).  `deny` closes it as not
//! applied with the reason (the words after the op; at most 1 KiB), which
//! its agent reads; nothing is sent.  One JSON line:
//! `{"vessel", "op", "approved": true, "before"}` or `"denied": true`
//! (`before`: the same decision was recorded earlier, nothing was
//! written), `{…, "refused": "<why>"}` when the Warden will not take it
//! (not a held action, not sealed yet, an earlier effect unresolved, not
//! shipped), or `{…, "error": "<why>"}` when it could not
//! answer now: the same command may be run again.
//!
//! # `resolve`
//!
//! An operator's answer for one open effect of a Vessel, running or not
//! (review fix R (a)): an action released to its sender whose outcome is not
//! final, such as one the sender reported `unknown`.  `applied`: it
//! happened; `not-applied`: it did not; `unknown`: nobody can tell, and
//! it is closed anyway, never sent or asked about again (P4 spec D34).
//! The reason (the words after the answer, at most 1 KiB) is required.
//! The Warden records the answer as the action's outcome, with the
//! caller's uid as its actor, which closes the obligation and gives the
//! Vessel back its effect authority.  One JSON line:
//! `{"vessel", "op", "resolved": "<answer>", "before"}`, or `refused` or
//! `error` as for `deny`.
//!
//! # `fork`, `takeover`, `nominate`, `purge`
//!
//! An operator's act on one Vessel, asked of the Warden over its control
//! socket (spec D116) and done by the Vessel's owner, by the rules the
//! act has always had.  Which Vessels run is not asked here: the sources
//! say that.
//!
//! - `fork <parent> [--at LSN]`: a child of the parent's shipped Seal
//!   (left out: its newest Seal), in the first free of the uid slots the
//!   parent's entry gives for forks.  The child is made and holds its
//!   effects; its agent runs when a source lists it, under the subject and
//!   uid slot the answer gives.  Asked again, it makes another child.
//! - `promote <parent> <child> [--at LSN]`: the parent adopts its fork's
//!   futures as of the child's Seal (left out: its newest).  Done when no
//!   agent of the parent runs; its files are the child's at its next
//!   start.  Not done while its agent runs (a running agent promotes its
//!   own fork), or once the parent has sealed again since the fork.
//! - `takeover <vessel> --holder N --epoch N`: this Warden takes the
//!   Vessel over from exactly that holding (`status` and a refused start
//!   name it).  The Vessel must be listed here.
//! - `nominate <vessel> [--seal LSN] [--exclude CLASS]...`: the Seal (left
//!   out: the newest) becomes a Candidate, for the verifier the Vessel's
//!   entry names.  A class is written as in a Vessel's entry (`Config`,
//!   `Secret`, ...).
//! - `purge <vessel>`: purged now, whatever its TTL, by the TTL pass's
//!   steps and blockers.  Refused for a Vessel a source lists: a purge
//!   cannot be undone.
//!
//! One JSON line: `{"vessel", "done": true, "before"}` (`before`: it was
//! done before this request, nothing was written);
//! `{"vessel", "forked": {"child", "subject", "uid_slot", "seal"}}`;
//! `{"vessel", "not_done": "<why>"}` (nothing changed); or
//! `{"vessel", "error": "<why>"}` (the Warden could not answer now: the
//! same command may be run again).
//!
//! # `block-log pair`
//!
//! The node's operator pairs the Warden with the block log its config
//! serves (P4 spec D102; W-d, W-f), after the Warden refused to start on
//! a log of another id that holds its Vessels.  The id must be typed, the
//! one the Warden's refusal named, and must be the log's own.  Run with
//! the Warden stopped.  At their next start, Vessels whose datasets are
//! not on this log are rebuilt from the store; what they had not shipped
//! is lost (W-e).
//!
//! # Exit status
//!
//! 0 done (`explain`: every check held; `status`: the block log answers;
//! `proposals`: the Warden answered; `approve`, `deny`, `resolve`: taken, now or
//! before; `fork`, `takeover`, `nominate`, `purge`: done, now or before;
//! `block-log pair`: paired, now or before);
//! 1 it could not be done (`explain`: no such id, the coordinator or the
//! store unreachable; `status`: the block log does not answer; `init`,
//! `demo`: a write failed; `proposals`, `approve`, `deny`, `resolve`, `fork`,
//! `takeover`, `nominate`, `purge`: the Warden
//! does not answer, cannot answer for that Vessel, or refused: its line
//! says which and why; `block-log pair`: the block log does not answer,
//! has another id, or the pairing could not be written); 2 a bad command line or configuration (`demo`:
//! no config, or no rootfs in it); 3 `init`
//! refused the host; 4 `explain`ed, a check failed (something changed
//! after it was accepted).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::json;
use taso_warden::coordinator::{Coord, Coordinator};
use taso_warden::coordsrv::RemoteCoord;
use taso_warden::daemon::{Config, CoordConf};
use taso_warden::explain::{explain, Subject};

const USAGE: &str = "usage: taso-ctl init [--data DIR] [--size-gib N] [--rootfs DIR] [--force]
       taso-ctl status [<vessel>] [--json] [--config PATH]
       taso-ctl demo [--config PATH]
       taso-ctl proposals <vessel> [--config PATH]
       taso-ctl approve <vessel> <op> [--config PATH]
       taso-ctl deny <vessel> <op> [reason...] [--config PATH]
       taso-ctl resolve <vessel> <op> applied|not-applied|unknown <reason...> [--config PATH]
       taso-ctl fork <parent> [--at LSN] [--config PATH]
       taso-ctl promote <parent> <child> [--at LSN] [--config PATH]
       taso-ctl takeover <vessel> --holder N --epoch N [--config PATH]
       taso-ctl nominate <vessel> [--seal LSN] [--exclude CLASS]... [--config PATH]
       taso-ctl purge <vessel> [--config PATH]
       taso-ctl block-log pair --id <log id> [--config PATH]
       taso-ctl <warden-config> explain <vessel or template id (32 hex) | candidate id (64 hex)>";

const CONFIG: &str = "/etc/taso/warden.json";
const DATA: &str = "/var/lib/taso";
const RUN: &str = "/run/taso";
const LANDLOCK: &str = "/usr/lib/taso/landlock";
const MODULES_CONF: &str = "/etc/modules-load.d/taso.conf";
const RCU_CONF: &str = "/etc/tmpfiles.d/taso-rcu.conf";
/// Keeps the run directories at boot: `/run` is emptied at every boot.
const RUN_CONF: &str = "/etc/tmpfiles.d/taso-run.conf";

/// The directories under [`RUN`] the block log's socket and the Warden's
/// run directory live in.  `/run` is a tmpfs, emptied at every boot.
fn run_dirs() -> [PathBuf; 2] {
    [PathBuf::from(RUN), PathBuf::from(RUN).join("run")]
}

/// The tmpfiles.d lines that make [`run_dirs`] at boot.
fn run_conf() -> String {
    run_dirs()
        .iter()
        .map(|d| format!("d {} 0755 root root -\n", d.display()))
        .collect()
}

/// Make [`run_dirs`] if a boot took them; `true` if one was made.
fn make_run_dirs() -> Result<bool, String> {
    let mut made = false;
    for d in run_dirs() {
        if !d.is_dir() {
            std::fs::create_dir_all(&d).map_err(|e| format!("mkdir {}: {e}", d.display()))?;
            made = true;
        }
    }
    Ok(made)
}
const RCU: &str = "/sys/kernel/rcu_expedited";

fn usage(why: &str) -> ExitCode {
    eprintln!("taso-ctl: {why}\n{USAGE}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init") => init(&args[1..]),
        Some("status") => status(&args[1..]),
        Some("demo") => demo(&args[1..]),
        Some("proposals") => proposals(&args[1..]),
        Some("approve") => decide(&args[1..], true),
        Some("deny") => decide(&args[1..], false),
        Some("resolve") => resolve(&args[1..]),
        Some(c @ ("fork" | "promote" | "takeover" | "nominate" | "purge")) => {
            control(c, &args[1..])
        }
        Some("block-log") if args.get(1).map(String::as_str) == Some("pair") => {
            block_log_pair(&args[2..])
        }
        Some(_) if args.len() == 3 && args[1] == "explain" => explain_cmd(&args[0], &args[2]),
        Some(_) => usage("unknown command"),
        None => usage("a command is needed"),
    }
}

// ── init ──────────────────────────────────────────────────────────────

struct InitArgs {
    data: PathBuf,
    size_gib: u64,
    rootfs: Option<PathBuf>,
    force: bool,
}

fn init_args(args: &[String]) -> Result<InitArgs, String> {
    let mut a = InitArgs {
        data: PathBuf::from(DATA),
        size_gib: 64,
        rootfs: None,
        force: false,
    };
    let mut it = args.iter();
    while let Some(w) = it.next() {
        let value = |it: &mut std::slice::Iter<String>| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{w} needs a value"))
        };
        match w.as_str() {
            "--data" => a.data = PathBuf::from(value(&mut it)?),
            "--size-gib" => {
                a.size_gib = value(&mut it)?
                    .parse()
                    .ok()
                    .filter(|n: &u64| (1..=65536).contains(n))
                    .ok_or("--size-gib takes 1..=65536")?
            }
            "--rootfs" => a.rootfs = Some(PathBuf::from(value(&mut it)?)),
            "--force" => a.force = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    for (name, p) in [("--data", Some(&a.data)), ("--rootfs", a.rootfs.as_ref())] {
        if let Some(p) = p {
            if !p.is_absolute() {
                return Err(format!("{name} must be an absolute path"));
            }
        }
    }
    Ok(a)
}

/// A refusal: the host as found, and what to do (c-b).
struct Refused(String);

fn refuse(why: impl Into<String>) -> Refused {
    Refused(why.into())
}

/// The eight checks, in order, writing nothing.  `Ok(true)` is "already
/// set up"; `Ok(false)` is a host to set up.
fn check_host(a: &InitArgs) -> Result<bool, Refused> {
    // 1. root: /etc, a kernel module and a sysfs setting are written.
    if !rustix::process::geteuid().is_root() {
        return Err(refuse("init must run as root (sudo taso-ctl init …)"));
    }
    // 2. SELinux (the README's host rule): a labelled file can never
    // become a Template (P4 D32).
    if Path::new("/sys/fs/selinux/enforce").exists() {
        return Err(refuse(
            "SELinux is enabled on this host: unsupported (Taso runs on Linux without SELinux, \
             e.g. Ubuntu or Debian; see README.md, Supported hosts)",
        ));
    }
    // 3. cgroup v2: runc puts each agent in its own cgroup.
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Err(refuse(
            "no cgroup v2 at /sys/fs/cgroup: the Warden runs agents under runc, which needs it \
             (boot with systemd.unified_cgroup_hierarchy=1, the default on Ubuntu 22.04 and later)",
        ));
    }
    // 4. runc.
    if find_on_path("runc").is_none() {
        return Err(refuse(
            "runc is not on PATH: the Warden starts agents with it (apt install runc)",
        ));
    }
    // 5. ublk: the block log appears to a Vessel as a block device the
    // Warden's taso-blkd serves; modinfo looks the module up, loads nothing.
    let modinfo = std::process::Command::new("modinfo")
        .args(["-n", "ublk_drv"])
        .output();
    let module_known = matches!(&modinfo, Ok(o) if o.status.success())
        || Path::new("/sys/module/ublk_drv").exists();
    if !module_known {
        return Err(refuse(format!(
            "this kernel ({}) has no ublk_drv module: Taso needs Linux 6.0 or later with \
             CONFIG_BLK_DEV_UBLK (on Ubuntu: apt install linux-modules-extra-$(uname -r))",
            kernel_release()
        )));
    }
    // 6. expedited RCU (P5-14): without it a Seal's freeze pays three
    // slow grace periods.
    if !Path::new(RCU).exists() {
        return Err(refuse(format!(
            "{RCU} is missing: this kernel cannot be told to expedite RCU, which a Taso host needs"
        )));
    }
    // 7. the data directory's filesystem: the block log is one big file
    // that must be synced; tmpfs, NFS, overlay and FUSE are refused.
    let probe = nearest_existing(&a.data);
    match rustix::fs::statfs(&probe) {
        Ok(st) => {
            let magic = st.f_type as u64;
            let bad = match magic {
                0x0102_1994 => Some("tmpfs"),
                0x0000_6969 => Some("NFS"),
                0x794c_7630 => Some("overlay"),
                0x6573_5546 => Some("FUSE"),
                0x8584_58f6 => Some("ramfs"),
                _ => None,
            };
            if let Some(kind) = bad {
                return Err(refuse(format!(
                    "{} is on {kind}: the block log needs a local ext4 or XFS filesystem (--data DIR)",
                    probe.display()
                )));
            }
        }
        Err(e) => {
            return Err(refuse(format!(
                "cannot read the filesystem of {}: {e}",
                probe.display()
            )))
        }
    }
    // 8. already set up?
    let config_there = Path::new(CONFIG).exists();
    let log_there = a.data.join("blk.log").exists();
    if (config_there || log_there) && !a.force {
        return Ok(true);
    }
    Ok(false)
}

fn init(args: &[String]) -> ExitCode {
    let a = match init_args(args) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    if let Some(r) = &a.rootfs {
        if !r.is_dir() {
            return usage(&format!("--rootfs {}: not a directory", r.display()));
        }
    }
    match check_host(&a) {
        Err(Refused(why)) => {
            eprintln!("taso-ctl init: refused: {why}");
            return ExitCode::from(3);
        }
        Ok(true) => {
            // After a reboot `/run` is empty: the block log's socket
            // directory is made again here, the one thing a set-up host
            // may lack.  `init` used to say "nothing changed" and point at
            // --force, which writes a new config over the operator's and
            // loses its Vessel entries (audit 2026-11-09, taso-ctl init
            // after a reboot).
            match make_run_dirs() {
                Ok(true) => println!("  {RUN} made again (a reboot empties /run)"),
                Ok(false) => {}
                Err(e) => {
                    eprintln!("taso-ctl init: {e}");
                    return ExitCode::from(1);
                }
            }
            // A host set up before the data directories were private.
            if let Err(e) = make_data_dirs(&a.data, |line| println!("  {line}")) {
                eprintln!("taso-ctl init: {e}");
                return ExitCode::from(1);
            }
            println!(
                "taso-ctl init: already set up ({CONFIG} or {} exists): the config is left as it is. \
                 taso-ctl status says what runs. (--force writes a new config over it, \
                 and its Vessel entries are lost.)",
                a.data.join("blk.log").display()
            );
            return ExitCode::SUCCESS;
        }
        Ok(false) => {}
    }
    // The config first, as the Warden would read it: nothing is written
    // to the host before the config it is for is known to be accepted.
    let socket = PathBuf::from(RUN).join("blk.sock");
    let landlock = shim_in(a.rootfs.as_deref());
    let text = init_config(&a, landlock);
    if let Err(e) = Config::parse(&text) {
        eprintln!("taso-ctl init: the config it would write is refused by the Warden: {e}");
        return ExitCode::from(1);
    }
    // The host: the module now and at boot; expedited RCU now and at boot.
    // One at a time, the first failure stopping the rest (review fix,
    // 2026-11-07: all four used to run before any result was looked at).
    let mut steps: Vec<Step> = vec![
        (
            "ublk_drv kept at boot",
            Box::new(|| write_file(MODULES_CONF, "ublk_drv\n")),
        ),
        ("ublk_drv loaded", Box::new(|| modprobe("ublk_drv"))),
        (
            "rcu_expedited kept at boot",
            Box::new(|| write_file(RCU_CONF, "w /sys/kernel/rcu_expedited - - - - 1\n")),
        ),
        ("rcu_expedited set", Box::new(|| write_file(RCU, "1"))),
        (
            "/run/taso kept at boot",
            Box::new(|| write_file(RUN_CONF, &run_conf())),
        ),
    ];
    if let Err(e) = run_steps(&mut steps, |what| println!("  {what}")) {
        eprintln!("taso-ctl init: {e}");
        return ExitCode::from(1);
    }
    // The directories, the config.
    if let Err(e) = make_data_dirs(&a.data, |line| println!("  {line}")) {
        eprintln!("taso-ctl init: {e}");
        return ExitCode::from(1);
    }
    for d in [
        run_dirs()[1].clone(),
        PathBuf::from(CONFIG)
            .parent()
            .expect("a file path")
            .to_path_buf(),
    ] {
        if let Err(e) = std::fs::create_dir_all(&d) {
            eprintln!("taso-ctl init: mkdir {}: {e}", d.display());
            return ExitCode::from(1);
        }
    }
    println!("  directories under {} and {RUN}", a.data.display());
    if let Err(e) = write_file(CONFIG, &text) {
        eprintln!("taso-ctl init: {CONFIG}: {e}");
        return ExitCode::from(1);
    }
    println!(
        "  {CONFIG} written (effects held by default; Landlock {}; no Vessels yet)",
        if landlock {
            "on: the shim is in the rootfs"
        } else {
            "off: no shim at usr/lib/taso/landlock in a rootfs"
        }
    );
    // What to do next, and what to know (c-g).  The Warden on a static
    // config runs the Vessels listed and ends when they are done -- with
    // none listed it ends at once (found on the first stranger's VM,
    // 2026-11-04) -- so the Vessel comes first in the order printed.
    println!(
        "\nNext, in this order:\n\
         \n1. Add a Vessel to \"vessels\" in {CONFIG}. Its entry needs a rootfs: {rootfs}.\n\
         2. Start the block log:        taso-blkd {log} {sock} --size-gib {size}\n\
         3. When `taso-ctl status` says the block log answers, start the Warden:  taso-wardend {CONFIG}\n\
         \x20  The Warden runs the Vessels listed and ends when they are done; with none listed it ends at once.\n\
         \nRead before running an agent:\n\
         - Taso records; it does not police. Its guarantee holds only when every persistent \
         writable device the agent can reach is the Warden's, and every external writable service \
         is controlled by the hosting environment (spec D91).\n\
         - On a virtual machine the disk's durability under power loss is the provider's promise, \
         asserted by you, not checked by the Warden (P5 A2).\n\
         - An agent's SQLite at synchronous=full costs four syncs a turn and buys the Seal nothing \
         under load; synchronous=normal is enough, a Seal is the durable acknowledgement.",
        log = a.data.join("blk.log").display(),
        sock = socket.display(),
        size = a.size_gib,
        rootfs = match &a.rootfs {
            Some(r) => format!("{} is set as the node's", r.display()),
            None => "none set; unpack the demo-agent image and run `taso-ctl init --rootfs DIR --force`, \
                     or put a \"runtime\": {\"rootfs\": …} on the entry"
                .to_string(),
        },
    );
    ExitCode::SUCCESS
}

/// The directories under `--data` and their modes (audit 2026-11-16, S1:
/// they were made with the default mode, 0755 under umask 022, and every
/// Vessel's data under them was readable by any local user).
///
/// `state`, `store` and `spool` hold Vessels' data and nothing an agent
/// reaches through them: the owner's alone.  `data` itself and `mnt` hold
/// the Vessels' mounts, and an agent's mapped uids must pass through
/// their parents to reach its work directory: others may pass, not list
/// (0711).  The block log in `data` is private itself (taso-blk).
fn data_dirs(data: &Path) -> [(PathBuf, u32); 5] {
    [
        (data.to_path_buf(), 0o711),
        (data.join("state"), 0o700),
        (data.join("store"), 0o700),
        (data.join("spool"), 0o700),
        (data.join("mnt"), 0o711),
    ]
}

/// Make [`data_dirs`] with their modes.  One already there only loses
/// what others have beyond its mode (the owner's and the group's access
/// are the operator's), and `said` hears of each change (D&D S1-a b).
fn make_data_dirs(data: &Path, mut said: impl FnMut(&str)) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    for (d, mode) in data_dirs(data) {
        let set = |m: u32| {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m))
                .map_err(|e| format!("chmod {}: {e}", d.display()))
        };
        if !d.is_dir() {
            // Any parents `--data` needs are made passable, as `data` is.
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o711)
                .create(&d)
                .map_err(|e| format!("mkdir {}: {e}", d.display()))?;
            set(mode)?; // exactly, whatever the umask
            continue;
        }
        let now = std::fs::metadata(&d)
            .map_err(|e| format!("{}: {e}", d.display()))?
            .permissions()
            .mode()
            & 0o7777;
        let to = now & !(0o007 & !mode);
        if to != now {
            set(to)?;
            said(&format!(
                "{}: others' access taken away ({now:o} -> {to:o}); it holds Vessels' data",
                d.display()
            ));
        }
    }
    Ok(())
}

/// Whether the agents' rootfs carries the Landlock shim at [`LANDLOCK`]:
/// the shim runs inside the agent's container, so it is looked for there,
/// not on the host (the demo-agent image carries it; before 2026-11-05
/// `init` looked on the host, and a host without it wrote a config
/// without Landlock for an image that had it).  No rootfs: no shim known.
fn shim_in(rootfs: Option<&Path>) -> bool {
    rootfs.is_some_and(|r| r.join(LANDLOCK.trim_start_matches('/')).is_file())
}

/// The single-node config `init` writes (c-d): the local coordinator, the
/// block log under `--data`, effects held by default, no Vessels yet.
fn init_config(a: &InitArgs, landlock: bool) -> String {
    let mut runtime = json!({
        "host_uid_base": 200000,
    });
    if landlock {
        runtime["landlock_shim"] = json!(LANDLOCK);
    }
    if let Some(r) = &a.rootfs {
        runtime["rootfs"] = json!(r);
    }
    let config = json!({
        "warden": 1,
        "coordinator": {"local": a.data.join("coord.redb")},
        "root": "taso/vessels",
        "storage": {"blk": {
            "socket": PathBuf::from(RUN).join("blk.sock"),
            "mounts": a.data.join("mnt"),
            "spool": a.data.join("spool"),
        }},
        "state_dir": a.data.join("state"),
        "store": a.data.join("store"),
        "prefix": "vessels",
        "run_dir": PathBuf::from(RUN).join("run"),
        "runtime": runtime,
        "effects": "hold",
        "vessels": [],
    });
    serde_json::to_string_pretty(&config).expect("a JSON value prints")
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(name))
            .find(|f| f.is_file())
    })
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

/// `p`, or the nearest ancestor that exists (the filesystem a new
/// directory would be on).
fn nearest_existing(p: &Path) -> PathBuf {
    let mut q = p.to_path_buf();
    while !q.exists() {
        match q.parent() {
            Some(parent) => q = parent.to_path_buf(),
            None => return PathBuf::from("/"),
        }
    }
    q
}

/// One host step of `init`: what it does, and doing it.
type Step<'a> = (&'static str, Box<dyn FnMut() -> Result<(), String> + 'a>);

/// Run `steps` in order, telling `done` of each that succeeds; the first
/// failure stops the rest and says which steps already took effect (they
/// are each idempotent: running `init` again after fixing the cause
/// finishes the job).
fn run_steps(steps: &mut [Step], mut done: impl FnMut(&str)) -> Result<(), String> {
    let mut made: Vec<&str> = Vec::new();
    for (what, step) in steps.iter_mut() {
        if let Err(e) = step() {
            let before = if made.is_empty() {
                "nothing was changed before it".to_string()
            } else {
                format!("done before it, and left: {}", made.join(", "))
            };
            return Err(format!("{what}: {e} (stopped here; {before})"));
        }
        done(what);
        made.push(what);
    }
    Ok(())
}

fn write_file(path: &str, content: &str) -> Result<(), String> {
    if let Some(d) = Path::new(path).parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("mkdir {}: {e}", d.display()))?;
    }
    std::fs::write(path, content).map_err(|e| e.to_string())
}

fn modprobe(module: &str) -> Result<(), String> {
    let o = std::process::Command::new("modprobe")
        .arg(module)
        .output()
        .map_err(|e| format!("cannot run modprobe: {e}"))?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
    }
    if !Path::new("/dev/ublk-control").exists() {
        return Err("loaded, but /dev/ublk-control did not appear".into());
    }
    Ok(())
}

// ── status ────────────────────────────────────────────────────────────

fn status(args: &[String]) -> ExitCode {
    use taso_warden::decidesrv::DeciderClient;
    let (name, json, path) = match status_args(args) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{path}: {e}")),
    };
    let vessel = match name.map(|n| vessel_of(&config, n)).transpose() {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    // The Warden's records: one Vessel's, or all.
    let control = &config.decider.socket;
    let records = DeciderClient::connect(control)
        .map_err(|e| e.to_string())
        .and_then(|mut c| match vessel {
            Some(v) => Ok(c.status(v)?.into_iter().collect::<Vec<_>>()),
            None => c.status_all(),
        });
    if json || vessel.is_some() {
        return match records {
            Ok(records) => {
                for r in &records {
                    if json {
                        println!("{}", record_json(r));
                    } else {
                        for line in record_lines(r) {
                            println!("{line}");
                        }
                    }
                }
                if vessel.is_some() && records.is_empty() {
                    eprintln!(
                        "taso-ctl: the Warden has no record of {}: it holds, lists or has refused no such Vessel since it started",
                        name.unwrap_or_default()
                    );
                    return ExitCode::from(1);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!(
                    "taso-ctl: the Warden did not answer at {}: {e}",
                    control.display()
                );
                ExitCode::from(1)
            }
        };
    }
    let rcu = std::fs::read_to_string(RCU)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "?".into());
    println!(
        "host: ublk_drv {}, rcu_expedited {rcu}{}",
        if Path::new("/sys/module/ublk_drv").exists() {
            "loaded"
        } else {
            "not loaded"
        },
        if rcu == "1" {
            ""
        } else {
            " (a Taso host needs 1)"
        }
    );
    println!(
        "config: {path}; {} Vessel(s){}; effects {} by default; rootfs {}",
        config.vessels.len(),
        if config.vessels.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                config
                    .vessels
                    .iter()
                    .map(|v| v.subject.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        match config.effects {
            Some(taso_warden::daemon::EffectsConf::Hold) => "held",
            Some(taso_warden::daemon::EffectsConf::Dispatch) => "released",
            None => "by origin",
        },
        match &config.runtime.rootfs {
            Some(r) => r.display().to_string(),
            None => "not set".into(),
        }
    );
    println!("{}", agent_limits(&config));
    let socket = &config.storage.socket;
    let answer = taso_blk::client::Client::connect(socket).and_then(|mut c| {
        let st = c.stats()?;
        let names = c.names()?;
        Ok((st, names))
    });
    let names = answer.as_ref().ok().map(|(_, n)| {
        n.iter()
            .map(|(name, _)| name.clone())
            .collect::<std::collections::BTreeSet<String>>()
    });
    for line in uid_slots(&config, names.as_ref()) {
        println!("{line}");
    }
    match &records {
        Ok(records) => {
            println!(
                "warden: answering at {}; {} Vessel(s) on record",
                control.display(),
                records.len()
            );
            for r in records {
                println!("  {}", record_line(r));
            }
        }
        Err(e) => println!(
            "warden: not answering at {} ({e}); start it: taso-wardend {path}",
            control.display()
        ),
    }
    match answer.map(|(st, _)| st) {
        Ok(st) => {
            let get = |k: &str| st.get(k).cloned().unwrap_or_else(|| "?".into());
            let mib = get("log_bytes")
                .parse::<u64>()
                .map(|b| b >> 20)
                .unwrap_or(0);
            println!(
                "block log: answering at {}; {} device(s), {} layer(s), {} MiB of log, {} records",
                socket.display(),
                get("devices"),
                get("layers"),
                mib,
                get("records")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "block log: not answering at {} ({e}); start it: taso-blkd <log> {} --size-gib N",
                socket.display(),
                socket.display()
            );
            ExitCode::from(1)
        }
    }
}

/// `status`'s arguments: `[<vessel>] [--json] [--config PATH]`, and the
/// form it had before, `status <config path>` (an argument with a `/` or
/// ending `.json` is a path, never a Vessel).
fn status_args(args: &[String]) -> Result<(Option<&str>, bool, &str), String> {
    let (rest, path) = config_arg(args)?;
    let json = rest.contains(&"--json");
    let rest: Vec<&str> = rest.into_iter().filter(|a| *a != "--json").collect();
    if let Some(flag) = rest.iter().find(|a| a.starts_with("--")) {
        return Err(format!("status takes no {flag}"));
    }
    let is_path = |a: &str| a.contains('/') || a.ends_with(".json");
    match rest[..] {
        [] => Ok((None, json, path)),
        [a] if is_path(a) && path == CONFIG && !args.iter().any(|x| x == "--config") => {
            Ok((None, json, a))
        }
        [a] if is_path(a) => Err(format!("{a} is a path, and --config is given too")),
        [a] => Ok((Some(a), json, path)),
        _ => Err("status takes one Vessel at most".into()),
    }
}

/// Whether a record's count of held actions is the run's start's: a
/// running Vessel's is (S7-c (b)).
fn held_at_run_start(r: &taso_core::decider::StatusItem) -> bool {
    r.state == taso_core::decider::VesselState::Running
}

/// A status record as one JSON object (`status --json`): every field,
/// `null` where the record has none.
fn record_json(r: &taso_core::decider::StatusItem) -> serde_json::Value {
    json!({
        "vessel": hex(r.vessel.as_bytes()),
        "subject": r.subject,
        "uid_slot": r.uid_slot,
        "state": r.state.name(),
        "why": r.why,
        "holder": r.holding.map(|(h, _)| h),
        "epoch": r.holding.map(|(_, e)| e),
        "last_seal": r.last_seal.map(|(lsn, turn)| json!({"lsn": lsn.get(), "turn": turn})),
        "shipped": r.shipped.map(|l| l.get()),
        "last_run": r.last_run.as_ref().map(|l| json!({
            "start": l.start.name(),
            "agent": l.agent_ok.map(|ok| if ok { "ok" } else { "failed" }),
            "stopped": l.stopped,
            "fenced": l.fenced,
            "birth_seal": l.birth_seal.map(|s| s.get()),
            "reset_to": l.reset_to.map(|s| s.get()),
            "discarded_blocks": l.discarded_blocks,
        })),
        "forks": r.forks.iter().map(|(slot, child)| json!({
            "uid_slot": slot,
            "child": child.map(|c| hex(c.as_bytes())),
        })).collect::<Vec<_>>(),
        "held": r.held,
        "held_at": if held_at_run_start(r) { "run_start" } else { "now" },
        "unanswered": r.unanswered,
        "obligations": r.obligations,
    })
}

/// The record's name: its subject, or its id where no source lists it.
fn record_name(r: &taso_core::decider::StatusItem) -> String {
    r.subject
        .clone()
        .unwrap_or_else(|| hex(r.vessel.as_bytes()))
}

fn held_text(r: &taso_core::decider::StatusItem) -> String {
    format!(
        "held {}{}",
        r.held,
        if held_at_run_start(r) {
            " (at the run's start)"
        } else {
            ""
        }
    )
}

/// A status record as one line of `status`.
fn record_line(r: &taso_core::decider::StatusItem) -> String {
    let mut line = format!("{}: {}", record_name(r), r.state.name());
    if !r.why.is_empty() {
        line.push_str(&format!(" ({})", r.why));
    }
    if let Some((holder, epoch)) = r.holding {
        line.push_str(&format!("; Warden {holder}, epoch {epoch}"));
    }
    match (r.last_seal, r.shipped) {
        (Some((lsn, turn)), shipped) => line.push_str(&format!(
            "; Seal lsn {} (turn {turn}), shipped {}",
            lsn.get(),
            shipped.map_or("nothing".to_string(), |s| format!("to lsn {}", s.get()))
        )),
        (None, Some(s)) => line.push_str(&format!("; no Seal, shipped to lsn {}", s.get())),
        (None, None) if r.holding.is_some() => line.push_str("; no Seal"),
        (None, None) => {}
    }
    if r.holding.is_some() {
        line.push_str(&format!(
            "; actions: {}, unanswered {}, open obligations {}",
            held_text(r),
            r.unanswered,
            r.obligations
        ));
    }
    line
}

/// A status record a field a line (`status <vessel>`).
fn record_lines(r: &taso_core::decider::StatusItem) -> Vec<String> {
    let none = || "none".to_string();
    let mut out = vec![
        format!("vessel: {}", hex(r.vessel.as_bytes())),
        format!(
            "subject: {}",
            r.subject
                .clone()
                .unwrap_or_else(|| "none (no source lists it)".into())
        ),
        format!(
            "uid slot: {}",
            r.uid_slot.map_or_else(none, |s| s.to_string())
        ),
        format!(
            "state: {}{}",
            r.state.name(),
            if r.why.is_empty() {
                String::new()
            } else {
                format!(" ({})", r.why)
            }
        ),
        format!(
            "held by: {}",
            r.holding.map_or_else(
                || "not opened here".to_string(),
                |(h, e)| format!("Warden {h}, epoch {e}")
            )
        ),
        format!(
            "newest Seal: {}",
            r.last_seal
                .map_or_else(none, |(l, t)| format!("lsn {} (turn {t})", l.get()))
        ),
        format!(
            "shipped: {}",
            r.shipped
                .map_or_else(|| "nothing".to_string(), |l| format!("to lsn {}", l.get()))
        ),
        format!(
            "last run: {}",
            r.last_run.as_ref().map_or_else(
                || "none since the Warden started".to_string(),
                |l| {
                    let mut t = format!(
                        "started by {}; agent {}",
                        l.start.name(),
                        match l.agent_ok {
                            Some(true) => "exited ok",
                            Some(false) => "failed",
                            None => "did not run",
                        }
                    );
                    if l.stopped {
                        t.push_str("; stopped");
                    }
                    if l.fenced {
                        t.push_str("; fenced");
                    }
                    if let Some(b) = l.birth_seal {
                        t.push_str(&format!("; birth Seal lsn {}", b.get()));
                    }
                    if let Some(to) = l.reset_to {
                        t.push_str(&format!(
                            "; reset to the Seal at lsn {}{}",
                            to.get(),
                            l.discarded_blocks
                                .map_or(String::new(), |b| format!(", {b} block(s) discarded"))
                        ));
                    }
                    t
                }
            )
        ),
    ];
    if r.forks.is_empty() {
        out.push("fork slots: none".into());
    }
    for (slot, child) in &r.forks {
        out.push(format!(
            "fork slot {slot}: {}",
            child.map_or_else(|| "free".to_string(), |c| hex(c.as_bytes()))
        ));
    }
    out.push(format!("actions: {}", held_text(r)));
    out.push(format!("actions: unanswered {}", r.unanswered));
    out.push(format!("actions: open obligations {}", r.obligations));
    out
}

/// The uid slots as `status` says them (F-a (a)): a heading, then one
/// line per slot in slot order: its host uid range, whose it is (a
/// Vessel, a fork of one, or the Templates), the Vessel's id, and whether
/// `names` (the block log's branches; `None`: it did not answer) holds
/// its dataset `<root>/v-<id>`.
fn uid_slots(config: &Config, names: Option<&std::collections::BTreeSet<String>>) -> Vec<String> {
    use taso_warden::daemon::ForksConf;
    let rt = &config.runtime;
    let range = |slot: u32| {
        slot.checked_mul(taso_warden::runtime::ID_RANGE)
            .and_then(|b| b.checked_add(rt.host_uid_base))
            .and_then(|b| Some((b, b.checked_add(taso_warden::runtime::ID_RANGE - 1)?)))
            .map_or("does not fit".to_string(), |(a, z)| {
                format!("host uids {a}-{z}")
            })
    };
    let here = |id: taso_core::envelope::ChronicleId| match names {
        None => "?",
        Some(n) if n.contains(&format!("{}/v-{}", config.root, hex(id.as_bytes()))) => {
            "on this node"
        }
        Some(_) => "not made",
    };
    // (slot, name, id, what)
    let mut rows: Vec<(u32, String, String, String)> = Vec::new();
    for v in &config.vessels {
        let id = v.id();
        let what = match &v.fork {
            Some(f) => format!("fork of {}, {}", f.parent, here(id)),
            None => here(id).to_string(),
        };
        rows.push((v.uid_slot, v.subject.clone(), hex(id.as_bytes()), what));
        for &slot in v.forks.iter().flat_map(|f| &f.slots) {
            let name = ForksConf::child_name(&v.subject, slot);
            let id = taso_core::record::vessel_id(v.namespace, name.as_bytes());
            let what = format!("fork of {}, {}", v.subject, here(id));
            rows.push((slot, name, hex(id.as_bytes()), what));
        }
    }
    if let Some(t) = rt.template_slot {
        rows.push((t, "Templates".into(), String::new(), String::new()));
    }
    rows.sort_by_key(|r| r.0);
    let width = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
    let mut out = vec![format!(
        "uid slots (host_uid_base {}; {} host uids each):",
        rt.host_uid_base,
        taso_warden::runtime::ID_RANGE
    )];
    for (slot, name, id, what) in rows {
        let line = format!(
            "  slot {slot:<5} {:<29} {name:<width$}  {id}  {what}",
            range(slot)
        );
        out.push(line.trim_end().to_string());
    }
    out
}

/// The agents' limits as `status` says them: the node's, then each Vessel
/// that sets its own; none set reads \"unlimited\" (review fix M3: Vessels
/// are unlimited by default, the operator limits them).
fn agent_limits(config: &Config) -> String {
    let say = |m: Option<u64>, p: Option<u64>| {
        format!(
            "memory {}, processes {}",
            m.map_or("unlimited".to_string(), |b| format!("{} MiB", b >> 20)),
            p.map_or("unlimited".to_string(), |n| n.to_string())
        )
    };
    let node = (config.runtime.memory_bytes, config.runtime.pids);
    let mut out = format!(
        "agent limits: {} (runtime.memory_bytes, runtime.pids)",
        say(node.0, node.1)
    );
    for v in &config.vessels {
        let own = (
            v.runtime.as_ref().and_then(|r| r.memory_bytes).or(node.0),
            v.runtime.as_ref().and_then(|r| r.pids).or(node.1),
        );
        if own != node {
            out.push_str(&format!("; {}: {}", v.subject, say(own.0, own.1)));
        }
    }
    out
}

// ── block-log pair ────────────────────────────────────────────────────

/// The arguments of `block-log pair`: the id typed, and the config.
fn pair_args(args: &[String]) -> Result<(String, &str), String> {
    let (mut id, mut path) = (None, CONFIG);
    let mut it = args.iter();
    while let Some(w) = it.next() {
        match w.as_str() {
            "--id" => id = Some(it.next().ok_or("--id needs a value")?.to_ascii_lowercase()),
            "--config" => path = it.next().ok_or("--config needs a value")?,
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok((
        id.ok_or("--id <log id> is needed: the id the Warden's refusal named")?,
        path,
    ))
}

/// The node's operator pairs the Warden with the block log its config
/// serves (P4 spec D102; W-d (a), W-f (a)): after the Warden refused a
/// log with another id that holds its Vessels, and the operator has
/// checked that this log is the right one.  The id must be typed, and
/// must be the log's own: a re-pair never happens by reflex or by a
/// stale id.  Run where the Warden runs, with the Warden stopped (it
/// does not start on such a log anyway).
///
/// After it, each Vessel whose dataset is not on this log is rebuilt from
/// the store at its start, and what it had not shipped is lost (W-e (a)).
fn block_log_pair(args: &[String]) -> ExitCode {
    let (id, path) = match pair_args(args) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{path}: {e}")),
    };
    let socket = &config.storage.socket;
    let live = match taso_blk::client::Client::connect(socket).and_then(|mut c| c.recovered()) {
        Ok(r) => r.id,
        Err(e) => {
            eprintln!(
                "taso-ctl: the block log at {} does not answer ({e}): nothing changed",
                socket.display()
            );
            return ExitCode::from(1);
        }
    };
    if live != id {
        eprintln!(
            "taso-ctl: the block log at {} is {live}, not {id}: nothing changed",
            socket.display()
        );
        return ExitCode::from(1);
    }
    let state = &config.state_dir;
    let was = match taso_warden::daemon::recorded_block_log_id(state) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("taso-ctl: {e}");
            return ExitCode::from(1);
        }
    };
    if was.as_deref() == Some(id.as_str()) {
        println!("the Warden is already paired with block log {id}: nothing to do");
        return ExitCode::SUCCESS;
    }
    println!(
        "pairing the Warden ({}) with block log {id}{}.  At their next start, Vessels whose datasets \
         are not on this log are rebuilt from the store; what they had not shipped is lost.",
        state.display(),
        was.map_or(String::new(), |w| format!(" (it named {w})"))
    );
    match taso_warden::daemon::write_block_log_id(state, &id) {
        Ok(()) => {
            println!("paired");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("taso-ctl: writing {}: {e}", state.display());
            ExitCode::from(1)
        }
    }
}

fn read_config(path: &str) -> Result<Config, String> {
    std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|t| Config::parse(&t).map_err(|e| e.to_string()))
}

// ── explain ───────────────────────────────────────────────────────────

fn explain_cmd(cfg: &str, id: &str) -> ExitCode {
    let Some(subject) = Subject::parse(id) else {
        return usage("an id is 32 or 64 hex digits");
    };
    let config = match read_config(cfg) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{cfg}: {e}")),
    };
    let store = match config.store.open() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("taso-ctl: opening the store: {e}");
            return ExitCode::from(1);
        }
    };
    let coord: Arc<dyn Coord> = match &config.coordinator {
        CoordConf::Remote { socket } => Arc::new(RemoteCoord::new(socket)),
        CoordConf::Local {
            path,
            deleted_quarantine,
            ..
        } => match Coordinator::open_with(
            path,
            taso_warden::coordinator::reading_store(
                store.clone(),
                &config.prefix,
                *deleted_quarantine,
            ),
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                eprintln!("taso-ctl: coordinator {}: {e}", path.display());
                return ExitCode::from(1);
            }
        },
    };
    match explain(coord.as_ref(), &store, &config.prefix, subject) {
        Ok(e) => {
            let failed: Vec<&str> = e.failed().iter().map(|c| c.what.as_str()).collect();
            let passed = e.checks.len() - failed.len();
            println!(
                "{}",
                json!({"explain": e.explain, "checks": {"passed": passed, "failed": failed}})
            );
            if failed.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(4)
            }
        }
        Err(why) => {
            println!("{}", json!({"error": why}));
            ExitCode::from(1)
        }
    }
}

// ── the decider socket: proposals ─────────────────────────────────────

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The arguments without `--config PATH` (anywhere among them), and the
/// config's path.
fn config_arg(args: &[String]) -> Result<(Vec<&str>, &str), String> {
    let mut rest = Vec::new();
    let mut path = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--config" {
            let p = it.next().ok_or("--config needs a path")?;
            if path.replace(p.as_str()).is_some() {
                return Err("--config is given twice".into());
            }
        } else {
            rest.push(a.as_str());
        }
    }
    Ok((rest, path.unwrap_or(CONFIG)))
}

/// `<vessel> [--config PATH]`: the Vessel's argument and the config's
/// path.
fn vessel_args(args: &[String]) -> Result<(&str, &str), String> {
    match config_arg(args)? {
        (rest, path) if rest.len() == 1 => Ok((rest[0], path)),
        _ => Err("a Vessel is needed: its subject, a fork's name or its id".into()),
    }
}

/// `<vessel> <op> [reason…] [--config PATH]`: the Vessel's argument, the
/// op, the reason (a denial's: the words after the op, or that none was
/// given; an approval takes none) and the config's path.
fn decide_args(args: &[String], approval: bool) -> Result<(&str, u64, String, &str), String> {
    let (rest, path) = config_arg(args)?;
    let [vessel, op, reason @ ..] = rest.as_slice() else {
        return Err("a Vessel and an op are needed (`taso-ctl proposals` prints both)".into());
    };
    let op = op
        .parse::<u64>()
        .map_err(|_| format!("{op:?} is not an op (a number)"))?;
    if approval && !reason.is_empty() {
        return Err("an approval takes a Vessel and an op, nothing more".into());
    }
    let reason = if reason.is_empty() {
        "no reason given".to_string()
    } else {
        reason.join(" ")
    };
    if reason.len() > taso_core::decider::MAX_DENY_REASON {
        return Err(format!(
            "a reason of {} bytes is over {}",
            reason.len(),
            taso_core::decider::MAX_DENY_REASON
        ));
    }
    Ok((vessel, op, reason, path))
}

/// The id of the Vessel `arg` names: an id (32 hex) as it is; a
/// configured `subject`; or a fork's name (`<subject>-fork-<n>`), which
/// lives in its parent's namespace.  A name that fits no entry, or
/// entries in two namespaces, is refused: never guessed.
fn vessel_of(config: &Config, arg: &str) -> Result<taso_core::envelope::ChronicleId, String> {
    if arg.len() == 32 {
        if let Some(Subject::Chronicle(id)) = Subject::parse(arg) {
            return Ok(id);
        }
    }
    let parent = arg
        .rsplit_once("-fork-")
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        .map(|(p, _)| p);
    let mut ids: Vec<_> = config
        .vessels
        .iter()
        .filter(|v| v.subject == arg || Some(v.subject.as_str()) == parent)
        .map(|v| taso_core::record::vessel_id(v.namespace, arg.as_bytes()))
        .collect();
    ids.dedup();
    match ids.as_slice() {
        [id] => Ok(*id),
        [] => Err(format!(
            "{arg:?} is not a Vessel of this config, a fork of one, or an id (32 hex)"
        )),
        _ => Err(format!(
            "{arg:?} names Vessels in more than one namespace: give its id (32 hex)"
        )),
    }
}

/// One held action as `proposals` prints it.
fn proposal_json(i: &taso_core::decider::ProposalItem) -> serde_json::Value {
    json!({
        "op": i.intent.op.get(),
        "lsn": i.lsn.get(),
        "provider": i.intent.provider,
        "request_hex": hex(&i.intent.request),
        "request_text": std::str::from_utf8(&i.intent.request).ok(),
        "footprint_hex": hex(&i.intent.footprint),
        "retry": format!("{:?}", i.intent.retry),
        "consequence": format!("{:?}", i.intent.consequence),
        "sealed": i.sealed,
    })
}

fn proposals(args: &[String]) -> ExitCode {
    let (arg, path) = match vessel_args(args) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{path}: {e}")),
    };
    let vessel = match vessel_of(&config, arg) {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    let socket = &config.decider.socket;
    let answer = taso_warden::decidesrv::DeciderClient::connect(socket)
        .map_err(|e| format!("the Warden's decider socket {}: {e}", socket.display()))
        .and_then(|mut c| c.proposals_all(vessel));
    match answer {
        Ok((items, last_seal)) => {
            for i in &items {
                println!("{}", proposal_json(i));
            }
            println!(
                "{}",
                json!({
                    "vessel": hex(vessel.as_bytes()),
                    "held": items.len(),
                    "last_seal": last_seal.map(|l| l.get()),
                })
            );
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!(
                "{}",
                json!({"vessel": hex(vessel.as_bytes()), "error": why})
            );
            ExitCode::from(1)
        }
    }
}

/// What `approve`, `deny` and `resolve` print for the Warden's answer,
/// and whether the decision is taken: `taken` is the key and value a
/// taken decision prints (`"approved": true`, `"resolved": "applied"`).
fn decision_json(
    vessel: &taso_core::envelope::ChronicleId,
    op: u64,
    taken: (&str, serde_json::Value),
    answer: &Result<taso_warden::decidesrv::Ruled, String>,
) -> (serde_json::Value, bool) {
    use taso_warden::decidesrv::Ruled;
    let mut j = json!({"vessel": hex(vessel.as_bytes()), "op": op});
    let taken = match answer {
        Ok(Ruled::Done { before }) => {
            j[taken.0] = taken.1;
            j["before"] = json!(before);
            true
        }
        Ok(Ruled::Refused(why)) => {
            j["refused"] = json!(why);
            false
        }
        Err(why) => {
            j["error"] = json!(why);
            false
        }
    };
    (j, taken)
}

/// The act a control command asks for: `<vessel>` and the command's own
/// flags, each at most once (`--exclude` any number of times, a class
/// each).  `vessel` turns the Vessel's argument into its id.
fn act_of(
    cmd: &str,
    rest: &[&str],
    vessel: &dyn Fn(&str) -> Result<taso_core::envelope::ChronicleId, String>,
) -> Result<taso_warden::decidesrv::Act, String> {
    use taso_core::envelope::Lsn;
    use taso_warden::decidesrv::Act;
    let allowed: &[&str] = match cmd {
        "fork" | "promote" => &["--at"],
        "takeover" => &["--holder", "--epoch"],
        "nominate" => &["--seal", "--exclude"],
        _ => &[],
    };
    let mut name = None;
    let mut child = None;
    let mut flags: Vec<(&str, &str)> = Vec::new();
    let mut it = rest.iter();
    while let Some(&a) = it.next() {
        if a.starts_with("--") {
            if !allowed.contains(&a) {
                return Err(format!("{cmd} takes no {a}"));
            }
            let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
            if a != "--exclude" && flags.iter().any(|(f, _)| *f == a) {
                return Err(format!("{a} is given twice"));
            }
            flags.push((a, v));
        } else if name.is_none() {
            name = Some(a);
        } else if cmd == "promote" && child.is_none() {
            child = Some(a);
        } else if cmd == "promote" {
            return Err("promote takes two Vessels: the parent and its fork".to_string());
        } else {
            return Err(format!("{cmd} takes one Vessel"));
        }
    }
    let name = name.ok_or("a Vessel is needed: its subject, a fork's name or its id")?;
    let id = vessel(name)?;
    let number = |flag: &str| -> Result<Option<u64>, String> {
        flags
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| {
                v.parse::<u64>()
                    .map_err(|_| format!("{flag} {v:?} is not a number"))
            })
            .transpose()
    };
    Ok(match cmd {
        "fork" => Act::Fork {
            parent: id,
            at: number("--at")?.map(Lsn::new),
        },
        "promote" => Act::Promote {
            parent: id,
            child: vessel(child.ok_or("promote needs the fork too: its name or its id")?)?,
            at: number("--at")?.map(Lsn::new),
        },
        "takeover" => Act::Takeover {
            vessel: id,
            holder: number("--holder")?
                .ok_or("--holder is needed: the Warden that holds the Vessel now")?,
            epoch: number("--epoch")?.ok_or("--epoch is needed: that holding's epoch")?,
        },
        "nominate" => {
            let mut exclude = std::collections::BTreeSet::new();
            for (_, class) in flags.iter().filter(|(f, _)| *f == "--exclude") {
                match taso_warden::nominate::class_named(class) {
                    Some(c) if exclude.insert(c) => {}
                    Some(_) => return Err(format!("--exclude {class:?} is given twice")),
                    None => return Err(format!("--exclude {class:?} is not a class")),
                }
            }
            Act::Nominate {
                vessel: id,
                seal: number("--seal")?.map(Lsn::new),
                exclude,
            }
        }
        _ => Act::Purge { vessel: id },
    })
}

/// What a control command prints for the Warden's answer, and whether
/// the act is done.
fn acted_json(
    vessel: &taso_core::envelope::ChronicleId,
    answer: &Result<taso_warden::decidesrv::Acted, String>,
) -> (serde_json::Value, bool) {
    use taso_warden::decidesrv::Acted;
    let mut j = json!({"vessel": hex(vessel.as_bytes())});
    let done = match answer {
        Ok(Acted::Done { before }) => {
            j["done"] = json!(true);
            j["before"] = json!(before);
            true
        }
        Ok(Acted::Forked {
            child,
            subject,
            slot,
            seal,
        }) => {
            j["forked"] = json!({
                "child": hex(child.as_bytes()),
                "subject": subject,
                "uid_slot": slot,
                "seal": seal.get(),
            });
            true
        }
        Ok(Acted::NotDone(why)) => {
            j["not_done"] = json!(why);
            false
        }
        Err(why) => {
            j["error"] = json!(why);
            false
        }
    };
    (j, done)
}

/// `fork`, `takeover`, `nominate`, `purge`: an operator's act on one
/// Vessel, asked of the Warden over its control socket (D116).
fn control(cmd: &str, args: &[String]) -> ExitCode {
    use taso_warden::decidesrv::DeciderClient;
    let (rest, path) = match config_arg(args) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{path}: {e}")),
    };
    let act = match act_of(cmd, &rest, &|name| vessel_of(&config, name)) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let socket = &config.decider.socket;
    let answer = DeciderClient::connect(socket)
        .map_err(|e| format!("the Warden's control socket {}: {e}", socket.display()))
        .and_then(|mut c| c.act(&act));
    let (line, done) = acted_json(&act.vessel(), &answer);
    println!("{line}");
    if done {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn decide(args: &[String], approval: bool) -> ExitCode {
    use taso_warden::decidesrv::{DeciderClient, Ruling};
    let (arg, op, reason, path) = match decide_args(args, approval) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{path}: {e}")),
    };
    let vessel = match vessel_of(&config, arg) {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    let ruling = if approval {
        Ruling::Approve
    } else {
        Ruling::Deny(reason)
    };
    let socket = &config.decider.socket;
    let answer = DeciderClient::connect(socket)
        .map_err(|e| format!("the Warden's decider socket {}: {e}", socket.display()))
        .and_then(|mut c| c.decide(vessel, op, &ruling));
    let key = if approval { "approved" } else { "denied" };
    let (line, taken) = decision_json(&vessel, op, (key, json!(true)), &answer);
    println!("{line}");
    if taken {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// The words `resolve` takes for each answer.
const RESOLUTIONS: [(&str, taso_core::decider::Resolution); 3] = [
    ("applied", taso_core::decider::Resolution::Applied),
    ("not-applied", taso_core::decider::Resolution::NotApplied),
    ("unknown", taso_core::decider::Resolution::AcceptedUnknown),
];

/// `<vessel> <op> applied|not-applied|unknown <reason…> [--config PATH]`:
/// the Vessel's argument, the op, the answer (and its word), the reason
/// (required) and the config's path.
#[allow(clippy::type_complexity)]
fn resolve_args(
    args: &[String],
) -> Result<
    (
        &str,
        u64,
        (&'static str, taso_core::decider::Resolution),
        String,
        &str,
    ),
    String,
> {
    let (rest, path) = config_arg(args)?;
    let [vessel, op, answer, reason @ ..] = rest.as_slice() else {
        return Err(
            "a Vessel, an op, an answer (applied, not-applied or unknown) and a reason are needed"
                .into(),
        );
    };
    let op = op
        .parse::<u64>()
        .map_err(|_| format!("{op:?} is not an op (a number)"))?;
    let answer = RESOLUTIONS
        .into_iter()
        .find(|(w, _)| w == answer)
        .ok_or_else(|| format!("{answer:?} is not an answer: applied, not-applied or unknown"))?;
    let reason = reason.join(" ");
    if reason.trim().is_empty() {
        return Err("a resolution needs a reason: the words after the answer".into());
    }
    if reason.len() > taso_core::decider::MAX_DENY_REASON {
        return Err(format!(
            "a reason of {} bytes is over {}",
            reason.len(),
            taso_core::decider::MAX_DENY_REASON
        ));
    }
    Ok((vessel, op, answer, reason, path))
}

fn resolve(args: &[String]) -> ExitCode {
    use taso_warden::decidesrv::{DeciderClient, Ruling};
    let (arg, op, (word, resolution), reason, path) = match resolve_args(args) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => return usage(&format!("{path}: {e}")),
    };
    let vessel = match vessel_of(&config, arg) {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    let socket = &config.decider.socket;
    let answer = DeciderClient::connect(socket)
        .map_err(|e| format!("the Warden's decider socket {}: {e}", socket.display()))
        .and_then(|mut c| c.decide(vessel, op, &Ruling::Resolve(resolution, reason)));
    let (line, taken) = decision_json(&vessel, op, ("resolved", json!(word)), &answer);
    println!("{line}");
    if taken {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

// ── demo ──────────────────────────────────────────────────────────────

/// The demo Vessel's subject, and its namespace (32 hex: any fixed value;
/// the id is derived from both).
const DEMO_SUBJECT: &str = "demo";
const DEMO_NAMESPACE: &str = "de0de0de0de0de0de0de0de0de0de0de";

/// The demo Vessel's entry: `taso-sim` turns and one fork (K-d).
fn demo_entry() -> serde_json::Value {
    json!({
        "namespace": DEMO_NAMESPACE,
        "subject": DEMO_SUBJECT,
        "uid_slot": 1,
        "forks": {"slots": [2]},
        "runtime": {"args": [
            "/usr/bin/taso-sim", "--turns", "20", "--txns", "4", "--rows", "8",
            "--row-bytes", "256", "--synchronous", "normal", "--forks", "1",
            "--stats", "/work/sim-stats.json",
        ]},
    })
}

/// The config with the demo Vessel added, checked as the Warden reads it;
/// `Ok(None)`: it is there already.  `Err`: why not, and what to do.
fn add_demo(text: &str) -> Result<Option<String>, String> {
    let mut v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let rootfs = v
        .pointer("/runtime/rootfs")
        .and_then(|r| r.as_str())
        .map(str::to_owned);
    if rootfs.is_none() {
        return Err(
            "the config names no rootfs for the agents: unpack the demo-agent image \
                    (README, Install on one machine) and run `taso-ctl init --rootfs DIR --force`"
                .into(),
        );
    }
    let vessels = v
        .get_mut("vessels")
        .and_then(|x| x.as_array_mut())
        .ok_or("the config has no \"vessels\" list")?;
    if vessels
        .iter()
        .any(|e| e.get("subject").and_then(|s| s.as_str()) == Some(DEMO_SUBJECT))
    {
        return Ok(None);
    }
    vessels.push(demo_entry());
    let out = serde_json::to_string_pretty(&v).expect("a JSON value prints") + "\n";
    Config::parse(&out).map_err(|e| format!("the Warden would refuse it: {e}"))?;
    Ok(Some(out))
}

fn demo(args: &[String]) -> ExitCode {
    let path = match args {
        [] => PathBuf::from(CONFIG),
        [flag, p] if flag == "--config" => PathBuf::from(p),
        _ => return usage("demo takes only --config PATH"),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "taso-ctl demo: {}: {e} (run `taso-ctl init` first)",
                path.display()
            );
            return ExitCode::from(2);
        }
    };
    let out = match add_demo(&text) {
        Ok(Some(out)) => out,
        Ok(None) => {
            println!(
                "taso-ctl demo: the demo Vessel is already in {}: nothing changed.",
                path.display()
            );
            return ExitCode::SUCCESS;
        }
        Err(why) => {
            eprintln!("taso-ctl demo: {}: {why}", path.display());
            return ExitCode::from(2);
        }
    };
    // Whole or not at all: a temporary file beside it, renamed over it.
    let tmp = path.with_extension("json.tmp");
    if let Err(e) = std::fs::write(&tmp, &out).and_then(|()| std::fs::rename(&tmp, &path)) {
        let _ = std::fs::remove_file(&tmp);
        eprintln!("taso-ctl demo: {}: {e}", path.display());
        return ExitCode::from(1);
    }
    println!(
        "taso-ctl demo: the demo Vessel added to {} (subject \"{DEMO_SUBJECT}\": 20 turns, one fork). \
         Start the block log, then the Warden, as `taso-ctl init` printed.",
        path.display()
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn chmod(p: &Path, m: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }

    /// D116: each control command's line becomes its act, with the
    /// Vessel named and the flags of that command only; a flag of another
    /// command, one given twice, a missing one, a value that is no
    /// number, an unknown class or a second Vessel is refused by name
    /// before the Warden is asked.
    #[test]
    fn a_control_commands_line_becomes_its_act() {
        use taso_core::contract::PathClass;
        use taso_core::envelope::{ChronicleId, Lsn};
        use taso_warden::decidesrv::Act;
        let id = ChronicleId::from_bytes([7; 16]);
        let vessel = |name: &str| -> Result<ChronicleId, String> {
            if name == "p" {
                Ok(id)
            } else {
                Err(format!("{name:?} is not a Vessel"))
            }
        };
        let act = |cmd: &str, line: &[&str]| act_of(cmd, line, &vessel);
        assert_eq!(
            act("fork", &["p"]),
            Ok(Act::Fork {
                parent: id,
                at: None
            })
        );
        assert_eq!(
            act("fork", &["--at", "7", "p"]),
            Ok(Act::Fork {
                parent: id,
                at: Some(Lsn::new(7))
            })
        );
        assert_eq!(
            act("promote", &["p", "--at", "5", "p"]),
            Ok(Act::Promote {
                parent: id,
                child: id,
                at: Some(Lsn::new(5))
            })
        );
        assert!(act("promote", &["p"])
            .unwrap_err()
            .contains("needs the fork too"));
        assert!(act("promote", &["p", "p", "p"])
            .unwrap_err()
            .contains("takes two Vessels"));
        assert!(act("promote", &["p", "q"])
            .unwrap_err()
            .contains("is not a Vessel"));
        assert_eq!(
            act("takeover", &["p", "--holder", "2", "--epoch", "9"]),
            Ok(Act::Takeover {
                vessel: id,
                holder: 2,
                epoch: 9
            })
        );
        assert_eq!(
            act(
                "nominate",
                &[
                    "p",
                    "--exclude",
                    "Config",
                    "--seal",
                    "4",
                    "--exclude",
                    "Source"
                ]
            ),
            Ok(Act::Nominate {
                vessel: id,
                seal: Some(Lsn::new(4)),
                exclude: [PathClass::Config, PathClass::Source].into()
            })
        );
        assert_eq!(act("purge", &["p"]), Ok(Act::Purge { vessel: id }));

        let refused = |cmd: &str, line: &[&str], why: &str| {
            let e = act(cmd, line).unwrap_err();
            assert!(e.contains(why), "{cmd} {line:?}: {e}");
        };
        refused("fork", &[], "a Vessel is needed");
        refused("fork", &["q"], "is not a Vessel");
        refused("fork", &["p", "p"], "takes one Vessel");
        refused("fork", &["p", "--seal", "4"], "fork takes no --seal");
        refused("fork", &["p", "--at"], "--at needs a value");
        refused("fork", &["p", "--at", "x"], "is not a number");
        refused(
            "fork",
            &["p", "--at", "1", "--at", "2"],
            "--at is given twice",
        );
        refused("takeover", &["p", "--epoch", "9"], "--holder is needed");
        refused("takeover", &["p", "--holder", "2"], "--epoch is needed");
        refused("nominate", &["p", "--exclude", "config"], "is not a class");
        refused(
            "nominate",
            &["p", "--exclude", "Config", "--exclude", "Config"],
            "is given twice",
        );
        refused("purge", &["p", "--at", "1"], "purge takes no --at");
    }

    /// Step 7: `status` takes a Vessel, `--json` and `--config` in any
    /// order; a lone argument that is a path is the config, as before;
    /// two Vessels, an unknown flag, or a path beside `--config` are
    /// refused.
    #[test]
    fn status_reads_its_arguments() {
        let a = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let args = a(&[]);
        assert_eq!(status_args(&args), Ok((None, false, CONFIG)));
        let args = a(&["--json", "demo", "--config", "c.json"]);
        assert_eq!(status_args(&args), Ok((Some("demo"), true, "c.json")));
        let args = a(&["/etc/taso/warden.json"]);
        assert_eq!(
            status_args(&args),
            Ok((None, false, "/etc/taso/warden.json"))
        );
        let args = a(&["w.json", "--json"]);
        assert_eq!(status_args(&args), Ok((None, true, "w.json")));
        let args = a(&["w.json", "--config", "c.json"]);
        assert!(status_args(&args).unwrap_err().contains("is a path"));
        let args = a(&["a", "b"]);
        assert!(status_args(&args)
            .unwrap_err()
            .contains("one Vessel at most"));
        let args = a(&["a", "--all"]);
        assert!(status_args(&args).unwrap_err().contains("no --all"));
    }

    /// Step 7: a status record as `status` prints it.  A running Vessel's
    /// held count is said to be the run's start's, in the line, in the
    /// full form and in JSON (S7-c (b)); a Vessel no source lists goes by
    /// its id; a refused entry's line is its state and why; JSON has every
    /// field, `null` where the record has none.
    #[test]
    fn a_status_record_is_printed_with_what_its_held_count_is_worth() {
        use taso_core::decider::{HowStarted, LastRun, StatusItem, VesselState};
        use taso_core::envelope::{ChronicleId, Lsn};
        let child = ChronicleId::from_bytes([9; 16]);
        let mut r = StatusItem {
            vessel: ChronicleId::from_bytes([1; 16]),
            subject: Some("demo".into()),
            uid_slot: Some(1),
            state: VesselState::Running,
            why: String::new(),
            holding: Some((1, 4)),
            last_seal: Some((Lsn::new(40), 7)),
            shipped: Some(Lsn::new(38)),
            last_run: None,
            forks: vec![(2, Some(child)), (3, None)],
            held: 2,
            unanswered: 1,
            obligations: 0,
        };
        assert_eq!(
            record_line(&r),
            "demo: running; Warden 1, epoch 4; Seal lsn 40 (turn 7), shipped to lsn 38; \
             actions: held 2 (at the run's start), unanswered 1, open obligations 0"
        );
        let j = record_json(&r);
        assert_eq!(j["held"], 2);
        assert_eq!(j["held_at"], "run_start");
        assert_eq!(j["state"], "running");
        assert_eq!(j["last_seal"], json!({"lsn": 40, "turn": 7}));
        assert_eq!(j["last_run"], serde_json::Value::Null);
        assert_eq!(
            j["forks"],
            json!([{"uid_slot": 2, "child": hex(child.as_bytes())}, {"uid_slot": 3, "child": null}])
        );
        assert!(record_lines(&r).contains(&"actions: held 2 (at the run's start)".to_string()));

        r.state = VesselState::Open;
        r.last_run = Some(LastRun {
            start: HowStarted::Open,
            agent_ok: Some(true),
            stopped: false,
            fenced: false,
            birth_seal: None,
            reset_to: Some(Lsn::new(40)),
            discarded_blocks: Some(3),
        });
        assert!(record_line(&r).contains("actions: held 2, unanswered 1"));
        let j = record_json(&r);
        assert_eq!(j["held_at"], "now");
        assert_eq!(j["last_run"]["agent"], "ok");
        assert_eq!(j["last_run"]["reset_to"], 40);
        let lines = record_lines(&r);
        assert!(lines.contains(&"actions: held 2".to_string()), "{lines:?}");
        assert!(lines.contains(
            &"last run: started by open; agent exited ok; reset to the Seal at lsn 40, 3 block(s) discarded"
                .to_string()
        ));
        assert!(lines.contains(&format!("fork slot 2: {}", hex(child.as_bytes()))));
        assert!(lines.contains(&"fork slot 3: free".to_string()));

        // Refused: nothing of it was opened.
        let refused = StatusItem {
            vessel: ChronicleId::from_bytes([2; 16]),
            subject: Some("b".into()),
            uid_slot: None,
            state: VesselState::Refused,
            why: "its uid slot is another Vessel's".into(),
            holding: None,
            last_seal: None,
            shipped: None,
            last_run: None,
            forks: vec![],
            held: 0,
            unanswered: 0,
            obligations: 0,
        };
        assert_eq!(
            record_line(&refused),
            "b: refused (its uid slot is another Vessel's)"
        );
        let j = record_json(&refused);
        assert_eq!(j["holder"], serde_json::Value::Null);
        assert_eq!(j["uid_slot"], serde_json::Value::Null);
        assert_eq!(j["why"], "its uid slot is another Vessel's");
        // No source lists it: its id is its name.
        let mut by_id = refused.clone();
        by_id.subject = None;
        by_id.state = VesselState::Open;
        by_id.why = String::new();
        by_id.holding = Some((1, 2));
        assert!(record_line(&by_id).starts_with(&format!(
            "{}: open; Warden 1, epoch 2; no Seal",
            hex(&[2; 16])
        )));
    }

    /// What a control command prints, and its exit: done (now or before)
    /// and a fork's child are success; not done and an error are not, and
    /// each says why under its own key.
    #[test]
    fn a_control_commands_answer_is_one_line_that_says_what_became_of_it() {
        use taso_core::envelope::{ChronicleId, Lsn};
        use taso_warden::decidesrv::Acted;
        let id = ChronicleId::from_bytes([7; 16]);
        let v = "07".repeat(16);
        assert_eq!(
            acted_json(&id, &Ok(Acted::Done { before: true })),
            (json!({"vessel": v, "done": true, "before": true}), true)
        );
        assert_eq!(
            acted_json(
                &id,
                &Ok(Acted::Forked {
                    child: ChronicleId::from_bytes([9; 16]),
                    subject: "p-fork-3".into(),
                    slot: 3,
                    seal: Lsn::new(7),
                })
            ),
            (
                json!({"vessel": v, "forked": {"child": "09".repeat(16), "subject": "p-fork-3", "uid_slot": 3, "seal": 7}}),
                true
            )
        );
        assert_eq!(
            acted_json(&id, &Ok(Acted::NotDone("a source lists it".into()))),
            (json!({"vessel": v, "not_done": "a source lists it"}), false)
        );
        assert_eq!(
            acted_json(&id, &Err("send it again".into())),
            (json!({"vessel": v, "error": "send it again"}), false)
        );
    }

    /// Audit 2026-11-16, S1: `init`'s directories were made with the
    /// default mode.  Now `state`, `store` and `spool` are the owner's
    /// alone, and `data` and `mnt` let others pass (an agent's mapped uids
    /// reach its mount through them) but not list, exactly, whatever the
    /// umask; a parent `--data` needs is made passable too.  Nothing is
    /// said for a new layout.
    #[test]
    fn init_makes_the_data_directories_private() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("new/taso");
        let mut said = Vec::new();
        make_data_dirs(&data, |l| said.push(l.to_string())).unwrap();
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(mode(&dir.path().join("new")) & 0o007, 0o001);
        for (d, want) in [
            ("", 0o711),
            ("state", 0o700),
            ("store", 0o700),
            ("spool", 0o700),
            ("mnt", 0o711),
        ] {
            assert_eq!(mode(&data.join(d)), want, "{d:?}");
        }
    }

    /// Audit 2026-11-16, S1 (D&D S1-a b): on a host set up before, `init`
    /// only takes away what others have beyond each directory's mode,
    /// keeps the owner's and the group's, and says each change; run again
    /// it has nothing to say.
    #[test]
    fn init_takes_others_access_away_from_an_old_layout() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("taso");
        for d in ["state", "store", "spool", "mnt"] {
            std::fs::create_dir_all(data.join(d)).unwrap();
        }
        chmod(&data, 0o755);
        chmod(&data.join("state"), 0o775);
        chmod(&data.join("store"), 0o755);
        chmod(&data.join("spool"), 0o750);
        chmod(&data.join("mnt"), 0o755);
        let mut said = Vec::new();
        make_data_dirs(&data, |l| said.push(l.to_string())).unwrap();
        for (d, want) in [
            ("", 0o751),
            ("state", 0o770),
            ("store", 0o750),
            ("spool", 0o750),
            ("mnt", 0o751),
        ] {
            assert_eq!(mode(&data.join(d)), want, "{d:?}");
        }
        assert_eq!(said.len(), 4, "spool had nothing to take: {said:?}");
        assert!(said[0].contains("755 -> 751"), "{said:?}");
        let mut again = Vec::new();
        make_data_dirs(&data, |l| again.push(l.to_string())).unwrap();
        assert!(again.is_empty(), "{again:?}");
    }

    /// Audit 2026-11-09, `init` made the block log's socket directory under
    /// `/run`, which a reboot empties, and nothing made it again at boot.
    /// It is kept by a tmpfiles.d entry, for both run directories.
    /// `block-log pair` needs the id typed (W-d (a)): the id the
    /// Warden's refusal named, never a bare "yes".
    #[test]
    fn block_log_pair_needs_the_id_typed() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(pair_args(&a(&[]))
            .unwrap_err()
            .contains("--id <log id> is needed"));
        assert!(pair_args(&a(&["--yes"])).is_err());
        let id = "AB".repeat(16);
        let args = a(&["--id", &id, "--config", "/x.json"]);
        let (got, path) = pair_args(&args).unwrap();
        assert_eq!((got.as_str(), path), ("ab".repeat(16).as_str(), "/x.json"));
    }

    #[test]
    fn the_run_directories_are_kept_at_boot() {
        assert_eq!(
            run_conf(),
            "d /run/taso 0755 root root -\nd /run/taso/run 0755 root root -\n"
        );
        // The block log's socket is in the first.
        assert_eq!(
            PathBuf::from(RUN).join("blk.sock").parent(),
            Some(run_dirs()[0].as_path())
        );
    }

    /// Review fix, 2026-11-07: the first failing step stops the rest,
    /// and the error names what was already done.
    #[test]
    fn a_failing_step_stops_the_rest_and_names_what_was_done() {
        let ran = std::cell::RefCell::new(Vec::new());
        let mut steps: Vec<Step> = vec![
            (
                "one",
                Box::new(|| {
                    ran.borrow_mut().push(1);
                    Ok(())
                }),
            ),
            (
                "two",
                Box::new(|| {
                    ran.borrow_mut().push(2);
                    Err("no module".into())
                }),
            ),
            (
                "three",
                Box::new(|| {
                    ran.borrow_mut().push(3);
                    Ok(())
                }),
            ),
        ];
        let mut said = Vec::new();
        let e = run_steps(&mut steps, |w| said.push(w.to_string())).unwrap_err();
        drop(steps);
        assert_eq!(*ran.borrow(), [1, 2], "the third never ran");
        assert_eq!(said, ["one"]);
        assert!(e.starts_with("two: no module"), "{e}");
        assert!(e.contains("done before it, and left: one"), "{e}");
        let mut first: Vec<Step> = vec![("only", Box::new(|| Err("x".into())))];
        let e = run_steps(&mut first, |_| {}).unwrap_err();
        assert!(e.contains("nothing was changed before it"), "{e}");
    }

    /// What `init` writes is what the Warden reads (c-d): parsed as the
    /// Warden parses it, with and without a rootfs and the Landlock shim,
    /// holding by default, naming the block log, listing no Vessel.
    #[test]
    fn the_config_init_writes_is_accepted_by_the_warden() {
        for (rootfs, landlock) in [(None, false), (Some(PathBuf::from("/srv/agent")), true)] {
            let a = InitArgs {
                data: PathBuf::from("/var/lib/taso"),
                size_gib: 64,
                rootfs: rootfs.clone(),
                force: false,
            };
            let text = init_config(&a, landlock);
            let c = Config::parse(&text).unwrap_or_else(|e| panic!("{text}\n{e}"));
            assert_eq!(c.effects, Some(taso_warden::daemon::EffectsConf::Hold));
            assert!(c.vessels.is_empty());
            assert_eq!(c.runtime.rootfs, rootfs);
            assert_eq!(c.runtime.landlock_shim.is_some(), landlock);
            assert_eq!(c.storage.socket, Path::new("/run/taso/blk.sock"));
            assert!(matches!(&c.coordinator, CoordConf::Local { .. }));
        }
    }

    /// Review fix M3: `status` says the agents' limits, \"unlimited\"
    /// when none is set, and each Vessel that sets its own.
    #[test]
    fn status_says_the_agents_limits() {
        let a = InitArgs {
            data: PathBuf::from("/var/lib/taso"),
            size_gib: 64,
            rootfs: Some(PathBuf::from("/srv/agent-rootfs")),
            force: false,
        };
        let c = Config::parse(&init_config(&a, false)).unwrap();
        assert_eq!(
            agent_limits(&c),
            "agent limits: memory unlimited, processes unlimited (runtime.memory_bytes, runtime.pids)"
        );
        let mut v: serde_json::Value = serde_json::from_str(&init_config(&a, false)).unwrap();
        v["runtime"]["pids"] = serde_json::json!(512);
        let mut e = demo_entry();
        e["runtime"]["memory_bytes"] = serde_json::json!(268_435_456u64);
        v["vessels"] = serde_json::json!([e]);
        let c = Config::parse(&v.to_string()).unwrap();
        assert_eq!(
            agent_limits(&c),
            "agent limits: memory unlimited, processes 512 (runtime.memory_bytes, runtime.pids); demo: memory 256 MiB, processes 512"
        );
    }

    /// F-a (a): status lists every uid slot in slot order (the Vessel's,
    /// its fork slots, the Templates') with its host uid range, and says
    /// for each Vessel whether the block log holds its branch here, or
    /// "?" when the block log does not answer.
    #[test]
    fn status_lists_every_uid_slot_and_whose_it_is() {
        use taso_core::record::vessel_id;
        let a = init_args(&["--rootfs".into(), "/srv/rootfs".into()]).unwrap();
        let mut v: serde_json::Value =
            serde_json::from_str(&add_demo(&init_config(&a, false)).unwrap().unwrap()).unwrap();
        v["runtime"]["host_uid_base"] = json!(100000);
        v["runtime"]["template_slot"] = json!(9);
        v["vessels"][0]["forks"] = json!({"slots": [5, 2]});
        let config = Config::parse(&v.to_string()).unwrap();
        let ns = config.vessels[0].namespace;
        let id = |s: &str| hex(vessel_id(ns, s.as_bytes()).as_bytes());
        let names: std::collections::BTreeSet<String> = [
            format!("{}/v-{}", config.root, id("demo")),
            format!("{}/v-{}", config.root, id("demo-fork-2")),
        ]
        .into();
        let lines = uid_slots(&config, Some(&names));
        assert_eq!(
            lines[0],
            "uid slots (host_uid_base 100000; 65536 host uids each):"
        );
        assert_eq!(lines.len(), 5, "{lines:#?}");
        let want = [
            (1, "165536-231071", "demo", "on this node".to_string()),
            (
                2,
                "231072-296607",
                "demo-fork-2",
                "fork of demo, on this node".into(),
            ),
            (
                5,
                "427680-493215",
                "demo-fork-5",
                "fork of demo, not made".into(),
            ),
        ];
        for (line, (slot, range, name, what)) in lines[1..4].iter().zip(&want) {
            assert!(line.starts_with(&format!("  slot {slot} ")), "{line}");
            assert!(line.contains(&format!("host uids {range} ")), "{line}");
            assert!(line.contains(&format!(" {name} ")), "{line}");
            assert!(line.contains(&id(name)), "{line}");
            assert!(line.ends_with(what.as_str()), "{line}");
        }
        assert!(lines[4].starts_with("  slot 9 "), "{}", lines[4]);
        assert!(lines[4].contains("host uids 689824-755359"));
        assert!(lines[4].ends_with("Templates"), "{}", lines[4]);
        let blind = uid_slots(&config, None);
        assert!(blind[1].ends_with("  ?"), "{}", blind[1]);
        assert!(blind[2].ends_with("fork of demo, ?"), "{}", blind[2]);
    }

    /// 4a: a Vessel is named by its subject, a fork's name or its id;
    /// anything else is refused, never guessed.
    #[test]
    fn a_vessel_is_named_by_subject_fork_name_or_id() {
        use taso_core::record::vessel_id;
        let a = init_args(&["--rootfs".into(), "/srv/rootfs".into()]).unwrap();
        let text = add_demo(&init_config(&a, false)).unwrap().unwrap();
        let config = Config::parse(&text).unwrap();
        let ns = config.vessels[0].namespace;
        let demo = vessel_id(ns, DEMO_SUBJECT.as_bytes());
        assert_eq!(vessel_of(&config, DEMO_SUBJECT), Ok(demo));
        assert_eq!(vessel_of(&config, &hex(demo.as_bytes())), Ok(demo));
        assert_eq!(
            vessel_of(&config, "demo-fork-11"),
            Ok(vessel_id(ns, b"demo-fork-11"))
        );
        for bad in ["other", "other-fork-1", "demo-fork-", "demo-fork-x", ""] {
            assert!(vessel_of(&config, bad).is_err(), "{bad:?}");
        }
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(vessel_args(&s(&["demo"])), Ok(("demo", CONFIG)));
        assert_eq!(
            vessel_args(&s(&["demo", "--config", "/c"])),
            Ok(("demo", "/c"))
        );
        assert_eq!(
            vessel_args(&s(&["--config", "/c", "demo"])),
            Ok(("demo", "/c"))
        );
        assert!(vessel_args(&s(&[])).is_err());
        assert!(vessel_args(&s(&["demo", "extra"])).is_err());
    }

    /// Approve, Deny: the command line (the reason is the words after
    /// the op; an approval takes none; `--config` anywhere) and the line
    /// printed for each of the Warden's answers.
    #[test]
    fn decisions_are_parsed_and_printed() {
        use taso_warden::decidesrv::Ruled;
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            decide_args(&s(&["demo", "7"]), true),
            Ok(("demo", 7, "no reason given".into(), CONFIG))
        );
        assert_eq!(
            decide_args(
                &s(&["--config", "/c", "demo", "7", "not", "on the list"]),
                false
            ),
            Ok(("demo", 7, "not on the list".into(), "/c"))
        );
        assert_eq!(
            decide_args(&s(&["demo", "7", "why", "--config", "/c"]), false),
            Ok(("demo", 7, "why".into(), "/c"))
        );
        for (bad, approval) in [
            (s(&["demo"]), true),
            (s(&["demo", "seven"]), true),
            (s(&["demo", "7", "extra"]), true),
            (s(&["demo", "7", "--config"]), false),
            (s(&["demo", "7", &"x".repeat(1025)]), false),
        ] {
            assert!(decide_args(&bad, approval).is_err(), "{bad:?}");
        }
        let v = taso_core::envelope::ChronicleId::from_bytes([5; 16]);
        let yes = || ("approved", json!(true));
        let (j, taken) = decision_json(&v, 7, yes(), &Ok(Ruled::Done { before: false }));
        assert!(taken);
        assert_eq!(j["approved"], true);
        assert_eq!(j["before"], false);
        assert_eq!(j["op"], 7);
        assert_eq!(j["vessel"], "05".repeat(16));
        let (j, taken) = decision_json(
            &v,
            7,
            ("denied", json!(true)),
            &Ok(Ruled::Done { before: true }),
        );
        assert!(taken && j["denied"] == true && j["before"] == true && j["approved"].is_null());
        let (j, taken) = decision_json(&v, 7, yes(), &Ok(Ruled::Refused("not sealed".into())));
        assert!(!taken && j["refused"] == "not sealed" && j["error"].is_null());
        let (j, taken) = decision_json(&v, 7, yes(), &Err("ask again".into()));
        assert!(!taken && j["error"] == "ask again" && j["refused"].is_null());
    }

    /// R (a): resolve's command line (the answer is one of three words,
    /// the reason is required and is the words after it, `--config`
    /// anywhere) and the line printed when it is taken.
    #[test]
    fn a_resolution_is_parsed_and_printed() {
        use taso_core::decider::Resolution;
        use taso_warden::decidesrv::Ruled;
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            resolve_args(&s(&["demo", "3", "not-applied", "never", "left"])),
            Ok((
                "demo",
                3,
                ("not-applied", Resolution::NotApplied),
                "never left".into(),
                CONFIG
            ))
        );
        assert_eq!(
            resolve_args(&s(&["demo", "3", "applied", "seen", "--config", "/c"])),
            Ok((
                "demo",
                3,
                ("applied", Resolution::Applied),
                "seen".into(),
                "/c"
            ))
        );
        assert_eq!(
            resolve_args(&s(&[
                "--config", "/c", "demo", "3", "unknown", "no", "trace"
            ]))
            .map(|a| a.2),
            Ok(("unknown", Resolution::AcceptedUnknown))
        );
        for bad in [
            s(&["demo", "3"]),
            s(&["demo", "3", "applied"]),
            s(&["demo", "3", "applied", " "]),
            s(&["demo", "three", "applied", "why"]),
            s(&["demo", "3", "accepted", "why"]),
            s(&["demo", "3", "applied", &"x".repeat(1025)]),
            s(&["demo", "3", "applied", "why", "--config"]),
        ] {
            assert!(resolve_args(&bad).is_err(), "{bad:?}");
        }
        let v = taso_core::envelope::ChronicleId::from_bytes([5; 16]);
        let (j, taken) = decision_json(
            &v,
            3,
            ("resolved", json!("unknown")),
            &Ok(Ruled::Done { before: false }),
        );
        assert!(taken && j["resolved"] == "unknown" && j["before"] == false);
        assert!(j["approved"].is_null() && j["denied"].is_null());
    }

    /// 4a: a held action is printed with its exact request bytes, and as
    /// text only when they are text.
    #[test]
    fn a_held_action_prints_its_exact_request() {
        use taso_core::decider::ProposalItem;
        use taso_core::envelope::Lsn;
        use taso_core::record::{Consequence, Dispatch, IntentRecord, OpId, RetryPolicy};
        let mut i = ProposalItem {
            lsn: Lsn::new(12),
            intent: IntentRecord {
                op: OpId::new(3),
                provider: "fetch".into(),
                request: b"https://example.org/a".to_vec(),
                footprint: b"web".to_vec(),
                dispatch: Dispatch::Immediate,
                retry: RetryPolicy::UnsafeToRetry,
                consequence: Consequence::Irreversible,
                authority: Vec::new(),
                barrier: None,
            },
            sealed: true,
        };
        let j = proposal_json(&i);
        assert_eq!(j["op"], 3);
        assert_eq!(j["lsn"], 12);
        assert_eq!(j["request_text"], "https://example.org/a");
        assert_eq!(j["request_hex"], hex(b"https://example.org/a"));
        assert_eq!(j["footprint_hex"], "776562");
        assert_eq!(j["sealed"], true);
        i.intent.request = vec![0xff, 0x00];
        let j = proposal_json(&i);
        assert_eq!(j["request_hex"], "ff00");
        assert!(j["request_text"].is_null());
    }

    #[test]
    fn init_args_are_checked() {
        assert!(init_args(&["--size-gib".into(), "0".into()]).is_err());
        assert!(init_args(&["--data".into(), "relative".into()]).is_err());
        assert!(init_args(&["--bogus".into()]).is_err());
        let a = init_args(&["--data".into(), "/srv/taso".into(), "--force".into()]).unwrap();
        assert!(a.force && a.data == Path::new("/srv/taso") && a.size_gib == 64);
    }

    /// `demo` adds one entry the Warden accepts, refuses a config with no
    /// rootfs, and changes nothing the second time (K-d).
    #[test]
    fn demo_adds_one_entry_the_warden_accepts() {
        let mut a = InitArgs {
            data: PathBuf::from("/var/lib/taso"),
            size_gib: 64,
            rootfs: None,
            force: false,
        };
        let err = add_demo(&init_config(&a, true)).unwrap_err();
        assert!(err.contains("--rootfs"), "{err}");
        a.rootfs = Some(PathBuf::from("/var/lib/taso/agent"));
        let out = add_demo(&init_config(&a, true)).unwrap().expect("added");
        let c = Config::parse(&out).unwrap();
        assert_eq!(c.vessels.len(), 1);
        let v = &c.vessels[0];
        assert_eq!((v.subject.as_str(), v.uid_slot), (DEMO_SUBJECT, 1));
        assert_eq!(v.forks.as_ref().map(|f| f.slots.clone()), Some(vec![2]));
        let args = v
            .runtime
            .as_ref()
            .and_then(|r| r.args.as_ref())
            .expect("its own command line");
        assert_eq!(args[0], "/usr/bin/taso-sim");
        assert!(args.windows(2).any(|w| w == ["--forks", "1"]));
        assert_eq!(add_demo(&out).unwrap(), None, "already there");
    }

    #[test]
    fn demo_refuses_what_is_not_a_config() {
        assert!(add_demo("not json").is_err());
        assert!(add_demo(r#"{"runtime": {"rootfs": "/srv/a"}}"#).is_err());
    }

    /// C3-i: deploy/docker/warden.json, the Warden's config in compose, is
    /// what `init` and then `demo` write, with the container's paths (the
    /// data under /var/lib/taso, the agent at /srv/taso/agent with the
    /// shim) and one difference: taso-blkd's socket is in /run/taso-blk,
    /// the volume compose shares between the two containers.  A key renamed
    /// or a demo changed here fails this test, not a later `compose up`.
    #[test]
    fn the_compose_config_is_what_init_and_demo_write() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/docker/warden.json");
        let text = std::fs::read_to_string(&path).expect("deploy/docker/warden.json");
        Config::parse(&text).expect("the Warden reads deploy/docker/warden.json");
        let a = InitArgs {
            data: PathBuf::from("/var/lib/taso"),
            size_gib: 64,
            rootfs: Some(PathBuf::from("/srv/taso/agent")),
            force: false,
        };
        let written = add_demo(&init_config(&a, true)).unwrap().expect("added");
        let mut want: serde_json::Value = serde_json::from_str(&written).unwrap();
        want["storage"]["blk"]["socket"] = json!("/run/taso-blk/blk.sock");
        let got: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            got,
            want,
            "deploy/docker/warden.json differs from init + demo:\n{}",
            serde_json::to_string_pretty(&want).unwrap()
        );
    }

    /// The shim is looked for inside the rootfs, never on the host.
    #[test]
    fn the_landlock_shim_is_looked_for_in_the_rootfs() {
        assert!(!shim_in(None));
        let dir = tempfile::tempdir().unwrap();
        assert!(!shim_in(Some(dir.path())), "an empty rootfs has no shim");
        let shim = dir.path().join("usr/lib/taso/landlock");
        std::fs::create_dir_all(shim.parent().unwrap()).unwrap();
        std::fs::create_dir(&shim).unwrap();
        assert!(!shim_in(Some(dir.path())), "a directory is not the shim");
        std::fs::remove_dir(&shim).unwrap();
        std::fs::write(&shim, b"").unwrap();
        assert!(shim_in(Some(dir.path())));
    }
}
