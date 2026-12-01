//! The daemon end to end on one machine, on the block log (needs root,
//! runc, ublk and two running `taso-blkd`; `scripts/blk-warden-test.sh`
//! starts them on fresh logs and runs this file after `blk_device`, with
//! `TASO_BLK_SOCKET`, `TASO_BLK_SOCKET_B` and `TASO_BLK_MOUNTS` set).
//! "Nodes" share the coordinator and the store, each with its own root
//! dataset and state directory; node B has its own `taso-blkd` (its own
//! log), the others share node A's:
//!
//! 1. node A: the Vessel is born and takes its birth Seal, the agent runs
//!    5 turns, each sealed and published (6 Seals published);
//! 2. node A again, after a stray file was left in the dataset (what a
//!    turn cut short by a crash leaves): opened, the state rolled back to
//!    the last Seal (the file is gone), the agent resumes after turn 5;
//! 3. node B, taking over: reborn from the store, the agent resumes after
//!    turn 10 with the database as of the last Seal;
//! 4. node A again, not taking over: refused.
//!
//! Also W1 (the supervisor on a real node) and P3 file 11 (forks and a
//! promotion asked for over the Field).  Every node keeps 4 Seal layers
//! per Vessel (`local_seals`, S-c), so all of it runs with folds under it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use serde_json::{json, Value};
use taso_warden::chronicle::Layers;
use taso_warden::coordinator::{Coord, Coordinator};
use taso_warden::daemon::{
    Config, DaemonError, ForksConf, Node, Report, Restart, Start, Stop, VesselConf,
};
use taso_warden::source::{Guard, SourceError, StaticSource, VesselSource, WithRequested};
use taso_warden::storage::Dataset;
use taso_warden::supervisor::{Event, Supervisor, Timing};
use taso_warden::vessel::Pool;

const SIM: &str = env!("CARGO_BIN_EXE_taso-sim");

fn rootfs(root: &Path) {
    let mut files = vec![(PathBuf::from(SIM), PathBuf::from("usr/bin/taso-sim"))];
    let ldd = Command::new("ldd").arg(SIM).output().unwrap();
    for tok in String::from_utf8_lossy(&ldd.stdout).split_whitespace() {
        if let Some(rel) = tok.strip_prefix('/') {
            files.push((PathBuf::from(tok), PathBuf::from(rel)));
        }
    }
    for d in ["proc", "dev", "sys", "tmp", "work", "run/taso"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("run/taso/field.sock"), b"").unwrap();
    for (src, dst) in files {
        let dst = root.join(dst);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(src, dst).unwrap();
    }
}

/// An environment variable the script sets, as a path.
fn env_path(k: &str) -> PathBuf {
    std::env::var_os(k)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{k} is not set; see the file's header"))
}

/// A root for one test's nodes, new on every run so runs never meet on
/// the daemons' logs; and a guard that unmounts what was mounted under it
/// when the test ends, also when it fails (other tests' mounts are not
/// touched).
fn base(test: &str) -> (String, Unmount) {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let base = format!("node/{test}-{}-{millis}", std::process::id());
    let mounts = env_path("TASO_BLK_MOUNTS");
    assert!(
        mounts.is_absolute() && mounts != Path::new("/"),
        "TASO_BLK_MOUNTS must be an absolute directory other than /"
    );
    let guard = Unmount(mounts.join(&base));
    (base, guard)
}

/// Unmounts everything under its directory when dropped.
struct Unmount(PathBuf);
impl Drop for Unmount {
    fn drop(&mut self) {
        let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return;
        };
        let root = format!("{}/", self.0.display());
        let mut points: Vec<String> = info
            .lines()
            .filter_map(|l| l.split(' ').nth(4))
            .filter(|p| p.starts_with(&root))
            .map(str::to_string)
            .collect();
        points.sort_by_key(|p| std::cmp::Reverse(p.len())); // innermost first
        for p in points {
            let _ = Command::new("fsfreeze").arg("-u").arg(&p).output(); // never leave one frozen
            let _ = Command::new("umount").arg(&p).status();
        }
    }
}

/// A node from its config, on the block log the config names; shared, so
/// its Vessels' owners reach it (spec D115).
fn node_of(config: Config, coord: Arc<dyn Coord>) -> Arc<Node> {
    let pool = config.storage.open();
    Node::new(config, coord, pool).unwrap().into_shared()
}

/// Where `dataset` is mounted on `node` (mounted now if it is not).
fn mounted(node: &Node, dataset: &str) -> PathBuf {
    let ds = Dataset::new(dataset).unwrap();
    node.storage.ensure_mounted(&ds).unwrap();
    node.storage.mountpoint(&ds)
}

/// `takeover`: the ownership to take over, `(holder, epoch)` as read from
/// the coordinator (F2: a takeover names what it replaces).
fn config(tmp: &Path, base: &str, node: &str, warden: u64, takeover: Option<(u64, u64)>) -> Config {
    config_with(
        tmp,
        base,
        node,
        warden,
        takeover,
        "sim-1",
        &["--turns", "5", "--txns", "2", "--rows", "3"],
    )
}

fn config_with(
    tmp: &Path,
    base: &str,
    node: &str,
    warden: u64,
    takeover: Option<(u64, u64)>,
    subject: &str,
    sim_args: &[&str],
) -> Config {
    let mut args = vec!["/usr/bin/taso-sim"];
    args.extend_from_slice(sim_args);
    let v = json!({
        "warden": warden,
        "coordinator": { "local": tmp.join("coord.redb") },
        "storage": { "blk": {
            "socket": env_path(if node == "b" { "TASO_BLK_SOCKET_B" } else { "TASO_BLK_SOCKET" }),
            "mounts": env_path("TASO_BLK_MOUNTS"),
            "spool": tmp.join(node).join("spool"),
            // The floor, so every test here also folds old Seal layers
            // (S-c): a takeover, a rebirth, forks and a promotion with
            // folds under them.
            "local_seals": 4,
        } },
        "root": format!("{base}/{node}"),
        "state_dir": tmp.join(node).join("state"),
        "store": tmp.join("store"),
        "run_dir": tmp.join(node).join("run"),
        "runtime": {
            "rootfs": tmp.join("rootfs"),
            "host_uid_base": 200000,
            "args": args,
            "memory_bytes": 268435456,
            "pids": 64
        },
        "vessels": [{ "namespace": "07070707070707070707070707070707", "subject": subject,
                      "takeover": takeover.map(|(h, e)| json!({"holder": h, "epoch": e})), "uid_slot": 3 }]
    });
    Config::parse(&v.to_string()).unwrap()
}

fn mount(node: &Node) -> PathBuf {
    let id = node.config.vessels[0].id();
    let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    mounted(node, &format!("{}/v-{hex}", node.config.root))
}

fn stats(node: &Node) -> Value {
    let mount = mount(node);
    let mount = mount.to_str().unwrap();
    // The dataset belongs to this Vessel's own uid range (slot 3), on every node.
    let owner = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(mount.trim()).unwrap());
    assert_eq!(
        Some(owner),
        node.config.vessels[0].host_uid(&node.config.runtime)
    );
    assert_eq!(owner, 200_000 + 3 * 65_536);
    serde_json::from_str(
        &std::fs::read_to_string(Path::new(mount.trim()).join("sim-stats.json")).unwrap(),
    )
    .unwrap()
}

#[test]
#[ignore = "needs root, runc, ublk and two running taso-blkd; run scripts/blk-warden-test.sh"]
fn born_reopened_reborn_elsewhere_and_refused() {
    let (base, _unmount) = base("daemon");
    let tmp = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    rootfs(&tmp.path().join("rootfs"));
    let coord: Arc<dyn Coord> = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
    let node = |name: &str, warden: u64, takeover: Option<(u64, u64)>| {
        node_of(
            config(tmp.path(), &base, name, warden, takeover),
            coord.clone(),
        )
    };

    // 1. Born on A.
    let a = node("a", 1, None);
    let r = a.run_vessel(&a.config.vessels[0]).unwrap();
    // The agent's result first: a failed agent wrote no stats.
    assert!(r.agent.as_ref().unwrap().0, "agent failed: {:?}", r.agent);
    println!("A, first: {r:?}\n{}", stats(&a));
    assert_eq!(r.start, Start::Birth);
    let birth = r.settled.birth.expect("a birth Seal");
    assert_eq!(birth.lsn.get(), 2, "right after the Lineage record");
    assert_eq!(
        (r.settled.rolled_back_to, r.settled.last_seal),
        (Some(birth), Some(birth))
    );
    assert_eq!(
        (r.published, r.publish_failures, r.prune_failures.0),
        (6, 0, 0),
        "the birth Seal and 5 turns"
    );
    let s = stats(&a);
    assert_eq!(
        (
            s["turns"].clone(),
            s["sealed"].clone(),
            s["rows_in_db"].clone()
        ),
        (json!([1, 5]), json!(5), json!(30))
    );

    // 2. Reopened on A after a crashed turn left a file behind: the state
    //    is rolled back to the last Seal, then the agent resumes after turn 5.
    let stray = mount(&a).join("stray-from-a-crashed-turn");
    std::fs::write(&stray, b"written after the last Seal").unwrap();
    let r = a.run_vessel(&a.config.vessels[0]).unwrap();
    assert!(r.agent.as_ref().unwrap().0, "agent failed: {:?}", r.agent);
    println!("A, again: {r:?}\n{}", stats(&a));
    assert_eq!(r.start, Start::Open);
    assert!(
        !stray.exists(),
        "a file written after the last Seal is gone"
    );
    assert_eq!(r.settled.birth, None, "a birth Seal only once");
    assert!(
        r.settled.rolled_back_to.is_some_and(|s| s.lsn.get() > 2),
        "{:?}",
        r.settled
    );
    assert_eq!(r.settled.rolled_back_to, r.settled.last_seal);
    assert_eq!(
        (r.published, r.publish_failures),
        (5, 0),
        "the last Seal was already published: no extra"
    );
    let s = stats(&a);
    assert_eq!(
        (
            s["resumed_after"].clone(),
            s["turns"].clone(),
            s["rows_in_db"].clone()
        ),
        (json!(5), json!([6, 10]), json!(60))
    );

    // 3. Reborn on B: resumes after turn 10 with the database of turn 10.
    //    B's operator read who holds it and names exactly that.
    let o = coord.ownership(a.config.vessels[0].id()).unwrap();
    let b = node("b", 2, Some((o.holder.get(), o.epoch.get())));
    let r = b.run_vessel(&b.config.vessels[0]).unwrap();
    assert!(r.agent.as_ref().unwrap().0, "agent failed: {:?}", r.agent);
    println!("B, takeover: {r:?}\n{}", stats(&b));
    assert_eq!(r.start, Start::Rebirth);
    assert_eq!(r.settled.birth, None);
    assert!(r.settled.rolled_back_to.is_some());
    assert_eq!(
        r.settled.rolled_back_to, r.settled.last_seal,
        "a reborn dataset is at its last Seal"
    );
    let s = stats(&b);
    assert_eq!(
        (
            s["resumed_after"].clone(),
            s["turns"].clone(),
            s["rows_in_db"].clone()
        ),
        (json!(10), json!([11, 15]), json!(90))
    );
    assert_eq!(
        coord
            .ownership(a.config.vessels[0].id())
            .unwrap()
            .holder
            .get(),
        2
    );

    // 4. A may not take it back unasked.
    let e = a.run_vessel(&a.config.vessels[0]).unwrap_err();
    println!("A, after the takeover: {e}");
    assert!(e.to_string().contains("held by Warden 2"), "{e}");
}

// ── W1: the supervisor on a real node ─────────────────────────────────

/// A source the test drives: each pushed set is answered once.
#[derive(Clone, Default)]
struct Driven(Arc<std::sync::Mutex<std::collections::VecDeque<Vec<VesselConf>>>>);

impl VesselSource for Driven {
    fn poll(&mut self, wait: std::time::Duration) -> Result<Option<Vec<VesselConf>>, SourceError> {
        let next = self.0.lock().unwrap().pop_front();
        if next.is_none() {
            std::thread::sleep(wait);
        }
        Ok(next)
    }
    fn is_finite(&self) -> bool {
        false
    }
}

impl Driven {
    fn push(&self, set: Vec<VesselConf>) {
        self.0.lock().unwrap().push_back(set);
    }
}

/// What the test sees of one run.
#[derive(Debug)]
struct Seen {
    stopped: bool,
    agent_ok: Option<bool>,
    restarting: bool,
    /// sim-stats.json as the agent left it (only if it exited by itself).
    stats: Option<Value>,
}

fn taso_sim_processes() -> usize {
    let out = Command::new("pgrep")
        .args(["-f", "^/usr/bin/taso-sim --turns 20 --turn-sleep-ms"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).lines().count()
}

/// The Seal layers `dataset` has on `node`.
fn seals(node: &Node, dataset: &str) -> usize {
    node.storage
        .layers(&Dataset::new(dataset).unwrap())
        .list()
        .map_or(0, |l| l.len())
}

fn wait_until(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while !cond() {
        assert!(
            std::time::Instant::now() < end,
            "timed out after {secs} s waiting for {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// W1 on the block log and runc, one node:
///
/// 1. a slow agent is stopped mid-run by removing its Vessel from the
///    source: its container is gone at once, the run reports `stopped`;
/// 2. listed again (restart never): it starts afresh, resumes right after
///    its last sealed turn and runs to the end; the database holds exactly
///    one row per turn up to the last — a turn committed but not sealed when
///    the agent was killed was rolled back, not kept and done twice;
/// 3. listed with restart always: every run that ends by itself is started
///    again and resumes after the turn the one before ended on; once
///    removed, a run going is stopped (one waiting out its backoff is
///    dropped) and it is never started again.
#[test]
#[ignore = "needs root, runc, ublk and two running taso-blkd; run scripts/blk-warden-test.sh"]
fn supervisor_stops_relists_and_restarts_on_a_real_node() {
    let (base, _unmount) = base("w1");
    let tmp = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    rootfs(&tmp.path().join("rootfs"));
    let coord: Arc<dyn Coord> = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
    let sim = [
        "--turns",
        "20",
        "--turn-sleep-ms",
        "50",
        "--txns",
        "1",
        "--rows",
        "1",
    ];
    let node = node_of(
        // Its own Vessel (and so its own runc container id and cgroup):
        // the tests of this file may run in parallel, and one container
        // id in two of them is refused by runc ("cgroup is not empty").
        config_with(tmp.path(), &base, "a", 1, None, "sim-2", &sim),
        coord,
    );
    let vessel = node.config.vessels[0].clone();
    let with = |restart: Restart| VesselConf {
        fork: None,
        effects: None,
        restart,
        ..vessel.clone()
    };
    let id = vessel.id();
    let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let dataset = format!("{base}/a/v-{hex}");

    let source = Driven::default();
    let shutdown = Stop::new();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Seen>::new()));
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sup = {
        let (node, mut source, shutdown, seen, starts) = (
            node.clone(),
            source.clone(),
            shutdown.clone(),
            seen.clone(),
            starts.clone(),
        );
        let timing = Timing {
            tick: std::time::Duration::from_millis(50),
            backoff_first: std::time::Duration::from_millis(200),
            backoff_max: std::time::Duration::from_secs(1),
            healthy: std::time::Duration::from_secs(600),
        };
        std::thread::spawn(move || {
            let guard = Guard::new(node.config.runtime.clone());
            let stats_of = |node: &Node| -> Option<Value> {
                std::fs::read_to_string(mount(node).join("sim-stats.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
            };
            Supervisor::new(node.clone(), guard, timing).run(
                &mut source,
                &shutdown,
                |e: Event<Result<Report, DaemonError>>| match e {
                    Event::Started(_) => {
                        starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    Event::Exited {
                        out,
                        stopped,
                        restart_in,
                        ..
                    } => {
                        let r = out.expect("the run itself must not fail");
                        println!("run ended: stopped={stopped} restart_in={restart_in:?} {r:?}");
                        // Read before any next start rolls the state back.
                        let stats = if stopped { None } else { stats_of(&node) };
                        seen.lock().unwrap().push(Seen {
                            stopped: r.stopped,
                            agent_ok: r.agent.as_ref().map(|a| a.0),
                            restarting: restart_in.is_some(),
                            stats,
                        });
                    }
                    Event::Panicked { .. } => panic!("a run panicked"),
                    Event::NotStarted { error, .. } => panic!("a run could not start: {error}"),
                    Event::Refused(r) => panic!("refused: {r:?}"),
                    Event::SourceFailed(e) => panic!("{e}"),
                    Event::Stopping(_) => {}
                },
            )
        })
    };
    let runs = || seen.lock().unwrap().len();

    // 1. Run, then remove mid-run: stopped at once.
    source.push(vec![with(Restart::Never)]);
    wait_until("3 sealed turns (birth Seal + 3 snapshots)", 60, || {
        seals(&node, &dataset) >= 4
    });
    assert_eq!(taso_sim_processes(), 1, "the agent runs");
    let asked = std::time::Instant::now();
    source.push(vec![]);
    wait_until("the stopped run to end", 10, || runs() == 1);
    println!("stopped in {:?}", asked.elapsed());
    {
        let s = &seen.lock().unwrap()[0];
        assert!(s.stopped, "the run reports it was stopped: {s:?}");
        assert_ne!(
            s.agent_ok,
            Some(true),
            "a killed agent did not exit ok: {s:?}"
        );
    }
    assert_eq!(
        taso_sim_processes(),
        0,
        "no agent process outlives its stop"
    );

    // 2. Listed again: resumes after its last sealed turn, runs to the end,
    //    and the database holds exactly one row per turn.
    source.push(vec![with(Restart::Never)]);
    wait_until("the second run to end by itself", 120, || runs() == 2);
    let (resumed, last) = {
        let s = &seen.lock().unwrap()[1];
        assert!(
            !s.stopped && s.agent_ok == Some(true) && !s.restarting,
            "{s:?}"
        );
        let st = s.stats.as_ref().expect("stats of a finished run");
        let resumed = st["resumed_after"]
            .as_u64()
            .expect("it resumed after a sealed turn");
        let (first, last) = (
            st["turns"][0].as_u64().unwrap(),
            st["turns"][1].as_u64().unwrap(),
        );
        assert!(
            resumed >= 3,
            "at least the 3 turns sealed before the stop: {st}"
        );
        assert_eq!(
            first,
            resumed + 1,
            "resumes right after its last sealed turn: {st}"
        );
        assert_eq!(
            st["rows_in_db"].as_u64(),
            Some(last),
            "one row per turn, none twice and none lost: {st}"
        );
        (resumed, last)
    };
    println!("second run: resumed after {resumed}, ran to {last}");

    // 3. Restart always: runs that end by themselves start again and go on
    //    from where the one before ended; removal stops it for good.
    source.push(vec![]);
    std::thread::sleep(std::time::Duration::from_millis(300));
    source.push(vec![with(Restart::Always)]);
    wait_until("two more runs ending by themselves", 180, || runs() >= 4);
    source.push(vec![]);
    // Removed while a run is going (it is stopped) or while one waits out
    // its backoff (nothing runs, nothing starts again): either way, every
    // run started has ended.
    let all_ended = || runs() == starts.load(std::sync::atomic::Ordering::SeqCst);
    wait_until("every started run to end after the removal", 30, || {
        all_ended() && taso_sim_processes() == 0
    });
    let starts_at_removal = starts.load(std::sync::atomic::Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_millis(1500)); // past any backoff
    assert_eq!(
        starts.load(std::sync::atomic::Ordering::SeqCst),
        starts_at_removal,
        "never started again once removed"
    );
    assert_eq!(taso_sim_processes(), 0);
    {
        let seen = seen.lock().unwrap();
        let finished: Vec<&Value> = seen[2..]
            .iter()
            .filter(|s| !s.stopped)
            .map(|s| s.stats.as_ref().unwrap())
            .collect();
        assert!(finished.len() >= 2, "{seen:?}");
        let mut prev_last = last;
        for st in finished {
            assert_eq!(
                st["resumed_after"].as_u64(),
                Some(prev_last),
                "each run resumes where the one before ended: {st}"
            );
            prev_last = st["turns"][1].as_u64().unwrap();
            assert_eq!(st["rows_in_db"].as_u64(), Some(prev_last), "{st}");
        }
        assert!(
            seen[2..]
                .iter()
                .filter(|s| !s.stopped)
                .all(|s| s.restarting),
            "always: every run that ended by itself was restarted"
        );
    }

    shutdown.request();
    sup.join().unwrap();
    assert_eq!(taso_sim_processes(), 0);
    // S-c: dozens of Seals over these runs, every one shipped; at most
    // local_seals of their layers stay on the node (nothing nominated, no
    // fork: nothing else is held).
    let left = seals(&node, &dataset);
    assert!(
        (1..=4).contains(&left),
        "{left} Seal layers on the node, local_seals is 4"
    );
}

// ── P3 file 11: forks and a promotion asked for over the Field ────────

/// sim-stats.json of the Vessel `subject` under `node`'s root.
fn stats_of(node: &Node, subject: &str) -> Value {
    let id = taso_core::record::vessel_id(node.config.vessels[0].namespace, subject.as_bytes());
    let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let mount = mounted(node, &format!("{}/v-{hex}", node.config.root));
    serde_json::from_str(&std::fs::read_to_string(mount.join("sim-stats.json")).unwrap())
        .unwrap_or_else(|e| panic!("{subject}'s stats: {e}"))
}

/// D1 on the block log and runc, one node, the daemon's own source path
/// (`WithRequested` over the config's list):
///
/// 1. the parent (slot 3, `"forks": {"slots": [4, 5]}`) runs 2 turns and
///    asks for 3 forks: two are made (`sim-3-fork-4`, `-5`, from its last
///    Seal), the third is refused (its quota); the Warden runs each child
///    in its own slot, held, and does not return before they are done;
///    each child continues the parent's turns, its effects are held, and
///    its own fork requests are refused (a child has no fork slots);
/// 2. the parent again, promoting `-fork-4` then `-fork-5`: the first
///    adopts fork-4's proposals and ends the run; the Warden starts the
///    parent again and adopts fork-4's files first (C7): the agent resumes
///    after fork-4's last turn, on fork-4's database.
#[test]
#[ignore = "needs root, runc, ublk and two running taso-blkd; run scripts/blk-warden-test.sh"]
fn forks_asked_for_over_the_field_hold_and_one_is_promoted() {
    let (base, _unmount) = base("d1");
    let tmp = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    rootfs(&tmp.path().join("rootfs"));
    let coord: Arc<dyn Coord> = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
    let node = |sim: &[&str]| {
        let mut c = config_with(tmp.path(), &base, "a", 1, None, "sim-3", sim);
        c.vessels[0].forks = Some(Box::new(ForksConf { slots: vec![4, 5] }));
        node_of(c, coord.clone())
    };
    let (c4, c5) = ("sim-3-fork-4", "sim-3-fork-5");

    // 1. Two turns, then three forks asked for; children run, then the
    //    supervisor returns (a finite source with nothing left).
    {
        let n = node(&[
            "--turns",
            "2",
            "--txns",
            "1",
            "--rows",
            "1",
            "--effects",
            "1",
            "--forks",
            "3",
        ]);
        let mut inner = StaticSource::new(n.config.vessels.clone());
        let mut source = WithRequested::new(&mut inner, n.requested().clone());
        let timing = Timing {
            tick: std::time::Duration::from_millis(50),
            ..Timing::default()
        };
        let mut ran: Vec<(String, u32, Report)> = Vec::new();
        Supervisor::new(n.clone(), Guard::new(n.config.runtime.clone()), timing).run(
            &mut source,
            &Stop::new(),
            |e: Event<Result<Report, DaemonError>>| match e {
                Event::Exited { vc, out, .. } => {
                    let r = out.unwrap_or_else(|e| panic!("{}: {e}", vc.subject));
                    println!("{} ended: {r:?}", vc.subject);
                    ran.push((vc.subject.clone(), vc.uid_slot, r));
                }
                Event::Refused(r) => panic!("refused: {r:?}"),
                Event::Panicked { vc, .. } => panic!("{} panicked", vc.subject),
                _ => {}
            },
        );
        let mut who: Vec<(&str, u32)> =
            ran.iter().map(|(s, slot, _)| (s.as_str(), *slot)).collect();
        who.sort();
        assert_eq!(
            who,
            [("sim-3", 3), (c4, 4), (c5, 5)],
            "the parent and both children ran"
        );
        for (s, _, r) in &ran {
            assert!(
                r.agent.as_ref().is_some_and(|a| a.0),
                "{s}'s agent failed: {:?}",
                r.agent
            );
        }

        let p = stats_of(&n, "sim-3");
        println!("parent: {p}");
        assert_eq!(p["effects"]["released"], 2, "{p}");
        let forks = p["forks"].as_array().unwrap();
        assert_eq!(
            (forks[0]["child"].as_str(), forks[1]["child"].as_str()),
            (Some(c4), Some(c5)),
            "{p}"
        );
        assert_eq!(
            forks[0]["seal"], forks[1]["seal"],
            "both from its last Seal: {p}"
        );
        assert!(
            forks[2]["refused"]
                .as_str()
                .unwrap()
                .contains("no fork slot left"),
            "the quota: {p}"
        );
        for c in [c4, c5] {
            let s = stats_of(&n, c);
            println!("{c}: {s}");
            assert_eq!(s["resumed_after"], 2, "continues the parent's turns: {s}");
            assert_eq!(s["turns"], json!([3, 4]), "{s}");
            assert_eq!(
                (
                    s["effects"]["held"].clone(),
                    s["effects"]["released"].clone()
                ),
                (json!(2), json!(0)),
                "a child holds: {s}"
            );
            assert_eq!(s["rows_in_db"], 4, "the parent's rows, then its own: {s}");
            for f in s["forks"].as_array().unwrap() {
                assert!(
                    f["refused"].as_str().unwrap().contains("may not fork"),
                    "a child has no fork slots: {s}"
                );
            }
        }
        // This Warden's life ends: its owners close the Vessels they keep
        // open (D115), before the next life opens them.
        n.close_owners();
    }

    // 2. The parent again: promote fork-4, then fork-5.
    let n = node(&[
        "--turns",
        "1",
        "--txns",
        "1",
        "--rows",
        "1",
        "--promote",
        c4,
        "--promote",
        c5,
    ]);
    let r = n.run_vessel(&n.config.vessels[0]).unwrap();
    assert!(
        r.agent.as_ref().is_some_and(|a| a.0),
        "agent failed: {:?}",
        r.agent
    );
    // C7: the promotion ended the first run; the Warden started the parent
    // again on fork-4's files.  What remains is the second run's: it
    // resumed after fork-4's last turn, on fork-4's database, and its own
    // asks to promote were refused (the adoption Seal is its last Seal).
    let p = stats_of(&n, "sim-3");
    println!("parent, after the promotion: {p}");
    assert_eq!(
        p["resumed_after"], 4,
        "continues fork-4's turns (C7 Q2): {p}"
    );
    assert_eq!(p["turns"], json!([5, 5]), "{p}");
    assert_eq!(
        p["rows_in_db"], 5,
        "fork-4's 4 rows (the parent's 2, the child's 2) and one more: {p}"
    );
    for pr in p["promotions"].as_array().unwrap() {
        assert!(
            pr["refused"].as_str().unwrap().contains("sealed again"),
            "{p}"
        );
    }
}

// ── P3 close-out C6: parent before child; forks are node-bound ─────────

/// A parent and its fork (a config entry) taken over together, on the
/// block log: the supervisor starts the parent first, so the parent is reborn
/// here before its fork's rebirth needs the parent's Seal; the fork moved
/// alone is refused, naming the missing Seal, and fences nobody.
///
/// 1. node A: the parent runs 2 turns, its fork (from the parent's Seal)
///    2 turns; both published;
/// 2. node C, the fork alone, taking it over: refused before anything
///    changes (A still holds it);
/// 3. node B, both, taking both over: both reborn and both agents run,
///    the parent's run started first.
#[test]
#[ignore = "needs root, runc, ublk and two running taso-blkd; run scripts/blk-warden-test.sh"]
fn a_parent_is_reborn_before_its_fork_and_a_fork_alone_is_refused() {
    use taso_warden::daemon::{ForkConf, TakeOver};
    use taso_warden::vessel::SealAt;
    let (base, _unmount) = base("c6");
    let tmp = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    rootfs(&tmp.path().join("rootfs"));
    let coord: Arc<dyn Coord> = Arc::new(Coordinator::open(tmp.path().join("coord.redb")).unwrap());
    let sim = ["--turns", "2", "--txns", "1", "--rows", "1"];
    let (parent, child) = ("sim-4", "sim-4-c");
    // `who`: which of the two entries; `warden`: the node's id;
    // `take`: take each over from its holder as the coordinator says.
    let node = |name: &str, warden: u64, who: &[&str], take: bool| {
        let mut c = config_with(tmp.path(), &base, name, warden, None, parent, &sim);
        let p = c.vessels[0].clone();
        let fork = VesselConf {
            subject: child.into(),
            uid_slot: 4,
            fork: Some(ForkConf {
                parent: parent.into(),
                seal: SealAt::Last,
            }),
            ..p.clone()
        };
        let mut list = Vec::new();
        for (s, vc) in [(parent, p), (child, fork.clone())] {
            if who.contains(&s) {
                list.push(vc);
            }
        }
        if take {
            for vc in &mut list {
                let o = coord.ownership(vc.id()).unwrap();
                vc.takeover = Some(TakeOver {
                    holder: o.holder,
                    epoch: o.epoch,
                });
            }
        }
        c.vessels = list;
        node_of(c, coord.clone())
    };
    let run_all = |n: &Arc<Node>| {
        let mut source = StaticSource::new(n.config.vessels.clone());
        let timing = Timing {
            tick: std::time::Duration::from_millis(20),
            ..Timing::default()
        };
        let mut order = Vec::new();
        let mut ran: Vec<(String, Result<Report, String>)> = Vec::new();
        Supervisor::new(n.clone(), Guard::new(n.config.runtime.clone()), timing).run(
            &mut source,
            &Stop::new(),
            |e: Event<Result<Report, DaemonError>>| match e {
                Event::Started(vc) => order.push(vc.subject),
                Event::Exited { vc, out, .. } => {
                    println!("{} ended: {out:?}", vc.subject);
                    ran.push((vc.subject, out.map_err(|e| e.to_string())));
                }
                Event::Refused(r) => panic!("refused: {r:?}"),
                Event::Panicked { vc, .. } => panic!("{} panicked", vc.subject),
                _ => {}
            },
        );
        (order, ran)
    };

    // 1. Node A: both born and run; both published.
    {
        let a = node("a", 1, &[parent, child], false);
        let (order, ran) = run_all(&a);
        assert_eq!(order, [parent, child], "parent first on A too");
        for (s, r) in &ran {
            let r = r.as_ref().unwrap_or_else(|e| panic!("{s}: {e}"));
            assert!(r.agent.as_ref().is_some_and(|x| x.0), "{s}: {:?}", r.agent);
        }
    }
    let ids = |s: &str| {
        taso_core::record::vessel_id(
            taso_core::record::Namespace::from_bytes([7; 16]),
            s.as_bytes(),
        )
    };

    // 2. Node C, the fork alone: refused, A still holds it.
    {
        let c = node("c", 3, &[child], true);
        let e = c.run_vessel(&c.config.vessels[0]).unwrap_err().to_string();
        println!("C, the fork alone: {e}");
        assert!(
            e.contains("a fork is reborn only where its parent's Seal is"),
            "{e}"
        );
        assert_eq!(coord.ownership(ids(child)).unwrap().holder.get(), 1);
    }

    // 3. Node B, both: the parent is reborn first, then the fork.
    let b = node("b", 2, &[parent, child], true);
    let (order, ran) = run_all(&b);
    assert_eq!(order, [parent, child], "the parent's run started first");
    for (s, r) in &ran {
        let r = r.as_ref().unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(r.start, Start::Rebirth, "{s}");
        assert!(r.agent.as_ref().is_some_and(|x| x.0), "{s}: {:?}", r.agent);
    }
    for s in [parent, child] {
        assert_eq!(coord.ownership(ids(s)).unwrap().holder.get(), 2, "{s}");
    }
}
