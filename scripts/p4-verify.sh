#!/usr/bin/env bash
# p4-verify.sh: verification attempts on real storage, under taso-wardend
# (P4 file 7d; spec rev. 20 §3.4, D64-D70).
#
#   scripts/p4-verify.sh blk     (as root, from the repository root; not
#                                 through sudo, which drops cargo from PATH)
#
# A fresh taso-blkd on its own log; datasets p4v/n1, p4v/n2 in it.  (The
# other mode went with V4b; "blk" stays the argument, so the commands, the
# work directory and the result line are as before.)
#
# One machine, node 1 (Warden 1), one coordinator and store.  V, the
# verifier Template, is made by taso-genesis from a directory holding the
# host's sh, cat and sleep with their libraries and the mount targets
# (proc, dev, sys, tmp, candidate).  Each Vessel runs taso-sim, whose
# agent nominates its newest Seal; the daemon then attempts it with the
# Vessel's own vconf, a shell script run inside V over /candidate.
#
# Cases (each prints its prediction before it runs, then PASS or FAIL):
#   1  V from a directory                         taso-genesis, ready
#   2  a verifier that reads the Candidate        Exit { code: 0 }
#   3  one that fails                             Exit { code: 7 }
#   4  /candidate is read-only                    Exit { code: 0 }
#   5  isolation: no TASO_*, no socket, no net    Exit { code: 0 }
#   6  past its wall time                         Timeout
#   7  past its output bound                      OutputLimit
#   8  a vconf that is not one                    LaunchFailed
#   9  the three verify failpoints                stop; the next start
#                                                 closes or starts it
#  10  no /candidate dataset is left              none under the root
#  11  release test N5 (review 2): both verifier   s3's attempt started by the
#      slots busy, s3 nominates and its agent      waiting list in the same
#      exits, a slot comes free                    Warden life (no restart),
#                                                  while the keeper still runs
#  12  a reviewer asks for a Vessel's held        answered while the attempt
#      actions while the waiting list's attempt    runs (spec D115, S4-b)
#      on it runs
#  13  node 2 takes over a Vessel that is open     the request refused as
#      and idle on node 1; a reviewer asks node 1  fenced; said once in node
#      about it                                    1's log (spec D115, S4-a)
#
# Touches, and nothing else:
#   /var/lib/taso-p4v/<mode>                 (removed at start, kept after)
#   /run/taso-p4v-<mode>-coord.sock
#   /run/taso-p4v-blk.sock, /mnt/p4v and mounts under it (unmounted at the
#   end), the /dev/ublkb* devices taso-blkd creates for this run
#   runc containers under /var/lib/taso-p4v/<mode>/run<n>/runc (deleted)
#
# Exit 0 only if every check passed.

set -euo pipefail

MODE=${1:-}
[[ "$MODE" == blk ]] || { echo "usage: $0 blk" >&2; exit 2; }

W=/var/lib/taso-p4v/$MODE
SOCK=/run/taso-p4v-$MODE-coord.sock
BLK_SOCK=/run/taso-p4v-blk.sock
MNT=/mnt/p4v
LANDLOCK=${LANDLOCK:-1}
TURNS=2
BASE=200000            # runtime.host_uid_base of both nodes
TSLOT=9                # runtime.template_slot of both nodes
NS=7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d

COORD_PID=
BLKD_PID=
BG_WARDEN=             # a Warden a case runs in the background (case 13)
BG_WARDEN2=            # a second one (case 16)
PASS=0
FAIL=0

say() { printf '\n== %s\n' "$*"; }
die() { printf 'ABORT: %s\n' "$*" >&2; exit 2; }

root_of() { # node -> its root dataset
    echo "p4v/n$1"
}

mounts_under() {
    awk -v root="$MNT" '$5 == root || index($5, root "/") == 1 { print length($5), $5 }' /proc/self/mountinfo \
        | sort -rn | cut -d' ' -f2-
}

# One taso-blkd command; prints the answer, fails unless it starts "ok".
blk() {
    python3 - "$BLK_SOCK" "$@" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(120); s.connect(sys.argv[1])
s.sendall((" ".join(sys.argv[2:]) + "\n").encode())
line = s.makefile().readline().strip()
print(line)
sys.exit(0 if line.startswith("ok") else 1)
PY
}

cleanup() {
    local rc=$?
    set +e
    for w in "$BG_WARDEN" "$BG_WARDEN2"; do
        if [[ -n "$w" ]] && kill -0 "$w" 2>/dev/null; then
            kill -KILL "$w"; wait "$w" 2>/dev/null
        fi
    done
    for n in 1 2; do
        if [[ -d "$W/run$n/runc" ]]; then
            for c in $(runc --root "$W/run$n/runc" list -q 2>/dev/null); do
                runc --root "$W/run$n/runc" delete --force "$c" 2>/dev/null
            done
        fi
    done
    if [[ -n "$COORD_PID" ]] && kill -0 "$COORD_PID" 2>/dev/null; then
        kill "$COORD_PID"; wait "$COORD_PID" 2>/dev/null
    fi
    while read -r m; do
        [[ -n "$m" ]] || continue
        fsfreeze -u "$m" 2>/dev/null
        umount "$m" || umount -l "$m"
    done < <(mounts_under)
    if [[ -n "$BLKD_PID" ]] && kill -0 "$BLKD_PID" 2>/dev/null; then
        blk quit >/dev/null 2>&1 || kill "$BLKD_PID"
        wait "$BLKD_PID" 2>/dev/null
    fi
    left=$(mounts_under | wc -l)
    [[ "$left" -eq 0 ]] || echo "WARNING: $left mounts left under $MNT"
    rm -f "$SOCK"
    exit "$rc"
}
trap cleanup EXIT

# ── Checks before anything is touched ───────────────────────────────

[[ $EUID -eq 0 ]] || die "run as root"
[[ -f Cargo.toml && -d crates/taso-warden ]] || die "run from the repository root"
for t in runc ldd python3 cargo; do command -v "$t" >/dev/null || die "$t is missing"; done
[[ ! -S "$SOCK" ]] || die "$SOCK exists: another run's coordinator? (pgrep -x taso-coordd)"
modprobe ublk_drv
[[ -c /dev/ublk-control ]] || die "/dev/ublk-control missing"
[[ ! -S "$BLK_SOCK" ]] || die "$BLK_SOCK exists: another run's daemon? (pgrep -x taso-blkd)"
mkdir -p "$MNT"
[[ -z "$(mounts_under)" ]] || die "something is already mounted under $MNT"

say "building"
# This gate uses test hooks (TASO_FAILPOINT, TASO_LOSE_REPLY or TASO_E3_HOLD), read only
# in a build with the test-hooks feature (step 8, 8-10 (a)).
cargo build -q --release -p taso-warden -p taso-sim -p taso-landlock --bins --features taso-warden/test-hooks
cargo build -q --release -p taso-blk
BIN=$PWD/target/release
for b in taso-wardend taso-genesis taso-coordd taso-logcheck taso-sim taso-landlock taso-ctl; do
    [[ -x "$BIN/$b" ]] || die "$BIN/$b was not built"
done
[[ -x "$BIN/taso-blkd" ]] || die "$BIN/taso-blkd was not built"

rm -rf "$W"
mkdir -p "$W/store" "$W/src" "$W/out"
chmod 755 /var/lib/taso-p4v "$W"

# ── rootfs: the stand-in agent and the Landlock shim ────────────────

ROOTFS=$W/rootfs
copy_with_libs() {
    install -D -m 755 "$1" "$ROOTFS$2"
    ldd "$1" | grep -o '/[^ ]*' | while read -r lib; do install -D -m 755 "$lib" "$ROOTFS$lib"; done
}
copy_with_libs "$BIN/taso-sim" /usr/bin/taso-sim
copy_with_libs "$BIN/taso-landlock" /usr/lib/taso/landlock
mkdir -p "$ROOTFS"/{proc,dev,sys,tmp,work,run/taso}
: >"$ROOTFS/run/taso/field.sock"

# ── Storage, coordinator ────────────────────────────────────────────

"$BIN/taso-blkd" "$W/blk.log" "$BLK_SOCK" 2>>"$W/blkd.err" &
BLKD_PID=$!
for _ in $(seq 100); do [[ -S "$BLK_SOCK" ]] && break; sleep 0.1; done
[[ -S "$BLK_SOCK" ]] || die "taso-blkd socket did not appear; see $W/blkd.err"
mkdir -p "$W/spool"

printf '{"store": "%s", "prefix": "p4v"}\n' "$W/store" >"$W/store.json"
"$BIN/taso-coordd" "$W/coord.redb" "$SOCK" --store-config "$W/store.json" 2>>"$W/coordd.err" &
COORD_PID=$!
for _ in $(seq 100); do [[ -S "$SOCK" ]] && break; sleep 0.1; done
[[ -S "$SOCK" ]] || die "taso-coordd socket did not appear; see $W/coordd.err"

for n in 1 2; do mkdir -p "$W/state$n" "$W/run$n"; done

# The two classification maps (D58) and a verifier config (D57; opaque
# to nomination, file 7 reads it).
cat >"$W/map1.toml" <<'EOF2'
version = 1
[[rule]]
glob = "**"
class = "Source"
[[rule]]
glob = "scratch/"
class = "Scratch"
EOF2
cat >"$W/map2.toml" <<'EOF2'
version = 1
[[rule]]
glob = "nothing-here/"
class = "Source"
EOF2
printf 'entry = ["/bin/check"]\n' >"$W/vconf.toml"

# config NODE OUT ENTRY_JSON...: node NODE's Warden config with these
# Vessels (namespace $NS added), every one running taso-sim for $TURNS
# turns unless its entry says otherwise; node N classifies with map N.
config() {
    local node=$1 out=$2; shift 2
    python3 - "$node" "$out" "$@" <<PY
import json, sys
node, out, entries = int(sys.argv[1]), sys.argv[2], [json.loads(e) for e in sys.argv[3:]]
storage = {"blk": {"socket": "$BLK_SOCK", "mounts": "$MNT", "spool": "$W/spool"}}
root = "p4v/n%d" % node
json.dump({
    "warden": node,
    "coordinator": {"remote": "$SOCK"},
    "storage": storage,
    "root": root,
    "state_dir": "$W/state%d" % node,
    "store": "$W/store",
    "prefix": "p4v",
    "run_dir": "$W/run%d" % node,
    "sanction": {"classmap": "$W/map%d.toml" % node, "allowed_exclude": ["Scratch"]},
    "runtime": {
        "rootfs": "$ROOTFS",
        "host_uid_base": $BASE,
        "template_slot": $TSLOT,
        "landlock_shim": "/usr/lib/taso/landlock" if "$LANDLOCK" == "1" else None,
        "args": ["/usr/bin/taso-sim", "--turns", "$TURNS", "--txns", "2", "--rows", "4",
                 "--turn-sleep-ms", "50", "--stats", "/work/sim-stats.json"],
        "memory_bytes": 268435456,
        "pids": 64,
    },
    "vessels": [dict(namespace="$NS", **e) for e in entries],
}, open(out, "w"), indent=1)
PY
}

# Node 1's config for taso-genesis: the same node, no Vessels.
config 1 "$W/genesis1.json"

say "storage $MODE; coordinator $SOCK; work directory $W"

# ── Helpers ─────────────────────────────────────────────────────────

# tree DIR [VARIANT]: the same files every time, owned by root (slot 0),
# with fixed times.
tree() {
    local d=$1 v=${2:-}
    mkdir -p "$d/app/lib" "$d/etc"
    printf "print('hello')\n" >"$d/app/main.py"
    printf 'X = 1\n' >"$d/app/lib/util.py"
    printf 'debug = false\n' >"$d/etc/app.toml"
    [[ -z "$v" ]] || printf '%s\n' "$v" >"$d/app/variant-$v.py"
    chown -R 0:0 "$d"
    chmod 755 "$d" "$d/app" "$d/app/lib" "$d/etc"
    find "$d" -type f -exec chmod 644 {} +
    find "$d" -mindepth 1 ! -type d -exec touch -h -d @1700000000 {} +
    find "$d" -depth -type d -exec touch -d @1600000000 {} +
}

cat >"$W/map.toml" <<'EOF'
version = 1
[[rule]]
glob = "**"
class = "Source"
EOF

# genesis CASE DIR: a Template from DIR on node 1; prints its id.
genesis() {
    local rc=0
    "$BIN/taso-genesis" "$W/genesis1.json" --from "$2" --best-effort --classmap "$W/map.toml" \
        --actor p4v --reason "file 7d on the test VM" >"$W/out/$1.json" 2>"$W/out/$1.err" || rc=$?
    [[ $rc == 0 ]] || return 1
    python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); print(v["template_id"] if v.get("outcome")=="ready" else "")' "$W/out/$1.json"
}

# wardend CASE NODE CONFIG [ENV=VALUE...]: run node NODE's Warden to the
# end; stdout and stderr to $W/out/CASE.{out,err}; exit status to RC.
wardend() {
    local case=$1 node=$2 cfg=$3; shift 3
    RC=0
    env "$@" timeout 600 "$BIN/taso-wardend" "$cfg" >"$W/out/$case.out" 2>"$W/out/$case.err" || RC=$?
}

expect() { # expect WHAT TEST...: PASS if the test command succeeds
    local what=$1; shift
    WHY=
    if "$@"; then
        PASS=$((PASS + 1)); echo "  PASS  $what"
    else
        FAIL=$((FAIL + 1)); echo "  FAIL  $what${WHY:+ ($WHY)}"
    fi
}

# is GOT WANT: equal; on a difference, the FAIL line says both.
is() { [[ "$1" == "$2" ]] || { WHY="got '$1', want '$2'"; return 1; }; }
count() { grep -c -- "$2" "$W/out/$1" || true; }   # count FILE PATTERN

# vessel SUBJECT SLOT [EXTRA_JSON_FIELDS]: an entry with V as its
# verifier and $W/vconf-SUBJECT.toml as its verifier config.
vessel() {
    printf '{"subject": "%s", "uid_slot": %s, "verifier": {"template": "%s", "config": "%s", "version": 1}%s}' \
        "$1" "$2" "$V" "$W/vconf-$1.toml" "${3:+, $3}"
}

# vconf SUBJECT SCRIPT [EXTRA_TOML]: SUBJECT's verifier runs `sh -c SCRIPT`.
vconf() {
    python3 - "$W/vconf-$1.toml" "$2" "${3:-}" <<'PY'
import json, sys
path, script, extra = sys.argv[1:4]
open(path, "w").write("version = 1\nentry = [\"/bin/sh\", \"-c\", %s]\n%s" % (json.dumps(script), extra))
PY
}

# sim TURNS [NOMINATE...]: a Vessel's own runtime running taso-sim for
# TURNS turns, then asking once per argument (classes, comma-separated).
sim() {
    local turns=$1; shift
    python3 - "$turns" "$@" <<'PY'
import json, sys
args = ["/usr/bin/taso-sim", "--turns", sys.argv[1], "--txns", "2", "--rows", "4",
        "--turn-sleep-ms", "50", "--stats", "/work/sim-stats.json"]
for n in sys.argv[2:]:
    args += ["--nominate", n]
print('"runtime": ' + json.dumps({"args": args}))
PY
}

# The dataset the daemon logged for SUBJECT in case CASE ("" if none).
dataset_of() {
    { grep -o "\] $2: dataset [^ ]*\$" "$W/out/$1.err" || true; } | head -1 | sed 's/.*: dataset //'
}

# lc NODE ID: taso-logcheck of Vessel ID's local log on NODE.
lc() { "$BIN/taso-logcheck" "$SOCK" "$W/state$1" "$2"; }

# The ownership of Vessel ID as node NODE's log check reads it: "holder epoch".
owner_of() {
    lc "$1" "$2" | python3 -c 'import json,sys; o=json.load(sys.stdin)["ownership"]; print(o["holder"], o["epoch"])'
}


# The Candidates the coordinator log holds for Vessel ID (read on NODE):
# "<accepted records> <content holds>".
coordlog_of() {
    lc "$1" "$2" | python3 -c '
import json, sys
c = json.load(sys.stdin).get("coordlog") or {}
print(c.get("accepted", 0), sum(1 for h in c.get("holds", []) if h.startswith("content:")))'
}

# The answer node NODE's daemon logged for SUBJECT's nominations by KIND
# (Agent or Config) in case CASE: one line each.
answers() { # answers CASE SUBJECT KIND
    { grep -o "\] $2: nomination ($3): .*\$" "$W/out/$1.err" || true; } | sed 's/.*: nomination ([A-Za-z]*): //'
}

# The contract records in Vessel ID's local log on NODE.
contracts_of() {
    lc "$1" "$2" | python3 -c '
import json, sys
print(sum(1 for f in json.load(sys.stdin)["frames"] if f["kind"] == "contract"))'
}

# The candidate id in a "Nominated { candidate: \"<hex>\" }" answer.
cand() { sed -n 's/^Nominated { candidate: "\([0-9a-f]*\)" }$/\1/p'; }

# The newest Seal's lsn in Vessel ID's local log on NODE.
last_seal() {
    lc "$1" "$2" | python3 -c '
import json, sys
s = [f["lsn"] for f in json.load(sys.stdin)["frames"] if f["kind"] == "seal"]
print(s[-1] if s else 0)'
}


# The attempt lines node 1's daemon logged for SUBJECT in case CASE.
attempt_lines() { # attempt_lines CASE SUBJECT
    { grep -o "\] $2: attempt .*\$" "$W/out/$1.err" || true; } | sed "s/.*\] $2: //"
}

# How SUBJECT's attempt finished in case CASE ("" if it did not).
finished() { # finished CASE SUBJECT
    attempt_lines "$1" "$2" | sed -n 's/^attempt [0-9a-f]*: finished \(.*\), [0-9]* bytes of output$/\1/p'
}

# Datasets an attempt's /candidate left under node 1's root.
candidates_left() {
    local r; r=$(root_of 1)
    blk names | tr ' ' '\n' | grep -c "^$r/a-" || true
}

# The verifier image: the host's sh, cat and sleep with their libraries,
# and the mount targets.
verifier_tree() {
    local d=$1 b lib
    mkdir -p "$d"/{proc,dev,sys,tmp,candidate,bin}
    for b in sh cat sleep; do
        local host; host=$(readlink -f "$(command -v "$b")")
        install -D -m 755 "$host" "$d/bin/$b"
        ldd "$host" | grep -o '/[^ ]*' | while read -r lib; do install -D -m 755 "$lib" "$d$lib"; done
    done
    chown -hR 0:0 "$d"
}

# ── 1. V ────────────────────────────────────────────────────────────

say "1. V, the verifier Template, from a directory (predict: taso-genesis exit 0, ready)"
verifier_tree "$W/src/v"
V=$(genesis 1-v "$W/src/v" || true)
expect "V ready" bash -c "[[ '$V' =~ ^[0-9a-f]{32}$ ]]"
[[ -n "$V" ]] || die "no V: see $W/out/1-v.err"

# attempted CASE SUBJECT SLOT SCRIPT [EXTRA_TOML]: SUBJECT runs $TURNS
# turns, its agent nominates, the daemon attempts it.
attempted() {
    vconf "$2" "$4" "${5:-}"
    config 1 "$W/$2.json" "$(vessel "$2" "$3" "$(sim "$TURNS" Scratch)")"
    wardend "$1" 1 "$W/$2.json"
}

# ── 2–8. Attempts and how they end ──────────────────────────────────

say "2. a verifier that reads the Candidate (predict: exit 0; one attempt started and finished 'Exit { code: 0 }'; three records accepted: Candidate, VerificationStarted, VerificationFinished)"
attempted 2-p p 1 'test -s /candidate/state.db && cat /candidate/state.db >/dev/null && echo read'
expect "exit 0" is "$RC" 0
expect "started" is "$(attempt_lines 2-p p | grep -c ': started$')" 1
expect "finished Exit { code: 0 }" is "$(finished 2-p p)" "Exit { code: 0 }"
DS=$(dataset_of 2-p p)
expect "three records accepted" is "$(coordlog_of 1 "${DS##*/v-}" | cut -d' ' -f1)" 3

say "3. a verifier that fails (predict: 'Exit { code: 7 }')"
attempted 3-f f 2 'exit 7'
expect "exit 0" is "$RC" 0
expect "finished Exit { code: 7 }" is "$(finished 3-f f)" "Exit { code: 7 }"

say "4. /candidate is read-only (predict: writing fails, 'Exit { code: 0 }')"
# The write is in a subshell: a failed redirection of a special builtin
# (':') exits a POSIX shell, which first runs on the test VM showed (Exit 2).
attempted 4-w w 3 'if (echo x > /candidate/x) 2>/dev/null; then exit 9; fi; exit 0'
expect "finished Exit { code: 0 }" is "$(finished 4-w w)" "Exit { code: 0 }"

say "5. isolation: no TASO_* environment, no /run/taso, only lo in /proc/net/dev (predict: 'Exit { code: 0 }')"
attempted 5-i i 4 '[ -z "$TASO_FIELD" ] || exit 9; [ ! -e /run/taso ] || exit 8; n=0; while read l; do n=$((n+1)); done < /proc/net/dev; [ "$n" -le 3 ] || exit 7; exit 0'
expect "finished Exit { code: 0 }" is "$(finished 5-i i)" "Exit { code: 0 }"

say "6. past its wall time, wall_seconds = 3 (predict: 'Timeout')"
attempted 6-t t 5 'exec /bin/sleep 60' 'wall_seconds = 3
'
expect "finished Timeout" is "$(finished 6-t t)" "Timeout"

say "7. past its output bound, output_bound = 100 (predict: 'OutputLimit', 100 bytes of output)"
attempted 7-o o 6 'while :; do echo xxxxxxxx; done' 'output_bound = 100
'
expect "finished OutputLimit" is "$(finished 7-o o)" "OutputLimit"
expect "100 bytes of output" is "$(attempt_lines 7-o o | grep -c 'finished OutputLimit, 100 bytes of output$')" 1

say "8. a vconf that is not one (predict: 'LaunchFailed')"
vconf l 'exit 0'
printf 'version = 2\nentry = ["/bin/sh"]\n' >"$W/vconf-l.toml"
config 1 "$W/l.json" "$(vessel l 7 "$(sim "$TURNS" Scratch)")"
wardend 8-l 1 "$W/l.json"
expect "finished LaunchFailed" is "$(finished 8-l l)" "LaunchFailed"

# ── 9. Failpoints ───────────────────────────────────────────────────

say "9a. verify.before_started_accept (predict: the attempt not started; the next start starts it and it finishes 'Exit { code: 0 }')"
vconf fa 'exit 0'
config 1 "$W/fa.json" "$(vessel fa 10 "$(sim "$TURNS" Scratch)")"
wardend 9a-stop 1 "$W/fa.json" TASO_FAILPOINT=verify.before_started_accept
expect "not started at the failpoint" is "$(count 9a-stop.err 'fa: Candidate [0-9a-f]*: its attempt was not started: stopped at failpoint verify.before_started_accept')" 1
expect "nothing finished" is "$(finished 9a-stop fa)" ""
config 1 "$W/fa-again.json" "$(vessel fa 10 "$(sim 1)")"
wardend 9a-again 1 "$W/fa-again.json"
expect "the next start: started" is "$(attempt_lines 9a-again fa | grep -c ': started$')" 1
expect "the next start: finished Exit { code: 0 }" is "$(finished 9a-again fa)" "Exit { code: 0 }"

say "9b. verify.mid_run (predict: stopped, the attempt stays open; the next start closes it 'interrupted', destroys its /candidate, and runs the verifier again (D88): started, finished 'Exit { code: 0 }')"
vconf fb 'exec /bin/sleep 5'
config 1 "$W/fb.json" "$(vessel fb 11 "$(sim "$TURNS" Scratch)")"
wardend 9b-stop 1 "$W/fb.json" TASO_FAILPOINT=verify.mid_run
expect "stopped mid-run, stays open" is "$(attempt_lines 9b-stop fb | grep -c 'stopped at failpoint verify.mid_run; it stays open')" 1
config 1 "$W/fb-again.json" "$(vessel fb 11 "$(sim 1)")"
wardend 9b-again 1 "$W/fb-again.json"
expect "the next start: interrupted" is "$(attempt_lines 9b-again fb | grep -c 'interrupted (it was open at this start)$')" 1
expect "its /candidate destroyed" is "$(attempt_lines 9b-again fb | grep -c 'destroyed its /candidate dataset')" 1
expect "attempted again (D88)" is "$(attempt_lines 9b-again fb | grep -c ': started$')" 1
expect "the new attempt: finished Exit { code: 0 }" is "$(finished 9b-again fb)" "Exit { code: 0 }"

say "9c. verify.before_finished_accept (predict: the result not accepted; the next start closes it 'interrupted', destroys its /candidate, and runs the verifier again (D88): started, finished 'Exit { code: 0 }')"
vconf fc 'exit 0'
config 1 "$W/fc.json" "$(vessel fc 12 "$(sim "$TURNS" Scratch)")"
wardend 9c-stop 1 "$W/fc.json" TASO_FAILPOINT=verify.before_finished_accept
expect "ended, record not accepted" is "$(attempt_lines 9c-stop fc | grep -c 'ended Exit { code: 0 } but its record was not accepted')" 1
config 1 "$W/fc-again.json" "$(vessel fc 12 "$(sim 1)")"
wardend 9c-again 1 "$W/fc-again.json"
expect "the next start: interrupted" is "$(attempt_lines 9c-again fc | grep -c 'interrupted (it was open at this start)$')" 1
expect "its /candidate destroyed" is "$(attempt_lines 9c-again fc | grep -c 'destroyed its /candidate dataset')" 1
expect "attempted again (D88)" is "$(attempt_lines 9c-again fc | grep -c ': started$')" 1
expect "the new attempt: finished Exit { code: 0 }" is "$(finished 9c-again fc)" "Exit { code: 0 }"

# ── 10. Nothing left ────────────────────────────────────────────────

say "10. no attempt's /candidate dataset is left (predict: none under node 1's root)"
expect "no a- datasets" is "$(candidates_left)" 0

# ── 11. Release test N5: the waiting list ──────────────────────────

# s1 and s2 take both verifier slots (each verifier sleeps 25 s); s3's
# agent nominates a few seconds later and exits, so its run cannot start
# its attempt and hands it to the waiting list; q, the keeper, runs about
# a minute and nominates nothing, so the Warden is still running its
# Vessels when a slot comes free.  The worker logs "opened here to run its
# verifier (D88, N5a)" when it takes s3; the watcher records whether q's
# run had ended by then (its end is a line on the daemon's stdout).
say "11. release test N5: both slots busy, s3 nominates and its agent exits, then a slot comes free (predict: exit 0; s1 and s2 finished 'Exit { code: 0 }'; s3 opened by the waiting list once, while q still runs, and finished 'Exit { code: 0 }')"
vconf s1 'exec /bin/sleep 25'
vconf s2 'exec /bin/sleep 25'
vconf s3 'exit 0'
vconf q 'exit 0'
runtime_json() { # runtime_json TURNS SLEEP_MS [NOMINATE]
    python3 - "$@" <<'PY'
import json, sys
args = ["/usr/bin/taso-sim", "--turns", sys.argv[1], "--txns", "2", "--rows", "4",
        "--turn-sleep-ms", sys.argv[2], "--stats", "/work/sim-stats.json"]
if len(sys.argv) > 3:
    args += ["--nominate", sys.argv[3]]
print('"runtime": ' + json.dumps({"args": args}))
PY
}
config 1 "$W/n5.json" \
    "$(vessel s1 13 "$(runtime_json 1 50 Scratch)")" \
    "$(vessel s2 14 "$(runtime_json 1 50 Scratch)")" \
    "$(vessel s3 15 "$(runtime_json 4 1000 Scratch)")" \
    "$(vessel q 16 "$(runtime_json 60 1000)")"
# The waiting list's line for s3: s3 is listed, so its owner keeps it open
# after its agent exits (D115) and its verifier is run on the open Vessel;
# a Vessel that was closed is opened for it.
N5_LIST='\] s3: (its verifier is run here by the waiting list|opened here to run its verifier)'
rm -f "$W/out/11-n5.watch"
(
    for _ in $(seq 1800); do
        if grep -Eq "$N5_LIST" "$W/out/11-n5.err" 2>/dev/null; then
            if grep -q '^q: ' "$W/out/11-n5.out" 2>/dev/null; then echo "after q" >"$W/out/11-n5.watch"
            else echo "while q runs" >"$W/out/11-n5.watch"; fi
            exit 0
        fi
        sleep 0.2
    done
    echo "never" >"$W/out/11-n5.watch"
) &
WATCH_PID=$!
wardend 11-n5 1 "$W/n5.json"
wait "$WATCH_PID" 2>/dev/null || true
expect "exit 0" is "$RC" 0
expect "s1 finished Exit { code: 0 }" is "$(finished 11-n5 s1)" "Exit { code: 0 }"
expect "s2 finished Exit { code: 0 }" is "$(finished 11-n5 s2)" "Exit { code: 0 }"
expect "s3's verifier run by the waiting list once" is "$(grep -Ec "$N5_LIST" "$W/out/11-n5.err" || true)" 1
expect "s3's verifier run while q still runs (no restart, not the end's settle)" is "$(cat "$W/out/11-n5.watch" 2>/dev/null)" "while q runs"
expect "s3 finished Exit { code: 0 }" is "$(finished 11-n5 s3)" "Exit { code: 0 }"
expect "no a- datasets left" is "$(candidates_left)" 0

# ── 12. A reviewer's request while the waiting list's attempt runs ──

# Spec D115, the owner's rules, "a long request" (S4-b).  As case 11: t1
# and t2 take both verifier slots (20 s each), t3 nominates, its agent
# exits and it waits on the list; q2, the keeper, runs about 50 s.  t3 is
# listed, so its owner keeps it open, and when a slot comes free the owner
# runs t3's verifier (15 s).  One second into that attempt a reviewer asks
# for t3's held actions (taso-ctl proposals, the decider socket).  The
# owner answers between the attempt's steps: the answer comes while the
# attempt still runs, not after it.  (Before rev. 42 the reviewer was told
# "being opened or closed on this node: ask again".)
say "12. a reviewer asks for t3's held actions while the waiting list's attempt on t3 runs (predict: exit 0; answered, none held, within 5 s and before t3's attempt has finished; t3 finished 'Exit { code: 0 }'; nothing left)"
vconf t1 'exec /bin/sleep 20'
vconf t2 'exec /bin/sleep 20'
vconf t3 'exec /bin/sleep 15'
vconf q2 'exit 0'
config 1 "$W/s4b.json" \
    "$(vessel t1 17 "$(runtime_json 1 50 Scratch)")" \
    "$(vessel t2 18 "$(runtime_json 1 50 Scratch)")" \
    "$(vessel t3 19 "$(runtime_json 4 1000 Scratch)")" \
    "$(vessel q2 20 "$(runtime_json 50 1000)")"
S4B_LIST='\] t3: (its verifier is run here by the waiting list|opened here to run its verifier)'
rm -f "$W/out/12-s4b.ask" "$W/out/12-s4b.list"
(
    for _ in $(seq 1800); do
        if grep -Eq "$S4B_LIST" "$W/out/12-s4b.err" 2>/dev/null; then
            sleep 1
            t0=$(date +%s%3N); rc=0
            "$BIN/taso-ctl" proposals t3 --config "$W/s4b.json" >"$W/out/12-s4b.list" 2>"$W/out/12-s4b.list.err" || rc=$?
            t1=$(date +%s%3N)
            if [[ -n "$(finished 12-s4b t3)" ]]; then state="after the attempt"; else state="while the attempt runs"; fi
            if (( t1 - t0 < 5000 )); then took="in time"; else took="$((t1 - t0)) ms"; fi
            printf '%s\n%s\n%s\n' "$rc" "$took" "$state" >"$W/out/12-s4b.ask"
            exit 0
        fi
        sleep 0.2
    done
    printf 'never\nnever\nnever\n' >"$W/out/12-s4b.ask"
) &
WATCH_PID=$!
wardend 12-s4b 1 "$W/s4b.json"
wait "$WATCH_PID" 2>/dev/null || true
expect "exit 0" is "$RC" 0
expect "the reviewer was answered" is "$(sed -n 1p "$W/out/12-s4b.ask" 2>/dev/null)" 0
expect "within 5 s" is "$(sed -n 2p "$W/out/12-s4b.ask" 2>/dev/null)" "in time"
expect "before t3's attempt had finished" is "$(sed -n 3p "$W/out/12-s4b.ask" 2>/dev/null)" "while the attempt runs"
expect "none held" is "$(tail -n 1 "$W/out/12-s4b.list" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("held"))' 2>/dev/null)" 0
expect "t3's verifier run by the waiting list once" is "$(grep -Ec "$S4B_LIST" "$W/out/12-s4b.err" || true)" 1
expect "t3 finished Exit { code: 0 }" is "$(finished 12-s4b t3)" "Exit { code: 0 }"
expect "no a- datasets left" is "$(candidates_left)" 0

# ── 13. A reviewer's request on a Vessel taken over while it was idle ──

# Spec D115, the owner's rules, "still held" (S4-a).  Node 1 runs u (one
# turn, then its agent exits) and q3, a keeper of about 40 s: u is listed,
# so its owner keeps it open under the epoch of its opening, and no run
# watches for a fence.  Node 2 then takes u over, naming that holding.  A
# reviewer who asks node 1 for u's held actions is refused: the owner asks
# the coordinator before it does the request, finds another holder, says
# so once in the Warden's log and closes the Vessel.  A second request is
# refused the same way, with no second log line (the owner is fenced).
say "13. node 2 takes u over while it is open and idle on node 1; a reviewer then asks node 1 for u's held actions, twice (predict: node 2 exit 0, u reborn there; both requests refused as fenced, exit 1; node 1 says 'fenced: Warden 2 holds this Vessel now' once; node 1 exit 0)"
vconf u 'exit 0'
vconf q3 'exit 0'
config 1 "$W/s4a-1.json" \
    "$(vessel u 21 "$(runtime_json 1 50)")" \
    "$(vessel q3 22 "$(runtime_json 40 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s4a-1.json" >"$W/out/13-s4a-1.out" 2>"$W/out/13-s4a-1.err" &
BG_WARDEN=$!
# u's run has ended (its line on the Warden's stdout): open, no agent.
for _ in $(seq 300); do
    grep -q '^u: ' "$W/out/13-s4a-1.out" 2>/dev/null && break
    sleep 0.2
done
expect "u's run ended on node 1 while q3 still runs" test -n "$(grep '^u: ' "$W/out/13-s4a-1.out" 2>/dev/null)" -a -z "$(grep '^q3: ' "$W/out/13-s4a-1.out" 2>/dev/null)"
UDS=$(dataset_of 13-s4a-1 u); U=${UDS##*/v-}
UH=""; UE=""
read -r UH UE < <(owner_of 1 "$U") || true
expect "node 1 holds u" is "$UH" 1
config 2 "$W/s4a-2.json" "$(vessel u 21 "$(runtime_json 1 50), \"takeover\": {\"holder\": ${UH:-0}, \"epoch\": ${UE:-0}}")"
wardend 13-s4a-2 2 "$W/s4a-2.json"
expect "node 2: exit 0" is "$RC" 0
expect "u reborn on node 2" is "$(count 13-s4a-2.err '\] u: reborn at epoch')" 1
for n in 1 2; do
    R=0
    "$BIN/taso-ctl" proposals u --config "$W/s4a-1.json" >"$W/out/13-s4a.ask$n" 2>&1 || R=$?
    expect "request $n to node 1: exit 1" is "$R" 1
    expect "request $n refused as fenced" is "$(grep -c 'another Warden holds it now (fenced' "$W/out/13-s4a.ask$n" || true)" 1
done
expect "node 1 said it once" is "$(count 13-s4a-1.err "\] $U: fenced: Warden 2 holds this Vessel now")" 1
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0

# Step 5 of the Warden as a service: an open Vessel's sender is served
# with no agent, so the sender may be the one to find the fence.
say "14. node 2 takes sf over while it is open and idle on node 1; sf's sender then greets node 1 (predict: node 2 exit 0, sf reborn there; the sender's Hello refused as Fenced, exit 1; node 1 says so once and closes sf: its sender socket is gone; a reviewer's request after it is refused as fenced; node 1 exit 0)"
vconf sf 'exit 0'
vconf q4 'exit 0'
config 1 "$W/s5-1.json" \
    "$(vessel sf 23 "$(runtime_json 1 50)")" \
    "$(vessel q4 24 "$(runtime_json 40 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s5-1.json" >"$W/out/14-s5-1.out" 2>"$W/out/14-s5-1.err" &
BG_WARDEN=$!
for _ in $(seq 300); do
    grep -q '^sf: ' "$W/out/14-s5-1.out" 2>/dev/null && break
    sleep 0.2
done
expect "sf's run ended on node 1 while q4 still runs" test -n "$(grep '^sf: ' "$W/out/14-s5-1.out" 2>/dev/null)" -a -z "$(grep '^q4: ' "$W/out/14-s5-1.out" 2>/dev/null)"
WDS=$(dataset_of 14-s5-1 sf); WID=${WDS##*/v-}
WSOCK="$W/run1/senders/$WID.sock"
expect "sf's sender socket is served with no agent" test -S "$WSOCK"
WH=""; WE=""
read -r WH WE < <(owner_of 1 "$WID") || true
expect "node 1 holds sf" is "$WH" 1
config 2 "$W/s5-2.json" "$(vessel sf 23 "$(runtime_json 1 50), \"takeover\": {\"holder\": ${WH:-0}, \"epoch\": ${WE:-0}}")"
wardend 14-s5-2 2 "$W/s5-2.json"
expect "node 2: exit 0" is "$RC" 0
expect "sf reborn on node 2" is "$(count 14-s5-2.err '\] sf: reborn at epoch')" 1
R=0
python3 scripts/p3-review-agent.py sender --socket "$WSOCK" --receipt - --timeout 5 >"$W/out/14-s5.sender" 2>&1 || R=$?
expect "the sender's Hello to node 1: exit 1" is "$R" 1
expect "refused as Fenced" is "$(grep -c "Hello refused: .*Fenced" "$W/out/14-s5.sender" || true)" 1
expect "node 1 said the fence once" is "$(count 14-s5-1.err "\] $WID: fenced: Warden 2 holds this Vessel now")" 1
expect "node 1 said which request found it" is "$(count 14-s5-1.err "fenced: its sender's Hello refused, another Warden holds this Vessel now")" 1
for _ in $(seq 50); do [ -e "$WSOCK" ] || break; sleep 0.1; done
expect "sf is closed on node 1: its sender socket is gone" test ! -e "$WSOCK"
R=0
"$BIN/taso-ctl" proposals sf --config "$W/s5-1.json" >"$W/out/14-s5.ask" 2>&1 || R=$?
expect "a reviewer's request after it: exit 1" is "$R" 1
expect "refused as fenced" is "$(grep -c 'another Warden holds it now (fenced' "$W/out/14-s5.ask" || true)" 1
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0

# Step 6 of the Warden as a service: an operator's acts are requests on
# the Warden's control socket (D116), done by the Vessel's owner.
# ctl CASE NAME CONFIG ARGS...: one taso-ctl control command; its line to
# $W/out/CASE.NAME, its exit status to R.
ctl() {
    local case=$1 name=$2 cfg=$3; shift 3
    R=0
    "$BIN/taso-ctl" "$@" --config "$cfg" >"$W/out/$case.$name" 2>"$W/out/$case.$name.err" || R=$?
}
# jget CASE NAME EXPR: a Python expression over the line (as d).
jget() {
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$W/out/$1.$2" "$3" 2>/dev/null || echo "?"
}

# Step 7 of the Warden as a service: the Warden's status records, read
# with `taso-ctl status --json` (one object a line).
# subjects CASE NAME: the records' subjects (a Vessel no source lists:
# its id), sorted, on one line.
subjects() {
    python3 -c 'import json,sys
print(" ".join(sorted((d["subject"] or d["vessel"]) for d in map(json.loads, open(sys.argv[1])))))' "$W/out/$1.$2" 2>/dev/null || echo "?"
}

say "15. control requests while cp runs: two forks, a third with no slot left, a nomination asked twice, a purge of a listed Vessel; then a Warden that lists the first fork runs it, and purges the second on request (predict: each fork names its child and slot and no agent is run for it; the third is not done; the nomination is done, then done before; the purge of cp is not done; the listed fork runs to exit 0; the unlisted fork is purged, cp is not while its fork lives)"
vconf cp 'exit 0'
config 1 "$W/s6-1.json" \
    "$(vessel cp 25 "$(runtime_json 40 1000), \"forks\": {\"slots\": [26, 27]}")"
env timeout 600 "$BIN/taso-wardend" "$W/s6-1.json" >"$W/out/15-s6-1.out" 2>"$W/out/15-s6-1.err" &
BG_WARDEN=$!
# cp runs, and has sealed and shipped a few turns (one a second): a fork
# is made only from a shipped Seal.
for _ in $(seq 300); do
    grep -q '\] cp: dataset ' "$W/out/15-s6-1.err" 2>/dev/null && break
    sleep 0.2
done
sleep 5
# Asked first, while both slots are free: it is the Seal that is refused,
# and no slot is taken by it.
ctl 15 fork0 "$W/s6-1.json" fork cp --at 999999
expect "a fork from a Seal that is not there: exit 1" is "$R" 1
expect "not done: the Seal, not the slots" is "$(grep -c '"not_done": *"fork of' "$W/out/15.fork0" || true)" 1
ctl 15 fork1 "$W/s6-1.json" fork cp
expect "the first fork: exit 0" is "$R" 0
expect "it names its child in slot 26" is "$(jget 15 fork1 '(d["forked"]["subject"], d["forked"]["uid_slot"])')" "('cp-fork-26', 26)"
F1=$(jget 15 fork1 'd["forked"]["child"]')
ctl 15 fork2 "$W/s6-1.json" fork cp
expect "asked again: a second child, in slot 27" is "$(jget 15 fork2 '(d["forked"]["subject"], d["forked"]["uid_slot"])')" "('cp-fork-27', 27)"
F2=$(jget 15 fork2 'd["forked"]["child"]')
ctl 15 fork3 "$W/s6-1.json" fork cp
expect "a third: exit 1" is "$R" 1
expect "not done: no fork slot left" is "$(grep -c '"not_done": *"no fork slot left' "$W/out/15.fork3" || true)" 1
# The Seal the first fork was made from: shipped, and named, so that the
# same nomination can be asked twice.
S1=$(jget 15 fork1 'd["forked"]["seal"]')
ctl 15 nom1 "$W/s6-1.json" nominate cp --seal "$S1" --exclude Scratch
expect "a nomination: exit 0" is "$R" 0
expect "done, not before" is "$(jget 15 nom1 '(d["done"], d["before"])')" "(True, False)"
ctl 15 nom2 "$W/s6-1.json" nominate cp --seal "$S1" --exclude Scratch
expect "asked again: done before" is "$(jget 15 nom2 '(d["done"], d["before"])')" "(True, True)"
# cp's status record, while its agent runs.
ctl 15 st1 "$W/s6-1.json" status cp --json
expect "cp's status record: exit 0" is "$R" 0
expect "running in uid slot 25, held by node 1" is "$(jget 15 st1 '(d["subject"], d["state"], d["uid_slot"], d["holder"])')" "('cp', 'running', 25, 1)"
expect "it has a Seal, and a shipped anchor" is "$(jget 15 st1 '(d["last_seal"]["lsn"] > 0, d["last_seal"]["turn"] > 0, d["shipped"] is not None)')" "(True, True, True)"
expect "its held count is the run's start's" is "$(jget 15 st1 '(d["held"], d["held_at"])')" "(0, 'run_start')"
expect "its fork slots name the two children" is "$(jget 15 st1 '[(f["uid_slot"], f["child"]) for f in d["forks"]]')" "[(26, '$F1'), (27, '$F2')]"
SEAL1=$(jget 15 st1 'd["last_seal"]["lsn"]')
sleep 3
ctl 15 st1b "$W/s6-1.json" status cp --json
expect "three turns on, its record has a newer Seal" is "$(jget 15 st1b "d['last_seal']['lsn'] > $SEAL1")" True
ctl 15 purge1 "$W/s6-1.json" purge cp
expect "a purge of a listed Vessel: exit 1" is "$R" 1
expect "not done: a source lists it" is "$(grep -c '"not_done": *"a source lists' "$W/out/15.purge1" || true)" 1
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0
expect "the Warden logged each request with its peer (Status is a read: not logged)" is "$(count 15-s6-1.err 'control request .* from uid 0 pid [0-9]*: ')" 7
expect "no agent was run for a fork" is "$(count 15-s6-1.err '\] cp-fork-2[67]: ')" 0
expect "cp's agent ran to its end" is "$(count 15-s6-1.err '\] cp: agent exited ok')" 1
# The first fork, listed: it runs like any Vessel.  The second, not listed:
# purged on request.  cp, not listed now: not purged while a fork of it lives.
vconf cp-fork-26 'exit 0'
vconf q5 'exit 0'
config 1 "$W/s6-1b.json" \
    "$(vessel cp-fork-26 26 "$(runtime_json 1 50)")" \
    "$(vessel q5 28 "$(runtime_json 25 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s6-1b.json" >"$W/out/15-s6-1b.out" 2>"$W/out/15-s6-1b.err" &
BG_WARDEN=$!
for _ in $(seq 300); do
    grep -q '^cp-fork-26: ' "$W/out/15-s6-1b.out" 2>/dev/null && break
    sleep 0.2
done
expect "the listed fork's agent ran to its end" is "$(count 15-s6-1b.err '\] cp-fork-26: agent exited ok')" 1
CP=$(dataset_of 15-s6-1 cp); CP=${CP##*/v-}
sleep 2
ctl 15 st2 "$W/s6-1b.json" status cp-fork-26 --json
expect "the fork's record: open, its last run's agent ok, held counted now" is "$(jget 15 st2 '(d["state"], d["last_run"]["agent"], d["held_at"], d["uid_slot"])')" "('open', 'ok', 'now', 26)"
ctl 15 purge2 "$W/s6-1b.json" purge "$CP"
expect "a purge of cp while its forks live: exit 1" is "$R" 1
expect "not done: a fork of it lives here" is "$(grep -c '"not_done": *"a fork of it' "$W/out/15.purge2" || true)" 1
ctl 15 purge3 "$W/s6-1b.json" purge "$F2"
expect "a purge of the unlisted fork: exit 0" is "$R" 0
expect "done" is "$(jget 15 purge3 'd["done"]')" "True"
ctl 15 purge4 "$W/s6-1b.json" purge "$F2"
expect "asked again: exit 1, nothing left to purge" is "$R" 1
ctl 15 purge5 "$W/s6-1b.json" purge "$F1"
expect "a purge of the listed fork: not done" is "$(grep -c '"not_done": *"a source lists' "$W/out/15.purge5" || true)" 1
# cp was opened for a request and closed, the second fork is purged:
# neither has a record; the two listed Vessels have.
ctl 15 st3 "$W/s6-1b.json" status --json
expect "every record: the two listed Vessels'" is "$(subjects 15 st3)" "cp-fork-26 q5"
ctl 15 st4 "$W/s6-1b.json" status "$F2" --json
expect "the purged fork has no record: exit 1, nothing printed" is "$R $(wc -c <"$W/out/15.st4")" "1 0"
ctl 15 st5 "$W/s6-1b.json" status
expect "status for people: the Warden answers, a line a record" is "$(grep -c '^warden: answering at .*; 2 Vessel(s) on record' "$W/out/15.st5" || true) $(grep -c '^  cp-fork-26: open; Warden 1, epoch [0-9]*; Seal lsn ' "$W/out/15.st5" || true) $(grep -c '^  q5: running; .*held 0 (at the run.s start)' "$W/out/15.st5" || true)" "1 1 1"
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0

say "16. tv is open and idle on node 1; node 2 lists it and is asked to take it over (predict: a claim that is not the holding is not done; the right one is done, and tv is held by node 2; asked again, done before; a Vessel node 2 does not list is not done)"
vconf tv 'exit 0'
vconf q6 'exit 0'
vconf q7 'exit 0'
config 1 "$W/s6-2a.json" \
    "$(vessel tv 29 "$(runtime_json 1 50)")" \
    "$(vessel q6 30 "$(runtime_json 45 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s6-2a.json" >"$W/out/16-s6-2a.out" 2>"$W/out/16-s6-2a.err" &
BG_WARDEN=$!
for _ in $(seq 300); do
    grep -q '^tv: ' "$W/out/16-s6-2a.out" 2>/dev/null && break
    sleep 0.2
done
TV=$(dataset_of 16-s6-2a tv); TV=${TV##*/v-}
TH=""; TE=""
read -r TH TE < <(owner_of 1 "$TV") || true
expect "node 1 holds tv" is "$TH" 1
ctl 16 st1 "$W/s6-2a.json" status tv --json
expect "node 1's record of tv: open, held by node 1, its agent ended ok" is "$(jget 16 st1 '(d["state"], d["holder"], d["last_run"]["agent"])')" "('open', 1, 'ok')"
# Node 2 lists tv (its start there is refused: node 1 holds it) and q7,
# which keeps node 2's Warden running.
config 2 "$W/s6-2b.json" \
    "$(vessel tv 29 "$(runtime_json 1 50)")" \
    "$(vessel q7 31 "$(runtime_json 30 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s6-2b.json" >"$W/out/16-s6-2b.out" 2>"$W/out/16-s6-2b.err" &
BG_WARDEN2=$!
for _ in $(seq 300); do
    grep -q '\] q7: dataset ' "$W/out/16-s6-2b.err" 2>/dev/null && break
    sleep 0.2
done
sleep 2
ctl 16 st2 "$W/s6-2b.json" status tv --json
expect "node 2's record of tv: failed, with why (node 1 holds it)" is "$(jget 16 st2 '(d["state"], "Warden 1" in d["why"], d["holder"])')" "('failed', True, None)"
ctl 16 take0 "$W/s6-2b.json" takeover tv --holder "${TH:-0}" --epoch $(( ${TE:-0} + 7 ))
expect "a claim that is not the holding: exit 1" is "$R" 1
expect "not done" is "$(grep -c '"not_done"' "$W/out/16.take0" || true)" 1
read -r H2 _ < <(owner_of 1 "$TV") || true
expect "node 1 still holds tv" is "${H2:-}" 1
ctl 16 take1 "$W/s6-2b.json" takeover tv --holder "${TH:-0}" --epoch "${TE:-0}"
expect "the holding as read: exit 0" is "$R" 0
expect "done, not before" is "$(jget 16 take1 '(d["done"], d["before"])')" "(True, False)"
read -r H2 _ < <(owner_of 2 "$TV") || true
expect "node 2 holds tv" is "${H2:-}" 2
ctl 16 take2 "$W/s6-2b.json" takeover tv --holder "${TH:-0}" --epoch "${TE:-0}"
expect "asked again: done before" is "$(jget 16 take2 '(d["done"], d["before"])')" "(True, True)"
ctl 16 st3 "$W/s6-2b.json" status tv --json
expect "node 2's record of tv now: held by node 2, open or running" is "$(jget 16 st3 '(d["holder"], d["state"] in ("open", "running"), d["why"])')" "(2, True, '')"
# Node 1 learns it at its next request on tv: refused, and its record says
# who holds tv now.
ctl 16 poke "$W/s6-2a.json" nominate tv
expect "a request on tv at node 1: exit 1" is "$R" 1
ctl 16 st4 "$W/s6-2a.json" status tv --json
expect "node 1's record of tv: fenced, with who holds it" is "$(jget 16 st4 '(d["state"], "Warden 2" in d["why"])')" "('fenced', True)"
ctl 16 take3 "$W/s6-2b.json" takeover "$CP" --holder 1 --epoch 1
expect "a Vessel node 2 does not list: not done" is "$(grep -c '"not_done": *"no source lists' "$W/out/16.take3" || true)" 1
RC=0; wait "$BG_WARDEN2" || RC=$?
BG_WARDEN2=
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0

say "17. a promotion by request: asked while pp's agent runs; asked once it has exited, of a fork that never ran; then of a fork made at pp's newest Seal, after that fork's own agent ran, on a Warden that does not list pp; then pp is listed again (predict: not done while the agent runs; not done for a fork with no Seal of its own; done for the fork at its newest Seal, and done before when asked again; its sibling is not done; the fork's files are adopted when pp is next opened, and its agent runs on them)"
vconf pp 'exit 0'
vconf q8 'exit 0'
config 1 "$W/s6-3a.json" \
    "$(vessel pp 32 "$(runtime_json 8 1000), \"forks\": {\"slots\": [33, 34]}")" \
    "$(vessel q8 35 "$(runtime_json 30 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s6-3a.json" >"$W/out/17-s6-3a.out" 2>"$W/out/17-s6-3a.err" &
BG_WARDEN=$!
for _ in $(seq 300); do
    grep -q '\] pp: dataset ' "$W/out/17-s6-3a.err" 2>/dev/null && break
    sleep 0.2
done
sleep 3
ctl 17 fork1 "$W/s6-3a.json" fork pp
expect "a fork while pp runs: exit 0" is "$R" 0
ctl 17 prom1 "$W/s6-3a.json" promote pp pp-fork-33
expect "its promotion while pp's agent runs: exit 1" is "$R" 1
expect "not done: the agent runs" is "$(grep -c '"not_done": *"the agent of Vessel [0-9a-f]* runs' "$W/out/17.prom1" || true)" 1
for _ in $(seq 300); do
    grep -q '\] pp: agent exited ok' "$W/out/17-s6-3a.err" 2>/dev/null && break
    sleep 0.2
done
sleep 3
ctl 17 prom2 "$W/s6-3a.json" promote pp pp-fork-33
expect "asked once the agent has exited: exit 1" is "$R" 1
# That fork never ran: it has no Seal of its own to promote, which the
# Warden finds before it compares pp's newest Seal with the fork's (pp has
# sealed past it too: that refusal is held by a unit test in field.rs).
expect "not done: the fork has no Seal to promote" is "$(grep -c '"not_done": *"the fork [0-9a-f]* has no Seal that can be promoted' "$W/out/17.prom2" || true)" 1
# A fork at pp's newest Seal: pp takes no Seal after it.
ctl 17 fork2 "$W/s6-3a.json" fork pp
expect "a fork of pp, idle: in slot 34" is "$(jget 17 fork2 'd["forked"]["uid_slot"]')" 34
P2=$(jget 17 fork2 'd["forked"]["child"]')
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0
# The fork's agent runs and seals; pp is not listed and stays as it was.
vconf pp-fork-34 'exit 0'
vconf q9 'exit 0'
config 1 "$W/s6-3b.json" \
    "$(vessel pp-fork-34 34 "$(runtime_json 2 200)")" \
    "$(vessel q9 36 "$(runtime_json 25 1000)")"
env timeout 600 "$BIN/taso-wardend" "$W/s6-3b.json" >"$W/out/17-s6-3b.out" 2>"$W/out/17-s6-3b.err" &
BG_WARDEN=$!
for _ in $(seq 300); do
    grep -q '\] pp-fork-34: agent exited ok' "$W/out/17-s6-3b.err" 2>/dev/null && break
    sleep 0.2
done
sleep 3
expect "the fork's agent ran to its end" is "$(count 17-s6-3b.err '\] pp-fork-34: agent exited ok')" 1
PP=$(dataset_of 17-s6-3a pp); PP=${PP##*/v-}
P1=$(jget 17 fork1 'd["forked"]["child"]')
ctl 17 prom3 "$W/s6-3b.json" promote "$PP" "$P2"
expect "the promotion of the fork at pp's newest Seal: exit 0" is "$R" 0
expect "done, not before" is "$(jget 17 prom3 '(d["done"], d["before"])')" "(True, False)"
ctl 17 prom4 "$W/s6-3b.json" promote "$PP" "$P2"
expect "asked again: done before" is "$(jget 17 prom4 '(d["done"], d["before"])')" "(True, True)"
ctl 17 prom5 "$W/s6-3b.json" promote "$PP" "$P1"
expect "its sibling: exit 1, not done" is "$R $(grep -c '"not_done"' "$W/out/17.prom5" || true)" "1 1"
ctl 17 prom6 "$W/s6-3b.json" promote "$PP" "$PP"
expect "a Vessel that is no fork of pp: not done" is "$(grep -c '"not_done"' "$W/out/17.prom6" || true)" 1
expect "the Warden logged the promotion" is "$(count 17-s6-3b.err "\] $PP: promoted $P2 at Seal lsn [0-9]* on an operator's request")" 1
RC=0; wait "$BG_WARDEN" || RC=$?
BG_WARDEN=
expect "node 1: exit 0" is "$RC" 0
# pp, listed again: the start adopts the fork's files, then its agent runs.
config 1 "$W/s6-3c.json" \
    "$(vessel pp 32 "$(runtime_json 1 50), \"forks\": {\"slots\": [33, 34]}")"
wardend 17-s6-3c 1 "$W/s6-3c.json"
expect "node 1: exit 0" is "$RC" 0
# Adopted where pp was next opened: for the request asked again, or here.
expect "pp adopted the fork's files, once" is "$(cat "$W/out/17-s6-3b.err" "$W/out/17-s6-3c.err" | grep -c ": adopted the files of $P2 at its Seal lsn [0-9]*: the adoption Seal" || true)" 1
expect "pp's agent ran on them to its end" is "$(count 17-s6-3c.err '\] pp: agent exited ok')" 1

# ── Result ──────────────────────────────────────────────────────────

echo
if [[ $FAIL -eq 0 ]]; then
    echo "P4 VERIFY ($MODE) PASS: $PASS checks"
    exit 0
else
    echo "P4 VERIFY ($MODE) FAIL: $FAIL of $((PASS + FAIL)) checks failed; logs in $W/out"
    exit 1
fi
