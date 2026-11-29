# Taso v0.1 as built

This document describes Taso v0.1 as the code implements it. Every
rule, number and format here was read in the module named beside it
(paths are under `crates/taso-warden/src/` unless they name another
crate). Where this document and a module disagree, the module is right
and this document has a bug. It is updated in the same branch as any
change that makes it untrue.

The contracts between the Warden, the coordinator and the store, clause
by clause, are in [`contracts.md`](contracts.md). The sender's contract
is [`relay.md`](relay.md). The design history (the v0.4 primitives, the
v1.0 build plan, the block log plan and the amendments made while
building) is in [`history/`](history/).

## 1. What v0.1 is

Taso gives each agent a **Vessel**: an ext4 filesystem the agent works
in, and a **Chronicle**, the append-only, hash-chained history of that
Vessel. At the end of each agent turn the Warden takes a **Seal**: a
frozen image of the filesystem, recorded in the Chronicle and shipped
to object storage. A crash or a stop puts the Vessel back at its last
Seal. A lost machine is replaced by rebuilding the Vessel from the
store on another one.

A Vessel can be **forked** from one of its Seals; the fork's changes
reach the parent only if the parent **promotes** it. What an agent wants
to do outside its Vessel (send a mail, call an API) is recorded in an
**outbox** and carried out by a sender of the operator's, never by
Taso.

A node runs:

| Process | What it does | Code |
| --- | --- | --- |
| `taso-blkd` | The block log: one append-only file holding every Vessel's blocks, served as Linux block devices over ublk | `crates/taso-blk` |
| `taso-wardend` | The Warden: runs the node's Vessels, their agents under runc, their Chronicles, Seals, shipping and outbox | `crates/taso-warden/src/daemon.rs` |
| the coordinator | Who holds each Chronicle, at which epoch, and its accepted head; the contract records of Templates. In the Warden's process, or on its own as `taso-coordd` | `coordinator.rs`, `coordsrv.rs` |
| an agent | The operator's program, one container per Vessel run | (not Taso) |
| a sender | The operator's program that carries out released actions and reports their outcomes | (not Taso; [`relay.md`](relay.md)) |

Command-line tools: `taso-ctl` (set up a host, status, the held-action
review, `resolve`, `explain`, `block-log pair`), `taso-logcheck` (read a
Chronicle's records), `taso-genesis` (make a Template from a directory),
`taso-decide` and `taso-policy` (verdicts on Candidates), `taso-sim` (a
test agent).

The supported host is Linux without SELinux, with cgroup v2, `runc` and
the `ublk_drv` module (`daemon.rs`, `refuse_selinux`; `taso-ctl init`).

## 2. Processes and sockets

Every socket is a Unix socket. The socket is the authentication: who can
open it may do what it serves.

| Socket | Who listens | Who connects | Mode | Serves |
| --- | --- | --- | --- | --- |
| block log, `storage.blk.socket` | `taso-blkd` | the Warden | 0600 | one command per line (`taso-blkd.rs`) |
| coordinator, `coordinator.remote` | `taso-coordd` | Wardens | 0600, or 0660 to `--socket-group` | the coordinator, wire version 5 (`coordsrv.rs`) |
| agent, `/run/taso/field.sock` inside the Vessel (`<run_dir>/v-<id>/field.sock` on the host) | the Warden | the Vessel's agent | owned by the Vessel's mapped root | the Field protocol, version 2: Hello, Effect, Transcript, TurnEnd, Fork, Promote, Result, Nominate (`field.rs`, `taso-field`) |
| sender, `<run_dir>/senders/<id>.sock` | the Warden | the operator's sender | 0600, never mounted into the Vessel | the Field protocol: Hello, Open, Outcome |
| decider, `decider.socket` (default `<run_dir>/decide/decide.sock`) | the Warden | the operator's reviewer | 0600 in a 0700 directory | decider protocol version 4: Pending, Verdict, Proposals, Approve, Deny, Resolve (`decidesrv.rs`, `taso-core/src/decider.rs`) |

A request on the wrong one of a Vessel's two sockets is refused
(`NotOnThisSocket`) and records nothing (`field.rs`). `taso-coordd
--peer UID=WARDEN` binds each connecting uid to one Warden id; without
it the coordinator's socket is unauthenticated (`taso-coordd.rs`).

**Stopping.** SIGTERM or SIGINT asks `taso-wardend` to stop every agent
(its container killed), wait for each run and exit; a second signal is a
crash (`taso-wardend.rs`). That is no safer than a crash: every step is
durable before it is answered, and a start recovers what was in flight.
`taso-blkd` on SIGTERM stops every device, writes its checkpoint and
exits; it refuses while a device is in use and tries again every 250 ms
(`taso-blkd.rs`).

## 3. The block log

`taso-blkd LOG SOCKET` serves branches of one store as block devices
(`taso-blkd.rs`, `store.rs`).

**The file.** A 64-byte header, then records:

```text
header   magic "TASOBLK4" | version u32 (4) | flags u32 | log id [16] | flush key [16] | checksum [16]
record   magic u32 "TBLK" | len u32 | kind u8 | body | hash [32]
         hash = BLAKE3(previous record's hash || kind || len || body), seeded from the header
```

The log id is random, made with the log and kept by compaction. A header
with a bad checksum, a version above 4, an unknown flag, or one of the
older formats (`TASOBLK1` to `3`) is refused. Record kinds: `Write`
(block data; the map points into it, so the log is the only copy),
`Discard`, the map operations (`RootSeal`, `Fork`, `Seal`, `DropBranch`,
`DropSeal`, `Reset`, `Unseal`), `Name`, and `Flush`, which ends a
**group**. A compacted log may also begin with `Data` and `Base`
records.

**Durability.** `Flush` appends a Flush record and calls `fdatasync`
once: everything before it is durable. A Seal record is always followed
by a flush. A Flush record names the newest durable end and carries a
check keyed from the header, so an agent cannot plant a Flush's image in
its own blocks (`store.rs`).

**Recovery.** An open replays the log from the last checkpoint and
verifies every record. At the first record that does not verify:

- if no later Flush says that point was already durable, it is a torn
  tail: the file is cut back to the last verified Flush;
- if a later Flush says it was durable, it is damage: everything from
  the last verified Flush to the end of the records (at least to the end
  of the last Flush record found past the damage) is copied to
  `<log>.damaged-<offset>`, synced, and only then cut. If the copy
  cannot be made, the open is refused and the log left whole.

The zeros after the last record are the reserve (below), never counted
as cut or set aside. A record of a kind this version does not know is
refused, not cut (`StoreError::UnknownKind`).

**Layers.** A branch is a writable layer; a Seal is a frozen one. A
branch has an optional name (the Warden uses the dataset name, see §4);
a Seal has an optional tag of up to 64 bytes (the Warden puts the Seal
record's lsn and hash there). `fork` makes a branch on a Seal; `fold`
merges a Seal into the one above it; `export` writes the blocks that
differ between two Seals as a stream (`TASOBLKX`), and `import` applies
one to a clean branch, verifying as it goes.

**Devices.** A device exists only while a branch is attached
(`attach`/`detach`): 4 KiB blocks, a volatile write cache and FUA
advertised, discard and write-zeroes become `Discard`. All devices share
one store behind one lock.

**`--durable-at`.** `fua` is the default: a FUA write is answered once
appended, every flush still syncs. `flush` answers both only after a
sync (the plain block-device contract). `seal` answers both at once and
only a Seal syncs; it is right only where the Warden owns the device.

**Room on a full disk.** The file is kept written with zeros and synced
64 MiB past its tail (PostgreSQL's `wal_init_zero` way). A write that
does not fit is refused alone, and the store goes on; the last 64 KiB
are held back for the records that close a group or a Seal, so a Seal
still closes on a full disk (`store.rs`, `RESERVE`, `HELD_BACK`).

**Checkpoints and compaction.** `<log>.ckpt` holds the map at a durable
point, so an open replays only what follows; it is written on `quit`,
on `checkpoint`, and every 256 MiB of log growth by default. `compact`
writes a new log with only the live blocks and swaps it in, keeping layer
ids, names, tags and the log id; with `--compact-pct N` it runs by
itself.

**Host rule.** Mount the filesystem that holds the log with `lazytime`.
Under `relatime` a write that updates the file's modification time waits
for the host filesystem's journal while it holds the store lock, and
every Vessel on the node waits with it (`scripts/p5-node.sh check`).

## 4. A Vessel's history

### Vessels, datasets and identity

A Vessel's id is `vessel_id(namespace, subject)`, 16 bytes
(`taso-core/src/record.rs`). Its dataset is the block-log branch named
`<root>/v-<id hex>`, mounted under `storage.blk.mounts`. Its filesystem
is ext4 made **without a journal** (`mkfs.ext4 -O ^has_journal`): the
Chronicle is its journal and the Seal its recovery point, and a crashed
Vessel is never mounted as it was (`blk.rs`, `System::mkfs`). Host
mounts are `nosuid,nodev` (`blk.rs`, `HOST_MOUNT_RW`, `HOST_MOUNT_RO`).

### Records

Every record has an envelope, `(chronicle, branch, epoch, stream, lsn,
prev, payload_hash)` and its hash, BLAKE3 in derive-key mode under
`taso.chronicle.record.v1`; the payload's hash is under
`taso.chronicle.payload.v2` (`taso-core/src/envelope.rs`). The epoch is
inside the record's hash, so a fenced Warden's record at the same lsn is
a different record.

Streams: `Fs`, `Db`, `Transcript` (state, cut by Seals), `Effect` and
`Ctl` (never reverted). Payload kinds (`record.rs`, `Payload`): Seal,
Group, Intent, Outcome, Raw, Lineage (lsn 1 of every Chronicle: born
from the void, a fork, a succession or a Template), Succession, Gap,
FsShipped, Checkpoint, Promotion, Contract (the records of §9), and two
reserved inbox kinds (Task, Taken).

### Append

A record is written to the Vessel's local **segment** and fsynced, then
accepted by the coordinator with a compare-and-set on the head
(`chronicle.rs`). A refusal cuts the frame and fences the Chronicle: this
Warden may not write to it again. A failure whose outcome is unknown
keeps the frame and poisons the Chronicle until it is reopened; recovery
against the coordinator's head settles it either way.

Segments are files of up to 64 MiB (`TASOSEG\0`, version 1;
`segment.rs`, `chronicle.rs`, `SEGMENT_MAX`); a frame's payload is at
most 64 MiB.

### How a Seal is made

1. The agent sends `TurnEnd { turn }` on its socket, saying the turn is
   quiescent. Turns start at 1 and rise; turn 0 is the birth Seal, which
   every Vessel takes before its agent first runs (`field.rs`,
   `vessel.rs`).
2. The Warden builds the Seal record (stream `Ctl`), whose hash is known
   before anything is written.
3. Side by side: the record's frame is written and synced into the
   segment, and the layer is made: the Vessel's ext4 is frozen
   (`fsfreeze`), the branch is sealed in the block log with the record's
   lsn and hash as its tag (`chronicle.rs`, `seal_made`; `blk.rs`,
   `snapshot`).
4. If the agent's databases are watched for quiescence, they are checked
   again; if one moved, the layer is destroyed and no Seal exists
   (`field.rs`, `quiesce.rs`).
5. Side by side: the filesystem is thawed, and the coordinator accepts
   the record. **A layer is a Seal only once its record is accepted.** A
   crash before that leaves a frame the coordinator never accepted, which
   the next open cuts, and at most an orphan layer, which it destroys.
6. The `TurnEnd` reply goes back to the agent.
7. After the reply and before the next request, the Seal is
   **published**: shipped and anchored (below). A failed publish does not
   undo the Seal; it is counted, and the next publish ships from the last
   one that succeeded.

The spans the bench reports (`seal.freeze`, `seal.log`, `seal.snapshot`,
`seal.frame`, `seal.thaw`, `seal.total`) are these steps.

### Shipping: packs and the shipped anchor

What is accepted and not yet shipped leaves the node as one **pack** per
Seal: the log frames since the last pack and, for a Seal, its filesystem
stream (`pack.rs`). A pack is `TASOPAK\0`, version 2, with a log digest
(so a chain can be verified without reading its filesystem stream) and a
trailer hash. Its key is derived from its contents,
`<prefix>/<chronicle hex>/pack/<end>-<base>-<fs to or 0>`, so two writers
can only collide on the same records.

A Seal's filesystem section is used only once an **FsShipped** record in
the chain names it, with the stream's length and BLAKE3. The first
section of a Vessel starts from what its Lineage says it was born from
(nothing, or the parent's Seal); each later one from the previous shipped
Seal. After the put, the coordinator's **shipped anchor** is advanced to
the shipped position. A reader verifies a chain of packs against the
anchor; without one a chain only proves it is self-consistent.

The object store is a local directory or an S3-compatible bucket. An S3
download is read in pieces of 64 MiB, each given 120 s and three more
tries; an object changed or deleted while it is read ends the read
(`s3.rs`).

### Checkpoints, pruning and retention

After a Seal is published the Warden appends a **Checkpoint** record,
carrying what readers need from the records before it, and removes the
oldest closed segment files that are all at or below the shipped anchor,
keeping the newest two (`chronicle.rs`). The full history stays in the
packs. Of each Vessel's Seal layers, the newest `storage.blk.local_seals`
(16 by default, at least 4) stay on the node; older ones are folded into
the next once shipped (`daemon.rs`, `StorageConf`).

### Starting a Vessel

Each start (`daemon.rs`, module docs, "One Vessel"):

1. **Find it**: born from the void if the coordinator does not know it;
   opened if this node has its state; rebuilt from the store if not. A
   Vessel another Warden holds is taken over only on an operator's
   one-shot instruction (§8).
2. **Settle**: a Vessel with no Seal takes its birth Seal; then its
   branch is reset to the last Seal, so a restart begins from exactly
   what a rebirth elsewhere would. A Vessel whose files are behind its
   log is rebuilt from the store on the same node first.
3. **Publish** a Seal a crash left unpublished.
4. **Open the outbox**, which reconciles (§6), and finish a promotion
   whose files are not yet adopted (§7).
5. **Bind the sockets** and run the agent under runc (§10).
6. **Serve** both sockets until the agent exits, publishing each Seal.
   Every 60 s the Warden asks the coordinator who holds the Vessel; if
   another Warden does, the agent is stopped and not started again here
   until the Vessel is listed again (`daemon.rs`, `OWNERSHIP_EVERY`). An
   agent whose request is refused because the Vessel was fenced is told
   so in its reply, and stopped 2 s later if it has not exited
   (`daemon.rs`, `FENCED_GRACE`).

## 5. The coordinator

The coordinator decides which head of each Chronicle is accepted, and
who may write it (`coordinator.rs`). It runs on `redb`; one process holds
its file. Per Chronicle it keeps the ownership `{ epoch, holder,
sealed_prefix }`, the accepted head `{ lsn, hash, epoch }` and the
shipped anchor. Record bodies are never here.

- **Append** is a compare-and-set on the head: the envelope must verify,
  its lsn be one past the head, its epoch and holder the current ones.
  `append_batch` accepts several records all or none.
- **Ownership** moves only with `transfer_if`: a new holder names the
  holder and epoch it read, and the epoch rises. The unconditional
  transfer is not served on the wire (`coordsrv.rs`).
- **Group commit.** Concurrent writes share one transaction and one
  fsync; each is still checked on its own against the state before it.
  A group that fails to commit answers every accepted request "outcome
  unknown", never a refusal.
- **The coordinator log** holds the contract records (§9). Every
  operation that changes it is journalled with every answer the store
  gave while it ran; an open replays the journal and checks that each
  operation gives the answer it gave the first time (`coordjournal.rs`).
  The journal is not compacted in v0.1.
- **Obligations.** From each append's `Effect` records the coordinator
  counts the Chronicle's open obligations: actions released and not yet
  answered. A Chronicle with any cannot be sanctioned or purged.
- **Generation.** The database carries generation 3; an older one is
  refused at open, not converted.
- **Over a socket**, a lost answer is "outcome unknown": the client
  reconnects on the next call and never re-sends on its own
  (`coordsrv.rs`). Across nodes the socket is forwarded (for example
  over ssh); there is no network transport of its own.

## 6. The outbox

An agent declares an action with `Effect` (provider, the exact request
bytes, footprint, retry policy, consequence; at most 1 MiB). Taso records
it and answers *released* or *held*; it never sends anything
(`ledger.rs`, `effects.rs`).

- **Released**: the Intent and `DispatchAuthorized` are written in one
  write, one fsync and one compare-and-set. Before a released action is
  listed to the sender, the ledger is shipped and the shipped anchor
  advanced; if that fails the action is closed `ConfirmedNotApplied`
  ("ledger not shipped"). So every node that takes the Vessel over finds
  the authorization of anything that may have been sent.
- **Held**: the Intent is recorded `Proposed`. A held action is no
  obligation and is never released by the Vessel itself.
- **Which:** `"effects": "hold" | "dispatch"` in the Vessel's entry or
  the node's default; without either, a fork holds and anything else
  releases (`effects.rs`, `Mode::of`). `taso-ctl init` writes `"hold"`.
- **The sender** lists released actions with `Open` and reports
  `Applied`, `NotApplied` or `Unknown` with `Outcome`, on the sender
  socket ([`relay.md`](relay.md)).
- **Effect authority.** An `Unknown` outcome on an action with a barrier
  withholds the Vessel's further actions until it is answered. On every
  open, the ledger reconciles: an action never authorized is closed as
  not applied; one authorized or unknown stays open until answered.
- **Bounds.** A Vessel's outbox holds at most 8 MiB of actions whose
  outcome is not final; a new action past it is refused
  (`effects.rs`, `MAX_OUTBOX`). The transcript between two Seals is at
  most 1 GiB (`field.rs`).

**The reviewer**, on the decider socket (`decidesrv.rs`; `taso-ctl
proposals`, `approve`, `deny`, `resolve`):

| Request | Does | Refused when |
| --- | --- | --- |
| `Proposals { vessel }` | lists held actions with their exact request bytes; records nothing | the Warden cannot answer for the Vessel |
| `Approve { vessel, op }` | records `DispatchAuthorized` on the same op, ships it, then answers; the sender finds it on `Open` | not held, not covered by the last Seal, the Vessel not running, an earlier action unresolved, or the ship failed (then closed as not applied) |
| `Deny { vessel, op, reason }` | closes it `ConfirmedNotApplied` with the reason, which the agent reads | not held |
| `Resolve { vessel, op, answer, reason }` | records an operator's answer (`applied`, `not-applied`, or `unknown`: `AcceptedUnknown`, never sent or asked about again) for an open action, with the caller's uid as actor; closes the obligation and restores authority | not an open action, no reason, or the Vessel not running |

Each, asked again with the same words, answers the same with `before`
set and writes nothing. The Warden's log names the caller's uid and pid.
A reason is at most 1 KiB.

## 7. Forks and merges

**Forks.** A Vessel's entry may give its agent fork slots, `"forks":
{"slots": [...]}`. The agent's `Fork { at }` takes the first slot no
child of this Vessel has taken, so the list is also the quota
(`daemon.rs`, `ForksConf`). The child:

- is named `<subject>-fork-<slot>`, in the parent's namespace, and runs
  in its own uid slot;
- is forked only from a **shipped** Seal of the parent, so it can be
  rebuilt from the store;
- starts as a block-log branch of that Seal (instant, nothing copied),
  over the parent's files through an idmapped `/work`;
- holds its actions, is never restarted, and may not fork.

Its slot stays taken after it ends (a fork slot is never given twice).
The Warden logs a fork's slot and host uid range when it is made and
when its run ends, and `taso-ctl status` lists every slot and whose it
is. A fork is rebuilt only where its parent's Seal is (its parent's
node, or a node its parent was rebuilt on); elsewhere its rebirth is
refused before anything changes. A new Warden does not list the
Field-made children of the one before it; their datasets, logs and slots
stay, and the parent can still promote one.

**Merges.** The parent agent's `Promote { child, at }`, or the operator's
`"promote"` entry at start, merges a child at one of its Seals
(`effects.rs`, `promote`; `field.rs`). Refused, and nothing recorded,
when:

- the child is not this Vessel's fork;
- the parent has sealed again since the fork;
- the parent already promoted a child there;
- the child still waits for its sender's answers;
- the adopted actions would overfill the parent's outbox;
- the parent's ledger cannot be shipped first.

The Promotion record is written and the child's held actions are
adopted: held again in a parent that holds, released at once in one that
dispatches. Before the parent's agent runs again, the child's blocks
since the fork Seal become the parent's **adoption Seal**, so the agent
continues on the child's files (`vessel.rs`, `adopt_files`). A promotion
asked for over the Field ends the run, and the Vessel is started again at
once for this (`daemon.rs`, `run_vessel_until`).

**A fork waiting for its sender.** A fork whose agent exited while an
approved action has no outcome keeps its sender socket served until each
is answered. After a Warden restart such a fork is run again for its
sender only, with no agent (`daemon.rs`, `reopen_waiting_forks`).

## 8. Moving a Vessel

- **Rebirth** (`rebirth.rs`): a node without the Vessel's state rebuilds
  it from the store: it takes ownership first (so a live previous holder
  can no longer move the shipped anchor), reads the packs up to the
  anchor, imports the filesystem sections into a branch, and writes a
  **Gap** record for any accepted records past the anchor it does not
  have. History is never rewritten.
- **Takeover**: a Vessel another Warden holds is taken only on the
  operator's instruction naming that holder and epoch:
  `"takeover": {"holder": H, "epoch": E}` in the entry, `--takeover
  subject=H@E` for one run, or `spec.takeover` on Kubernetes. A start
  without it is refused with a line naming the holder and epoch. The
  instruction is one-shot: once the epoch has moved it no longer matches
  and refuses itself (`daemon.rs`, `decide`). A takeover onto this node's
  old state of the Vessel opens it only if that state holds the
  coordinator's head and is not behind; otherwise it is rebuilt from the
  store before the other Warden is fenced.
- **Fencing**: the old holder's next append is refused, which fences its
  Chronicle; its agent is told in that request's reply and stopped 2 s
  later if it has not exited, and its ownership check (every 60 s) stops
  it at once.
- **Rebuilt here**: a Vessel this Warden holds whose files are behind its
  log is rebuilt from the store on the same node, at once (`rebirth.rs`;
  [`contracts.md`](contracts.md), D99).
- **The block log's identity**: the Warden records the id of the log it
  serves on; on a log of another id that holds its Vessels it does not
  start (`taso-ctl block-log pair` re-pairs, and every Vessel is then
  rebuilt from the store).

## 9. Templates, verification, sanctions and purge

A **Template** is a Vessel image others are born from. These parts are
specified in [`contracts.md`](contracts.md) (rev. 41) and recorded as
contract records in the coordinator log, each with a logical id so that
at most one record per row is ever accepted
(`taso-core/src/contract.rs`, `taso-core/src/coordlog.rs`):

- **Genesis** (`taso-genesis`, `genesis.rs`): a Template from a
  directory or a sealed source, walked and classified (`classify.rs`).
- **Candidates and verification** (`nominate.rs`, `attempt.rs`,
  `verify.rs`): an agent's `Nominate` proposes one of its Seals; verifier
  Templates run against it under runc, each attempt recorded.
- **Verdicts** (`verdict.rs`; `taso-decide`, `taso-policy`): a reviewer
  on the decider socket commits a Candidate to a Template, holds it or
  refuses it.
- **Purge** (`purge.rs`): at a Vessel's TTL, or by its sanction loop; the
  replacement is accepted before the original is deleted.
- **Reclamation** (`reclaim.rs`): content objects no record holds are
  claimed, deleted and quarantined.
- **Explain** (`taso-ctl <config> explain <id>`, `explain.rs`): every
  decision about a Vessel, Template or Candidate rebuilt from the
  accepted records alone, and checked against the store.

## 10. Isolation

Each agent runs under runc (`runtime.rs`):

- **Its own user namespace.** Root inside maps to the host range
  `host_uid_base + slot·65536`, 65536 ids; no capabilities;
  `noNewPrivileges`. Two Vessels on a node never share a slot.
- **Its own pid, ipc, uts, mount, cgroup and network namespaces.** The
  network namespace is empty; the only way out is the agent socket.
- **A read-only root filesystem.** Writable: `/work` (the dataset,
  `nosuid,nodev`) and `/tmp` (tmpfs). Nothing of the host's `/sys`.
- **No host environment**: `PATH`, `HOME=/work` and `TASO_FIELD` only.
- **seccomp**: default allow, with a deny list (namespaces and mounts,
  kernel modules, BPF, ptrace and cross-process memory, keyring, clock,
  reboot) and no new namespace however asked.
- **Landlock**, when the Vessel uses the shim (`taso-landlock`): writes
  only to `/work` and `/tmp`.
- **Limits**: memory and processes are unlimited unless the node's or
  the Vessel's runtime sets them; the agent's out-of-memory score is 0,
  and Taso's own daemons mark themselves -1000.
- The bundle's `config.json` is 0600 in a 0700 directory; received
  streams are spooled 0600 (`runtime.rs`, `blk.rs`).

On Kubernetes (`source_kube.rs`) the Warden lists the Vessel resources
naming its node every 2 s and checks each against the node's config:
what a resource asks beyond it is refused, never clamped. Only the CRD
ships (`deploy/k8s/vessel-crd.yaml`).

## 11. Formats and versions

| What | Where it lives | Version | Code |
| --- | --- | --- | --- |
| block log header | the log file | `TASOBLK4`, format 4 | `taso-blk/src/store.rs` |
| block log checkpoint | `<log>.ckpt` | `TASOCKP2` | `store.rs` |
| export stream | spool files | `TASOBLKX` | `store.rs` |
| record hashes | in every record | `taso.chronicle.record.v1`, payload `taso.chronicle.payload.v2` | `taso-core/src/envelope.rs` |
| segment | `<state_dir>/…` | `TASOSEG\0`, version 1 | `segment.rs` |
| Warden state directory | `state_dir` | generation 3 | `daemon.rs`, `STATE_GENERATION` |
| pack | the object store | `TASOPAK\0`, version 2 | `pack.rs` |
| coordinator database | `coord.redb` | generation 3 | `coordinator.rs`, `GENERATION` |
| coordinator wire | the coordinator socket | 5 | `coordsrv.rs`, `WIRE_VERSION` |
| Field protocol | agent and sender sockets | 2 | `taso-field/src/protocol.rs` |
| decider protocol | decider socket | 4 | `taso-core/src/decider.rs` |
| Template artifact | the object store | `TASOART\0`, version 1 | `artifact.rs` |
| manifest | the object store | 1 | `classify.rs` |

Every stored format refuses a version it does not know; none is
converted. Changing a record's encoding means a new hash domain
(`taso-core/src/canon.rs`). Formats will change before 1.0, each change
refusing the old format by name.

**Test hooks.** The failpoints (`TASO_FAILPOINT`), the lost reply
(`TASO_LOSE_REPLY`) and the crash harness's holds are read only by a
build with the `test-hooks` feature, as the release gate builds them; a
release build ignores such a variable and says so once (`hooks.rs`;
the holds, `taso-core/src/hold.rs`, also in `taso-blkd`).

## 12. Not in v0.1

- **Seal speed at many Vessels.** At 64 Vessels per node the Seal's p95
  is 70–87 ms on the test machine (the goal is 50). All devices share one
  store lock in `taso-blkd`.
- **The Navigator is not enforced.** `Vessel::navigate` (whether a Seal
  can be resumed from, given what it knows of its effects) has no
  production caller; rebirth and rollback do not consult it.
- **Going back further than the last Seal** (the Return) is designed and
  not built.
- **The coordinator journal is not compacted**, and is replayed whole at
  every open.
- **Whole-log reads**: `Result`, `Open` and a session's start read a
  Vessel's whole local log.
- **No idempotency key on an action.** A lost reply, or a turn run again
  after a crash, can release the same request twice; the sender's retry
  policy is the protection ([`relay.md`](relay.md)).
- **Logging** is lines on stderr, without timestamps or levels; no
  metrics.
- **Kubernetes**: no DaemonSet, RBAC or coordinator manifests; the list
  is polled, not watched; `status.epoch`, `status.lastSeal` and
  `status.shippedAnchor` are not written.
- **A fork is rebuilt only where its parent's Seal is**; a new Warden
  does not list the previous one's Field-made children; a fork slot is
  never freed.
- **Successions** from a config entry.
- **The coordinator across nodes** is a forwarded Unix socket.
- **Hosts with SELinux** are refused.
- **The Landlock shim** lets the agent write only `/work`, `/tmp` and six
  device files (`/dev/null`, `zero`, `full`, `random`, `urandom`,
  `tty`), so terminal tools (`/dev/ptmx`, `/dev/pts`) and POSIX shared
  memory (`/dev/shm`) fail under it (`taso-landlock`).
- **Open questions**: whether a second Warden is trusted; whether
  `--durable-at fua` stays `taso-blkd`'s own default.
