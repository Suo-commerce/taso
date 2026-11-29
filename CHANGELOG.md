# Changelog

## 0.1.0

The first release. Taso gives each AI agent a Vessel, a filesystem whose
history is recorded, sealed at the end of every turn and shipped to
object storage: a crash puts the Vessel back at its last Seal, and a
lost machine is replaced by rebuilding it from the store, losing only
what was not yet shipped. What Taso is and how it works:
[`docs/architecture.md`](docs/architecture.md); its rules clause by
clause: [`docs/contracts.md`](docs/contracts.md) (rev. 41).

**In this release**

- The block log, `taso-blkd`: every Vessel's blocks in one append-only,
  hash-chained file, served as Linux block devices over ublk; torn tails
  told apart from damage, damage set aside and never dropped; a full
  disk refuses one write and the node goes on.
- The Warden, `taso-wardend`: Vessels and their agents under runc, a
  Seal at every turn's end, packs shipped to a directory or an
  S3-compatible bucket, a Vessel rebuilt from the store on any node.
- The coordinator, in the Warden or as `taso-coordd`: who holds each
  Chronicle and at which epoch; a fenced Warden's agent is told and
  stopped.
- The outbox: an agent's actions recorded, held or released, carried out
  only by the operator's sender ([`docs/relay.md`](docs/relay.md)); a
  reviewer approves, denies or resolves held actions (`taso-ctl`).
- Forks of a Seal and their promotion into the parent.
- Templates: genesis, Candidates checked by verifiers, verdicts, purge at
  a TTL, and `taso-ctl explain` from the accepted records alone.
- One machine (`taso-ctl init`), Docker Compose, and a Kubernetes
  resource definition.

**What it needs**: Linux 6.0 or later with `ublk_drv`, cgroup v2 and
runc, without SELinux (Ubuntu and Debian, for example); the block log's
filesystem mounted `lazytime`; Rust 1.97.0 to build
(`rust-toolchain.toml`).

**Before 1.0** stored formats will change. A changed format refuses the
old one by name; nothing is read differently or migrated.

**Not in this release**: see [`docs/architecture.md`](docs/architecture.md)
§12. Among them: the Seal's p95 at 64 Vessels per node is above its goal
of 50 ms; going back further than the last Seal (the Return) is designed
and not built; logging has no levels or metrics; Kubernetes has no
DaemonSet, RBAC or coordinator manifests.
