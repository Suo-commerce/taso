# Security

## Reporting a vulnerability

Please report a vulnerability by email to **myynti@suocommerce.com**,
not in a public issue. Say what is affected, how to reproduce it, and
what an attacker gains. We confirm that we received it, keep you told
of what we find, and credit you in the fix's release notes unless you
ask us not to.

## Supported versions

Taso is at version 0.1. Fixes go to the newest 0.1 release only.

## What Taso defends, and what it assumes

Read [`docs/architecture.md`](docs/architecture.md) §2 and §10 for the
whole model. In short:

- **An agent is not trusted.** It runs in its own user namespace with no
  capabilities, a read-only root, an empty network namespace, a seccomp
  deny list and, with the shim, Landlock. Escaping its Vessel, reading
  another Vessel's files, or writing a record or an action the Warden
  did not check is a vulnerability.
- **Every socket is its own authentication.** Whoever can open the
  block log's, the coordinator's, the decider's or a sender's socket may
  do what it serves; their modes (0600, in 0700 directories) are the
  protection. Run the coordinator with `--peer` when more than one
  Warden shares it.
- **The host's operator is trusted**, and so are the object store and
  the coordinator's file. Taso detects a pack changed in the store; it
  does not prevent a party with the store's credentials from deleting
  one (`docs/contracts.md` §0.4).
- **What an agent can reach outside its Vessel is the operator's**: a
  writable service or a socket placed in the rootfs is a channel Taso
  does not record (`docs/contracts.md` §0.4, the deployment rule).

The limits Taso states in [`docs/architecture.md`](docs/architecture.md)
§12 and [`docs/contracts.md`](docs/contracts.md) §11.3 are known; a
report that one of them is worse than stated is welcome.
