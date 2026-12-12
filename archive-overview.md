# xdp-bfd — research archive

The measurement and engineering record behind [xdp-bfd](https://github.com/w453y/xdp-bfd).
This branch holds documentation and evidence only; the tool itself lives
on `main`.

It began as a measurement project asking whether software BFD really
cannot hold aggressive timers under load. Every claim here has a packet
capture, a kernel counter or a log behind it, in the directory that makes
the claim.

Three places, and it is worth knowing which is which. The **code** is on
[main](https://github.com/w453y/xdp-bfd). Anything you would read to run
or operate it, including the threat model, the RFC conformance matrix and
the supported kernels, is in the
[wiki](https://github.com/w453y/xdp-bfd/wiki). This branch is the
evidence: the captures, the counters and the runs those documents are
drawn from.

## Start here

| | |
|---|---|
| [writeup.md](writeup.md) | The narrative, start to finish. |
| [reproduction.md](reproduction.md) | How to reproduce every number. |
| [benchmarks/](03-results-frr-hardening/benchmarks/) | The headline figures, the captures they came from, and the tooling that recomputes them. |

## Milestones

In the order they happened.

| | |
|---|---|
| [01-baseline](01-why-software-bfd-flaps/m1-baseline/) | Userspace BFD (FRR bfdd) under stress: the problem, measured. |
| [02-tx-bakeoff](02-transmit-out-of-userspace/m3-tx-bakeoff/) | Five transmit architectures under RT starvation. |
| [03-frr-dataplane](03-results-frr-hardening/m4-frr-dataplane/) | First session driven by stock FRR bfdd over bfddp. |
| [04-hardening](03-results-frr-hardening/m5-hardening/) | Spoofing, GTSM, demux validation. |
| [05-abi-refactor](03-results-frr-hardening/abi-refactor/) | One shared kernel/userspace ABI, and the review pass that followed. |
| [06-multisession](04-from-1-to-8192-sessions/m6-multisession/) | Many sessions on one engine. |
| [07-ipv6](05-ipv6-echo-multihop/m7-ipv6/) | IPv6, one shared key and one fast path. |
| [08-echo](05-ipv6-echo-multihop/m8-echo/) | Echo mode: reflector in XDP, originator in userspace. |
| [09-multihop](05-ipv6-echo-multihop/m9-multihop/) | Multihop (RFC 5883) and per-session minimum TTL. |
| [10-auth](06-demand-auth-restart/m10-auth/) | Authentication (RFC 5880 s6.7): a keyed digest in the driver, and the key chain that feeds it. |
| [11-review-hardening](07-checking-my-own-work/m11-review-hardening/) | Two reviews worked through: a dead-man gate on the fast path, demand-mode path verification, an ABI handshake, and four defects found by tests that were wrong. |
| [12-bare-metal](09-real-hardware/m12-bare-metal/) | The ladder on four bare-metal machines at 1024 sessions: a dead-man bound below the RT throttling period, three ways a starved loop timed out an answered Poll, and a unit that ran the engine below real-time load. |

## Investigations

Questions asked after the fact, each answered with a measurement.

| | |
|---|---|
| [main-loop](07-checking-my-own-work/investigations/main-loop/) | What the userspace loop does per pass. |
| [tick-ladder](07-checking-my-own-work/investigations/tick-ladder/) | What the loop's tick interval costs. |
| [sweep-ladder](07-checking-my-own-work/investigations/sweep-ladder/) | The sweep interval does not set detection latency. |
| [starved-detection](07-checking-my-own-work/investigations/starved-detection/) | Detection under RT starvation, measured from outside. |
| [wedged-ktx](07-checking-my-own-work/investigations/wedged-ktx/) | Kernel-TX carries sessions through a stopped userspace. Closed by m11. |
| [symmetric-ktx](07-checking-my-own-work/investigations/symmetric-ktx/) | Two RX-clocked engines facing each other saturate the link. The pacing gate it proposed was abandoned when the storm failed to reproduce; see m11 section 1. |
| [multi-interface](07-checking-my-own-work/investigations/multi-interface/) | Attaching the fast path to more than one interface. |
| [v6-echo](07-checking-my-own-work/investigations/v6-echo/) | IPv6 echo origination, and the assumption it corrected. |
| [netns-rig](07-checking-my-own-work/investigations/netns-rig/) | Testing the userspace receive path in namespaces. |
| [dp-fuzz](07-checking-my-own-work/investigations/dp-fuzz/) | An out-of-bounds read in the bfddp parser, found by fuzzing. |

## Tools

[tools/](tools/) — the instruments that produced these numbers, the
support-matrix arm runner, and the standalone rigs the test suites
replaced.

## Review

[review/](07-checking-my-own-work/review/) — an outside reviewer's read of the tree, and what
came of it.

## Branding

[branding/](branding/): the repository's social preview image, 1280x640,
for Settings, Social preview on GitHub.

## License

GPL-2.0. See [LICENSE](LICENSE).
