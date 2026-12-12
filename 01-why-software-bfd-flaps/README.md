# Part 1: why does software BFD flap?

Blog: [Building xdp-bfd, part 1](https://w453y.me/writing/xdp-bfd-1-why-software-bfd-flaps/) (2026-07-06)
Milestone: m1 baseline, [m1-baseline/](m1-baseline/), was `milestones/01-baseline` (main commit `d11cd76`, 2026-07-06)
Writeup: [section 1](../writeup.md#1-the-problem), [section 2](../writeup.md#2-measuring-the-folklore), [section 3](../writeup.md#3-first-surprise-the-folklore-is-partly-wrong)

## Question

Does FRR's bfdd hold a 3x10ms session under CPU load on the same host, and if not, why?

## Finding

- Rig: three Ubuntu 26.04 VMs (kernel 7.0, virtio-net) on an isolated Proxmox bridge, FRR 10.5.1, capture on the hypervisor bridge.
- bfdd under the stress-ng ladder: L1 survives; L2 max gap 750 ms; L3 (timer pressure) 44 flaps in 120 s with p99 still 10.16 ms; L4 (4 SCHED_FIFO hogs) p99 287 ms, about 40% of packets never sent.
- A 160-line single-thread daemon held L3 with 0 flaps and 13 ms p99, so userspace is not the problem as a category; bfdd's wakeup path is.
- Under L4 the small daemon failed too: 25 flaps in 60 s, 324 ms max gap. Its own log showed zero timeouts while the peer saw 300 ms of silence, because packets queued in the socket buffer. From here on all timing comes from captures outside the box.

The series and writeup.md agree on every number in this part.

## Since then

- The baseline rig is VMs. Part 9 repeats the comparison on four physical machines; stock bfdd flapped 18,910 times across 957 of 1022 sessions under L4 there.
- The m2 observer files used to sit in `milestones/01-baseline`. They belong to part 2 and are in [02-transmit-out-of-userspace/m2-observer/](../02-transmit-out-of-userspace/m2-observer/).
- The 160-line daemon itself was not committed.

## Evidence

Folder README: [m1-baseline/README.md](m1-baseline/README.md)

6 files. "Was" is the path before the 2026-12-12 restructure, for old links.

| File | Was | Type | Size |
|---|---|---|---|
| [m1-baseline/README.md](m1-baseline/README.md) | `milestones/01-baseline/README.md` | notes | 3.0 KB |
| [m1-baseline/bfd-10ms-stress.pcap](m1-baseline/bfd-10ms-stress.pcap) | `milestones/01-baseline/bfd-10ms-stress.pcap` | capture | 8.0 MB |
| [m1-baseline/bfd-levels234.pcap](m1-baseline/bfd-levels234.pcap) | `milestones/01-baseline/bfd-levels234.pcap` | capture | 8.5 MB |
| [m1-baseline/gaps-234.txt](m1-baseline/gaps-234.txt) | `milestones/01-baseline/gaps-234.txt` | text | 319.4 KB |
| [m1-baseline/gaps-dut.txt](m1-baseline/gaps-dut.txt) | `milestones/01-baseline/gaps-dut.txt` | text | 304.0 KB |
| [m1-baseline/tgaps-234.txt](m1-baseline/tgaps-234.txt) | `milestones/01-baseline/tgaps-234.txt` | text | 1.2 MB |
