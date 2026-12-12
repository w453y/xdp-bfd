# reproduction.md against main, December 2026

[reproduction.md](reproduction.md) describes the VM testbed as of the auth milestone (2026-09-10). This note lists the lines that no longer match `main` (checked at f4acc81, 2026-12-12). The original file is unchanged; read the two side by side.

| reproduction.md | What it says | On `main` now |
|---|---|---|
| [section 5](reproduction.md#5-building-and-running-xdp-bfd), build commands | `make` builds `bfd_xdp.o` and the loader; `make bfd_tx` builds the daemon. | `make` builds `bfd_xdp.o`, `bfd_tx` and `bfd_loader` together (`all: abi-check bfd_xdp.o bfd_loader bfd_tx`). `make check-host` runs the unit suites without root. |
| section 5, `asm/types.h` | The Makefile's `-I/usr/include/x86_64-linux-gnu` handles it; adjust for other architectures. | The Makefile finds the multiarch triple itself, from `dpkg-architecture` or `gcc -dumpmachine`. Nothing to adjust. |
| section 5, packages | clang, llvm, libbpf-dev, bpftool, make, gcc. | The `main` README and the wiki ask for clang 17 or newer. |
| [section 1](reproduction.md#1-topology), kernel | ">= 6.12 or so". | The wiki's Requirements page says Linux 6.1 or newer. |
| [section 7](reproduction.md#7-authentication-rfc-5880-s67), bfdd | Build bfdd from `bfddp-auth-lifetimes` on the fork. | That branch was submitted as [FRRouting/frr PR 23331](https://github.com/FRRouting/frr/pull/23331), listed in [06-demand-auth-restart/m10-auth/README.md](06-demand-auth-restart/m10-auth/README.md). On `main` the engine declares authentication to bfdd on connect (#29, 5b8e73f). The `main` README says FRR 10.7 and older do not pass keys to the data plane. |
| auth, packet sizes | Simple password is auth type 1 and 35-byte packets. | 35 bytes holds only for an 8-byte password: 24 bytes of header, 3 of auth header, 8 of password. The 16-byte example key in the same section gives 43 bytes. |
| auth, source port | A per-slot port in 65472-65535 shows the fast path is signing. | `BFD_SRC_PORT` is `65536 - BFD_MAX_SESSIONS`, so 64512-65535 at the default of 1024 sessions, and lower with `--max-sessions`. The range moved into the RFC 5881 range in b413644 and grew with the session count in a559553. |
| [section 6](reproduction.md#6-frr-integration-distributed-bfd), transport | `unixc:` fails on FRR <= 10.5.x; fixed in #22621, so builds from master after that merge can use it. | The failure covers every release from 9.0.5 through 10.7.1, not only <= 10.5.x. #22621 is on master only, so any released FRR needs TCP (df8915e). |

Not checked here: the VM images, libvirt definitions and stress-ng versions in sections 1 to 4. They describe the testbed as it was and were not rebuilt.
