# dnsmasq-ts — status (2026-12-08)

An honest TE suite that drives the real OpenWrt dnsmasq (2.93 + OpenWrt
patches) over the wire and tries to find real bugs by generating traffic of
all types with randomised fields, using TE's own TAD template iterators and
random generators.  The daemon under test is built with ASan+UBSan so a memory
error committed while parsing crafted or random traffic is reported.

## Fix branch (proof the findings are fixable)

`~/aob/dnsmasq-src` on lasirena is now a git repo: branch `base` is the
vulnerable OpenWrt 2.93 baseline the suite builds against; branch
`fix/alignment-f1-f2` carries the two alignment fixes (local only, not pushed):

- **startup-align** `network.c` — copy the address into a correctly aligned `union
  all_addr` instead of casting the 4-byte-aligned `sin_addr` member.
- **ecs-align** `edns0.c` — read `source_netmask` at its byte offset, length-bounded,
  instead of casting a packet pointer to `struct subnet_opt *` (also fixes a
  latent OOB read).

Proven before/after on the x86-64 ASan+UBSan build (UBSan reports both
misalignments even where the CPU fixes them up): baseline startup-align=1 hit at startup,
ecs-align=1 hit on a crafted client-subnet query; fixed branch startup-align=0, ecs-align=0, daemon
still answers.  Keep `~/aob/dnsmasq-src` checked out at `base` so the suite's
positive-regression arch-reality tests keep reproducing the crash (= PASS);
building the fix branch flips them to FAILED, which is the regression signal.

## Design principles

- **Honest, not CVE-shaped.** Tests are designed from the DNS/DHCP/TFTP
  protocol edges, not from the known OpenWrt security patches (001–015).  Those
  patches are at most an end-of-run control to prove the suite can catch that
  class.
- **A clean result is a hypothesis, not a conclusion.** The oracle is the
  sanitiser plus liveness and differential correctness; a burst that leaves the
  daemon up and silent is a hypothesis to deepen, not a pass to celebrate.
- **TE generates the traffic.** "All the types, randomised" comes from TAD
  template iterators (`tapi_tad_add_iterator_for`/`_ints`, `arg-sets`/
  `simple-for`) and random field generators (`script:"random"`), fired with
  `tapi_tad_trsend_start` — not from a bespoke fuzzer.

## Done

- `tools/build.sh` builds the dnsmasq binary under test (`dnsmasq-asan`) from
  the `openwrt-2.93` branch, with ASan+UBSan+DNSSEC.
- `lib/dnsmasq_ts.{c,h}` brings up the daemon as a TE job, drives it with the
  reference client `dig` (liveness + differential oracle), and emits MI charts.
- `dns/dns_basic.c` is the functional smoke: a known-good A query against the
  real daemon must resolve correctly and the daemon must stay alive.
- `lib/dnsmasq_dnsgen.{c,h}` is a deterministic (seed + index) corner-case DNS
  generator with 8 families (random, query, labels, compression, header-lies,
  edns, multi-question, truncated); unit-tested on its own under ASan.
- `dns/dns_fuzz.c` fires one family per Tester iteration (all 8 each run,
  1500 datagrams each) via tapi_rpc at the ASan+UBSan daemon; the oracle is the
  sanitiser + job liveness + a post-burst dig. It whitelists the known
  misaligned-access class (charted as `align_ub`) so it keeps hunting for
  spatial/temporal bugs; verdict text is address-scrubbed for TRC matching.

- `dns/dns_arch_reality.c` is the **architecture-true reality proof**: it runs
  the same dnsmasq source, cross-built for each main OpenWrt arch with the
  alignment check trapped, under `qemu-<arch>-static`, and shows the finding
  actually crashes the daemon there (ecs-align on a crafted ECS query; startup-align at startup).
  Built by `tools/build-arch.sh`; skips if the cross toolchain / qemu are
  absent.

**Run status: GREEN 29/29** on lasirena (DNS: prologue + dns_basic + 8 dns_fuzz
+ dns_tcp_fuzz + dns_resp_fuzz + 7 ecs-align arch-reality + 1 startup-align
arch-reality; DHCP: dhcp_fuzz; TFTP: tftp_fuzz; + group epilogues).

- `dhcp/dhcp_fuzz.c` fuzzes the DHCPv4 request parser (rfc2131.c) with 600
  corner-case BOOTP/DHCP packets (option length over/under-runs, option
  overload, duplicate and absurd-length options, bad magic cookie, relay-agent
  sub-option soup, truncation).  The daemon runs as root (DHCP needs a raw
  packet socket) on one end of a veth pair; packets come from a private netns
  so they reach the parser.  Clean — the parser held.
- `tftp/tftp_fuzz.c` fuzzes the TFTP request parser (tftp.c) with 400
  corner-case RRQ/WRQ packets (unterminated filenames, directory traversal,
  long names, bad opcodes, malformed blksize/tsize/timeout options, garbage
  modes, embedded NULs, truncation).  Same netns/root bring-up.  Clean.

Published: suite at `interpretica-io/dnsmasq-sec-ts` (public).  The two fixes
live at `interpretica-io/dnsmasq` branch `fix/alignment-f1-f2`, PR #1 (the
org's `dnsmasq-ts` name was already taken by a colleague's private suite).

- `dns/dns_tcp_fuzz.c` fuzzes the DNS-over-TCP path: the same corner-case
  message generator wrapped in a 2-byte length prefix, with the framing itself
  fuzzed (honest / over- / under-stated / zero / 0xffff length, split body,
  pipelined). Same sanitiser + liveness oracle. Clean at 600 messages.
- `dns/dns_resp_fuzz.c` fuzzes the answer-parsing path (rfc1035.c) via a
  controlled upstream: dnsmasq forwards to a socket the test owns, and the test
  replies with mutated responses (bad/looping compression pointers, lying
  RDLENGTH and ANCOUNT, embedded-name pointers, truncation). Clean at 400
  answered responses — the answer parser held.

**Findings (see FINDINGS.md):** startup-align and ecs-align — misaligned struct-cast reads of
packet/address bytes (`network.c:136` iface_check, `edns0.c:486` ECS parse).
Invisible on x86-64 (CPU fixes it up) but **real crashes on OpenWrt's
deployment arches**, proven under QEMU: **ecs-align (remote, via a crafted EDNS
client-subnet query) crashes dnsmasq on every main arch tested — mips, mipsel,
arm (32-bit) and mips64, mips64el, aarch64, sparc64 (64-bit)**; startup-align (startup,
64-bit, layout-dependent) crashes on mips64.

## Next

- DNS traffic generators (TAD): random payload bursts; qtype/qclass/opcode
  sweeps via iterators; structural edges (label 0..63, name ~255, compression
  pointer chains/loops, many RRs, EDNS OPT); response-path fuzz via a controlled
  upstream (unbound + a TAD responder injecting random/mutated responses).
- DHCPv4/v6 group via native `ndn_dhcp` field iteration/randomisation.
- TFTP group (filenames, blksize, boundaries).

## Notes

- The daemon listens on a high port (no root): bring-up uses `-d -C /dev/null
  --no-resolv --no-hosts --bind-interfaces -z -p <port> --listen-address`.
- `ASAN_OPTIONS` runs with `abort_on_error=0:halt_on_error=0` so one memory
  error does not tear a whole burst down before it is observed; the test reads
  the daemon's stderr for the report and checks the job is still alive.
- CSAP sniffing on loopback has a host caveat (non-loopback source address on
  `lo`): bind the CSAP with `INADDR_ANY`, as in the uhttpd suite.
