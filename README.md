# dnsmasq-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for the OpenWrt **dnsmasq** DNS/DHCP/TFTP server (2.93 + OpenWrt patches).

It is an honest, bug-finding suite: tests are designed from the protocol edges,
generate traffic of all types with randomised fields using TE's own TAD
template iterators and random generators, and watch the sanitiser-instrumented
daemon (ASan+UBSan) for memory errors.  The known OpenWrt security patches are
deliberately not used to shape the tests.

## Layout

```
dnsmasq-ts/
  lib/dnsmasq_ts.{c,h}   context, job helpers, daemon bring-up, dig oracle, MI
  prologue.c             builds the dnsmasq-asan binary once for all groups
  dns/
    dns_basic.c          functional smoke: a known-good A query must resolve
  tools/build.sh         builds dnsmasq (ASan+UBSan+DNSSEC) from openwrt-2.93
conf/                    rcf / tester / trc / configurator
scripts/run.sh           dispatcher.sh wrapper
```

## Run

```
./scripts/run.sh guess --cfg=localhost          # host mode
./scripts/run.sh docker guess --cfg=localhost   # docker build image
```

The agent, the dnsmasq source (`DNSMASQ_SRC`) and the build directory
(`DNSMASQ_TS_BUILD`) default to the `~/aob` lab layout; override from the env.
