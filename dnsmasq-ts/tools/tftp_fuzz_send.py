#!/usr/bin/env python3
# TFTP (RFC 1350) request-parsing fuzz sender for dnsmasq-ts.
#
# Runs inside the client network namespace and fires a deterministic stream of
# corner-case TFTP RRQ/WRQ packets at the dnsmasq TFTP socket on the veth peer,
# so dnsmasq's tftp.c request parser runs on each one.  The daemon is under
# ASan+UBSan; the C test is the oracle.  Deterministic (seeded) so a finding
# replays.
#
# Usage: tftp_fuzz_send.py --host 192.0.2.1 --port 69 --bind 192.0.2.2
#                          --count 400 --seed 0x...
#
# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
# Author: Maxim Menshikov <maxim.menshikov@interpretica.io>
import argparse
import random
import socket
import struct
import sys
import time

RRQ = 1
WRQ = 2


def craft(idx, rng):
    """Build one corner-case TFTP packet, chosen by family idx."""
    fam = idx % 12

    if fam == 0:
        # Honest RRQ for the file the test staged in the tftp root.
        return struct.pack("!H", RRQ) + b"probe.bin\x00octet\x00"
    if fam == 1:
        # RRQ with no NUL terminator on the filename.
        return struct.pack("!H", RRQ) + b"unterminated_filename_no_nul"
    if fam == 2:
        # Directory traversal attempts.
        name = rng.choice([b"../../../../etc/passwd",
                           b"..\\..\\..\\windows",
                           b"/etc/shadow",
                           b"....//....//etc/hosts"])
        return struct.pack("!H", RRQ) + name + b"\x00octet\x00"
    if fam == 3:
        # Very long filename.
        return struct.pack("!H", RRQ) + b"a" * rng.randint(1000, 3000) + \
            b"\x00octet\x00"
    if fam == 4:
        # Bad / unknown opcode.
        return struct.pack("!H", rng.randint(3, 65535)) + \
            b"probe.bin\x00octet\x00"
    if fam == 5:
        # blksize option with pathological values.
        val = rng.choice([b"0", b"-1", b"999999999", b"",
                          b"65536", b"notanumber"])
        return struct.pack("!H", RRQ) + b"probe.bin\x00octet\x00" + \
            b"blksize\x00" + val + b"\x00"
    if fam == 6:
        # tsize / timeout options malformed (no value, no NUL).
        return struct.pack("!H", RRQ) + b"probe.bin\x00octet\x00" + \
            b"tsize\x00" + b"timeout\x00" + b"5"
    if fam == 7:
        # Garbage / missing transfer mode.
        mode = rng.choice([b"", b"OcTeT", b"weirdmode", b"\x01\x02\x03"])
        return struct.pack("!H", RRQ) + b"probe.bin\x00" + mode + b"\x00"
    if fam == 8:
        # Embedded NULs everywhere / only NULs.
        return struct.pack("!H", RRQ) + b"\x00" * rng.randint(1, 40)
    if fam == 9:
        # Truncated: opcode only, or opcode + one byte.
        return struct.pack("!H", RRQ)[:rng.choice([1, 2])] + \
            (b"\x00" if rng.random() < 0.5 else b"")
    if fam == 10:
        # WRQ (write request) variants.
        return struct.pack("!H", WRQ) + b"upload.bin\x00netascii\x00"
    # Random soup after a valid opcode.
    n = rng.randint(1, 300)
    return struct.pack("!H", RRQ) + bytes(rng.randint(0, 255)
                                          for _ in range(n))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=69)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--count", type=int, default=400)
    ap.add_argument("--seed", default="0")
    args = ap.parse_args()

    seed = int(args.seed, 0)
    rng = random.Random(seed)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((args.bind, 0))
    except OSError as e:
        print("bind(%s) failed: %s" % (args.bind, e), file=sys.stderr)
        return 2

    sent = 0
    for i in range(args.count):
        pkt = craft(i, rng)
        try:
            s.sendto(pkt, (args.host, args.port))
            sent += 1
        except OSError:
            pass
        if (i % 32) == 31:
            time.sleep(0.02)

    print("tftp_fuzz_send: sent=%d seed=0x%x" % (sent, seed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
