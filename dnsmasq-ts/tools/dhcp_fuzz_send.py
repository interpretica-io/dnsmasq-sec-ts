#!/usr/bin/env python3
# DHCPv4 (rfc2131) option-parsing fuzz sender for dnsmasq-ts.
#
# Runs inside the client network namespace and fires a deterministic stream of
# corner-case BOOTP/DHCP packets at the dnsmasq DHCP socket on the veth peer,
# so dnsmasq's rfc2131.c option walker runs on each one.  The daemon is under
# ASan+UBSan; the C test is the oracle (a sanitiser report or a death is the
# finding).  Generation is deterministic (seeded) so a finding replays.
#
# Usage: dhcp_fuzz_send.py --host 192.0.2.1 --port 6767 --bind 192.0.2.2
#                          --count 600 --seed 0x...
#
# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
# Author: Maxim Menshikov <maxim.menshikov@interpretica.io>
import argparse
import random
import socket
import struct
import sys

COOKIE = bytes([99, 130, 83, 99])


def bootp_header(rng, flags=0x8000):
    xid = rng.randint(0, 2**32 - 1)
    chaddr = bytes(rng.randint(0, 255) for _ in range(6)) + b"\x00" * 10
    return struct.pack("!BBBBIHHIIII16s64s128s",
                       1, 1, 6, 0,            # op, htype, hlen, hops
                       xid, 0, flags,         # xid, secs, flags
                       0, 0, 0, 0,            # ciaddr, yiaddr, siaddr, giaddr
                       chaddr,
                       b"\x00" * 64,          # sname
                       b"\x00" * 128)         # file


def opt(code, data):
    return bytes([code, len(data)]) + bytes(data)


def craft(idx, rng):
    """Build one corner-case DHCP packet, chosen by family idx."""
    fam = idx % 16
    hdr = bootp_header(rng)
    body = bytearray(COOKIE)

    if fam == 0:
        # Honest DISCOVER baseline.
        body += opt(53, [1])            # DHCP message type = DISCOVER
        body += opt(55, [1, 3, 6, 15])  # parameter request list
        body += bytes([255])
    elif fam == 1:
        # Option length over-states the body (claims more than present).
        body += opt(53, [1])
        body += bytes([55, 40, 1, 3, 6])   # len 40 but only 3 bytes follow
        body += bytes([255])
    elif fam == 2:
        # Truncated right after the cookie: no options, no END.
        pass
    elif fam == 3:
        # Maximal parameter request list.
        body += opt(53, [1])
        body += opt(55, [rng.randint(0, 255) for _ in range(255)])
        body += bytes([255])
    elif fam == 4:
        # Option overload: options 52 says file+sname carry options too.
        body += opt(53, [1])
        body += opt(52, [3])            # overload: both file and sname fields
        body += bytes([255])
    elif fam == 5:
        # Many duplicated options.
        body += opt(53, [1])
        for _ in range(20):
            body += opt(12, b"host")    # repeated hostname
        body += bytes([255])
    elif fam == 6:
        # Corrupt magic cookie.
        body = bytearray([rng.randint(0, 255) for _ in range(4)])
        body += opt(53, [1])
        body += bytes([255])
    elif fam == 7:
        # Pad spam, an early END, then trailing garbage after END.
        body += bytes([0] * 64)
        body += opt(53, [1])
        body += bytes([255])
        body += bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 64)))
    elif fam == 8:
        # Client-id (61) with pathological lengths.
        body += opt(53, [3])
        body += bytes([61, 0])          # zero-length client-id
        body += opt(61, [rng.randint(0, 255) for _ in range(250)])
        body += bytes([255])
    elif fam == 9:
        # Relay agent info (82) with nested sub-options and bad sub-lengths.
        sub = bytes([1, 30]) + b"a" * 4          # sub-opt 1 len 30, 4 bytes
        sub += bytes([2, 200]) + b"b" * 3        # sub-opt 2 len 200, 3 bytes
        body += opt(53, [1])
        body += opt(82, sub)
        body += bytes([255])
    elif fam == 10:
        # Vendor class (60) and user class (77), long.
        body += opt(53, [1])
        body += opt(60, b"X" * rng.randint(1, 250))
        body += opt(77, b"Y" * rng.randint(1, 250))
        body += bytes([255])
    elif fam == 11:
        # Hostname (12) with embedded NULs and dots.
        body += opt(53, [1])
        body += opt(12, b"a\x00b.c\x00." * 8)
        body += bytes([255])
    elif fam == 12:
        # Requested-IP (50) with a wrong length.
        body += opt(53, [1])
        body += bytes([50, 2, 192, 0])  # len 2, should be 4
        body += bytes([255])
    elif fam == 13:
        # Message type (53) invalid value / wrong length.
        body += bytes([53, 2, 99, 0])   # len 2 (should be 1), bad value 99
        body += bytes([255])
    elif fam == 14:
        # Random option soup after the cookie.
        n = rng.randint(1, 200)
        body += bytes(rng.randint(0, 255) for _ in range(n))
    else:
        # Fill the packet with back-to-back short options up to ~900 bytes.
        body += opt(53, [1])
        while len(body) < 900:
            code = rng.randint(1, 254)
            ln = rng.randint(0, 8)
            body += bytes([code, ln]) + bytes(rng.randint(0, 255)
                                              for _ in range(ln))
        body += bytes([255])

    return hdr + bytes(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--count", type=int, default=600)
    ap.add_argument("--seed", default="0")
    args = ap.parse_args()

    seed = int(args.seed, 0)
    rng = random.Random(seed)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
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
        # a light pace so the daemon actually processes each datagram
        if (i % 32) == 31:
            import time
            time.sleep(0.02)

    print("dhcp_fuzz_send: sent=%d seed=0x%x" % (sent, seed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
