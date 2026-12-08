/** @file
 * @brief DNS Group — response-path fuzz via a controlled, mutating upstream
 *
 * dnsmasq's answer-parsing path (@c rfc1035.c: name extraction, compression
 * pointers, RR walking, cache insertion) is historically the richest source of
 * bugs, and it only runs on data that comes back from @e upstream.  This test
 * reaches it by making the test itself the upstream: dnsmasq is started with
 * @c --server=127.0.0.1#<upport> and no local answer, the test binds that port,
 * and for every forwarded query it crafts a @e mutated response (echoing the
 * transaction id and question so dnsmasq accepts it, then a corner-case answer
 * section) and sends it back.  dnsmasq then parses our response.
 *
 * The answer mutations (deterministic by index) aim at the classic answer-path
 * hazards: compression pointers that are backward, forward, out of bounds or
 * self-looping; a lying RDLENGTH (over/zero); a lying ANCOUNT; records whose
 * RDATA embeds a name with a bad pointer; and truncated records.
 *
 * Oracle: the same sanitiser + liveness check.  Deterministic, so a finding
 * replays.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "dns/dns_resp_fuzz"

#include <string.h>
#include <stdint.h>
#include <unistd.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "dnsmasq_ts.h"

#define DNS_PORT        15356
#define UP_PORT         15357
#define FUZZ_SEED       0x5A17C0DEF00DCAFEULL
#define BATCH           32
#define MSG_CAP         2048
#define KNOWN_ALIGN_UB  "misaligned address"
#define NRESP           11

/* Walk the question of a received query @p q (len @p ql) and return the offset
 * just past it (end of QNAME + QTYPE + QCLASS), or 0 on a malformed question. */
static size_t
question_end(const uint8_t *q, size_t ql)
{
    size_t off = 12;

    if (ql < 12)
        return 0;
    while (off < ql && q[off] != 0)
    {
        if ((q[off] & 0xc0) == 0xc0)    /* compression pointer: 2 bytes */
        {
            off += 2;
            return (off + 4 <= ql) ? off + 4 : 0;
        }
        off += 1 + q[off];
    }
    if (off >= ql)
        return 0;
    off += 1;               /* the root label */
    off += 4;               /* QTYPE + QCLASS  */
    return (off <= ql) ? off : 0;
}

/* Append one 16-bit value, big-endian. */
static size_t
put16(uint8_t *p, size_t o, uint16_t v)
{
    p[o] = (uint8_t)(v >> 8);
    p[o + 1] = (uint8_t)(v & 0xff);
    return o + 2;
}

/*
 * Build a mutated response to the forwarded query @p q (len @p ql) into @p out
 * (cap @p cap).  Echoes the id and question so dnsmasq accepts it, then adds a
 * corner-case answer selected by @p idx.  Returns the response length, or 0 if
 * the query was malformed.
 */
static size_t
build_response(const uint8_t *q, size_t ql, uint32_t idx, uint8_t *out,
               size_t cap)
{
    size_t   qend = question_end(q, ql);
    size_t   o;
    uint16_t ancount = 1;
    unsigned fam = idx % NRESP;

    if (qend == 0 || qend > cap)
        return 0;

    memcpy(out, q, qend);               /* header + question verbatim */
    out[2] = 0x81;                      /* QR=1, RD=1                 */
    out[3] = 0x80;                      /* RA=1, rcode 0              */
    (void)put16(out, 6, 1);             /* ANCOUNT (patched below)    */
    (void)put16(out, 8, 0);             /* NSCOUNT                    */
    (void)put16(out, 10, 0);            /* ARCOUNT                    */
    o = qend;

    /* Every RR starts with a NAME; use a compression pointer to the question
     * name at offset 12 (0xC00C) unless a family overrides it. */
    switch (fam)
    {
        case 0:  /* honest A record */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 1);           /* TYPE A   */
            o = put16(out, o, 1);           /* CLASS IN */
            o = put16(out, o, 0); o = put16(out, o, 60);  /* TTL */
            o = put16(out, o, 4);           /* RDLENGTH */
            out[o++] = 1; out[o++] = 2; out[o++] = 3; out[o++] = 4;
            break;

        case 1:  /* A record, RDLENGTH over-states the body */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 1); o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 0xffff);      /* lie: claims 65535 bytes */
            out[o++] = 1; out[o++] = 2; out[o++] = 3; out[o++] = 4;
            break;

        case 2:  /* A record, RDLENGTH = 0 */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 1); o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 0);
            break;

        case 3:  /* CNAME whose RDATA name is a self-looping pointer */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 5);           /* TYPE CNAME */
            o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 2);           /* RDLENGTH 2 */
            o = put16(out, o, 0xC000 | (uint16_t)o); /* ptr to itself */
            break;

        case 4:  /* NAME is an out-of-bounds compression pointer */
            o = put16(out, o, 0xC0FE);      /* points to offset 0xFE (oob) */
            o = put16(out, o, 1); o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 4);
            out[o++] = 1; out[o++] = 2; out[o++] = 3; out[o++] = 4;
            break;

        case 5:  /* ANCOUNT lies high, only one RR present */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 1); o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 4);
            out[o++] = 1; out[o++] = 2; out[o++] = 3; out[o++] = 4;
            ancount = 20;
            break;

        case 6:  /* CNAME RDATA = forward pointer past end of packet */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 5); o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 2);
            o = put16(out, o, 0xC0FF);      /* forward/oob ptr */
            break;

        case 7:  /* SOA with embedded names using a bad pointer */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 6);           /* TYPE SOA */
            o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 6);           /* RDLENGTH */
            o = put16(out, o, 0xC003);      /* mname: ptr into header   */
            o = put16(out, o, 0xC001);      /* rname: ptr into header   */
            o = put16(out, o, 0xC00C);      /* then another pointer     */
            break;

        case 8:  /* TXT whose length byte over-runs the RDATA */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 16);          /* TYPE TXT */
            o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 3);           /* RDLENGTH 3 */
            out[o++] = 0x7f;                /* len 127 >> remaining */
            out[o++] = 'a'; out[o++] = 'b';
            break;

        case 9:  /* truncated: claim an A record then cut the packet short */
            o = put16(out, o, 0xC00C);
            o = put16(out, o, 1); o = put16(out, o, 1);
            o = put16(out, o, 0); o = put16(out, o, 60);
            o = put16(out, o, 4);
            out[o++] = 1; out[o++] = 2;     /* only 2 of 4 rdata bytes */
            break;

        default: /* many small RRs packed until near cap */
        {
            unsigned k;

            ancount = 0;
            for (k = 0; k < 40 && o + 16 < cap; k++)
            {
                o = put16(out, o, 0xC00C);
                o = put16(out, o, 1); o = put16(out, o, 1);
                o = put16(out, o, 0); o = put16(out, o, 1);
                o = put16(out, o, 4);
                out[o++] = 10; out[o++] = 0; out[o++] = 0;
                out[o++] = (uint8_t)k;
                ancount++;
            }
            break;
        }
    }

    if (o > cap)
        return 0;
    (void)put16(out, 6, ancount);
    return o;
}

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx          ctx = {.factory = NULL};
    dnsmasq_ts_server       srv = {.job = NULL};
    dnsmasq_ts_server_opts  opts = {
        .port = DNS_PORT,
        .upstream = "127.0.0.1#15357",
        .cache_size = 150,
        /* Answer only the server_start readiness probe locally so bring-up does
         * not depend on our upstream (which only starts replying below);
         * everything else (f*.resp.test) still forwards to us. */
        .extra = { "--address=/readiness.probe.test/192.0.2.1" },
    };
    unsigned int   count;
    int            upsock = -1;
    int            clsock = -1;
    uint8_t        qbuf[MSG_CAP];
    uint8_t        rbuf[MSG_CAP];
    unsigned int   i;
    unsigned int   answered = 0;
    char           sanline[512] = "";
    int            exit_code = 0;
    te_bool        crashed = FALSE;
    te_bool        sanitized = FALSE;
    unsigned int   hit_at = 0;
    unsigned int   align_ub = 0;

    TEST_START;
    TEST_GET_UINT_PARAM(count);

    TEST_STEP("Initialise the context");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    TEST_STEP("Start dnsmasq forwarding to the controlled upstream");
    CHECK_RC(dnsmasq_ts_server_start(&ctx, &opts, &srv));

    TEST_STEP("Bind the controlled upstream and a client socket");
    upsock = dnsmasq_ts_udp_bind(&ctx, UP_PORT);
    if (upsock < 0)
        TEST_FAIL("could not bind the controlled upstream on %d", UP_PORT);
    clsock = dnsmasq_ts_udp_open(&ctx);
    if (clsock < 0)
        TEST_FAIL("could not open a client UDP socket");

    TEST_STEP("For %u unique queries, answer with a mutated response", count);
    for (i = 0; i < count && !crashed && !sanitized; i++)
    {
        char     qname[64];
        uint8_t  query[128];
        size_t   o = 12;
        char    *dot;
        unsigned poll;

        /* a unique name so dnsmasq must forward (not answer from cache) */
        TE_SPRINTF(qname, "f%u.resp.test", i);
        query[0] = (uint8_t)(i >> 8); query[1] = (uint8_t)(i & 0xff);
        query[2] = 0x01; query[3] = 0x00;       /* RD */
        (void)put16(query, 4, 1);
        (void)put16(query, 6, 0); (void)put16(query, 8, 0);
        (void)put16(query, 10, 0);
        /* encode qname labels */
        {
            char *lbl = qname;
            while ((dot = strchr(lbl, '.')) != NULL)
            {
                size_t l = (size_t)(dot - lbl);
                query[o++] = (uint8_t)l;
                memcpy(query + o, lbl, l); o += l;
                lbl = dot + 1;
            }
            query[o++] = (uint8_t)strlen(lbl);
            memcpy(query + o, lbl, strlen(lbl)); o += strlen(lbl);
            query[o++] = 0;
        }
        o = put16(query, o, 1);     /* QTYPE A  */
        o = put16(query, o, 1);     /* QCLASS IN */

        (void)dnsmasq_ts_udp_send(&ctx, clsock, DNS_PORT, query, o);

        /* wait for dnsmasq to forward it to us (up to ~1.5s) */
        for (poll = 0; poll < 30; poll++)
        {
            struct sockaddr_in from;
            ssize_t            n = dnsmasq_ts_udp_recvfrom(&ctx, upsock, qbuf,
                                                           sizeof(qbuf), &from);
            if (n > 0)
            {
                size_t rl = build_response(qbuf, (size_t)n, i, rbuf,
                                           sizeof(rbuf));
                if (rl > 0)
                {
                    (void)dnsmasq_ts_udp_sendto(&ctx, upsock, &from, rbuf, rl);
                    answered++;
                }
                break;
            }
            usleep(50000);
        }

        if ((i % BATCH) == (BATCH - 1))
        {
            if (dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline,
                                         sizeof(sanline), &align_ub))
            {
                sanitized = TRUE; hit_at = i;
            }
            else if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
            {
                crashed = TRUE; hit_at = i;
            }
        }
    }

    TEST_STEP("Final drain of the sanitiser filter and a liveness check");
    if (!sanitized && dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline,
                                               sizeof(sanline), &align_ub))
    {
        sanitized = TRUE; hit_at = count;
    }
    if (!crashed && dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        crashed = TRUE;

    TEST_STEP("Chart the run");
    dnsmasq_ts_chart_point("dnsmasq-resp", TE_MI_MEAS_PPS, "responses_answered",
                           "mutated upstream responses delivered to dnsmasq",
                           (double)answered, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-resp", TE_MI_MEAS_PPS, "sanitizer_hit",
                           "dnsmasq new sanitiser reports on the answer path",
                           sanitized ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-resp", TE_MI_MEAS_PPS, "align_ub",
                           "dnsmasq known misaligned-access reports (answer path)",
                           (double)align_ub, TE_MI_MEAS_MULTIPLIER_PLAIN);

    RING("resp answered=%u align_ub=%u seed=0x%llx", answered, align_ub,
         (unsigned long long)FUZZ_SEED);

    TEST_STEP("Verdict");
    if (sanitized)
        TEST_VERDICT("new sanitiser report from dnsmasq on the answer path near "
                     "index %u (seed 0x%llx): %s", hit_at,
                     (unsigned long long)FUZZ_SEED, sanline);
    if (crashed)
        TEST_VERDICT("dnsmasq died on the answer path near index %u "
                     "(seed 0x%llx, exit/signal %d)", hit_at,
                     (unsigned long long)FUZZ_SEED, exit_code);

    if (answered == 0)
        TEST_VERDICT("dnsmasq never forwarded a query to the controlled "
                     "upstream — the forwarding setup is wrong, not a clean run");

    if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        TEST_VERDICT("dnsmasq is no longer alive after the answer-path burst");

    TEST_SUCCESS;

cleanup:
    dnsmasq_ts_udp_close(&ctx, clsock);
    dnsmasq_ts_udp_close(&ctx, upsock);
    dnsmasq_ts_server_stop(&srv);
    dnsmasq_ts_ctx_fini(&ctx);
    TEST_END;
}
