/** @file
 * @brief DNS Group — DNS-over-TCP framing fuzz against the real daemon
 *
 * DNS over TCP (RFC 1035 §4.2.2) frames each message with a 2-byte big-endian
 * length prefix, and dnsmasq reads it with a separate code path from UDP
 * (@c tcp_request in forward.c): read the length, then that many bytes, loop.
 * This test drives that path with corner-case framing on top of the same
 * deterministic corner-case message generator used for UDP:
 *
 *   - honest length prefix;
 *   - a prefix that over- or under-states the body;
 *   - a zero-length or 0xffff prefix;
 *   - a body split across two sends (so the reader must reassemble);
 *   - two messages pipelined in one connection.
 *
 * The oracle is the same as the UDP fuzz: after each batch, no @e new sanitiser
 * report (the known misaligned-access class is whitelisted and charted), the
 * daemon is still alive, and it still answers a good query at the end.
 * Deterministic (seed + index), so any finding replays.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "dns/dns_tcp_fuzz"

#include <string.h>
#include <stdint.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "dnsmasq_ts.h"
#include "dnsmasq_dnsgen.h"

#define TCP_PORT        15355
#define SELF_ADDR       "192.0.2.1"
#define FUZZ_SEED       0x7CB91E55D0C0FFEEULL
#define BATCH           64
#define MSG_CAP         65536
#define KNOWN_ALIGN_UB  "misaligned address"
#define NFRAMING        6

/* Send @p len bytes of @p body on a fresh TCP connection, framed per the
 * @p variant.  Returns TRUE on a clean send path (send errors are tolerated:
 * dnsmasq may close on a malformed frame, which is fine). */
static void
send_framed(dnsmasq_ts_ctx *ctx, int variant, const uint8_t *body, size_t len)
{
    uint8_t  hdr[2];
    uint16_t claim;
    int      sock;

    sock = dnsmasq_ts_tcp_connect(ctx, TCP_PORT);
    if (sock < 0)
        return;                 /* daemon may be busy; not a send we count */

    switch (variant)
    {
        case 0:  claim = (uint16_t)len;            break;  /* honest        */
        case 1:  claim = (uint16_t)(len + 10);     break;  /* over-states   */
        case 2:  claim = (uint16_t)(len > 2 ? len - 2 : 0); break; /* under  */
        case 3:  claim = (uint16_t)len;            break;  /* honest, split */
        case 4:  claim = 0;                        break;  /* zero length   */
        default: claim = 0xffff;                   break;  /* huge length   */
    }
    hdr[0] = (uint8_t)(claim >> 8);
    hdr[1] = (uint8_t)(claim & 0xff);

    (void)dnsmasq_ts_tcp_send(ctx, sock, hdr, 2);

    if (variant == 3 && len > 4)
    {
        /* split the body across two sends so the reader must reassemble */
        size_t half = len / 2;

        (void)dnsmasq_ts_tcp_send(ctx, sock, body, half);
        (void)dnsmasq_ts_tcp_send(ctx, sock, body + half, len - half);
    }
    else if (len > 0)
    {
        (void)dnsmasq_ts_tcp_send(ctx, sock, body, len);
        /* pipeline a second honest message now and then */
        if (variant == 0 && (len & 1))
        {
            uint8_t h2[2] = { hdr[0], hdr[1] };

            (void)dnsmasq_ts_tcp_send(ctx, sock, h2, 2);
            (void)dnsmasq_ts_tcp_send(ctx, sock, body, len);
        }
    }

    dnsmasq_ts_udp_close(ctx, sock);    /* plain rpc_close */
}

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx          ctx = {.factory = NULL};
    dnsmasq_ts_server       srv = {.job = NULL};
    dnsmasq_ts_server_opts  opts = {
        .port = TCP_PORT,
        .self_answer = SELF_ADDR,
        .cache_size = 150,
    };
    unsigned int   count;
    uint8_t       *buf = NULL;
    unsigned int   i;
    unsigned int   sent = 0;
    char           sanline[512] = "";
    char           rcode[32] = "";
    char           answer[128] = "";
    int            exit_code = 0;
    te_bool        crashed = FALSE;
    te_bool        sanitized = FALSE;
    unsigned int   hit_at = 0;
    unsigned int   align_ub = 0;

    TEST_START;
    TEST_GET_UINT_PARAM(count);

    TEST_STEP("Initialise the context");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    TEST_STEP("Start the dnsmasq (ASan) daemon");
    CHECK_RC(dnsmasq_ts_server_start(&ctx, &opts, &srv));

    buf = TE_ALLOC(MSG_CAP);

    TEST_STEP("Fire %u TCP-framed corner-case messages; poll after each batch",
              count);
    for (i = 0; i < count && !crashed && !sanitized; i++)
    {
        dnsgen_family fam = (dnsgen_family)(i % DNSGEN_FAMILY_MAX);
        int           variant = (int)((i / DNSGEN_FAMILY_MAX) % NFRAMING);
        size_t        len = dnsgen_build(fam, FUZZ_SEED, i, buf, MSG_CAP);

        /* TCP length prefix is 16-bit, so only bodies up to 0xffff are framed
         * honestly; clamp the generator output for framing purposes. */
        if (len > 0xffff)
            len = 0xffff;

        send_framed(&ctx, variant, buf, len);
        sent++;

        if ((i % BATCH) == (BATCH - 1))
        {
            if (dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline,
                                         sizeof(sanline), &align_ub))
            {
                sanitized = TRUE;
                hit_at = i;
            }
            else if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
            {
                crashed = TRUE;
                hit_at = i;
            }
        }
    }

    TEST_STEP("Final drain of the sanitiser filter and a liveness check");
    if (!sanitized && dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline,
                                               sizeof(sanline), &align_ub))
    {
        sanitized = TRUE;
        hit_at = count;
    }
    if (!crashed && dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        crashed = TRUE;

    TEST_STEP("Chart the run");
    dnsmasq_ts_chart_point("dnsmasq-tcp", TE_MI_MEAS_PPS, "messages_sent",
                           "dnsmasq TCP-framed corner-case messages sent",
                           (double)sent, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-tcp", TE_MI_MEAS_PPS, "sanitizer_hit",
                           "dnsmasq new sanitiser reports over TCP (0=clean)",
                           sanitized ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-tcp", TE_MI_MEAS_PPS, "align_ub",
                           "dnsmasq known misaligned-access reports over TCP",
                           (double)align_ub, TE_MI_MEAS_MULTIPLIER_PLAIN);

    RING("tcp sent=%u align_ub=%u seed=0x%llx", sent, align_ub,
         (unsigned long long)FUZZ_SEED);

    TEST_STEP("Verdict");
    if (sanitized)
        TEST_VERDICT("new sanitiser report from dnsmasq over TCP near index %u "
                     "(seed 0x%llx): %s", hit_at,
                     (unsigned long long)FUZZ_SEED, sanline);
    if (crashed)
        TEST_VERDICT("dnsmasq died over TCP near index %u (seed 0x%llx, "
                     "exit/signal %d)", hit_at, (unsigned long long)FUZZ_SEED,
                     exit_code);

    if (!dnsmasq_ts_dig(&ctx, TCP_PORT, "liveness.after.tcp.test", "A",
                        rcode, sizeof(rcode), answer, sizeof(answer)) ||
        strcmp(rcode, "NOERROR") != 0 || strcmp(answer, SELF_ADDR) != 0)
        TEST_VERDICT("after the TCP burst the daemon no longer answers a good "
                     "query (status=%s answer=%s)", rcode, answer);

    TEST_SUCCESS;

cleanup:
    free(buf);
    dnsmasq_ts_server_stop(&srv);
    dnsmasq_ts_ctx_fini(&ctx);
    TEST_END;
}
