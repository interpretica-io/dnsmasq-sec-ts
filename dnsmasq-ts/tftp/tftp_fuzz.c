/** @file
 * @brief TFTP Group — request-parsing fuzz against the real daemon
 *
 * dnsmasq's TFTP server (@c tftp.c) parses RRQ/WRQ packets that arrive on port
 * 69 of a TFTP-enabled interface.  Port 69 is privileged, so the daemon runs
 * as root (via sudo) bound to one end of a veth pair, and the corner-case
 * packet stream is fired from the other end inside a private network namespace
 * (a locally addressed datagram would be delivered over @c lo and never reach
 * the configured interface).
 *
 * The packets (unterminated filenames, directory traversal, very long names,
 * bad opcodes, malformed blksize/tsize/timeout options, garbage modes,
 * embedded NULs, truncation, WRQ) are produced by @c tools/tftp_fuzz_send.py.
 * The daemon is under ASan+UBSan; the oracle is a NEW sanitiser report (beyond
 * the known, whitelisted startup misaligned-access line) or a death.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "tftp/tftp_fuzz"

#include <string.h>
#include <unistd.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "te_string.h"
#include "dnsmasq_ts.h"

#define DNS_PORT        15363
#define TFTP_PORT       69
#define NS              "aobtftpns"
#define VETH_MAIN       "aobtveth0"
#define VETH_NS         "aobtveth1"
#define ADDR_MAIN       "192.0.2.1"
#define ADDR_NS         "192.0.2.2"
#define TFTP_ROOT       "/tmp/aobtftp"
#define FUZZ_SEED       "0x7F7FFEED"
#define KNOWN_ALIGN_UB  "misaligned address"

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx          ctx = {.factory = NULL};
    dnsmasq_ts_server       srv = {.job = NULL};
    dnsmasq_ts_server_opts  opts = {
        .port        = DNS_PORT,
        .self_answer = ADDR_MAIN,
        .privileged  = TRUE,            /* TFTP binds the privileged port 69 */
        .extra = {
            "--enable-tftp=" VETH_MAIN,
            "--tftp-root=" TFTP_ROOT,
            "--tftp-no-fail",
        },
    };
    unsigned int   count;
    char           sender[320];
    char           scount[16];
    char           sport[16];
    te_bool        netns_up = FALSE;
    te_string      out = TE_STRING_INIT;
    int            code = -1;
    int            exit_code = 0;
    te_bool        crashed = FALSE;
    te_bool        sanitized = FALSE;
    unsigned int   align_ub = 0;
    char           sanline[512] = "";

    TEST_START;
    TEST_GET_UINT_PARAM(count);

    TEST_STEP("Initialise the context");
    CHECK_RC(dnsmasq_ts_ctx_init(&ctx));

    TEST_STEP("Stage the TFTP root with one real file");
    {
        const char *mk[] = {
            "/bin/bash", "-c",
            "mkdir -p " TFTP_ROOT " && printf 'probe-data' > "
            TFTP_ROOT "/probe.bin", NULL
        };
        (void)dnsmasq_ts_run_wait(&ctx, mk, NULL, 15000, &code, &out);
    }

    TEST_STEP("Bring up the client network namespace and veth pair");
    rc = dnsmasq_ts_netns_up(&ctx, NS, VETH_MAIN, VETH_NS, ADDR_MAIN, ADDR_NS);
    if (rc != 0)
        TEST_SKIP("could not set up the netns/veth (need passwordless sudo "
                  "and iproute2) -- TFTP parser is unreachable on loopback");
    netns_up = TRUE;

    TEST_STEP("Start dnsmasq as root with TFTP on %s", VETH_MAIN);
    CHECK_RC(dnsmasq_ts_server_start(&ctx, &opts, &srv));

    TEST_STEP("Fire %u corner-case TFTP requests from inside the namespace",
              count);
    TE_SPRINTF(sender, "%s/tftp_fuzz_send.py", ctx.build);
    TE_SPRINTF(scount, "%u", count);
    TE_SPRINTF(sport, "%d", TFTP_PORT);
    {
        const char *sargv[] = {
            "python3", sender,
            "--host", ADDR_MAIN, "--port", sport, "--bind", ADDR_NS,
            "--count", scount, "--seed", FUZZ_SEED, NULL
        };
        rc = dnsmasq_ts_netns_exec(&ctx, NS, sargv, 120000, &code, &out);
    }
    if (rc != 0 || code != 0)
        TEST_VERDICT("the TFTP sender did not run (rc=%r code=%d): %s", rc,
                     code, out.ptr != NULL ? out.ptr : "");
    RING("tftp sender: %s", out.ptr != NULL ? out.ptr : "");
    if (out.ptr != NULL && strstr(out.ptr, "sent=0") != NULL)
        TEST_VERDICT("the TFTP sender sent nothing -- the setup is wrong, not "
                     "a clean run");

    TEST_STEP("Poll the sanitiser filter and liveness");
    if (dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline, sizeof(sanline),
                                 &align_ub))
        sanitized = TRUE;
    if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        crashed = TRUE;

    TEST_STEP("Chart the run");
    dnsmasq_ts_chart_point("dnsmasq-tftp", TE_MI_MEAS_PPS, "requests_sent",
                           "crafted TFTP requests delivered to the parser",
                           (double)count, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-tftp", TE_MI_MEAS_PPS, "sanitizer_hit",
                           "dnsmasq new sanitiser reports on the TFTP path",
                           sanitized ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-tftp", TE_MI_MEAS_PPS, "align_ub",
                           "dnsmasq known misaligned-access reports (startup)",
                           (double)align_ub, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Verdict");
    if (sanitized)
        TEST_VERDICT("new sanitiser report from dnsmasq on the TFTP path "
                     "(seed %s): %s", FUZZ_SEED, sanline);
    if (crashed)
        TEST_VERDICT("dnsmasq died parsing a crafted TFTP request (seed %s, "
                     "exit/signal %d)", FUZZ_SEED, exit_code);

    TEST_SUCCESS;

cleanup:
    te_string_free(&out);
    dnsmasq_ts_server_stop(&srv);
    if (netns_up)
        dnsmasq_ts_netns_down(&ctx, NS, VETH_MAIN, DNS_PORT);
    dnsmasq_ts_ctx_fini(&ctx);
    TEST_END;
}
