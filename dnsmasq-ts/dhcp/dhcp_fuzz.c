/** @file
 * @brief DHCP Group — rfc2131 option-parsing fuzz against the real daemon
 *
 * dnsmasq's DHCPv4 request parser (@c rfc2131.c) only runs on a datagram that
 * actually arrives on a DHCP-enabled interface, and DHCP needs a raw packet
 * socket, so the daemon runs as root (via sudo) bound to one end of a veth
 * pair while a deterministic corner-case packet stream is fired from the other
 * end, which lives in a private network namespace.  A datagram addressed to a
 * local address would be delivered over @c lo and dropped before the parser;
 * the namespace is what makes the packet land on the daemon's interface with
 * the right ifindex.
 *
 * The packets (option length over/under-runs, option overload, duplicate and
 * absurd-length options, bad magic cookie, relay-agent sub-option soup,
 * truncation) are produced by @c tools/dhcp_fuzz_send.py, staged under the
 * tool build dir.  The daemon is under ASan+UBSan; the oracle is the same:
 * a NEW sanitiser report (beyond the known, whitelisted startup
 * misaligned-access line) or a death is a finding.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#define TE_TEST_NAME    "dhcp/dhcp_fuzz"

#include <string.h>
#include <unistd.h>

#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "te_string.h"
#include "dnsmasq_ts.h"

#define DNS_PORT        15362
#define DHCP_SRV_PORT   6767
#define NS              "aobdhcpns"
#define VETH_MAIN       "aobdveth0"
#define VETH_NS         "aobdveth1"
#define ADDR_MAIN       "192.0.2.1"
#define ADDR_NS         "192.0.2.2"
#define FUZZ_SEED       "0xDCB10FEED"
#define KNOWN_ALIGN_UB  "misaligned address"

int
main(int argc, char **argv)
{
    dnsmasq_ts_ctx          ctx = {.factory = NULL};
    dnsmasq_ts_server       srv = {.job = NULL};
    dnsmasq_ts_server_opts  opts = {
        .port        = DNS_PORT,
        .self_answer = ADDR_MAIN,       /* answer DNS readiness locally */
        .privileged  = TRUE,            /* DHCP needs CAP_NET_RAW (root) */
        .extra = {
            "--interface=" VETH_MAIN,
            "--dhcp-range=192.0.2.50,192.0.2.150,2m",
            "--dhcp-alternate-port=6767,6868",
            "--dhcp-authoritative",
            "--no-ping",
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

    TEST_STEP("Bring up the client network namespace and veth pair");
    rc = dnsmasq_ts_netns_up(&ctx, NS, VETH_MAIN, VETH_NS, ADDR_MAIN, ADDR_NS);
    if (rc != 0)
        TEST_SKIP("could not set up the netns/veth (need passwordless sudo "
                  "and iproute2) -- DHCP parser is unreachable on loopback");
    netns_up = TRUE;

    TEST_STEP("Start dnsmasq as root with DHCP on %s", VETH_MAIN);
    CHECK_RC(dnsmasq_ts_server_start(&ctx, &opts, &srv));

    TEST_STEP("Fire %u corner-case DHCP packets from inside the namespace",
              count);
    TE_SPRINTF(sender, "%s/dhcp_fuzz_send.py", ctx.build);
    TE_SPRINTF(scount, "%u", count);
    TE_SPRINTF(sport, "%d", DHCP_SRV_PORT);
    {
        const char *sargv[] = {
            "python3", sender,
            "--host", ADDR_MAIN, "--port", sport, "--bind", ADDR_NS,
            "--count", scount, "--seed", FUZZ_SEED, NULL
        };
        rc = dnsmasq_ts_netns_exec(&ctx, NS, sargv, 120000, &code, &out);
    }
    if (rc != 0 || code != 0)
        TEST_VERDICT("the DHCP sender did not run (rc=%r code=%d): %s", rc,
                     code, out.ptr != NULL ? out.ptr : "");
    RING("dhcp sender: %s", out.ptr != NULL ? out.ptr : "");
    if (out.ptr != NULL && strstr(out.ptr, "sent=0") != NULL)
        TEST_VERDICT("the DHCP sender sent nothing -- the setup is wrong, not "
                     "a clean run");

    TEST_STEP("Poll the sanitiser filter and liveness");
    if (dnsmasq_ts_sanitizer_hit(&srv, KNOWN_ALIGN_UB, sanline, sizeof(sanline),
                                 &align_ub))
        sanitized = TRUE;
    if (dnsmasq_ts_job_exited(srv.job, 0, &exit_code))
        crashed = TRUE;

    TEST_STEP("Chart the run");
    dnsmasq_ts_chart_point("dnsmasq-dhcp", TE_MI_MEAS_PPS, "packets_sent",
                           "crafted DHCP packets delivered to the parser",
                           (double)count, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-dhcp", TE_MI_MEAS_PPS, "sanitizer_hit",
                           "dnsmasq new sanitiser reports on the DHCP path",
                           sanitized ? 1.0 : 0.0, TE_MI_MEAS_MULTIPLIER_PLAIN);
    dnsmasq_ts_chart_point("dnsmasq-dhcp", TE_MI_MEAS_PPS, "align_ub",
                           "dnsmasq known misaligned-access reports (startup)",
                           (double)align_ub, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Verdict");
    if (sanitized)
        TEST_VERDICT("new sanitiser report from dnsmasq on the DHCP path "
                     "(seed %s): %s", FUZZ_SEED, sanline);
    if (crashed)
        TEST_VERDICT("dnsmasq died parsing a crafted DHCP packet (seed %s, "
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
