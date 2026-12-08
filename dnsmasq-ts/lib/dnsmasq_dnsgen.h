/** @file
 * @brief dnsmasq-ts — deterministic DNS corner-case message generator
 *
 * Pure byte-level generation of DNS messages that aim at the awkward corners of
 * a DNS parser: label and name length boundaries, compression-pointer chains
 * and loops, header counts that lie about the body, the whole qtype/qclass
 * space, EDNS OPT variants, multiple questions, and truncated/oversized
 * packets.  Generation is deterministic: a 64-bit seed plus a message index
 * fully determine the bytes, so a packet that trips the daemon can be replayed
 * exactly (the regression that matters, not a one-off crash).
 *
 * This is engine-side logic only (it builds a buffer); the traffic is put on
 * the wire with TE's tapi_tad.  It is deliberately independent of TE so it can
 * be unit-tested on its own.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#ifndef __DNSMASQ_DNSGEN_H__
#define __DNSMASQ_DNSGEN_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Families of corner case, each aimed at a different part of the parser. */
typedef enum dnsgen_family {
    DNSGEN_RANDOM = 0,     /**< fully random bytes, random length (robustness) */
    DNSGEN_QUERY,          /**< well-formed query, random qname/qtype/qclass   */
    DNSGEN_LABELS,         /**< label-length and total-name boundaries         */
    DNSGEN_COMPRESSION,    /**< compression pointers: forward/self/loop/oob    */
    DNSGEN_HEADER_LIES,    /**< counts that lie, opcode sweep, flag combos     */
    DNSGEN_EDNS,           /**< EDNS0 OPT RR variants (sizes, options, lengths)*/
    DNSGEN_MULTIQ,         /**< QDCOUNT > 1, zero questions, trailing garbage  */
    DNSGEN_TRUNCATED,      /**< too-short / boundary-length packets            */
    DNSGEN_FAMILY_MAX
} dnsgen_family;

/** Human-readable family name (stable; safe for verdicts/TRC). */
extern const char *dnsgen_family_name(dnsgen_family fam);

/**
 * Build one DNS message of @p fam into @p buf (capacity @p cap, should be at
 * least 65535).  @p seed and @p index together determine the bytes.  Returns
 * the message length in bytes (0 if it did not fit, which never happens for a
 * sane @p cap).
 *
 * The 16-bit DNS transaction id is always written as (index & 0xffff) so a
 * captured reply can be tied back to the exact generator index.
 */
extern size_t dnsgen_build(dnsgen_family fam, uint64_t seed, uint32_t index,
                           uint8_t *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* __DNSMASQ_DNSGEN_H__ */
