/** @file
 * @brief dnsmasq-ts — deterministic DNS corner-case message generator
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */

#include "dnsmasq_dnsgen.h"
#include <string.h>

/* --- deterministic PRNG (splitmix64): seed+index fully fix the bytes ------ */

typedef struct rng { uint64_t s; } rng;

static void
rng_init(rng *r, uint64_t seed, uint32_t index)
{
    r->s = seed ^ (0x9e3779b97f4a7c15ULL * (index + 1));
}

static uint64_t
rng_next(rng *r)
{
    uint64_t z = (r->s += 0x9e3779b97f4a7c15ULL);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* uniform in [0, n); n > 0 */
static uint32_t
rng_mod(rng *r, uint32_t n)
{
    return (n == 0) ? 0 : (uint32_t)(rng_next(r) % n);
}

/* --- little append cursor over a bounded buffer --------------------------- */

typedef struct cur {
    uint8_t *b;
    size_t   cap;
    size_t   n;
} cur;

static void
put8(cur *c, uint8_t v)
{
    if (c->n < c->cap)
        c->b[c->n] = v;
    c->n++;
}

static void
put16(cur *c, uint16_t v)
{
    put8(c, (uint8_t)(v >> 8));
    put8(c, (uint8_t)(v & 0xff));
}

static void
put32(cur *c, uint32_t v)
{
    put16(c, (uint16_t)(v >> 16));
    put16(c, (uint16_t)(v & 0xffff));
}

static void
putn(cur *c, const uint8_t *p, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
        put8(c, p[i]);
}

static void
put_rand(cur *c, rng *r, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
        put8(c, (uint8_t)rng_next(r));
}

/* A DNS header.  flags/counts are caller's business. */
static void
put_header(cur *c, uint16_t id, uint16_t flags,
           uint16_t qd, uint16_t an, uint16_t ns, uint16_t ar)
{
    put16(c, id);
    put16(c, flags);
    put16(c, qd);
    put16(c, an);
    put16(c, ns);
    put16(c, ar);
}

/* A random DNS-ish label of 1..maxlen bytes (letters/digits). */
static void
put_label(cur *c, rng *r, uint32_t maxlen)
{
    static const char alpha[] = "abcdefghijklmnopqrstuvwxyz0123456789-";
    uint32_t len = 1 + rng_mod(r, maxlen);
    uint32_t i;

    put8(c, (uint8_t)len);
    for (i = 0; i < len; i++)
        put8(c, (uint8_t)alpha[rng_mod(r, (uint32_t)sizeof(alpha) - 1)]);
}

/* A plain random QNAME: 1..4 labels then a root terminator. */
static void
put_qname(cur *c, rng *r)
{
    uint32_t labels = 1 + rng_mod(r, 4);
    uint32_t i;

    for (i = 0; i < labels; i++)
        put_label(c, r, 15);
    put8(c, 0);
}

const char *
dnsgen_family_name(dnsgen_family fam)
{
    switch (fam)
    {
        case DNSGEN_RANDOM:      return "random";
        case DNSGEN_QUERY:       return "query";
        case DNSGEN_LABELS:      return "labels";
        case DNSGEN_COMPRESSION: return "compression";
        case DNSGEN_HEADER_LIES: return "header-lies";
        case DNSGEN_EDNS:        return "edns";
        case DNSGEN_MULTIQ:      return "multi-question";
        case DNSGEN_TRUNCATED:   return "truncated";
        default:                 return "unknown";
    }
}

/* ---- families ------------------------------------------------------------ */

static void
gen_random(cur *c, rng *r, uint16_t id)
{
    /* mostly small (header-sized corners), sometimes large */
    uint32_t len = (rng_mod(r, 8) == 0) ? rng_mod(r, 4096) : rng_mod(r, 80);

    put_rand(c, r, len);
    if (c->n >= 2)          /* stamp the id so a reply ties back to index */
    {
        c->b[0] = (uint8_t)(id >> 8);
        c->b[1] = (uint8_t)(id & 0xff);
    }
}

static void
gen_query(cur *c, rng *r, uint16_t id)
{
    put_header(c, id, 0x0100 /* RD */, 1, 0, 0, 0);
    put_qname(c, r);
    put16(c, (uint16_t)rng_next(r));        /* qtype: anything            */
    put16(c, (rng_mod(r, 4) == 0)
                 ? (uint16_t)rng_next(r) : 1 /* IN */); /* qclass          */
}

static void
gen_labels(cur *c, rng *r, uint16_t id, uint32_t index)
{
    uint32_t variant = index % 6;

    put_header(c, id, 0x0100, 1, 0, 0, 0);
    switch (variant)
    {
        case 0:   /* a single maximal (63) label, then root */
            put8(c, 63);
            put_rand(c, r, 63);
            put8(c, 0);
            break;
        case 1:   /* an empty (0-length) label in the middle: ends the name
                     early, leaving trailing bytes before qtype */
            put_label(c, r, 10);
            put8(c, 0);
            put_label(c, r, 10);
            put8(c, 0);
            break;
        case 2:   /* total name pushed to ~255 with many 63-labels */
        {
            int left = 250;

            while (left > 64)
            {
                put8(c, 63);
                put_rand(c, r, 63);
                left -= 64;
            }
            put8(c, 0);
            break;
        }
        case 3:   /* over-255 total name */
        {
            int i;

            for (i = 0; i < 6; i++)
            {
                put8(c, 63);
                put_rand(c, r, 63);
            }
            put8(c, 0);
            break;
        }
        case 4:   /* label claims 63 but the packet ends first (runs off) */
            put8(c, 63);
            put_rand(c, r, rng_mod(r, 40));   /* fewer than 63 bytes       */
            /* no root terminator */
            break;
        default:  /* illegal length byte (0x40/0x80 top bits, not a pointer) */
            put8(c, (uint8_t)(0x40 | rng_mod(r, 0x40)));
            put_rand(c, r, rng_mod(r, 20));
            put8(c, 0);
            break;
    }
    put16(c, 1);   /* qtype A    */
    put16(c, 1);   /* qclass IN  */
}

static void
gen_compression(cur *c, rng *r, uint16_t id, uint32_t index)
{
    uint32_t variant = index % 6;

    /* one question (so there is a name region) + one answer RR whose NAME is
     * a compression pointer aimed at an awkward target */
    put_header(c, id, 0x8180 /* QR+AA+RD+RA */, 1, 1, 0, 0);
    put_qname(c, r);
    put16(c, 1);
    put16(c, 1);

    {
        size_t rr_name_off = c->n;      /* where this RR's NAME starts     */
        uint16_t ptr;

        switch (variant)
        {
            case 0: ptr = 0xC000 | 12; break;                 /* -> qname  */
            case 1: ptr = 0xC000 | (uint16_t)rr_name_off; break; /* -> self */
            case 2: ptr = 0xC000 | (uint16_t)(rr_name_off + 2); break;/* fwd */
            case 3: ptr = 0xC000 | 0xFFF; break;              /* far oob   */
            case 4: ptr = 0xC000 | (uint16_t)(c->cap + 100);  /* past end  */
                    break;
            default: ptr = 0xC000 | (uint16_t)rng_mod(r, 2048); break;
        }
        put16(c, ptr);
    }
    put16(c, 1);            /* type A        */
    put16(c, 1);            /* class IN      */
    put32(c, 0);            /* ttl           */
    put16(c, 4);            /* rdlength      */
    put32(c, 0x01020304);   /* rdata A       */

    if (variant == 3)
    {
        /* A->B->A loop: lay a second pointer the first could chain into */
        put16(c, 0xC000 | (uint16_t)(c->n - 2));
    }
}

static void
gen_header_lies(cur *c, rng *r, uint16_t id, uint32_t index)
{
    uint32_t variant = index % 5;
    uint16_t opcode = (uint16_t)((index / 5) % 16);
    uint16_t flags = (uint16_t)((opcode << 11) | (rng_next(r) & 0x87ff));

    switch (variant)
    {
        case 0:  /* claim many RRs of every section, provide none */
            put_header(c, id, flags, 0xffff, 0xffff, 0xffff, 0xffff);
            break;
        case 1:  /* one question promised, body empty */
            put_header(c, id, flags, 1, 0, 0, 0);
            break;
        case 2:  /* zero questions but trailing bytes */
            put_header(c, id, flags, 0, 0, 0, 0);
            put_rand(c, r, rng_mod(r, 40));
            break;
        case 3:  /* a real question, then lie that answers follow */
            put_header(c, id, flags, 1, 0xffff, 0, 0);
            put_qname(c, r);
            put16(c, 1);
            put16(c, 1);
            break;
        default: /* huge ADDITIONAL count, a real question */
            put_header(c, id, flags, 1, 0, 0, 0x7fff);
            put_qname(c, r);
            put16(c, 1);
            put16(c, 1);
            break;
    }
}

static void
gen_edns(cur *c, rng *r, uint16_t id, uint32_t index)
{
    static const uint16_t sizes[] = { 0, 1, 512, 1232, 4096, 0xffff };
    uint32_t variant = index % 5;
    uint16_t udpsize = sizes[index % (sizeof(sizes) / sizeof(sizes[0]))];

    put_header(c, id, 0x0100, 1, 0, 0, 1 /* one OPT in ADDITIONAL */);
    put_qname(c, r);
    put16(c, 1);        /* qtype A   */
    put16(c, 1);        /* qclass IN */

    put8(c, 0);                 /* OPT NAME = root           */
    put16(c, 41);               /* TYPE = OPT                */
    put16(c, udpsize);          /* CLASS = requestor UDP sz  */
    put32(c, (variant == 0) ? 0x00008000u            /* DO bit            */
                            : (uint32_t)rng_next(r)); /* ext-rcode/ver/Z   */
    {
        /* RDATA = EDNS options; make RDLENGTH lie in some variants */
        uint8_t opt[64];
        cur     oc = { opt, sizeof(opt), 0 };
        uint16_t optcode, optlen;

        switch (variant)
        {
            case 1: optcode = 8;  break;   /* edns-client-subnet */
            case 2: optcode = 10; break;   /* cookie             */
            case 3: optcode = (uint16_t)rng_next(r); break;
            default: optcode = 8; break;
        }
        put16(&oc, optcode);
        /* declared option length, then (maybe mismatching) data */
        optlen = (variant == 4) ? 0xffff : (uint16_t)rng_mod(r, 20);
        put16(&oc, optlen);
        put_rand(&oc, r, rng_mod(r, 16));   /* actual data: may differ     */

        {
            uint16_t rdlen = (variant == 3)
                                 ? 0xffff          /* lie: RDLENGTH huge   */
                                 : (uint16_t)oc.n;
            put16(c, rdlen);
            putn(c, opt, oc.n);
        }
    }
}

static void
gen_multiq(cur *c, rng *r, uint16_t id, uint32_t index)
{
    uint32_t variant = index % 4;

    switch (variant)
    {
        case 0:  /* several questions */
        {
            uint16_t qd = (uint16_t)(2 + rng_mod(r, 4));
            uint16_t i;

            put_header(c, id, 0x0100, qd, 0, 0, 0);
            for (i = 0; i < qd; i++)
            {
                put_qname(c, r);
                put16(c, (uint16_t)rng_next(r));
                put16(c, 1);
            }
            break;
        }
        case 1:  /* QDCOUNT=1, then a second question's worth of trailing */
            put_header(c, id, 0x0100, 1, 0, 0, 0);
            put_qname(c, r);
            put16(c, 1);
            put16(c, 1);
            put_qname(c, r);
            put16(c, 1);
            put16(c, 1);
            break;
        case 2:  /* two identical questions */
        {
            uint8_t name[32];
            cur     nc = { name, sizeof(name), 0 };

            put_qname(&nc, r);
            put_header(c, id, 0x0100, 2, 0, 0, 0);
            putn(c, name, nc.n); put16(c, 1); put16(c, 1);
            putn(c, name, nc.n); put16(c, 1); put16(c, 1);
            break;
        }
        default: /* QDCOUNT lies low (0) with a real-looking question body */
            put_header(c, id, 0x0100, 0, 0, 0, 0);
            put_qname(c, r);
            put16(c, 1);
            put16(c, 1);
            break;
    }
}

static void
gen_truncated(cur *c, rng *r, uint16_t id, uint32_t index)
{
    uint32_t variant = index % 6;

    switch (variant)
    {
        case 0: break;                              /* empty datagram      */
        case 1: put8(c, (uint8_t)(id >> 8)); break; /* 1 byte              */
        case 2: put16(c, id); put16(c, 0x0100); break;        /* 4 bytes   */
        case 3: put_header(c, id, 0x0100, 1, 0, 0, 0); break; /* header only*/
        case 4: /* header + partial qname (no terminator, cut mid-label) */
            put_header(c, id, 0x0100, 1, 0, 0, 0);
            put8(c, 10);
            put_rand(c, r, 4);
            break;
        default: /* header + qname but qtype/qclass cut short */
            put_header(c, id, 0x0100, 1, 0, 0, 0);
            put_qname(c, r);
            put8(c, 0);   /* only one of the four type/class bytes */
            break;
    }
}

size_t
dnsgen_build(dnsgen_family fam, uint64_t seed, uint32_t index,
             uint8_t *buf, size_t cap)
{
    rng      r;
    cur      c = { buf, cap, 0 };
    uint16_t id = (uint16_t)(index & 0xffff);

    rng_init(&r, seed, index);

    switch (fam)
    {
        case DNSGEN_RANDOM:      gen_random(&c, &r, id);             break;
        case DNSGEN_QUERY:       gen_query(&c, &r, id);              break;
        case DNSGEN_LABELS:      gen_labels(&c, &r, id, index);      break;
        case DNSGEN_COMPRESSION: gen_compression(&c, &r, id, index); break;
        case DNSGEN_HEADER_LIES: gen_header_lies(&c, &r, id, index); break;
        case DNSGEN_EDNS:        gen_edns(&c, &r, id, index);        break;
        case DNSGEN_MULTIQ:      gen_multiq(&c, &r, id, index);      break;
        case DNSGEN_TRUNCATED:   gen_truncated(&c, &r, id, index);   break;
        default:                                                     break;
    }

    return (c.n <= c.cap) ? c.n : c.cap;
}
