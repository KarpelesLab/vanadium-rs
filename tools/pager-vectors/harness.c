/*
 * Copyright the vanadium-rs contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * harness.c: test vectors for src/pager.rs, computed by upstream's C.
 *
 * Built by generate.sh against a checkout of ph-vanadium. It prints as
 * Rust source:
 *
 *   - what upstream's compute_iv, encrypt_page, decrypt_page and
 *     compute_page_mac give for fixed keys, addresses, counters and data;
 *   - the keys that keys_init derives and draws;
 *   - what the generator that picks the page to evict gives;
 *   - a session of upstream's device (stream.c, memory.c, merkle.c,
 *     keys.c) with upstream's host (hsm_sim.c): every operation, its
 *     result, and every request and reply of it, then the state of the
 *     device at the end.
 *
 * The three upstream files of the device are included, not linked: their
 * state and the functions of the first part are static. The host's
 * tamper hook, which sees every exchange, records the traffic and
 * changes nothing.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "stream.c"
#include "memory.c"
#include "merkle.c"

#include "hsm_sim.h"
#include "platform_std.h"

#ifndef UPSTREAM_COMMIT
#define UPSTREAM_COMMIT "unknown"
#endif

/* The app of the session. Printed as Rust too: keep emit_prelude() in
 * step. */
#define CODE_START  0x00010000u
#define CODE_PAGES  8
#define DATA_START  0x00020000u
#define DATA_PAGES  3
#define HEAP_PAGES  8
#define STACK_START 0x7fff0000u
#define STACK_END   0x80000000u
/* The stack that the session uses, below its end. */
#define STACK_PAGES 8

static void die(const char *why)
{
    fprintf(stderr, "pager-vectors: %s\n", why);
    exit(2);
}

static void on_glitch(uint32_t reason)
{
    fprintf(stderr, "pager-vectors: upstream detected a glitch (%08" PRIx32 ")\n", reason);
    exit(3);
}

/* ------------------------------------------------------------------ */
/* Random source of the platform                                       */
/* ------------------------------------------------------------------ */

/* generate.sh compiles upstream's platform_crypto.c with its
 * platform_random renamed, and this one takes its place: what keys_init
 * draws is then the same at every run, and is known. */
static uint32_t drawn_state = 0x6b657973u;
static uint8_t drawn[256];
static size_t drawn_len;

void platform_random(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        drawn_state ^= drawn_state << 13;
        drawn_state ^= drawn_state >> 17;
        drawn_state ^= drawn_state << 5;
        buf[i] = (uint8_t)(drawn_state >> 8);
        if (drawn_len == sizeof(drawn)) {
            die("more random bytes drawn than expected");
        }
        drawn[drawn_len++] = buf[i];
    }
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

static void hex(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02x", p[i]);
    }
}

static void hex_field(const char *name, const uint8_t *p, size_t len)
{
    printf("%s: \"", name);
    hex(p, len);
    printf("\", ");
}

static void hex_const(const char *doc, const char *name, const uint8_t *p, size_t len)
{
    printf("/// %s\npub const %s: &str = \"", doc, name);
    hex(p, len);
    printf("\";\n\n");
}

/* A generator for the content of pages and the operations of the
 * session. */
static uint32_t rng_state = 0x2545f491u;

static uint32_t rng(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

/* ------------------------------------------------------------------ */
/* One page under fixed keys                                           */
/* ------------------------------------------------------------------ */

static void emit_page(uint32_t addr, uint32_t counter, int pattern)
{
    uint8_t plain[PAGE_SIZE], encrypted[PAGE_SIZE], back[PAGE_SIZE], deciphered[PAGE_SIZE];
    uint8_t iv[PLATFORM_AES_BLOCK], mac[PLATFORM_SHA256_SIZE], mac_encrypted[PLATFORM_SHA256_SIZE];
    struct entry_s entry;

    for (size_t i = 0; i < PAGE_SIZE; i++) {
        switch (pattern) {
        case 0: plain[i] = 0; break;
        case 1: plain[i] = (uint8_t)i; break;
        case 2: plain[i] = (uint8_t)(0xff - 3 * i); break;
        default: plain[i] = (uint8_t)(rng() >> 11); break;
        }
    }
    entry.addr = addr;
    entry.iv = counter;

    compute_iv(iv, addr, counter);
    encrypt_page(plain, encrypted, addr, counter);
    decrypt_page(encrypted, back, addr, counter);
    if (memcmp(back, plain, PAGE_SIZE) != 0) {
        die("decrypt_page does not undo encrypt_page");
    }
    decrypt_page(plain, deciphered, addr, counter);
    compute_page_mac(plain, &entry, mac);
    compute_page_mac(encrypted, &entry, mac_encrypted);

    printf("PageVector { addr: 0x%08" PRIx32 ", counter: 0x%08" PRIx32 ", ", addr, counter);
    hex_field("plain", plain, PAGE_SIZE);
    hex_field("iv", iv, sizeof(iv));
    hex_field("encrypted", encrypted, PAGE_SIZE);
    hex_field("deciphered", deciphered, PAGE_SIZE);
    hex_field("mac", mac, sizeof(mac));
    hex_field("mac_encrypted", mac_encrypted, sizeof(mac_encrypted));
    printf("},\n");
}

static void emit_pages(void)
{
    for (size_t i = 0; i < 32; i++) {
        app.keys.hmac_static[i] = (uint8_t)(0x10 + i);
        app.keys.aes_dynamic[i] = (uint8_t)(0xa0 ^ (7 * i));
        app.keys.hmac_dynamic[i] = (uint8_t)(0xff - 5 * i);
    }

    hex_const("The static HMAC key of [`PAGES`].", "PAGES_HMAC_STATIC",
              app.keys.hmac_static, 32);
    hex_const("The dynamic AES key of [`PAGES`].", "PAGES_AES_DYNAMIC",
              app.keys.aes_dynamic, 32);
    hex_const("The dynamic HMAC key of [`PAGES`].", "PAGES_HMAC_DYNAMIC",
              app.keys.hmac_dynamic, 32);

    printf("/// Pages under the three keys above.\n");
    printf("pub const PAGES: &[PageVector] = &[\n");
    /* The same content at two counters and two addresses. */
    emit_page(0x00020000u, 1, 1);
    emit_page(0x00020000u, 2, 1);
    emit_page(0x00020100u, 1, 1);
    /* The counter that selects the static key. */
    emit_page(0x00010000u, 0, 2);
    emit_page(0x00020000u, 0, 1);
    /* Every byte of the address and the counter. */
    emit_page(0x7fffff00u, 0x01020304u, 0);
    emit_page(0x12345600u, 0x89abcdefu, 3);
    emit_page(0xffffff00u, 0xffffffffu, 3);
    emit_page(0x00000000u, 0x80000000u, 2);
    printf("];\n\n");
}

/* ------------------------------------------------------------------ */
/* keys_init                                                           */
/* ------------------------------------------------------------------ */

static void emit_keys(void)
{
    uint8_t seed[32];

    if (!platform_device_seed(PLATFORM_SEED_APP_HMAC, seed)) {
        die("the platform has no seed");
    }
    hex_const("The seed of upstream's std platform for the static key.", "SEED", seed, 32);

    printf("/// What `keys_init` derives and draws.\n");
    printf("pub const KEYS: &[KeysVector] = &[\n");
    for (int n = 0; n < 4; n++) {
        struct app_keys_s keys;
        uint8_t app_hash[PLATFORM_SHA256_SIZE];

        for (size_t i = 0; i < sizeof(app_hash); i++) {
            switch (n) {
            case 0: app_hash[i] = 0; break;
            case 1: app_hash[i] = (uint8_t)i; break;
            case 2: app_hash[i] = 0xff; break;
            default: app_hash[i] = (uint8_t)(rng() >> 9); break;
            }
        }
        drawn_len = 0;
        if (!keys_init(&keys, app_hash)) {
            die("keys_init failed");
        }
        printf("KeysVector { ");
        hex_field("app_hash", app_hash, sizeof(app_hash));
        hex_field("drawn", drawn, drawn_len);
        hex_field("hmac_static", keys.hmac_static, sizeof(keys.hmac_static));
        hex_field("aes_dynamic", keys.aes_dynamic, sizeof(keys.aes_dynamic));
        hex_field("hmac_dynamic", keys.hmac_dynamic, sizeof(keys.hmac_dynamic));
        printf("},\n");
    }
    printf("];\n\n");
}

/* ------------------------------------------------------------------ */
/* The generator of evictions                                          */
/* ------------------------------------------------------------------ */

static void emit_lfsr(void)
{
    lfsr_init();
    printf("/// What `lfsr_get_random` gives, call after call, from `lfsr_init`.\n");
    printf("pub const LFSR: &[u16] = &[\n");
    for (int i = 0; i < 40; i++) {
        printf("0x%04x, ", (unsigned)lfsr_get_random());
    }
    printf("];\n\n");
}

/* ------------------------------------------------------------------ */
/* The session                                                         */
/* ------------------------------------------------------------------ */

struct exchange {
    uint8_t *req, *resp;
    size_t req_len, resp_len;
};

static struct exchange exchanges[64];
static size_t n_exchanges;

/* What the session went through, to refuse a session that misses a part. */
static struct {
    unsigned code_pages, provided_pages, committed_pages;
    unsigned creations, updates, sends, receives, exits;
    unsigned refused, total;
} seen;

static void *copy(const uint8_t *p, size_t len)
{
    uint8_t *c = malloc(len + 1);

    if (c == NULL) {
        die("out of memory");
    }
    memcpy(c, p, len);
    return c;
}

/* The tamper hook of the host: it records, and changes nothing. */
static void record(uint16_t cmd, const uint8_t *req, size_t req_len,
                   uint8_t *resp, size_t *resp_len, void *unused)
{
    struct exchange *e;
    uint32_t counter;

    (void)unused;
    if (*resp_len == PLATFORM_IO_ERROR) {
        die("the host refused a request of the session");
    }
    if (n_exchanges == sizeof(exchanges) / sizeof(exchanges[0])) {
        die("too many exchanges in one operation");
    }
    e = &exchanges[n_exchanges++];
    e->req = copy(req, req_len);
    e->req_len = req_len;
    e->resp = copy(resp, *resp_len);
    e->resp_len = *resp_len;

    seen.total++;
    switch (cmd) {
    case CMD_REQUEST_PAGE:
        memcpy(&counter, resp + PAGE_SIZE, 4);
        if (counter != 0) {
            seen.committed_pages++;
        } else if (*resp_len == sizeof(struct page_response_s)) {
            seen.code_pages++;
        } else {
            seen.provided_pages++;
        }
        break;
    case CMD_COMMIT_PAGE:
        memcpy(&counter, req + 6, 4);
        if (counter == 1) {
            seen.creations++;
        } else {
            seen.updates++;
        }
        break;
    case CMD_SEND_BUFFER: seen.sends++; break;
    case CMD_RECV_BUFFER: seen.receives++; break;
    case CMD_EXIT: seen.exits++; break;
    default: break;
    }
}

static void emit_exchanges(void)
{
    printf("exchanges: &[");
    for (size_t i = 0; i < n_exchanges; i++) {
        printf("(\"");
        hex(exchanges[i].req, exchanges[i].req_len);
        printf("\", \"");
        hex(exchanges[i].resp, exchanges[i].resp_len);
        printf("\"), ");
        free(exchanges[i].req);
        free(exchanges[i].resp);
    }
    printf("] },\n");
    n_exchanges = 0;
}

static void emit_result(bool ok, uint32_t value)
{
    if (ok) {
        printf("result: Some(0x%" PRIx32 "), ", value);
    } else {
        printf("result: None, ");
        seen.refused++;
    }
}

static void do_fetch(uint32_t addr)
{
    uint32_t instruction = 0;
    bool ok = get_instruction(addr, &instruction);

    printf("Step { op: Op::Fetch(0x%08" PRIx32 "), ", addr);
    emit_result(ok, instruction);
    emit_exchanges();
}

static void do_load(uint32_t addr, size_t size)
{
    uint32_t value = 0;
    bool ok = mem_read(addr, size, &value);

    printf("Step { op: Op::Load(0x%08" PRIx32 ", %zu), ", addr, size);
    emit_result(ok, value);
    emit_exchanges();
}

static void do_store(uint32_t addr, size_t size, uint32_t value)
{
    bool ok = mem_write(addr, size, value);

    printf("Step { op: Op::Store(0x%08" PRIx32 ", %zu, 0x%08" PRIx32 "), ", addr, size, value);
    emit_result(ok, 0);
    emit_exchanges();
}

static void do_send(uint32_t addr, size_t size)
{
    bool ok = send_impl((guest_pointer_t){ .addr = addr }, size);

    printf("Step { op: Op::Send(0x%08" PRIx32 ", %zu), ", addr, size);
    emit_result(ok, 0);
    emit_exchanges();
}

static void do_receive(uint32_t addr, size_t size)
{
    size_t n = recv_impl((guest_pointer_t){ .addr = addr }, size);

    printf("Step { op: Op::Receive(0x%08" PRIx32 ", %zu), ", addr, size);
    emit_result(true, (uint32_t)n);
    emit_exchanges();
}

static void do_exit(uint32_t code)
{
    exit_impl(code);

    printf("Step { op: Op::Exit(0x%08" PRIx32 "), ", code);
    emit_result(true, 0);
    emit_exchanges();
}

/* An access of the CPU somewhere in what the session uses of the three
 * sections. */
static void do_any(void)
{
    static const size_t sizes[] = { 1, 2, 4 };
    uint32_t r = rng();
    uint32_t kind = (r >> 4) % 10;
    uint32_t offset = rng();
    size_t size = sizes[(r >> 12) % 3];
    uint32_t addr;

    if (kind < 2) {
        /* The last two bytes of the code are left alone: what follows
         * them is not code. */
        addr = CODE_START + (offset % (CODE_PAGES * PAGE_SIZE - 2));
        do_fetch(addr & ~1u);
        return;
    }
    if (kind < 6) {
        addr = DATA_START + offset % ((DATA_PAGES + HEAP_PAGES) * PAGE_SIZE);
    } else {
        addr = STACK_END - STACK_PAGES * PAGE_SIZE + offset % (STACK_PAGES * PAGE_SIZE);
    }
    if ((r >> 16) & 1) {
        do_store(addr, size, rng());
    } else {
        do_load(addr, size);
    }
}

static void emit_cache(const char *name, const struct cache_s *cache)
{
    printf("%s: &[", name);
    for (size_t i = 0; i < cache->npage; i++) {
        const struct page_s *page = &cache->pages[i];

        /* Free slots come first: their address is 0. */
        if (page->addr == 0) {
            continue;
        }
        printf("(0x%08" PRIx32 ", %" PRIu32 ", \"", page->addr, page->iv);
        hex(page->data, PAGE_SIZE);
        printf("\"), ");
    }
    printf("],\n");
}

static void emit_session(void)
{
    static uint8_t code[CODE_PAGES * PAGE_SIZE];
    static uint8_t data[DATA_PAGES * PAGE_SIZE];
    static uint8_t fed[300];
    struct hsm_app_spec spec;
    struct hsm_app *host;
    const uint8_t *signature;
    size_t signature_size;
    uint64_t requests, commits;
    uint32_t sp;

    for (size_t i = 0; i < sizeof(code); i++) {
        code[i] = (uint8_t)(rng() >> 13);
    }
    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(rng() >> 7);
    }
    for (size_t i = 0; i < sizeof(fed); i++) {
        fed[i] = (uint8_t)(rng() >> 5);
    }

    memset(&spec, 0, sizeof(spec));
    spec.name = "pager-vectors";
    spec.version = "1.0";
    spec.entrypoint = CODE_START + 0x40;
    spec.code_start = CODE_START;
    spec.code = code;
    spec.code_len = sizeof(code);
    spec.data_start = DATA_START;
    spec.data = data;
    spec.data_len = sizeof(data);
    spec.stack_start = STACK_START;
    spec.stack_end = STACK_END;
    spec.heap_size = HEAP_PAGES * PAGE_SIZE;

    host = hsm_sim_create(&spec);
    if (host == NULL) {
        die("hsm_sim_create failed");
    }
    hsm_app_attach(host);
    hsm_app_set_tamper(host, record, NULL);
    hsm_app_feed(host, fed, sizeof(fed));
    signature = hsm_app_signature(host, &signature_size);

    drawn_len = 0;
    if (!stream_init_app(signature, signature_size)) {
        die("stream_init_app failed");
    }
    sp = app.cpu.regs[RV_REG_SP];

    hex_const("The signature of the manifest of the session.", "SIGNATURE", signature,
              signature_size);
    hex_const("What `keys_init` drew at the start of the session.", "DRAWN", drawn, drawn_len);
    hex_const("What the host of the session has for the guest to receive.", "FED", fed,
              sizeof(fed));
    printf("/// The program counter that `stream_init_app` set.\n");
    printf("pub const PC: u32 = 0x%08" PRIx32 ";\n\n", app.cpu.pc);
    printf("/// The stack pointer that `stream_init_app` set.\n");
    printf("pub const SP: u32 = 0x%08" PRIx32 ";\n\n", sp);

    printf("/// The session: `stream_init_app` first, then each operation.\n");
    printf("pub const SESSION: &[Step] = &[\n");
    printf("Step { op: Op::Start, ");
    emit_result(true, 0);
    emit_exchanges();

    /* The code: the entry point, instructions on 16-bit boundaries, one
     * across two pages, and more pages than the cache holds. */
    do_fetch(app.cpu.pc);
    do_fetch(app.cpu.pc + 4);
    do_fetch(app.cpu.pc + 6);
    do_fetch(CODE_START + 0xfc);
    do_fetch(CODE_START + 0xfe);
    do_fetch(CODE_START + 0x1fe);
    for (uint32_t page = 3; page < CODE_PAGES; page++) {
        do_fetch(CODE_START + page * PAGE_SIZE + 4 * page);
    }
    do_fetch(app.cpu.pc);

    /* The data that came with the app: read, written, read again. */
    do_load(DATA_START, 4);
    do_load(DATA_START + 0x101, 1);
    do_load(DATA_START + 0x2fe, 2);
    do_store(DATA_START + 0x10, 4, 0x11223344u);
    do_store(DATA_START + 0x115, 1, 0xa5u);
    do_store(DATA_START + 0x2fc, 2, 0xbeefu);
    do_load(DATA_START + 0x10, 4);

    /* The stack: its first page, then three pages at once. */
    do_store(sp - 4, 4, 0x01020304u);
    do_load(sp - 4, 4);
    do_store(sp - 0x300, 4, 0xcafef00du);
    do_load(sp - 0x200, 4);

    /* The heap: its first page, then three pages at once, which takes
     * more room than the cache has. */
    do_store(DATA_START + 0x300, 4, 0x0badc0deu);
    do_load(DATA_START + 0x304, 4);
    do_store(DATA_START + 0x6f8, 2, 0x7777u);
    do_load(DATA_START + 0x10, 4);
    do_load(DATA_START + 0x115, 1);
    do_load(DATA_START + 0x2fc, 2);
    do_load(DATA_START + 0x300, 4);

    /* What the device refuses by itself. */
    do_store(CODE_START + 0x20, 4, 0);
    do_load(DATA_START + 0xfe, 4);
    do_store(STACK_END - 0x101, 2, 0);
    do_load(0x00030000u, 4);
    do_load(STACK_END, 1);
    do_fetch(DATA_START);
    do_fetch(CODE_START + 0x41);

    /* A message from two pages, and bytes of the host into a page that
     * is in the cache. */
    do_store(DATA_START + 0x180, 4, 0x64636261u);
    do_store(DATA_START + 0x200, 4, 0x68676665u);
    do_send(DATA_START + 0x17c, 0x90);
    do_send(DATA_START + 0x200, 0);
    do_send(DATA_START + 0x200, 513);
    do_store(DATA_START + 0x500, 1, 0);
    do_receive(DATA_START + 0x520, 64);
    do_load(DATA_START + 0x520, 4);
    do_load(DATA_START + 0x55c, 4);
    do_receive(DATA_START + 0x560, 0);

    /* Anything, for a while. */
    for (int i = 0; i < 24; i++) {
        do_any();
    }

    do_exit(0x2a);
    printf("];\n\n");

    hsm_app_stats(host, &requests, &commits);
    fprintf(stderr,
            "pager-vectors: %u exchanges: %u code pages, %u provided, %u committed, "
            "%u creations, %u updates, %u sends, %u receives, %u refusals of the device\n",
            seen.total, seen.code_pages, seen.provided_pages, seen.committed_pages,
            seen.creations, seen.updates, seen.sends, seen.receives, seen.refused);
    if (seen.code_pages < 8 || seen.provided_pages < 3 || seen.committed_pages < 8
        || seen.creations < 8 || seen.updates < 8 || seen.sends < 2 || seen.receives < 2
        || seen.exits != 1 || seen.refused < 8) {
        die("the session misses something");
    }

    printf("/// The device at the end of the session.\n");
    printf("pub const END: End = End {\n");
    hex_field("root", ctx.root_hash, sizeof(ctx.root_hash));
    printf("size: %" PRIu32 ", last: (0x%08" PRIx32 ", %" PRIu32 "),\n", gs_u32_get(&ctx.n),
           ctx.last_entry.addr, ctx.last_entry.iv);
    printf("bss_max: 0x%08" PRIx32 ", stack_min: 0x%08" PRIx32 ",\n", memory.bss_max,
           memory.stack_min);
    printf("page_requests: %" PRIu64 ", commits: %" PRIu64 ",\n", requests, commits);
    emit_cache("code", &memory.code);
    emit_cache("stack", &memory.stack);
    emit_cache("data", &memory.data);
    printf("next_eviction: 0x%04x,\n", (unsigned)lfsr_get_random());
    printf("};\n");

    hsm_app_destroy(host);
}

/* ------------------------------------------------------------------ */

static void emit_prelude(void)
{
    printf("// Copyright the vanadium-rs contributors.\n");
    printf("// Rust port of ph-vanadium by ZKNox (see NOTICE).\n");
    printf("// SPDX-License-Identifier: Apache-2.0\n\n");
    printf("//! What upstream's C code computes and exchanges, for the tests.\n");
    printf("//!\n");
    printf("//! Generated by `tools/pager-vectors/generate.sh` from upstream commit\n");
    printf("//! `%s`. Do not edit: run the script again.\n", UPSTREAM_COMMIT);
    printf("//!\n");
    printf("//! Bytes are in hex. The first part is what the static functions of\n");
    printf("//! upstream's `vm/src/stream.c` give for one page under fixed keys, what\n");
    printf("//! `keys_init` of `vm/src/keys.c` derives and draws, and what the\n");
    printf("//! generator of `vm/src/memory.c` gives. The second part is a session of\n");
    printf("//! upstream's device (`stream.c`, `memory.c`, `merkle.c`, `keys.c`, four\n");
    printf("//! slots a cache) with upstream's host (`vm/platforms/std/hsm_sim.c`):\n");
    printf("//! each operation, its result, and its requests and replies as the\n");
    printf("//! host saw them.\n\n");

    printf("/// One page under fixed keys.\n");
    printf("pub struct PageVector {\n");
    printf("/// The address of the page.\n");
    printf("pub addr: u32,\n");
    printf("/// Its counter.\n");
    printf("pub counter: u32,\n");
    printf("/// Its content.\n");
    printf("pub plain: &'static str,\n");
    printf("/// `compute_iv(addr, counter)`.\n");
    printf("pub iv: &'static str,\n");
    printf("/// `encrypt_page(plain, addr, counter)`.\n");
    printf("pub encrypted: &'static str,\n");
    printf("/// `decrypt_page(plain, addr, counter)`: `plain` taken as a ciphertext.\n");
    printf("/// `decrypt_page(encrypted, addr, counter)` is `plain`: the harness checks.\n");
    printf("pub deciphered: &'static str,\n");
    printf("/// `compute_page_mac(plain, (addr, counter))`.\n");
    printf("pub mac: &'static str,\n");
    printf("/// `compute_page_mac(encrypted, (addr, counter))`: the MAC of a commit.\n");
    printf("pub mac_encrypted: &'static str,\n");
    printf("}\n\n");

    printf("/// One call of `keys_init`.\n");
    printf("pub struct KeysVector {\n");
    printf("/// The hash of the app.\n");
    printf("pub app_hash: &'static str,\n");
    printf("/// The bytes that the random source of the platform gave, in order.\n");
    printf("pub drawn: &'static str,\n");
    printf("/// The static HMAC key.\n");
    printf("pub hmac_static: &'static str,\n");
    printf("/// The dynamic AES key.\n");
    printf("pub aes_dynamic: &'static str,\n");
    printf("/// The dynamic HMAC key.\n");
    printf("pub hmac_dynamic: &'static str,\n");
    printf("}\n\n");

    printf("/// An operation of the session.\n");
    printf("pub enum Op {\n");
    printf("/// `stream_init_app(SIGNATURE)`.\n");
    printf("Start,\n");
    printf("/// `get_instruction(addr)`: the result is the instruction.\n");
    printf("Fetch(u32),\n");
    printf("/// `mem_read(addr, size)`: the result is the value.\n");
    printf("Load(u32, u32),\n");
    printf("/// `mem_write(addr, size, value)`.\n");
    printf("Store(u32, u32, u32),\n");
    printf("/// `send_impl(addr, size)`.\n");
    printf("Send(u32, u32),\n");
    printf("/// `recv_impl(addr, size)`: the result is the number of bytes.\n");
    printf("Receive(u32, u32),\n");
    printf("/// `exit_impl(code)`.\n");
    printf("Exit(u32),\n");
    printf("}\n\n");

    printf("/// An operation, what upstream's device answered and what it exchanged\n");
    printf("/// with the host for it.\n");
    printf("pub struct Step {\n");
    printf("/// The operation.\n");
    printf("pub op: Op,\n");
    printf("/// `None` if upstream refused, else the result, 0 if the operation has\n");
    printf("/// none.\n");
    printf("pub result: Option<u32>,\n");
    printf("/// Each request and the reply to it, in order.\n");
    printf("pub exchanges: &'static [(&'static str, &'static str)],\n");
    printf("}\n\n");

    printf("/// A page of a cache: address, counter, content.\n");
    printf("pub type CachedPage = (u32, u32, &'static str);\n\n");

    printf("/// The state of upstream's device.\n");
    printf("pub struct End {\n");
    printf("/// The root of the tree.\n");
    printf("pub root: &'static str,\n");
    printf("/// The number of entries of the tree.\n");
    printf("pub size: u32,\n");
    printf("/// The last entry of the tree: address, counter.\n");
    printf("pub last: (u32, u32),\n");
    printf("/// Where the data that exist end.\n");
    printf("pub bss_max: u32,\n");
    printf("/// Where the stack that exists starts.\n");
    printf("pub stack_min: u32,\n");
    printf("/// The page requests that the host counted.\n");
    printf("pub page_requests: u64,\n");
    printf("/// The commits that the host counted.\n");
    printf("pub commits: u64,\n");
    printf("/// The pages of the cache of the code, in the order of the cache.\n");
    printf("pub code: &'static [CachedPage],\n");
    printf("/// The pages of the cache of the stack.\n");
    printf("pub stack: &'static [CachedPage],\n");
    printf("/// The pages of the cache of the data.\n");
    printf("pub data: &'static [CachedPage],\n");
    printf("/// What `lfsr_get_random` gives next.\n");
    printf("pub next_eviction: u16,\n");
    printf("}\n\n");

    printf("/// Where the code of the session starts.\n");
    printf("pub const CODE_START: u32 = 0x%08x;\n\n", CODE_START);
    printf("/// Where the data of the session start.\n");
    printf("pub const DATA_START: u32 = 0x%08x;\n\n", DATA_START);
    printf("/// Where the stack of the session ends.\n");
    printf("pub const STACK_END: u32 = 0x%08x;\n\n", STACK_END);
}

int main(void)
{
    gs_set_glitch_handler(on_glitch);

    emit_prelude();
    emit_pages();
    emit_keys();
    emit_lfsr();
    emit_session();

    return 0;
}
