/*
 * Copyright the vanadium-rs contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Runs upstream's Keccak-256 system calls (vm/src/ecall_keccak256.c, with
 * vm/thirdparty/sha3) on a list of sessions of a guest, and prints what
 * each call left in guest memory, as Rust source for
 * src/ecall/keccak/vectors.rs.
 *
 * Upstream's sources are included and linked as they are, none is copied.
 * This file is the memory mapper that the calls are linked with: the four
 * functions of vm/src/ecall.h, over 4096 bytes of guest memory.
 *
 * Every session is run three times, on three mappers. Upstream's library
 * absorbs a whole block of the message where the mapper hands it, without
 * a copy through the context, if it is handed whole at a host address
 * that is a multiple of 8. So the bytes of the `message` field that no
 * call reads again depend on how the mapper cuts guest memory and where
 * it keeps it:
 *
 *   pieces  buffers of at most 128 bytes: no block is handed whole, every
 *           byte of the message goes through the context. This is the
 *           one whose memory is printed in full.
 *   whole   a buffer of any size in one piece, as vm/tests/vm.c and
 *           vm/tests/hardening/mapper_protected.c, in memory that is
 *           aligned on 8 bytes.
 *   pages   pages of 256 bytes kept in upstream's struct page_s, as
 *           vm/src/stream.c: the bytes of a page are 4 bytes after a
 *           multiple of 8.
 *
 * Everything else has to be the same on the three, or this program stops:
 * the state, the count of waiting bytes, the waiting bytes, the digests.
 * For `whole` and `pages`, the first 136 bytes of `message` are printed
 * where they are not those of `pieces`.
 *
 * Only contexts that upstream's calls wrote, or that they handle as they
 * handle those, are given to upstream's code.
 *
 * To be built for a 32-bit host (-m32), as the driver of the flat
 * machine: upstream's calls take guest addresses and sizes in the C types
 * of the host.
 */
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ecall.h"
#include "ecall_keccak256.h"
#include "page.h"
#include "sha3.h"

#define GUEST_ADDR 0x00020000u
#define GUEST_SIZE 4096u

#define CONTEXT_SIZE 400u
#define DIGEST_SIZE  32u
#define RATE         136u
#define PIECE_SIZE   128u

enum host { HOST_PIECES, HOST_WHOLE, HOST_PAGES, HOST_COUNT };

/* Guest memory, once for each mapper. */
static uint8_t flat[2][GUEST_SIZE] __attribute__((aligned(8)));
static struct page_s paged[GUEST_SIZE / PAGE_SIZE] __attribute__((aligned(8)));

/* The mapper that the calls are linked with, for now. */
static enum host host;

static void die(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    fprintf(stderr, "driver: ");
    vfprintf(stderr, format, args);
    fprintf(stderr, "\n");
    va_end(args);
    exit(1);
}

/* Where a mapper keeps the byte of guest memory at `offset`. */
static uint8_t *byte_of(enum host h, uint32_t offset)
{
    if (h == HOST_PAGES) {
        return &paged[offset / PAGE_SIZE].data[offset % PAGE_SIZE];
    }
    return &flat[h][offset];
}

/* The size of the pieces that a mapper hands out; zero for no limit. */
static uint32_t piece_of(enum host h)
{
    switch (h) {
    case HOST_PIECES:
        return PIECE_SIZE;
    case HOST_PAGES:
        return PAGE_SIZE;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* The mapper: what vm/src/ecall.h asks for                            */
/* ------------------------------------------------------------------ */

size_t get_size_in_page(const uintptr_t addr, const size_t size)
{
    uint32_t piece = piece_of(host);
    size_t room;

    if (piece == 0) {
        return size;
    }
    room = piece - (addr % piece);
    return size < room ? size : room;
}

uint8_t *get_buffer(const uintptr_t addr, const size_t size,
                    const bool writeable)
{
    uint32_t piece = piece_of(host);
    uint32_t offset;

    (void)writeable;
    if (addr < GUEST_ADDR || size > GUEST_SIZE ||
        addr - GUEST_ADDR > GUEST_SIZE - size) {
        return NULL;
    }
    offset = (uint32_t)(addr - GUEST_ADDR);
    if (piece != 0 && (size == 0 || offset % piece + size > piece)) {
        return NULL;
    }
    return byte_of(host, offset);
}

bool copy_guest_buffer(guest_pointer_t p_src, void *buf, size_t size)
{
    while (size > 0) {
        size_t n = get_size_in_page(p_src.addr, size);
        const uint8_t *buffer = get_buffer(p_src.addr, n, false);

        if (buffer == NULL) {
            return false;
        }
        memmove(buf, buffer, n);
        p_src.addr += n;
        buf = (uint8_t *)buf + n;
        size -= n;
    }
    return true;
}

bool copy_host_buffer(guest_pointer_t p_dst, void *buf, size_t size)
{
    while (size > 0) {
        size_t n = get_size_in_page(p_dst.addr, size);
        uint8_t *buffer = get_buffer(p_dst.addr, n, true);

        if (buffer == NULL) {
            return false;
        }
        memmove(buffer, buf, n);
        p_dst.addr += n;
        buf = (uint8_t *)buf + n;
        size -= n;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Guest memory, from outside                                          */
/* ------------------------------------------------------------------ */

static uint32_t offset_of(uint32_t addr, uint32_t size)
{
    if (addr < GUEST_ADDR || size > GUEST_SIZE ||
        addr - GUEST_ADDR > GUEST_SIZE - size) {
        die("%" PRIu32 " bytes at 0x%08" PRIx32 " are not in memory", size,
            addr);
    }
    return addr - GUEST_ADDR;
}

static void peek(enum host h, uint32_t addr, uint8_t *out, uint32_t size)
{
    uint32_t offset = offset_of(addr, size);
    uint32_t i;

    for (i = 0; i < size; i++) {
        out[i] = *byte_of(h, offset + i);
    }
}

static void poke(enum host h, uint32_t addr, const uint8_t *in, uint32_t size)
{
    uint32_t offset = offset_of(addr, size);
    uint32_t i;

    for (i = 0; i < size; i++) {
        *byte_of(h, offset + i) = in[i];
    }
}

/* What memory holds when a session starts: src/ecall/keccak/tests has the
 * same formula. */
static uint8_t initial(uint32_t offset)
{
    return (uint8_t)(offset * 37u + (offset >> 8) * 101u + 11u);
}

static uint32_t fnv1a(enum host h)
{
    uint32_t hash = 0x811c9dc5u;
    uint32_t i;

    for (i = 0; i < GUEST_SIZE; i++) {
        hash = (hash ^ *byte_of(h, i)) * 0x01000193u;
    }
    return hash;
}

/* ------------------------------------------------------------------ */
/* Printing                                                            */
/* ------------------------------------------------------------------ */

/* Bytes in hex, without the zeroes that end them. */
static void print_hex(const uint8_t *bytes, uint32_t size)
{
    uint32_t i;

    while (size > 0 && bytes[size - 1] == 0) {
        size--;
    }
    printf("\"");
    for (i = 0; i < size; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\"");
}

/* The fields of a context, as the guest keeps them. */
struct fields {
    uint8_t hash[200];
    uint8_t message[192];
    uint32_t rest;
    uint32_t block_size;
};

static struct fields fields_at(enum host h, uint32_t at)
{
    uint8_t bytes[CONTEXT_SIZE];
    struct fields f;

    peek(h, at, bytes, CONTEXT_SIZE);
    memcpy(f.hash, bytes, 200);
    memcpy(f.message, bytes + 200, 192);
    f.rest = (uint32_t)bytes[392] | (uint32_t)bytes[393] << 8 |
             (uint32_t)bytes[394] << 16 | (uint32_t)bytes[395] << 24;
    f.block_size = (uint32_t)bytes[396] | (uint32_t)bytes[397] << 8 |
                   (uint32_t)bytes[398] << 16 | (uint32_t)bytes[399] << 24;
    return f;
}

/* Prints the context at `at` after a call, and checks what the three
 * mappers have to agree on. */
static void print_left(uint32_t at, const uint32_t a0[HOST_COUNT])
{
    static const char *const names[HOST_COUNT] = { "", "whole", "pages" };
    struct fields f = fields_at(HOST_PIECES, at);
    uint32_t i;
    int h;

    if (f.block_size != RATE || f.rest >= RATE) {
        die("a context that is not one of Keccak-256");
    }
    for (i = RATE; i < sizeof(f.message); i++) {
        if (f.message[i] != 0) {
            die("a byte after the block");
        }
    }

    printf("left: Left { a0: 0x%08" PRIx32 ", memory: 0x%08" PRIx32
           ", hash: ", a0[HOST_PIECES], fnv1a(HOST_PIECES));
    print_hex(f.hash, sizeof(f.hash));
    printf(", message: ");
    print_hex(f.message, RATE);
    printf(", rest: %" PRIu32, f.rest);

    for (h = HOST_WHOLE; h < HOST_COUNT; h++) {
        struct fields g = fields_at((enum host)h, at);

        if (a0[h] != a0[HOST_PIECES] || g.block_size != f.block_size ||
            g.rest != f.rest || memcmp(g.hash, f.hash, sizeof(f.hash)) != 0 ||
            memcmp(g.message, f.message, f.rest) != 0 ||
            memcmp(g.message + RATE, f.message + RATE,
                   sizeof(f.message) - RATE) != 0) {
            die("the mappers do not agree on a context");
        }
        printf(", %s: ", names[h]);
        if (memcmp(g.message, f.message, RATE) != 0) {
            printf("Some(");
            print_hex(g.message, RATE);
            printf(")");
        } else {
            printf("None");
        }
    }
    printf(" }");
}

/* ------------------------------------------------------------------ */
/* The steps of a session                                              */
/* ------------------------------------------------------------------ */

/* In each call, a0 holds the address of the context, and upstream's
 * dispatcher gives the call that register for its result. */

static void begin(const char *name)
{
    uint32_t i;
    int h;

    for (h = 0; h < HOST_COUNT; h++) {
        for (i = 0; i < GUEST_SIZE; i++) {
            *byte_of((enum host)h, i) = initial(i);
        }
    }
    printf("Case { name: \"%s\", steps: &[\n", name);
}

static void end(void)
{
    printf("] },\n");
}

/* The host, or the guest, puts bytes in memory. */
static void s_write(uint32_t at, const uint8_t *bytes, uint32_t size)
{
    uint32_t i;
    int h;

    for (h = 0; h < HOST_COUNT; h++) {
        poke((enum host)h, at, bytes, size);
    }
    printf("Step::Write { at: 0x%08" PRIx32 ", bytes: \"", at);
    for (i = 0; i < size; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\" },\n");
}

/* The guest copies bytes of its memory. */
static void s_copy(uint32_t to, uint32_t from, uint32_t size)
{
    uint8_t bytes[GUEST_SIZE];
    int h;

    for (h = 0; h < HOST_COUNT; h++) {
        peek((enum host)h, from, bytes, size);
        poke((enum host)h, to, bytes, size);
    }
    printf("Step::Copy { to: 0x%08" PRIx32 ", from: 0x%08" PRIx32
           ", size: %" PRIu32 " },\n", to, from, size);
}

/* Every call of a session succeeds. */
static void must(bool ok)
{
    if (!ok) {
        die("a call of upstream failed");
    }
}

static void s_init(uint32_t at)
{
    uint32_t a0[HOST_COUNT];
    int h;

    for (h = 0; h < HOST_COUNT; h++) {
        eret_t eret = { .addr = at };
        guest_pointer_t p_ctx = { .addr = at };

        host = (enum host)h;
        must(sys_keccak256_init(&eret, p_ctx));
        a0[h] = (uint32_t)eret.addr;
    }
    printf("Step::Init { at: 0x%08" PRIx32 ", ", at);
    print_left(at, a0);
    printf(" },\n");
}

static void s_update(uint32_t at, uint32_t from, uint32_t size)
{
    uint32_t a0[HOST_COUNT];
    int h;

    for (h = 0; h < HOST_COUNT; h++) {
        eret_t eret = { .addr = at };
        guest_pointer_t p_ctx = { .addr = at };
        guest_pointer_t p_buf = { .addr = from };

        host = (enum host)h;
        must(sys_keccak256_update(&eret, p_ctx, p_buf, size));
        a0[h] = (uint32_t)eret.addr;
    }
    printf("Step::Update { at: 0x%08" PRIx32 ", from: 0x%08" PRIx32
           ", size: %" PRIu32 ", ", at, from, size);
    print_left(at, a0);
    printf(" },\n");
}

static void s_final(uint32_t at, uint32_t to)
{
    uint8_t digest[HOST_COUNT][DIGEST_SIZE];
    uint32_t a0[HOST_COUNT];
    int h;

    for (h = 0; h < HOST_COUNT; h++) {
        eret_t eret = { .addr = at };
        guest_pointer_t p_ctx = { .addr = at };
        guest_pointer_t p_buf = { .addr = to };

        host = (enum host)h;
        must(sys_keccak256_final(&eret, p_ctx, p_buf));
        a0[h] = (uint32_t)eret.addr;
        peek(host, to, digest[h], DIGEST_SIZE);
        if (a0[h] != a0[0] || memcmp(digest[h], digest[0], DIGEST_SIZE) != 0) {
            die("the mappers do not agree on a digest");
        }
    }
    printf("Step::Final { at: 0x%08" PRIx32 ", to: 0x%08" PRIx32
           ", a0: 0x%08" PRIx32 ", memory: 0x%08" PRIx32 ", digest: \"",
           at, to, a0[0], fnv1a(HOST_PIECES));
    for (h = 0; h < (int)DIGEST_SIZE; h++) {
        printf("%02x", digest[0][h]);
    }
    printf("\" },\n");
}

/* ------------------------------------------------------------------ */
/* The sessions                                                        */
/* ------------------------------------------------------------------ */

/* Two contexts, two digests, and the rest for messages. */
#define A  (GUEST_ADDR + 0x000u)
#define B  (GUEST_ADDR + 0x200u)
#define D1 (GUEST_ADDR + 0x3a0u)
#define D2 (GUEST_ADDR + 0x3c0u)
#define M  (GUEST_ADDR + 0x400u)

static char name[128];

static const char *named(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    vsnprintf(name, sizeof(name), format, args);
    va_end(args);
    return name;
}

/* One message in one update. */
static void one_update(uint32_t from, uint32_t size)
{
    begin(named("%" PRIu32 " bytes at an address that is %" PRIu32
                " after a multiple of 8", size, from % 8u));
    s_init(A);
    s_update(A, from, size);
    s_final(A, D1);
    end();
}

static void sessions(void)
{
    static const uint32_t sizes[] = { 1, 135, 136, 137, 271, 272,
                                      273, 408, 1000, 3000 };
    static const uint32_t aligned[] = { 136, 137, 272, 408, 1000 };
    static const uint32_t uneven[] = { 0, 1, 135, 0,   136, 137, 7,  128, 272,
                                       3, 0, 133, 408, 64,  71,  1,  300 };
    static const uint32_t rests[] = { 0, 1, 135 };
    uint32_t from;
    size_t i;

    begin("no message");
    s_init(A);
    s_final(A, D1);
    end();

    begin("an update of no byte");
    s_init(A);
    s_update(A, M, 0);
    s_final(A, D1);
    end();

    begin("abc");
    s_write(M, (const uint8_t *)"abc", 3);
    s_init(A);
    s_update(A, M, 3);
    s_final(A, D1);
    end();

    /* An address that is no multiple of 8 for any of the mappers, then
     * one for `whole`, then one for `pages`. */
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        one_update(M + 3u, sizes[i]);
    }
    for (i = 0; i < sizeof(aligned) / sizeof(aligned[0]); i++) {
        one_update(M, aligned[i]);
        one_update(M + 4u, aligned[i]);
    }

    begin("a byte at a time over the end of a block");
    s_init(A);
    s_update(A, M + 1u, 130);
    for (i = 0; i < 10; i++) {
        s_update(A, M + 131u + (uint32_t)i, 1);
    }
    s_final(A, D1);
    end();

    begin("updates of uneven sizes");
    s_init(A);
    from = M + 5u;
    for (i = 0; i < sizeof(uneven) / sizeof(uneven[0]); i++) {
        s_update(A, from, uneven[i]);
        from += uneven[i];
    }
    s_final(A, D1);
    end();

    for (from = M; from <= M + 2u; from += 2u) {
        begin(named("a block at a time, at an address that is %" PRIu32
                    " after a multiple of 8", from % 8u));
        s_init(A);
        for (i = 0; i < 4; i++) {
            s_update(A, from + (uint32_t)i * RATE, RATE);
        }
        s_final(A, D1);
        end();
    }

    begin("a block at a time from the middle of a block");
    s_init(A);
    s_update(A, M, 69);
    for (i = 0; i < 3; i++) {
        s_update(A, M + 69u + (uint32_t)i * RATE, RATE);
    }
    s_update(A, M + 69u + 3u * RATE, 67);
    s_final(A, D1);
    end();

    begin("a context that the guest copies after a common prefix");
    s_init(A);
    s_update(A, M, 200);
    s_copy(B, A, CONTEXT_SIZE);
    s_update(A, M + 200u, 300);
    s_update(B, M + 11u, 77);
    s_final(A, D1);
    s_final(B, D2);
    end();

    begin("a context that is ended twice, and gone on with");
    s_init(A);
    s_update(A, M, 100);
    s_final(A, D1);
    s_final(A, D2);
    s_update(A, M + 100u, 200);
    s_final(A, D1);
    end();

    begin("a digest on the state of its context");
    s_init(A);
    s_update(A, M, 50);
    s_final(A, A);
    s_update(A, M + 50u, 10);
    s_final(A, D1);
    end();

    begin("a message that is the context");
    s_init(A);
    s_update(A, M, 77);
    s_update(A, A, CONTEXT_SIZE);
    s_final(A, D1);
    end();

    /* A context that no init call wrote, with the fields that the calls
     * rely on as they write them: any state, any waiting bytes. */
    for (i = 0; i < sizeof(rests) / sizeof(rests[0]); i++) {
        uint8_t context[CONTEXT_SIZE];
        uint32_t j;

        memset(context, 0, sizeof(context));
        for (j = 0; j < 200u + RATE; j++) {
            context[j] = (uint8_t)(j * 59u + (uint32_t)i * 17u + 7u);
        }
        context[392] = (uint8_t)rests[i];
        context[396] = (uint8_t)RATE;

        begin(named("a context with any state, and %" PRIu32
                    " bytes that wait", rests[i]));
        s_write(A, context, sizeof(context));
        s_update(A, M + 3u, 10);
        s_update(A, M + 13u, 300);
        s_final(A, D1);
        end();
    }
}

int main(void)
{
    uint32_t i;

    if (sizeof(SHA3_CTX) != CONTEXT_SIZE || sizeof(uintptr_t) != 4) {
        die("to be built for a 32-bit host");
    }
    if ((uintptr_t)flat[HOST_WHOLE] % 8u != 0 ||
        (uintptr_t)paged[0].data % 8u != 4) {
        die("the memory of the mappers is not where it is said to be");
    }
    for (i = 0; i < GUEST_SIZE; i++) {
        *byte_of(HOST_PIECES, i) = initial(i);
    }

    printf(
        "// Copyright the vanadium-rs contributors.\n"
        "// Rust port of ph-vanadium by ZKNox (see NOTICE).\n"
        "// SPDX-License-Identifier: Apache-2.0\n"
        "\n"
        "//! What upstream's Keccak-256 system calls leave in guest memory, in\n"
        "//! sessions of a guest, for the tests.\n"
        "//!\n"
        "//! Generated by `tools/ecall-vectors/generate.sh` from upstream commit\n"
        "//! `" UPSTREAM_COMMIT "`. Do not edit: run the script again.\n"
        "//!\n"
        "//! Each call was made by upstream's `sys_keccak256_init`,\n"
        "//! `sys_keccak256_update` and `sys_keccak256_final`\n"
        "//! (`vm/src/ecall_keccak256.c`, with `vm/thirdparty/sha3`), built for a\n"
        "//! 32-bit host, on a memory mapper that hands out buffers of at most 128\n"
        "//! bytes: every byte of a message goes through the context. What is\n"
        "//! recorded is what that run left.\n"
        "//!\n"
        "//! Each session was also run on two other mappers, which hand out a\n"
        "//! block of the message whole: `whole`, with a buffer of any size in\n"
        "//! one piece of memory that is aligned on 8 bytes, as upstream's test\n"
        "//! harnesses, and `pages`, with the pages of 256 bytes of upstream's\n"
        "//! `struct page_s`, as `vm/src/stream.c`. There, upstream's library\n"
        "//! absorbs a block where it lies if its host address is a multiple of\n"
        "//! 8, and the bytes of `message` that no call reads again are left\n"
        "//! from an older block. The state, the count of waiting bytes, the\n"
        "//! waiting bytes and the digests were the same on the three.\n"
        "\n"
        "/// Guest address of the memory of a session.\n"
        "pub const GUEST_ADDR: u32 = 0x%08" PRIx32 ";\n"
        "\n"
        "/// Size of the memory of a session, in bytes. When a session starts,\n"
        "/// the byte at offset `i` is `i * 37 + (i >> 8) * 101 + 11`, cut to 8\n"
        "/// bits.\n"
        "pub const GUEST_SIZE: usize = %" PRIu32 ";\n"
        "\n"
        "/// FNV-1a, on 32 bits, of the memory when a session starts.\n"
        "pub const INITIAL_MEMORY: u32 = 0x%08" PRIx32 ";\n"
        "\n"
        "/// What a call left.\n"
        "pub struct Left {\n"
        "    /// The register `a0`, which held the address of the context: the\n"
        "    /// result of the call is stored there through a C `bool`.\n"
        "    pub a0: u32,\n"
        "    /// FNV-1a, on 32 bits, of the memory after the call.\n"
        "    pub memory: u32,\n"
        "    /// The `hash` field of the context of the call: 200 bytes, in hex,\n"
        "    /// without the zeroes that end them.\n"
        "    pub hash: &'static str,\n"
        "    /// The first 136 bytes of its `message` field, in the same way.\n"
        "    /// The 56 bytes after them are zero.\n"
        "    pub message: &'static str,\n"
        "    /// Its `rest` field. The `block_size` field is 136.\n"
        "    pub rest: u32,\n"
        "    /// The first 136 bytes of `message` on the mapper `whole`, if\n"
        "    /// they are not the same.\n"
        "    pub whole: Option<&'static str>,\n"
        "    /// The first 136 bytes of `message` on the mapper `pages`, if\n"
        "    /// they are not the same.\n"
        "    pub pages: Option<&'static str>,\n"
        "}\n"
        "\n"
        "/// A step of a session.\n"
        "pub enum Step {\n"
        "    /// Bytes, in hex, are put in memory at `at`.\n"
        "    Write { at: u32, bytes: &'static str },\n"
        "    /// The guest copies `size` bytes of its memory.\n"
        "    Copy { to: u32, from: u32, size: u32 },\n"
        "    /// The init call, on the context at `at`.\n"
        "    Init { at: u32, left: Left },\n"
        "    /// The update call, with the `size` bytes at `from`.\n"
        "    Update { at: u32, from: u32, size: u32, left: Left },\n"
        "    /// The final call, with the digest at `to`: `a0` and the memory\n"
        "    /// after the call, as in [`Left`], and the digest, in hex.\n"
        "    Final { at: u32, to: u32, a0: u32, memory: u32, digest: &'static str },\n"
        "}\n"
        "\n"
        "/// A session of a guest.\n"
        "pub struct Case {\n"
        "    /// What the session is about.\n"
        "    pub name: &'static str,\n"
        "    /// Its steps, in order.\n"
        "    pub steps: &'static [Step],\n"
        "}\n"
        "\n"
        "/// The sessions.\n"
        "#[rustfmt::skip]\n"
        "pub const CASES: &[Case] = &[\n",
        GUEST_ADDR, GUEST_SIZE, fnv1a(HOST_PIECES));
    sessions();
    printf("];\n");
    return 0;
}
