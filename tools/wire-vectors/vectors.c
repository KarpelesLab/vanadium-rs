/*
 * Copyright the vanadium-rs contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * vectors.c — prints, as Rust source, the bytes of the manifest and of every
 * message of the host protocol, as the packed C structs of ph-vanadium lay
 * them out. The output is src/wire/vectors.rs: see generate.sh.
 *
 * The structs come from upstream's own headers, and each field is set by
 * name, so the bytes are what upstream's VM and host put on the wire. Every
 * field of a message gets a value that no other field of that message has: a
 * field read at the wrong offset, or in the wrong byte order, shows.
 *
 * The values are repeated by hand in src/wire/tests.rs. Change both together.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "merkle.h"
#include "stream.h"

/* MAX_PROOF_COUNT, IO_RESP_SIZE and SEND_BUFFER_MAX_SIZE: upstream defines
 * them in stream.c, and generate.sh extracts them from there. */
#include "stream_defines.h"

#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the vectors are those of a little-endian machine: generate them on one"
#endif

/* p[i] = start + i * step, modulo 256 */
static void fill(void *p, size_t n, unsigned start, unsigned step)
{
    uint8_t *b = p;

    for (size_t i = 0; i < n; i++) {
        b[i] = (uint8_t)(start + i * step);
    }
}

static void print_bytes(const char *doc, const char *name, const void *p, size_t n)
{
    const uint8_t *b = p;

    printf("\n/// %s\npub const %s: [u8; %zu] = [", doc, name, n);
    for (size_t i = 0; i < n; i++) {
        printf("0x%02x,", b[i]);
    }
    printf("];\n");
}

static void print_usize(const char *doc, const char *name, size_t value)
{
    printf("\n/// %s\npub const %s: usize = %zu;\n", doc, name, value);
}

static void print_u16(const char *doc, const char *name, unsigned value)
{
    printf("\n/// %s\npub const %s: u16 = 0x%04x;\n", doc, name, value);
}

static void print_u32(const char *doc, const char *name, uint32_t value)
{
    printf("\n/// %s\npub const %s: u32 = %lu;\n", doc, name, (unsigned long)value);
}

static void constants(void)
{
    print_usize("`PAGE_SIZE`.", "PAGE_SIZE", PAGE_SIZE);
    print_usize("`NUM_SECTIONS`.", "NUM_SECTIONS", NUM_SECTIONS);
    print_usize("`SECTION_CODE`.", "SECTION_CODE", SECTION_CODE);
    print_usize("`SECTION_STACK`.", "SECTION_STACK", SECTION_STACK);
    print_usize("`SECTION_DATA`.", "SECTION_DATA", SECTION_DATA);
    print_u32("`MANIFEST_VERSION`.", "MANIFEST_VERSION", MANIFEST_VERSION);
    print_usize("`MAX_PROOF_COUNT`, from `stream.c`.", "MAX_PROOF_COUNT", MAX_PROOF_COUNT);
    print_usize("`IO_RESP_SIZE`, from `stream.c`.", "IO_RESP_SIZE", IO_RESP_SIZE);
    print_usize("`SEND_BUFFER_MAX_SIZE`, from `stream.c`.", "SEND_BUFFER_MAX_SIZE",
                SEND_BUFFER_MAX_SIZE);

    print_usize("`sizeof(struct section_s)`.", "SIZEOF_SECTION", sizeof(struct section_s));
    print_usize("`sizeof(struct entry_s)`.", "SIZEOF_ENTRY", sizeof(struct entry_s));
    print_usize("`sizeof(struct proof_s)`.", "SIZEOF_PROOF", sizeof(struct proof_s));
    print_usize("`sizeof(struct manifest_s)`.", "SIZEOF_MANIFEST", sizeof(struct manifest_s));
    print_usize("`sizeof(struct cmd_request_page_s)`.", "SIZEOF_CMD_REQUEST_PAGE",
                sizeof(struct cmd_request_page_s));
    print_usize("`sizeof(struct cmd_commit_page_s)`.", "SIZEOF_CMD_COMMIT_PAGE",
                sizeof(struct cmd_commit_page_s));
    print_usize("`sizeof(struct cmd_request_manifest_s)`.", "SIZEOF_CMD_REQUEST_MANIFEST",
                sizeof(struct cmd_request_manifest_s));
    print_usize("`sizeof(struct cmd_send_buffer_s)`: the header, without the data.",
                "SIZEOF_CMD_SEND_BUFFER", sizeof(struct cmd_send_buffer_s));
    print_usize("`sizeof(struct cmd_recv_buffer_s)`.", "SIZEOF_CMD_RECV_BUFFER",
                sizeof(struct cmd_recv_buffer_s));
    print_usize("`sizeof(struct cmd_exit_s)`.", "SIZEOF_CMD_EXIT", sizeof(struct cmd_exit_s));
    print_usize("`sizeof(struct page_response_s)`.", "SIZEOF_PAGE_RESPONSE",
                sizeof(struct page_response_s));

    print_u16("`CMD_REQUEST_PAGE`.", "CMD_REQUEST_PAGE", CMD_REQUEST_PAGE);
    print_u16("`CMD_COMMIT_PAGE`.", "CMD_COMMIT_PAGE", CMD_COMMIT_PAGE);
    print_u16("`CMD_SEND_BUFFER`.", "CMD_SEND_BUFFER", CMD_SEND_BUFFER);
    print_u16("`CMD_RECV_BUFFER`.", "CMD_RECV_BUFFER", CMD_RECV_BUFFER);
    print_u16("`CMD_EXIT`.", "CMD_EXIT", CMD_EXIT);
    print_u16("`CMD_FATAL`.", "CMD_FATAL", CMD_FATAL);
    print_u16("`CMD_REQUEST_MANIFEST`.", "CMD_REQUEST_MANIFEST", CMD_REQUEST_MANIFEST);
}

/* Field values such that byte i of the manifest is i. */
static void manifest(void)
{
    struct manifest_s m;
    struct entry_s last;

    memset(&m, 0xff, sizeof(m));
    m.manifest_version = 0x03020100;
    fill(m.name, sizeof(m.name), 0x04, 1);
    fill(m.version, sizeof(m.version), 0x24, 1);
    fill(m.app_hash, sizeof(m.app_hash), 0x34, 1);
    m.pc = 0x57565554;
    m.bss = 0x5b5a5958;
    m.sections[SECTION_CODE].start = 0x5f5e5d5c;
    m.sections[SECTION_CODE].end = 0x63626160;
    m.sections[SECTION_STACK].start = 0x67666564;
    m.sections[SECTION_STACK].end = 0x6b6a6968;
    m.sections[SECTION_DATA].start = 0x6f6e6d6c;
    m.sections[SECTION_DATA].end = 0x73727170;
    fill(m.merkle_tree_root_hash, sizeof(m.merkle_tree_root_hash), 0x74, 1);
    m.merkle_tree_size = 0x97969594;
    last.addr = 0x9b9a9998;
    last.iv = 0x9f9e9d9c;
    memcpy(m.last_entry_init, last.data, sizeof(m.last_entry_init));

    print_bytes("`struct manifest_s`, with field values such that byte `i` is `i`.",
                "MANIFEST", &m, sizeof(m));
}

static void requests(void)
{
    {
        struct cmd_request_page_s c;

        memset(&c, 0xff, sizeof(c));
        c.cmd = CMD_REQUEST_PAGE;
        c.addr = 0xa4a3a2a1;
        print_bytes("`struct cmd_request_page_s`: `addr = 0xa4a3a2a1`.", "REQUEST_PAGE", &c,
                    sizeof(c));
    }
    {
        struct cmd_commit_page_s c;

        memset(&c, 0xff, sizeof(c));
        c.cmd = CMD_COMMIT_PAGE;
        c.addr = 0xb4b3b2b1;
        c.iv = 0xc4c3c2c1;
        fill(c.data, sizeof(c.data), 0x00, 3);
        fill(c.mac, sizeof(c.mac), 0xd0, 1);
        print_bytes("`struct cmd_commit_page_s`: `addr = 0xb4b3b2b1`, `iv = 0xc4c3c2c1`,\n"
                    "/// `data = fill(0x00, 3)`, `mac = fill(0xd0, 1)`.",
                    "COMMIT_PAGE", &c, sizeof(c));
    }
    {
        struct cmd_request_manifest_s c;

        memset(&c, 0xff, sizeof(c));
        c.cmd = CMD_REQUEST_MANIFEST;
        print_bytes("`struct cmd_request_manifest_s`.", "REQUEST_MANIFEST", &c, sizeof(c));
    }
    {
        /* as send_impl() of stream.c builds it */
        uint8_t req[sizeof(struct cmd_send_buffer_s) + SEND_BUFFER_MAX_SIZE];
        struct cmd_send_buffer_s *c = (struct cmd_send_buffer_s *)req;

        memset(req, 0xff, sizeof(req));
        c->cmd = CMD_SEND_BUFFER;
        c->size = 13;
        fill(c->data, 13, 0x30, 1);
        print_bytes("`struct cmd_send_buffer_s`: `size = 13`, `data = fill(0x30, 1)`.",
                    "SEND_BUFFER", req, sizeof(*c) + 13);

        memset(req, 0xff, sizeof(req));
        c->cmd = CMD_SEND_BUFFER;
        c->size = 0;
        print_bytes("`struct cmd_send_buffer_s`: `size = 0`.", "SEND_BUFFER_EMPTY", req,
                    sizeof(*c));

        memset(req, 0xff, sizeof(req));
        c->cmd = CMD_SEND_BUFFER;
        c->size = SEND_BUFFER_MAX_SIZE;
        fill(c->data, SEND_BUFFER_MAX_SIZE, 0x05, 7);
        print_bytes("`struct cmd_send_buffer_s`: `size = SEND_BUFFER_MAX_SIZE`,\n"
                    "/// `data = fill(0x05, 7)`.",
                    "SEND_BUFFER_MAX", req, sizeof(req));
    }
    {
        struct cmd_recv_buffer_s c;

        memset(&c, 0xff, sizeof(c));
        c.cmd = CMD_RECV_BUFFER;
        c.maxsize = 0xe2e1;
        print_bytes("`struct cmd_recv_buffer_s`: `maxsize = 0xe2e1`.", "RECV_BUFFER", &c,
                    sizeof(c));
    }
    {
        struct cmd_exit_s c;

        memset(&c, 0xff, sizeof(c));
        c.cmd = CMD_EXIT;
        c.code = 0xf4f3f2f1;
        print_bytes("`struct cmd_exit_s`: `code = 0xf4f3f2f1`.", "EXIT", &c, sizeof(c));
    }
    {
        /* upstream has no struct for it: the command alone */
        uint16_t cmd = CMD_FATAL;

        print_bytes("`CMD_FATAL`, as a `uint16_t`: upstream has no struct for it.", "FATAL",
                    &cmd, sizeof(cmd));
    }
}

/* Node k of a proof: on the left when k is a multiple of 3, and a digest
 * that starts at `start + 8 * k`. */
static void proof_node(struct proof_s *node, unsigned k, unsigned start)
{
    node->op = (k % 3 == 0) ? 'L' : 'R';
    fill(node->digest, sizeof(node->digest), start + 8 * k, 1);
}

/* A response as upstream frames it: `fixed` bytes that the caller has
 * written, then a count byte and that many nodes. Returns its size. */
static size_t append_proof(uint8_t *resp, size_t fixed, unsigned count, unsigned start)
{
    struct proof_s *proof = (struct proof_s *)(resp + fixed + 1);

    resp[fixed] = (uint8_t)count;
    for (unsigned k = 0; k < count; k++) {
        proof_node(&proof[k], k, start);
    }
    return fixed + 1 + count * sizeof(*proof);
}

static void responses(void)
{
    uint8_t resp[IO_RESP_SIZE];
    struct page_response_s *r = (struct page_response_s *)resp;
    size_t size;

    memset(resp, 0xff, sizeof(resp));
    fill(r->data, sizeof(r->data), 0x11, 5);
    r->iv = 0;
    fill(r->mac, sizeof(r->mac), 0x90, 1);
    print_bytes("`struct page_response_s`, as for a read-only page: `data = fill(0x11, 5)`,\n"
                "/// `iv = 0`, `mac = fill(0x90, 1)`.",
                "PAGE_RESPONSE_READ_ONLY", resp, sizeof(*r));

    memset(resp, 0xff, sizeof(resp));
    fill(r->data, sizeof(r->data), 0x22, 9);
    r->iv = 0x0d0c0b0a;
    fill(r->mac, sizeof(r->mac), 0x70, 3);
    size = append_proof(resp, sizeof(*r), 3, 0x40);
    print_bytes("`struct page_response_s`, then a count byte and 3 `struct proof_s`, as for\n"
                "/// a writeable page: `data = fill(0x22, 9)`, `iv = 0x0d0c0b0a`,\n"
                "/// `mac = fill(0x70, 3)`; node `k` is on the left when `k` is a multiple\n"
                "/// of 3, and its digest is `fill(0x40 + 8 * k, 1)`.",
                "PAGE_RESPONSE_WRITEABLE", resp, size);

    memset(resp, 0xff, sizeof(resp));
    fill(r->data, sizeof(r->data), 0x22, 9);
    r->iv = 0x0d0c0b0a;
    fill(r->mac, sizeof(r->mac), 0x70, 3);
    size = append_proof(resp, sizeof(*r), 0, 0x40);
    print_bytes("The same page with an empty proof: that of a one-leaf tree.",
                "PAGE_RESPONSE_WRITEABLE_NO_NODE", resp, size);

    memset(resp, 0xff, sizeof(resp));
    fill(r->data, sizeof(r->data), 0x33, 11);
    r->iv = 0xfffefdfc;
    fill(r->mac, sizeof(r->mac), 0x08, 5);
    size = append_proof(resp, sizeof(*r), MAX_PROOF_COUNT, 0x01);
    print_bytes("The largest response, `IO_RESP_SIZE` bytes: `data = fill(0x33, 11)`,\n"
                "/// `iv = 0xfffefdfc`, `mac = fill(0x08, 5)`, and `MAX_PROOF_COUNT` nodes;\n"
                "/// node `k` is on the left when `k` is a multiple of 3, and its digest is\n"
                "/// `fill(0x01 + 8 * k, 1)`.",
                "PAGE_RESPONSE_MAX", resp, size);

    memset(resp, 0xff, sizeof(resp));
    size = append_proof(resp, 0, 0, 0xa0);
    print_bytes("A commit response with an empty proof: the count byte alone.",
                "COMMIT_RESPONSE_NO_NODE", resp, size);

    memset(resp, 0xff, sizeof(resp));
    size = append_proof(resp, 0, 2, 0xa0);
    print_bytes("A commit response: a count byte and 2 `struct proof_s`; node `k` is on\n"
                "/// the left when `k` is a multiple of 3, and its digest is\n"
                "/// `fill(0xa0 + 8 * k, 1)`.",
                "COMMIT_RESPONSE", resp, size);
}

int main(int argc, char **argv)
{
    const char *commit = argc > 1 ? argv[1] : "unknown";

    printf("// Copyright the vanadium-rs contributors.\n"
           "// Rust port of ph-vanadium by ZKNox (see NOTICE).\n"
           "// SPDX-License-Identifier: Apache-2.0\n"
           "\n"
           "//! The manifest and every message of the host protocol, as the packed C\n"
           "//! structs of ph-vanadium lay them out on a little-endian machine.\n"
           "//!\n"
           "//! Generated, do not edit: `tools/wire-vectors/generate.sh` compiles\n"
           "//! `tools/wire-vectors/vectors.c` against upstream's headers and writes this\n"
           "//! file. Upstream commit: `%s`.\n"
           "//!\n"
           "//! `fill(start, step)` is the bytes `start + i * step`, modulo 256.\n",
           commit);

    constants();
    manifest();
    requests();
    responses();

    return 0;
}
