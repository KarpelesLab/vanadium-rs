/*
 * Copyright the vanadium-rs contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * host.c: upstream's HSM and host simulator, with their device at the
 * other end of two pipes.
 *
 * Built by build.sh against a checkout of ph-vanadium, with upstream's
 * std platform and its hsm_sim.c as they are. The test
 * host/tests/vm_upstream.rs runs it, and gives it the streaming VM of the
 * port as its device.
 *
 *   host honest|flip|replay
 *
 * It provisions the allocation application as upstream's test_stream.c
 * and test_tamper.c do (hsm_sim_create), and attaches its host
 * (hsm_app_attach):
 *
 *   honest   as it is;
 *   flip     with the tamper_flip of upstream's test_tamper.c: one
 *            flipped bit in the first page that is served;
 *   replay   with its tamper_replay: the first commit of the first page
 *            of the heap, served again once the page has moved on.
 *
 * test_tamper.c is included for its two hosts, with its main renamed.
 *
 * The device is served in the framing of vm.c, from the other side.
 * Integers are little-endian:
 *
 *   from the device:  length of the request (32 bits), size of the reply
 *                     buffer (32 bits), the request
 *   to the device:    length of the reply (32 bits), the reply;
 *                     0xffffffff and nothing else for a transport error
 *
 * Each request is one platform_io_exchange: what upstream's VM calls.
 * The device ends with one last frame: 0xffffffff, whether it started the
 * application (32 bits), and its verdict (32 bits, signed).
 *
 * At the end, what the host saw is written on the standard error, after
 * a line "state:", one "key: value" a line:
 *
 *   signature       of the manifest, in hexadecimal
 *   started         the first word of the last frame
 *   verdict         the second one
 *   exchanges       how many requests were served
 *   exited          whether an exit reached the host
 *   exit            its code, 0 without an exit
 *   received        what the guest sent, in hexadecimal
 *   page_requests   upstream's count
 *   page_commits    upstream's count
 *
 * What upstream prints on the standard output goes to the standard error,
 * before that: the pipe carries frames only.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The two dishonest hosts, and what they need. */
#define main upstream_test_tamper_main
#include "test_tamper.c"
#undef main

#define FRAME_END 0xffffffffu
/* Far more than any request of the protocol, as the host crate. */
#define FRAME_MAX (1u << 20)

/* The pipe to the device: the standard output that the process was given. */
static int device_fd = -1;

static void die(const char *why)
{
    fprintf(stderr, "host: %s\n", why);
    _Exit(2);
}

static void write_all(const uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t done = write(device_fd, p, n);

        if (done <= 0) {
            die("the device is gone (write)");
        }
        p += done;
        n -= (size_t)done;
    }
}

static void read_all(uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t done = read(STDIN_FILENO, p, n);

        if (done <= 0) {
            die("the device is gone (read)");
        }
        p += done;
        n -= (size_t)done;
    }
}

static void write_u32(uint32_t v)
{
    uint8_t b[4];

    put_u32le(b, v);
    write_all(b, sizeof(b));
}

static uint32_t read_u32(void)
{
    uint8_t b[4];

    read_all(b, sizeof(b));
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

static void print_hex(const char *key, const uint8_t *p, size_t n)
{
    fprintf(stderr, "%s: ", key);
    for (size_t i = 0; i < n; i++) {
        fprintf(stderr, "%02x", p[i]);
    }
    fprintf(stderr, "\n");
}

/* The allocation application, as test_stream.c and test_tamper.c
 * provision it. */
static struct hsm_app *provision(void)
{
    static uint8_t code[((ALLOC_APP_WORDS * 4 + PAGE_SIZE - 1) / PAGE_SIZE) * PAGE_SIZE];
    static uint8_t data[PAGE_SIZE];
    uint32_t expected = 0;
    struct hsm_app_spec spec;

    for (size_t i = 0; i < ALLOC_APP_WORDS; i++) {
        put_u32le(code + i * 4, alloc_app[i]);
    }
    for (uint32_t addr = ALLOC_APP_HEAP_ADDR; addr < ALLOC_APP_HEAP_END; addr += 4) {
        expected += addr;
    }
    put_u32le(data + 0, ALLOC_APP_MAGIC);
    put_u32le(data + 4, expected);

    memset(&spec, 0, sizeof(spec));
    spec.name = "alloc100k";
    spec.version = "1.0";
    spec.entrypoint = ALLOC_APP_CODE_ADDR;
    spec.code_start = ALLOC_APP_CODE_ADDR;
    spec.code = code;
    spec.code_len = sizeof(code);
    spec.data_start = ALLOC_APP_DATA_ADDR;
    spec.data = data;
    spec.data_len = sizeof(data);
    spec.stack_start = STACK_START;
    spec.stack_end = STACK_END;
    spec.heap_size = ALLOC_APP_HEAP_SIZE;

    return hsm_sim_create(&spec);
}

int main(int argc, char *argv[])
{
    static uint8_t request[FRAME_MAX];
    static uint8_t reply[FRAME_MAX];
    struct replay_state replay;
    bool flipped = false;
    struct hsm_app *app;
    const uint8_t *signature, *received;
    size_t signature_size, received_size;
    uint32_t started, verdict, exit_code = 0;
    uint64_t page_requests, page_commits;
    unsigned long exchanges = 0;
    bool exited;

    if (argc != 2 || (strcmp(argv[1], "honest") != 0 && strcmp(argv[1], "flip") != 0 &&
                      strcmp(argv[1], "replay") != 0)) {
        fprintf(stderr, "usage: %s honest|flip|replay\n", argv[0]);
        return 1;
    }

    /* Keep the pipe for the frames, and send every other output to the
     * standard error. */
    fflush(stdout);
    device_fd = dup(STDOUT_FILENO);
    if (device_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        die("cannot set up the pipes");
    }

    gs_set_glitch_handler(glitch_handler);
    if (!platform_crypto_selftest()) {
        die("crypto self-test");
    }

    app = provision();
    if (app == NULL) {
        die("hsm_sim_create");
    }
    if (strcmp(argv[1], "flip") == 0) {
        hsm_app_set_tamper(app, tamper_flip, &flipped);
    } else if (strcmp(argv[1], "replay") == 0) {
        memset(&replay, 0, sizeof(replay));
        replay.addr = ALLOC_APP_HEAP_ADDR; /* the first page of the heap */
        hsm_app_set_tamper(app, tamper_replay, &replay);
    }
    hsm_app_attach(app);

    for (;;) {
        uint32_t len = read_u32(), capacity;
        size_t size;

        if (len == FRAME_END) {
            break;
        }
        capacity = read_u32();
        if (len > FRAME_MAX || capacity > FRAME_MAX) {
            die("a frame that is too long");
        }
        read_all(request, len);

        size = platform_io_exchange(request, len, reply, capacity);
        exchanges++;
        if (size == PLATFORM_IO_ERROR) {
            write_u32(FRAME_END);
            continue;
        }
        if (size > capacity) {
            die("the reply is longer than its buffer");
        }
        write_u32((uint32_t)size);
        write_all(reply, size);
    }
    started = read_u32();
    verdict = read_u32();

    fflush(stdout);
    signature = hsm_app_signature(app, &signature_size);
    exited = hsm_app_exited(app, &exit_code);
    received = hsm_app_received(app, &received_size);
    hsm_app_stats(app, &page_requests, &page_commits);

    fprintf(stderr, "state:\n");
    print_hex("signature", signature, signature_size);
    fprintf(stderr, "started: %u\n", (unsigned)started);
    fprintf(stderr, "verdict: %d\n", (int)verdict);
    fprintf(stderr, "exchanges: %lu\n", exchanges);
    fprintf(stderr, "exited: %d\n", exited ? 1 : 0);
    fprintf(stderr, "exit: %u\n", exited ? (unsigned)exit_code : 0u);
    print_hex("received", received, received_size);
    fprintf(stderr, "page_requests: %llu\n", (unsigned long long)page_requests);
    fprintf(stderr, "page_commits: %llu\n", (unsigned long long)page_commits);

    hsm_app_destroy(app);
    return 0;
}
