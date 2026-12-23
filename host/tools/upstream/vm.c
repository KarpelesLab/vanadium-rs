/*
 * Copyright the vanadium-rs contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * vm.c: upstream's C VM, with its host at the other end of two pipes.
 *
 * Built by build.sh against a checkout of ph-vanadium, with upstream's VM
 * and std platform, and with the transport below in place of upstream's
 * platform_io.c. The test host/tests/upstream.rs runs it, and serves it
 * with the page server of the host crate.
 *
 *   vm <signature of the manifest, in hexadecimal>
 *
 * It starts the application that the host serves (stream_init_app) and
 * runs it (stream_run_app). Every platform_io_exchange is one frame on
 * the standard output and one on the standard input, integers
 * little-endian:
 *
 *   to the host:    length of the request (32 bits), size of the reply
 *                   buffer (32 bits), the request
 *   from the host:  length of the reply (32 bits), the reply;
 *                   0xffffffff and nothing else for a transport error
 *
 * At the end, one last frame to the host: 0xffffffff, whether
 * stream_init_app accepted (32 bits), and what stream_run_app returned
 * (32 bits, signed; 0 if the application was not started).
 *
 * What upstream prints on the standard output goes to the standard error,
 * with its error messages: the pipe carries frames only.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "glitchshield.h"
#include "platform.h"
#include "stream.h"

#define FRAME_END 0xffffffffu

/* The pipe to the host: the standard output that the process was given. */
static int host_fd = -1;

static void die(const char *why)
{
    fprintf(stderr, "vm: %s\n", why);
    _Exit(2);
}

static void on_glitch(uint32_t reason)
{
    fprintf(stderr, "vm: glitch detected (%08x)\n", (unsigned)reason);
    _Exit(126);
}

static void write_all(const uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t done = write(host_fd, p, n);

        if (done <= 0) {
            die("the host is gone (write)");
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
            die("the host is gone (read)");
        }
        p += done;
        n -= (size_t)done;
    }
}

static void write_u32(uint32_t v)
{
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };

    write_all(b, sizeof(b));
}

static uint32_t read_u32(void)
{
    uint8_t b[4];

    read_all(b, sizeof(b));
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

size_t platform_io_exchange(const uint8_t *req, size_t req_len,
                            uint8_t *resp, size_t resp_cap)
{
    uint32_t len;

    if (req_len >= FRAME_END || resp_cap >= FRAME_END) {
        return PLATFORM_IO_ERROR;
    }
    write_u32((uint32_t)req_len);
    write_u32((uint32_t)resp_cap);
    write_all(req, req_len);

    len = read_u32();
    if (len == FRAME_END) {
        return PLATFORM_IO_ERROR;
    }
    if (len > resp_cap) {
        die("the reply is longer than its buffer");
    }
    read_all(resp, len);
    return len;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

int main(int argc, char *argv[])
{
    uint8_t signature[64];
    size_t signature_size;
    bool started;
    int verdict = 0;

    if (argc != 2 || strlen(argv[1]) % 2 != 0 || strlen(argv[1]) > 2 * sizeof(signature)) {
        fprintf(stderr, "usage: %s <signature, in hexadecimal>\n", argv[0]);
        return 1;
    }
    signature_size = strlen(argv[1]) / 2;
    for (size_t i = 0; i < signature_size; i++) {
        int hi = hex_digit(argv[1][2 * i]), lo = hex_digit(argv[1][2 * i + 1]);

        if (hi < 0 || lo < 0) {
            die("the signature is not hexadecimal");
        }
        signature[i] = (uint8_t)(hi << 4 | lo);
    }

    /* Keep the pipe for the frames, and send every other output to the
     * standard error. */
    fflush(stdout);
    host_fd = dup(STDOUT_FILENO);
    if (host_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        die("cannot set up the pipes");
    }

    gs_set_glitch_handler(on_glitch);

    started = stream_init_app(signature, signature_size);
    if (started) {
        verdict = stream_run_app();
    }

    write_u32(FRAME_END);
    write_u32(started ? 1 : 0);
    write_u32((uint32_t)verdict);
    return 0;
}
