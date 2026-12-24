// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

/*
 * A guest of upstream's C SDK that does what guests/src/bin/keccak.rs
 * does with the Rust SDK: receives a message (its length on 4 bytes,
 * big-endian, then its bytes), hashes it with Keccak-256, 100 bytes at a
 * time, and sends the digest. Exits with 0, or with 1 if the host does
 * not give the whole message.
 *
 * compare-upstream.sh builds it with upstream's SDK and runs it next to
 * the Rust guest: both have to send the same digests, on every machine.
 *
 * The two buffers that are received into are written first, as the Rust
 * guest writes its own: upstream's streaming VM receives into the pages
 * that it holds when the call is made, and a page of the stack is held
 * once it was written.
 */

#include "ecall.h"

int main(void)
{
    uint8_t len[4] = { 0 };
    uint8_t buf[100] = { 0 };
    uint8_t digest[32];
    sha3_ctx_t ctx;
    size_t left;

    if (ecall_recv(len, sizeof(len)) != sizeof(len)) {
        return 1;
    }
    left = (size_t)len[0] << 24 | (size_t)len[1] << 16 | (size_t)len[2] << 8 | len[3];

    ecall_keccak256_init(&ctx);
    while (left > 0) {
        size_t size = left < sizeof(buf) ? left : sizeof(buf);

        if (ecall_recv(buf, size) != size) {
            return 1;
        }
        ecall_keccak256_update(&ctx, buf, size);
        left -= size;
    }
    ecall_keccak256_final(&ctx, digest);

    ecall_send(digest, sizeof(digest));
    return 0;
}
