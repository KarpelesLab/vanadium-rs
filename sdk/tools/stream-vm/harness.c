// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

/*
 * Runs a guest on upstream's streaming VM, packaged and served by
 * upstream's HSM and host simulator: what vm/tests/streaming/test_stream.c
 * does for its hand-assembled application, for an ELF file.
 *
 *   stream-vm <program> [<data file>...]
 *
 * The image is packaged as it is: the code is the segment that is
 * executable, with its address and its bytes; the data is the segment
 * that is writable, with its address, the bytes that the file has for it
 * as initialized data, and the rest of its size in memory as heap. Nothing
 * is padded or moved here: an image that is not made of whole pages is
 * refused by the simulator. The stack is where test_stream.c puts it.
 *
 * Each data file is fed to the guest as upstream's test VM feeds it: its
 * length on 4 bytes, big-endian, then its bytes.
 *
 * The standard output has the text of the debug calls, then what the
 * guest sent, as one `Send <size>` and a line of hexadecimal, then
 * `Exit <code>` if the guest exited. The standard error has the traffic:
 * page requests and page commits. The status is 0 if the guest exited,
 * 1 if the VM stopped it, 2 if the image could not be packaged.
 *
 * Built by compare-upstream.sh, with upstream's sources.
 */

#include <elf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "glitchshield.h"
#include "hsm_sim.h"
#include "platform_std.h"
#include "stream.h"

#define STACK_START 0x7fff0000u
#define STACK_END   0x80000000u
/* Where the data section is declared for an image without data. */
#define DATA_START  0x20000u

static void glitch_handler(uint32_t reason)
{
    fprintf(stderr, "stream-vm: glitch detected (reason 0x%08x)\n", reason);
    _Exit(126);
}

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    uint8_t *data;
    long length;

    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (length = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "stream-vm: cannot read %s\n", path);
        exit(2);
    }
    data = malloc((size_t)length + 1);
    if (data == NULL || fread(data, 1, (size_t)length, f) != (size_t)length) {
        fprintf(stderr, "stream-vm: cannot read %s\n", path);
        exit(2);
    }
    fclose(f);
    *size = (size_t)length;
    return data;
}

int main(int argc, char **argv)
{
    static const uint8_t no_data[1];
    struct hsm_app_spec spec;
    struct hsm_app *app;
    const Elf32_Ehdr *header;
    const uint8_t *signature, *sent;
    uint8_t *elf;
    size_t elf_size, signature_size, sent_size;
    uint64_t requests, commits;
    uint32_t exit_code = 0;
    int verdict;

    if (argc < 2) {
        fprintf(stderr, "usage: stream-vm <program> [<data file>...]\n");
        return 2;
    }

    gs_set_glitch_handler(glitch_handler);

    elf = read_file(argv[1], &elf_size);
    header = (const Elf32_Ehdr *)elf;
    if (elf_size < sizeof(*header) || memcmp(header->e_ident, ELFMAG, SELFMAG) != 0 ||
        header->e_ident[EI_CLASS] != ELFCLASS32 || header->e_machine != EM_RISCV ||
        header->e_phentsize != sizeof(Elf32_Phdr) ||
        (uint64_t)header->e_phoff + (uint64_t)header->e_phnum * sizeof(Elf32_Phdr) > elf_size) {
        fprintf(stderr, "stream-vm: not a 32-bit RISC-V ELF file\n");
        return 2;
    }

    memset(&spec, 0, sizeof(spec));
    spec.name = "guest";
    spec.version = "1.0";
    spec.entrypoint = header->e_entry;
    spec.data = no_data;
    spec.data_start = DATA_START;
    spec.stack_start = STACK_START;
    spec.stack_end = STACK_END;

    for (unsigned i = 0; i < header->e_phnum; i++) {
        const Elf32_Phdr *ph = (const Elf32_Phdr *)(elf + header->e_phoff) + i;

        if (ph->p_type != PT_LOAD) {
            continue;
        }
        if ((uint64_t)ph->p_offset + ph->p_filesz > elf_size || ph->p_filesz > ph->p_memsz) {
            fprintf(stderr, "stream-vm: a segment is not in the file\n");
            return 2;
        }
        if (ph->p_flags == (PF_R | PF_X) && spec.code == NULL && ph->p_filesz == ph->p_memsz) {
            spec.code_start = ph->p_vaddr;
            spec.code = elf + ph->p_offset;
            spec.code_len = ph->p_filesz;
        } else if (ph->p_flags == (PF_R | PF_W) && spec.data == no_data) {
            spec.data_start = ph->p_vaddr;
            spec.data = elf + ph->p_offset;
            spec.data_len = ph->p_filesz;
            spec.heap_size = ph->p_memsz - ph->p_filesz;
        } else {
            fprintf(stderr, "stream-vm: unexpected segment (flags 0x%x)\n", ph->p_flags);
            return 2;
        }
    }

    app = hsm_sim_create(&spec);
    if (app == NULL) {
        fprintf(stderr, "stream-vm: the simulator refuses the image\n");
        return 2;
    }
    fprintf(stderr,
            "stream-vm: code 0x%x + %zu, data 0x%x + %zu, heap %zu, entry 0x%x\n",
            spec.code_start, spec.code_len, spec.data_start, spec.data_len, spec.heap_size,
            spec.entrypoint);

    for (int i = 2; i < argc; i++) {
        size_t size;
        uint8_t *data = read_file(argv[i], &size);
        uint8_t length[4] = { (uint8_t)(size >> 24), (uint8_t)(size >> 16), (uint8_t)(size >> 8),
                              (uint8_t)size };

        hsm_app_feed(app, length, sizeof(length));
        hsm_app_feed(app, data, size);
        free(data);
    }

    hsm_app_attach(app);
    signature = hsm_app_signature(app, &signature_size);
    if (!stream_init_app(signature, signature_size)) {
        fprintf(stderr, "stream-vm: the VM refuses the application\n");
        return 2;
    }

    verdict = stream_run_app();

    hsm_app_stats(app, &requests, &commits);
    fprintf(stderr, "stream-vm: verdict %d, %llu page requests, %llu page commits\n", verdict,
            (unsigned long long)requests, (unsigned long long)commits);

    sent = hsm_app_received(app, &sent_size);
    if (sent_size > 0) {
        printf("Send %zu \n", sent_size);
        for (size_t i = 0; i < sent_size; i++) {
            printf("%.2x", sent[i]);
        }
        printf("\n");
    }
    if (!hsm_app_exited(app, &exit_code)) {
        return 1;
    }
    printf("Exit %d\n", (int)exit_code);
    /* The verdict of the VM and what the host saw have to agree. */
    return verdict == (int)exit_code ? 0 : 1;
}
