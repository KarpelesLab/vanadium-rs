/*
 * Copyright the vanadium-rs contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Runs guest programs on upstream's hardened test harness
 * (vm/tests/hardening/mapper_protected.c, with vm/src/ecall_dispatcher.c
 * and vm/src/cpu.c) and prints what each run left: the result, the cause,
 * the code, the output, the registers and the memory of the guest.
 *
 *   driver vectors   the cases of this file, as Rust source for
 *                    src/flat/tests/vectors.rs
 *   driver run       cases from the standard input, one a line, and one
 *                    line of result each: see run_lines()
 *
 * It is built twice by generate.sh: as it is, with upstream's sections,
 * and with -DLAYOUT_EDGE, with sections at the limits of the address
 * space and next to each other.
 *
 * Upstream's sources are included and linked as they are, none is copied.
 * Upstream's harness keeps the processor in a local variable of vh_run():
 * to see the registers after a run, mapper_protected.c is included below
 * with its call of rv_cpu_execute() going through driver_execute(), which
 * keeps a copy.
 *
 * To be built for a 32-bit host (-m32): upstream's system calls store
 * their results in the registers of the guest through the C types of the
 * host.
 */
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rv_cpu.h"
#include "vanadium_vm.h"
#include "api/ecall-nr.h"
#include "glitchshield.h"

#ifdef LAYOUT_EDGE
/* The code at address zero, the stack where the data ends, the heap up to
 * the last address. vanadium_vm.h is not read again: these stay. */
#undef VH_CODE_ADDR
#undef VH_STACK_ADDR
#undef VH_HEAP_ADDR
#define VH_CODE_ADDR  0x00000000u
#define VH_STACK_ADDR (VH_DATA_ADDR + VH_DATA_SIZE)
#define VH_HEAP_ADDR  (0u - VH_HEAP_SIZE)
#endif

/* ------------------------------------------------------------------ */
/* Upstream's harness, with the processor in sight                     */
/* ------------------------------------------------------------------ */

static struct {
    /* The processor after the last instruction. */
    struct rv_cpu cpu;
    /* Whether a0 still is what the last "send" call left there, and the
     * address that call was given in a0. */
    bool a0_is_send;
    uint32_t send_from;
    /* The same for the last Keccak-256 call, and whether it succeeded. */
    bool a0_is_hash;
    uint32_t hash_from;
    bool hash_ok;
} seen;

static bool driver_execute(struct rv_cpu *cpu, uint32_t insn)
{
    uint32_t a0 = cpu->regs[RV_REG_A0];
    uint32_t t0 = cpu->regs[RV_REG_T0];
    bool ok = rv_cpu_execute(cpu, insn);
    bool call = insn == 0x00000073u;

    if (call && t0 == ECALL_IO_SEND) {
        seen.a0_is_send = true;
        seen.a0_is_hash = false;
        seen.send_from = a0;
    } else if (call && t0 >= ECALL_KECCAK256_INIT &&
               t0 <= ECALL_KECCAK256_FINAL) {
        seen.a0_is_hash = true;
        seen.a0_is_send = false;
        seen.hash_from = a0;
        seen.hash_ok = ok;
    } else if (cpu->regs[RV_REG_A0] != a0) {
        seen.a0_is_send = false;
        seen.a0_is_hash = false;
    }
    seen.cpu = *cpu;
    return ok;
}

#define rv_cpu_execute(cpu, insn) driver_execute((cpu), (insn))
#include "mapper_protected.c"
#undef rv_cpu_execute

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

static void on_glitch(uint32_t reason)
{
    die("the glitch handler was called (0x%08" PRIx32 "): no fault is "
        "injected here", reason);
}

/* What a run left. */
struct outcome {
    int result;
    uint32_t cause;
    uint32_t code;
    size_t sent;
    uint32_t memory[3]; /* FNV-1a of the data, the stack and the heap */
};

#define OUTPUT_MAX 8192u
#define UNSENT 0x5au

static uint8_t output[OUTPUT_MAX];

static uint32_t fnv1a(const uint8_t *bytes, size_t size)
{
    uint32_t hash = 0x811c9dc5u;
    size_t i;

    for (i = 0; i < size; i++) {
        hash = (hash ^ bytes[i]) * 0x01000193u;
    }
    return hash;
}

static struct outcome run(const uint32_t *words, size_t n_words,
                          const uint8_t *input, size_t input_size,
                          size_t capacity, uint32_t fuel)
{
    vh_image image = { words, n_words };
    struct outcome o;
    size_t i;

    if (n_words > VH_CODE_SIZE / 4u || capacity > OUTPUT_MAX) {
        die("a case does not fit");
    }
    memset(output, UNSENT, sizeof(output));
    vh_reset();
    vh_set_input(input, input_size);
    vh_set_output(output, capacity);

    /* As vh_run() starts it, for a run that executes nothing. */
    memset(&seen, 0, sizeof(seen));
    seen.cpu.pc = VH_CODE_ADDR;
    seen.cpu.regs[RV_REG_SP] = VH_STACK_ADDR + VH_STACK_SIZE;

    o.result = vh_run(&image, fuel);
    o.cause = vh_halt_cause();
    o.code = vh_exit_code();
    o.sent = vh_output_written();
    o.memory[0] = fnv1a(arena.data, sizeof(arena.data));
    o.memory[1] = fnv1a(arena.stack, sizeof(arena.stack));
    o.memory[2] = fnv1a(arena.heap, sizeof(arena.heap));

    /* What the Rust tests assert of every run holds here too. */
    if (!vh_secret_intact()) {
        die("the secret was written");
    }
    for (i = 0; i < VH_CODE_SIZE; i++) {
        uint8_t byte = 0;
        if (i / 4u < n_words) {
            byte = (uint8_t)(words[i / 4u] >> (8u * (i % 4u)));
        }
        if (arena.code[i] != byte) {
            die("the code was written");
        }
    }
    if (o.sent > capacity) {
        die("more was sent than the output has");
    }
    for (i = o.sent; i < sizeof(output); i++) {
        if (output[i] != UNSENT) {
            die("the output was written after what was sent");
        }
    }
    return o;
}

/* ------------------------------------------------------------------ */
/* A few instructions, assembled                                       */
/* ------------------------------------------------------------------ */

enum { ZERO = 0, RA = 1, SP = 2, T0 = 5, T1 = 6, T2 = 7, S1 = 9, A0 = 10,
       A1 = 11, A2 = 12 };

#define ECALL    0x00000073u
#define EBREAK   0x00100073u
#define C_EBREAK 0x9002u
#define C_LI_A0_21 0x4555u /* c.li a0, 21 */

/* The program being assembled, in halves of a word. */
static uint16_t halves[2u * (VH_CODE_SIZE / 4u)];
static size_t n_halves;

static void h(uint32_t half)
{
    if (n_halves == sizeof(halves) / sizeof(halves[0])) {
        die("a program is too long");
    }
    halves[n_halves++] = (uint16_t)half;
}

static void w(uint32_t word)
{
    h(word & 0xffffu);
    h(word >> 16);
}

static uint32_t i_type(uint32_t imm, int rs1, uint32_t funct3, int rd,
                       uint32_t opcode)
{
    return (imm & 0xfffu) << 20 | (uint32_t)rs1 << 15 | funct3 << 12
        | (uint32_t)rd << 7 | opcode;
}

static uint32_t r_type(uint32_t funct7, int rs2, int rs1, uint32_t funct3,
                       int rd)
{
    return funct7 << 25 | (uint32_t)rs2 << 20 | (uint32_t)rs1 << 15
        | funct3 << 12 | (uint32_t)rd << 7 | 0x33u;
}

static uint32_t addi(int rd, int rs1, uint32_t imm)
{
    return i_type(imm, rs1, 0, rd, 0x13u);
}

/* rd = value, in one instruction if 12 signed bits hold it, in two if
 * not. */
static void li(int rd, uint32_t value)
{
    if (value + 0x800u < 0x1000u) {
        w(addi(rd, ZERO, value));
        return;
    }
    /* The low 12 bits are added as a signed number. */
    w((((value + 0x800u) >> 12) & 0xfffffu) << 12 | (uint32_t)rd << 7 | 0x37u);
    w(addi(rd, rd, value));
}

/* lbu, lhu or lw. */
static uint32_t load(unsigned width, int rd, int rs1, uint32_t offset)
{
    return i_type(offset, rs1, width == 1 ? 4u : width == 2 ? 5u : 2u, rd,
                  0x03u);
}

/* sb, sh or sw. */
static uint32_t store(unsigned width, int rs2, int rs1, uint32_t offset)
{
    return ((offset >> 5) & 0x7fu) << 25 | (uint32_t)rs2 << 20
        | (uint32_t)rs1 << 15 | (width == 1 ? 0u : width == 2 ? 1u : 2u) << 12
        | (offset & 0x1fu) << 7 | 0x23u;
}

static uint32_t jalr(int rd, int rs1, uint32_t offset)
{
    return i_type(offset, rs1, 0, rd, 0x67u);
}

/* The system call `number` with two arguments. */
static void sys(uint32_t number, uint32_t a0, uint32_t a1)
{
    li(A0, a0);
    li(A1, a1);
    li(T0, number);
    w(ECALL);
}

/* The system call `number` with three arguments. */
static void sys3(uint32_t number, uint32_t a0, uint32_t a1, uint32_t a2)
{
    li(A2, a2);
    sys(number, a0, a1);
}

/* The three Keccak-256 calls. */
static void hash_init(uint32_t context)
{
    sys(ECALL_KECCAK256_INIT, context, 0);
}

static void hash_update(uint32_t context, uint32_t from, uint32_t size)
{
    sys3(ECALL_KECCAK256_UPDATE, context, from, size);
}

static void hash_final(uint32_t context, uint32_t to)
{
    sys(ECALL_KECCAK256_FINAL, context, to);
}

/* The exit call, with what a0 holds. */
static void exit_a0(void)
{
    w(addi(T0, ZERO, ECALL_EXIT));
    w(ECALL);
}

/* The exit call, with `code`. */
static void exit_with(uint32_t code)
{
    li(A0, code);
    exit_a0();
}

/* s1 = s1 * 33 + a0: what a program has seen so far. */
static void note_a0(void)
{
    w(i_type(5, S1, 1, T2, 0x13u)); /* slli t2, s1, 5 */
    w(r_type(0, T2, S1, 0, S1));    /* add  s1, s1, t2 */
    w(r_type(0, A0, S1, 0, S1));    /* add  s1, s1, a0 */
}

/* The exit call, with what the program has seen. */
static void exit_noted(void)
{
    w(addi(A0, S1, 0));
    exit_a0();
}

/* Stores the 32-bit `word` at `addr`. */
static void plant(uint32_t addr, uint32_t word)
{
    li(T1, addr);
    li(T2, word);
    w(store(4, T2, T1, 0));
}

/* Jumps to `addr`. */
static void jump(uint32_t addr)
{
    li(T1, addr);
    w(jalr(ZERO, T1, 0));
}

/* ------------------------------------------------------------------ */
/* The cases, as Rust                                                  */
/* ------------------------------------------------------------------ */

static const char *const results[] = { "Exit", "Trap", "Fuel" };

/* A string of bytes, in hexadecimal. */
static void put_bytes(const uint8_t *bytes, size_t size)
{
    size_t i;

    printf("\"");
    for (i = 0; i < size; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\"");
}

/* Runs the program assembled so far, prints the case, and starts a new
 * program. */
static void emit(const uint8_t *input, size_t input_size, size_t capacity,
                 uint32_t fuel, const char *format, ...)
{
    static uint32_t words[VH_CODE_SIZE / 4u];
    size_t n_words = (n_halves + 1u) / 2u;
    struct outcome o;
    char name[128];
    va_list args;
    size_t i;
    bool first = true;

    va_start(args, format);
    vsnprintf(name, sizeof(name), format, args);
    va_end(args);

    memset(words, 0, sizeof(words));
    for (i = 0; i < n_halves; i++) {
        words[i / 2u] |= (uint32_t)halves[i] << (16u * (i % 2u));
    }
    n_halves = 0;

    o = run(words, n_words, input, input_size, capacity, fuel);

    printf("Case { name: \"%s\", program: \"", name);
    for (i = 0; i < n_words; i++) {
        printf("%s%08" PRIx32, i ? " " : "", words[i]);
    }
    printf("\", ");
    /* What is as in DEFAULTS is left to it. */
    if (input_size != 0) {
        printf("input: ");
        put_bytes(input, input_size);
        printf(", ");
    }
    if (capacity != 256) {
        printf("capacity: %zu, ", capacity);
    }
    if (fuel != 1000) {
        printf("fuel: %" PRIu32 ", ", fuel);
    }
    printf("result: Run::%s, cause: %" PRIu32 ", code: 0x%" PRIx32 ", ",
           results[o.result], o.cause, o.code);
    if (o.sent != 0) {
        printf("output: ");
        put_bytes(output, o.sent);
        printf(", ");
    }
    printf("pc: 0x%" PRIx32 ", regs: &[", seen.cpu.pc);
    for (i = 0; i < RV_REG_COUNT; i++) {
        if (seen.cpu.regs[i] != 0) {
            printf("%s(%zu, 0x%" PRIx32 ")", first ? "" : ", ", i,
                   seen.cpu.regs[i]);
            first = false;
        }
    }
    printf("], memory: [0x%08" PRIx32 ", 0x%08" PRIx32 ", 0x%08" PRIx32 "], ",
           o.memory[0], o.memory[1], o.memory[2]);
    if (seen.a0_is_send) {
        printf("send_from: Some(0x%" PRIx32 "), ", seen.send_from);
    }
    if (seen.a0_is_hash) {
        printf("hash_from: Some((0x%" PRIx32 ", %s)), ", seen.hash_from,
               seen.hash_ok ? "true" : "false");
    }
    printf("..DEFAULTS },\n");
}

/* A case with nothing to receive, 256 bytes of output and 1000
 * instructions, as upstream's tests. */
#define CASE(...) emit(NULL, 0, 256, 1000, __VA_ARGS__)

struct section {
    const char *name;
    uint32_t addr;
    uint32_t size;
    bool writeable;
};

static const struct section code_section = {
    "code", VH_CODE_ADDR, VH_CODE_SIZE, false
};
static const struct section data_section = {
    "data", VH_DATA_ADDR, VH_DATA_SIZE, true
};
static const struct section stack_section = {
    "stack", VH_STACK_ADDR, VH_STACK_SIZE, true
};
static const struct section heap_section = {
    "heap", VH_HEAP_ADDR, VH_HEAP_SIZE, true
};

static const unsigned widths[] = { 1, 2, 4 };

/* The ends of a section whose outside is probed. */
#define START 1u
#define END   2u

/* Loads and stores of each width around the ends of a section. */
static void access_cases(const struct section *s, unsigned ends)
{
    uint32_t end = s->addr + s->size;
    size_t i;
    int k;

    /* Inside: the first bytes and the last ones. */
    for (i = 0; i < 3; i++) {
        unsigned width = widths[i];
        for (k = 0; k < 2; k++) {
            li(T1, k == 0 ? s->addr : end - width);
            if (s->writeable) {
                li(A1, 0x81828384u + 0x01010101u * (uint32_t)(2 * i + k));
                w(store(width, A1, T1, 0));
            }
            w(load(width, A0, T1, 0));
            note_a0();
        }
    }
    exit_noted();
    CASE("%s: first and last bytes", s->name);

    /* One byte before the start, and across the end. */
    for (i = 0; i < 3; i++) {
        unsigned width = widths[i];
        for (k = 0; k < 2; k++) {
            uint32_t addr = k == 0 ? s->addr - 1u : end - width + 1u;
            char where[16];

            if ((ends & (k == 0 ? START : END)) == 0) {
                continue;
            }
            if (k == 0) {
                snprintf(where, sizeof(where), "start-1");
            } else if (width == 1) {
                snprintf(where, sizeof(where), "end");
            } else {
                snprintf(where, sizeof(where), "end-%u", width - 1u);
            }

            li(T1, addr);
            w(load(width, A0, T1, 0));
            exit_with(7);
            CASE("%s: load %u at %s", s->name, width, where);

            li(T1, addr);
            li(A1, 0xdeadbeefu);
            w(store(width, A1, T1, 0));
            exit_with(7);
            CASE("%s: store %u at %s", s->name, width, where);
        }
        if (!s->writeable) {
            for (k = 0; k < 2; k++) {
                li(T1, k == 0 ? s->addr : end - width);
                li(A1, 0xdeadbeefu);
                w(store(width, A1, T1, 0));
                exit_with(7);
                CASE("%s: store %u at %s", s->name, width,
                     k == 0 ? "start" : "the last bytes");
            }
        }
    }
}

/* The buffer of a system call around the ends of a section: no byte, and
 * bytes up to the end and one further. */
static void buffer_cases(const struct section *s, unsigned ends)
{
    static const uint8_t input[] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    uint32_t end = s->addr + s->size;
    const struct {
        const char *name;
        uint32_t addr;
        uint32_t size;
        unsigned at;
    } out[] = {
        { "0 at end+1", end + 1u, 0, END },
        { "0 at start-1", s->addr - 1u, 0, START },
        { "1 at end", end, 1, END },
        { "5 at end-4", end - 4u, 5, END },
        { "2 at start-1", s->addr - 1u, 2, START },
    };
    size_t i;

    if (s->writeable) {
        plant(s->addr, 0x64636261u);
        plant(end - 8u, 0x34333231u);
        plant(end - 4u, 0x38373635u);
    }

    /* Send: inside, then each way out. */
    sys(ECALL_IO_SEND, s->addr, 0);
    sys(ECALL_IO_SEND, end, 0);
    sys(ECALL_IO_SEND, s->addr, 4);
    sys(ECALL_IO_SEND, end - 5u, 5);
    exit_with(7);
    CASE("%s: sends inside", s->name);
    for (i = 0; i < sizeof(out) / sizeof(out[0]); i++) {
        if ((ends & out[i].at) == 0) {
            continue;
        }
        sys(ECALL_IO_SEND, out[i].addr, out[i].size);
        exit_with(7);
        CASE("%s: send %s", s->name, out[i].name);
    }

    /* Receive: inside, each way out, then the rest of the input, to see
     * what was consumed. */
    sys(ECALL_IO_RECV, s->addr, 0);
    note_a0();
    sys(ECALL_IO_RECV, end, 0);
    note_a0();
    sys(ECALL_IO_RECV, s->addr, 3);
    note_a0();
    sys(ECALL_IO_RECV, end - 5u, 5);
    note_a0();
    for (i = 0; i < sizeof(out) / sizeof(out[0]); i++) {
        sys(ECALL_IO_RECV, out[i].addr, out[i].size);
        note_a0();
    }
    sys(ECALL_IO_RECV, s->addr + 8u, 9);
    note_a0();
    sys(ECALL_IO_RECV, s->addr + 8u, 8);
    note_a0();
    li(T1, s->addr);
    w(load(4, A0, T1, 0));
    note_a0();
    w(load(4, A0, T1, 8));
    note_a0();
    exit_noted();
    emit(input, sizeof(input), 256, 1000, "%s: receives", s->name);

    /* Reverse: inside, then each way out. */
    if (s->writeable) {
        plant(s->addr, 0x64636261u);
        plant(s->addr + 128u, 0x68676665u);
        plant(end - 4096u, 0x6c6b6a69u);
        plant(end - 8u, 0x34333231u);
        plant(end - 4u, 0x38373635u);
        sys(ECALL_REVERSE, s->addr, 4);
        sys(ECALL_REVERSE, end - 5u, 5);
        sys(ECALL_REVERSE, s->addr + 1u, 1);
        sys(ECALL_REVERSE, s->addr + 1u, 131);
        sys(ECALL_REVERSE, end - 4096u, 4096);
        exit_with(7);
        CASE("%s: reverses inside", s->name);
    }
    {
        const struct {
            const char *name;
            uint32_t addr;
            uint32_t size;
            unsigned at;
        } reversed[] = {
            { "4 at start", s->addr, 4, START | END },
            { "2 at start-1", s->addr - 1u, 2, START },
            { "2 at end-1", end - 1u, 2, END },
            { "200 at end-199", end - 199u, 200, END },
            { "1 at end", end, 1, END },
        };
        for (i = s->writeable ? 1 : 0;
             i < sizeof(reversed) / sizeof(reversed[0]); i++) {
            if ((ends & reversed[i].at) == 0) {
                continue;
            }
            if (s->writeable) {
                plant(s->addr, 0x64636261u);
                plant(end - 4u, 0x38373635u);
            }
            sys(ECALL_REVERSE, reversed[i].addr, reversed[i].size);
            exit_with(7);
            CASE("%s: reverse %s", s->name, reversed[i].name);
        }
    }
}

/* The buffers of the Keccak-256 calls around the ends of a section: the
 * context, the message and the digest. Every context that a call takes
 * was written by the init call. */
static void hash_cases(const struct section *s, unsigned ends)
{
    /* Where the context and the digest are when another buffer is at the
     * ends of the section: in a section that is not this one. */
    const struct section *other =
        s == &data_section ? &heap_section : &data_section;
    uint32_t context = other->addr + 0x100u;
    uint32_t digest = other->addr + 0x300u;
    uint32_t end = s->addr + s->size;
    const struct {
        const char *name;
        uint32_t addr;
        uint32_t size;
        unsigned at;
    } out[] = {
        { "0 at end+1", end + 1u, 0, END },
        { "0 at start-1", s->addr - 1u, 0, START },
        { "1 at end", end, 1, END },
        { "5 at end-4", end - 4u, 5, END },
        { "2 at start-1", s->addr - 1u, 2, START },
    };
    size_t i;

    /* The context in the first and in the last bytes of the section, and
     * the digest in its last bytes. */
    if (s->writeable) {
        plant(s->addr + 600u, 0x64636261u);
        hash_init(s->addr);
        hash_update(s->addr, s->addr + 600u, 4);
        hash_final(s->addr, s->addr + 700u);
        hash_init(end - 400u);
        hash_update(end - 400u, s->addr + 600u, 3);
        hash_final(end - 400u, end - 432u);
        sys(ECALL_IO_SEND, s->addr + 700u, 32);
        sys(ECALL_IO_SEND, end - 432u, 32);
        exit_with(7);
        CASE("%s: hashes with a context at its start and at its end",
             s->name);
    } else {
        /* A context that the guest cannot write. */
        hash_init(s->addr + 0x200u);
        exit_with(7);
        CASE("%s: hash context in it", s->name);
        hash_init(context);
        hash_final(context, s->addr + 0x200u);
        exit_with(7);
        CASE("%s: digest in it", s->name);
    }

    /* The context and the digest, one byte out. No call gets as far as
     * taking the bytes for a context. */
    if ((ends & END) != 0) {
        hash_init(end - 399u);
        exit_with(7);
        CASE("%s: hash context at end-399", s->name);
        hash_update(end - 399u, context, 1);
        exit_with(7);
        CASE("%s: update with a context at end-399", s->name);
        hash_final(end - 399u, digest);
        exit_with(7);
        CASE("%s: final with a context at end-399", s->name);
        hash_init(context);
        hash_final(context, end - 31u);
        exit_with(7);
        CASE("%s: digest at end-31", s->name);
    }
    if ((ends & START) != 0) {
        hash_init(s->addr - 1u);
        exit_with(7);
        CASE("%s: hash context at start-1", s->name);
        hash_init(context);
        hash_final(context, s->addr - 1u);
        exit_with(7);
        CASE("%s: digest at start-1", s->name);
    }

    /* The message: inside, then each way out. */
    if (s->writeable) {
        plant(s->addr, 0x64636261u);
        plant(end - 8u, 0x34333231u);
        plant(end - 4u, 0x38373635u);
    }
    hash_init(context);
    hash_update(context, s->addr, 5);
    hash_update(context, end, 0);
    hash_update(context, end - 5u, 5);
    hash_final(context, digest);
    sys(ECALL_IO_SEND, digest, 32);
    exit_with(7);
    CASE("%s: hash of its first and last bytes", s->name);
    for (i = 0; i < sizeof(out) / sizeof(out[0]); i++) {
        if ((ends & out[i].at) == 0) {
            continue;
        }
        hash_init(context);
        hash_update(context, out[i].addr, out[i].size);
        hash_final(context, digest);
        sys(ECALL_IO_SEND, digest, 32);
        exit_with(7);
        CASE("%s: hash of %s", s->name, out[i].name);
    }
}

/* Instructions fetched from a section other than the code, and at its
 * end. */
static void fetch_cases(const struct section *s)
{
    uint32_t end = s->addr + s->size;
    int k;

    for (k = 0; k < 2; k++) {
        uint32_t at = k == 0 ? s->addr : end - 12u;

        plant(at, addi(A0, ZERO, 77));
        plant(at + 4u, addi(T0, ZERO, ECALL_EXIT));
        plant(at + 8u, ECALL);
        jump(at);
        CASE("%s: runs instructions at its %s", s->name,
             k == 0 ? "start" : "end");
    }

    plant(end - 4u, addi(A0, ZERO, 5));
    jump(end - 4u);
    CASE("%s: runs off its end", s->name);

    li(T1, end - 4u);
    li(T2, (addi(A0, ZERO, 21) & 0xffffu) << 16);
    w(store(4, T2, T1, 0));
    jump(end - 2u);
    CASE("%s: half an instruction in its last two bytes", s->name);

    li(T1, end - 4u);
    li(T2, C_LI_A0_21 << 16);
    w(store(4, T2, T1, 0));
    jump(end - 2u);
    CASE("%s: a 16-bit instruction in its last two bytes", s->name);

    li(T1, end - 4u);
    li(T2, 0xffff0000u);
    w(store(4, T2, T1, 0));
    jump(end - 4u);
    CASE("%s: an unknown 16-bit instruction before its last two bytes",
         s->name);
}

#ifndef LAYOUT_EDGE
#include "test_programs.h"

#define WORDS(program) (sizeof(program) / sizeof((program)[0]))

/* One of upstream's programs, as upstream's test_vanadium.c runs it. */
static void upstream_case(const char *name, const uint32_t *program,
                          size_t n_words, const uint8_t *input,
                          size_t input_size, uint32_t fuel)
{
    size_t i;

    for (i = 0; i < n_words; i++) {
        w(program[i]);
    }
    emit(input, input_size, 256, fuel, "%s", name);
}

#define UPSTREAM(name, program) \
    upstream_case(name, program, WORDS(program), NULL, 0, 1000)

/* The scenarios of upstream's test_vanadium.c, under its names. */
static void upstream_cases(void)
{
    static const uint8_t recv_input[] = { 'W', 'X', 'Y', 'Z' };

    UPSTREAM("arith + host_add + exit", prog_ok);
    UPSTREAM("reverse syscall (host->guest write)", prog_reverse);
    upstream_case("recv syscall (guest reads host input)", prog_recv,
                  WORDS(prog_recv), recv_input, sizeof(recv_input), 1000);
    UPSTREAM("out-of-bounds store", prog_oob_store);
    UPSTREAM("out-of-bounds load", prog_oob_load);
    UPSTREAM("write to read-only code section", prog_ro_write);
    UPSTREAM("unregistered syscall number", prog_badsys);
    UPSTREAM("syscall buffer outside guest memory", prog_evil_send);
    UPSTREAM("infinite loop (fuel)", prog_loop);
    UPSTREAM("illegal instruction", prog_illegal);
    UPSTREAM("ebreak", prog_break);
}

/* bne rs1, rs2, offset. */
static uint32_t bne(int rs1, int rs2, uint32_t offset)
{
    return ((offset >> 12) & 1u) << 31 | ((offset >> 5) & 0x3fu) << 25
        | (uint32_t)rs2 << 20 | (uint32_t)rs1 << 15 | 1u << 12
        | ((offset >> 1) & 0xfu) << 8 | ((offset >> 11) & 1u) << 7 | 0x63u;
}

/* The words of the program up to `offset` of the code are zeroes from
 * here: what follows is data of the guest. */
static void pad_to(uint32_t offset)
{
    if (n_halves > offset / 2u) {
        die("a program is longer than its padding");
    }
    while (n_halves < offset / 2u) {
        h(0);
    }
}

/* Hashes with the Keccak-256 calls, as a guest makes them. */
static void hash_sessions(void)
{
    static uint8_t text[300];
    uint32_t context = VH_DATA_ADDR + 0x100u;
    uint32_t copy = VH_STACK_ADDR + 0x100u;
    uint32_t digest = VH_DATA_ADDR + 0x300u;
    uint32_t message = VH_DATA_ADDR + 0x400u;
    size_t i;
    int k;

    for (i = 0; i < sizeof(text); i++) {
        text[i] = (uint8_t)(i * 7u + 1u);
    }

    hash_init(context);
    hash_final(context, digest);
    sys(ECALL_IO_SEND, digest, 32);
    exit_with(7);
    CASE("keccak256: no message");

    plant(message, 0x00636261u);
    hash_init(context);
    hash_update(context, message, 3);
    hash_final(context, digest);
    sys(ECALL_IO_SEND, digest, 32);
    exit_with(7);
    CASE("keccak256: abc");

    /* More than two blocks in one update. Upstream's library absorbs a
     * block where the harness has it if that is at a multiple of 8, and
     * through the context if not. */
    for (k = 0; k < 2; k++) {
        uint32_t from = message + (k == 0 ? 1u : 0u);

        sys(ECALL_IO_RECV, from, sizeof(text));
        hash_init(context);
        hash_update(context, from, sizeof(text));
        hash_final(context, digest);
        sys(ECALL_IO_SEND, digest, 32);
        exit_with(7);
        emit(text, sizeof(text), 256, 1000, "keccak256: 300 bytes at %s",
             k == 0 ? "an odd address" : "a multiple of 8");
    }

    /* Updates of sizes that end before, on and after a block. */
    sys(ECALL_IO_RECV, message + 1u, sizeof(text));
    hash_init(context);
    hash_update(context, message + 1u, 0);
    hash_update(context, message + 1u, 1);
    hash_update(context, message + 2u, 135);
    hash_update(context, message + 137u, 137);
    hash_update(context, message + 274u, 26);
    hash_final(context, digest);
    sys(ECALL_IO_SEND, digest, 32);
    exit_with(7);
    emit(text, sizeof(text), 256, 1000, "keccak256: 300 bytes in five updates");

    /* A context is the guest's to copy: two hashes that started as one.
     * The guest copies the 400 bytes, a word at a time. */
    sys(ECALL_IO_RECV, message + 1u, sizeof(text));
    hash_init(context);
    hash_update(context, message + 1u, 200);
    li(T1, context);
    li(T2, copy);
    li(A1, context + 400u);
    w(load(4, A0, T1, 0));
    w(store(4, A0, T2, 0));
    w(addi(T1, T1, 4));
    w(addi(T2, T2, 4));
    w(bne(T1, A1, (uint32_t)-16));
    hash_update(context, message + 201u, 100);
    hash_update(copy, message + 12u, 77);
    hash_final(context, digest);
    hash_final(copy, digest + 32u);
    sys(ECALL_IO_SEND, digest, 64);
    exit_with(7);
    emit(text, sizeof(text), 256, 2000,
         "keccak256: a context copied after a common prefix");

    /* A final does not write the context: the hash is ended twice, and
     * gone on with. */
    sys(ECALL_IO_RECV, message + 1u, sizeof(text));
    hash_init(context);
    hash_update(context, message + 1u, 100);
    hash_final(context, digest);
    hash_final(context, digest + 32u);
    hash_update(context, message + 101u, 200);
    hash_final(context, digest + 64u);
    sys(ECALL_IO_SEND, digest, 96);
    exit_with(7);
    emit(text, sizeof(text), 256, 1000,
         "keccak256: a context ended twice, and gone on with");

    /* A context in the code, as an init call writes it: a final reads
     * it, an update cannot write it back. */
    for (k = 0; k < 2; k++) {
        uint32_t in_code = VH_CODE_ADDR + 0x200u;

        if (k == 0) {
            hash_final(in_code, digest);
            sys(ECALL_IO_SEND, digest, 32);
        } else {
            hash_update(in_code, message, 1);
        }
        exit_with(7);
        pad_to(0x200u + 396u);
        w(136);
        CASE("keccak256: %s with a context in the code",
             k == 0 ? "a final" : "an update");
    }

    /* A message that no memory has. */
    hash_init(context);
    hash_update(context, VH_DATA_ADDR, 0xffffffffu);
    exit_with(7);
    CASE("keccak256: a message of 0xffffffff bytes");
    hash_init(context);
    hash_update(context, 0xfffffff0u, 0x20);
    exit_with(7);
    CASE("keccak256: a message across the last address");
    hash_init(context);
    hash_update(context, 0x70000000u, 0);
    hash_final(context, digest);
    sys(ECALL_IO_SEND, digest, 32);
    exit_with(7);
    CASE("keccak256: no byte, nowhere");

    /* The message that is the context, and the digest on the context:
     * at an odd address, as a guest may keep it. */
    hash_init(context + 1u);
    hash_update(context + 1u, context + 1u, 400);
    hash_final(context + 1u, context + 1u);
    sys(ECALL_IO_SEND, context + 1u, 32);
    exit_with(7);
    CASE("keccak256: the context as its message, and under its digest");
}

/* Each way a run ends, and the two host buffers. */
static void other_cases(void)
{
    static const uint32_t unknown[] = {
        0, 3, 22, 258, 0x80000002u, 0xffffffffu
    };
    static const uint32_t nowhere[] = {
        0, 0x0000fffeu, 0x00011000u, 0x00021000u, 0x00021001u, 0xdeacfffeu,
        0xfffffffeu
    };
    static const uint32_t codes[] = { 0, 1, 0x80000000u, 0xffffffffu };
    static const uint32_t fuels[] = { 0, 1, 9, 10, 11 };
    static const unsigned sizes[] = {
        2, 3, 4, 63, 64, 65, 127, 128, 129, 130, 131, 255, 256, 257
    };
    static uint8_t text[300];
    size_t i;

    for (i = 0; i < sizeof(text); i++) {
        text[i] = (uint8_t)(i * 7u + 1u);
    }

    /* A number that no table has. */
    for (i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
        li(A0, 0x42);
        li(T0, unknown[i]);
        w(ECALL);
        exit_a0();
        CASE("system call %" PRIu32, unknown[i]);
    }
    /* The debug call. Upstream's harness is built without HAS_DEBUG:
     * the call does nothing, whatever it is given. */
    {
        const struct {
            const char *name;
            uint32_t addr;
            uint32_t size;
        } debug[] = {
            { "nothing to print", VH_DATA_ADDR, 0 },
            { "5 bytes", VH_DATA_ADDR, 5 },
            { "1023 bytes", VH_STACK_ADDR, 1023 },
            { "1024 bytes", VH_STACK_ADDR, 1024 },
            { "0xffffffff bytes", VH_STACK_ADDR, 0xffffffffu },
            { "4 bytes that are not in memory", 0x70000000u, 4 },
            { "no byte, nowhere", 0x70000000u, 0 },
        };
        for (i = 0; i < sizeof(debug) / sizeof(debug[0]); i++) {
            plant(VH_DATA_ADDR, 0x64636261u);
            sys(ECALL_DEBUG, debug[i].addr, debug[i].size);
            exit_a0();
            CASE("debug: %s", debug[i].name);
        }
    }

    hash_sessions();

    /* A jump to an address that is no instruction of the guest. */
    for (i = 0; i < sizeof(nowhere) / sizeof(nowhere[0]); i++) {
        jump(nowhere[i]);
        CASE("jump to 0x%08" PRIx32, nowhere[i]);
    }

    /* Not an instruction, and the two breakpoints. */
    w(addi(A0, ZERO, 1));
    h(0x0000);
    h(0xffff);
    CASE("an unknown 16-bit instruction");
    w(addi(A0, ZERO, 1));
    w(0x0ff0000fu);
    CASE("fence");
    w(addi(A0, ZERO, 1));
    w(EBREAK);
    w(addi(A0, ZERO, 2));
    CASE("ebreak after an instruction");
    w(addi(A0, ZERO, 1));
    h(C_EBREAK);
    h(0x0001);
    w(addi(A0, ZERO, 2));
    CASE("c.ebreak");

    /* Exit codes. */
    for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        exit_with(codes[i]);
        CASE("exit with 0x%" PRIx32, codes[i]);
    }

    /* The fuel: upstream's first program has 10 instructions. */
    for (i = 0; i < sizeof(fuels) / sizeof(fuels[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "arith + host_add + exit, %" PRIu32
                 " instructions", fuels[i]);
        upstream_case(name, prog_ok, WORDS(prog_ok), NULL, 0, fuels[i]);
    }

    /* The host adds 100, and wraps. */
    li(A0, 0xffffffa0u);
    li(T0, ECALL_HOST_ADD);
    w(ECALL);
    exit_a0();
    CASE("host_add wraps");

    /* The stack pointer is where the stack ends. */
    w(addi(A0, ZERO, 0x55));
    w(store(4, A0, SP, (uint32_t)-4));
    w(load(4, A0, SP, (uint32_t)-4));
    exit_a0();
    CASE("store under the stack pointer");
    w(addi(A0, ZERO, 0x55));
    w(store(4, A0, SP, 0));
    exit_a0();
    CASE("store at the stack pointer");

    /* The output: filled exactly, then one byte too many. */
    plant(VH_DATA_ADDR, 0x64636261u);
    plant(VH_DATA_ADDR + 4u, 0x68676665u);
    sys(ECALL_IO_SEND, VH_DATA_ADDR, 5);
    sys(ECALL_IO_SEND, VH_DATA_ADDR + 5u, 3);
    exit_with(7);
    emit(NULL, 0, 8, 1000, "sends that fill the output");
    plant(VH_DATA_ADDR, 0x64636261u);
    plant(VH_DATA_ADDR + 4u, 0x68676665u);
    sys(ECALL_IO_SEND, VH_DATA_ADDR, 5);
    sys(ECALL_IO_SEND, VH_DATA_ADDR + 4u, 4);
    exit_with(7);
    emit(NULL, 0, 8, 1000, "a send of one byte more than the output has");
    sys(ECALL_IO_SEND, VH_DATA_ADDR, 0);
    sys(ECALL_IO_SEND, VH_DATA_ADDR, 1);
    exit_with(7);
    emit(NULL, 0, 0, 1000, "sends without an output");
    sys(ECALL_IO_SEND, VH_DATA_ADDR, 4097);
    exit_with(7);
    emit(NULL, 0, 8192, 1000, "a send of more than the data section");
    /* What a0 holds after a send, with the guest still running. */
    sys(ECALL_IO_SEND, VH_CODE_ADDR + 0x234u, 2);
    w(addi(A1, ZERO, 9));
    emit(NULL, 0, 256, (uint32_t)n_halves / 2u - 1u, "a send, then no fuel");

    /* The input: all or nothing. */
    sys(ECALL_IO_RECV, VH_DATA_ADDR, 5);
    note_a0();
    sys(ECALL_IO_RECV, VH_DATA_ADDR + 16u, 3);
    note_a0();
    sys(ECALL_IO_RECV, VH_DATA_ADDR + 32u, 2);
    note_a0();
    sys(ECALL_IO_RECV, VH_DATA_ADDR + 48u, 1);
    note_a0();
    sys(ECALL_IO_RECV, VH_DATA_ADDR + 64u, 1);
    note_a0();
    exit_noted();
    emit(text, 4, 256, 1000, "receives of more than the input has");
    sys(ECALL_IO_RECV, VH_DATA_ADDR, 0xffffffffu);
    note_a0();
    sys(ECALL_IO_RECV, VH_DATA_ADDR, 0x80000000u);
    note_a0();
    sys(ECALL_IO_RECV, VH_DATA_ADDR, 4097);
    note_a0();
    exit_noted();
    emit(text, 4, 256, 1000, "receives of sizes that nothing has");

    /* Reverse: sizes around the 64 bytes that the port moves at a time,
     * on bytes that are all different from their neighbours. */
    sys(ECALL_IO_RECV, VH_DATA_ADDR + 100u, sizeof(text));
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        sys(ECALL_REVERSE, VH_DATA_ADDR + 100u + (uint32_t)(3 * i), sizes[i]);
    }
    sys(ECALL_IO_SEND, VH_DATA_ADDR + 96u, 200);
    exit_with(7);
    emit(text, sizeof(text), 256, 1000, "reverses of every kind of size");

    /* Reverse: sizes that the call does not take, wherever the buffer. */
    sys(ECALL_REVERSE, VH_DATA_ADDR, 0);
    exit_with(7);
    CASE("reverse of nothing");
    sys(ECALL_REVERSE, VH_DATA_ADDR + 0x2000u, 0);
    exit_with(7);
    CASE("reverse of nothing, nowhere");
    sys(ECALL_REVERSE, VH_STACK_ADDR, 4097);
    exit_with(7);
    CASE("reverse of 4097 bytes");
    sys(ECALL_REVERSE, VH_DATA_ADDR, 0xffffffffu);
    exit_with(7);
    CASE("reverse of 0xffffffff bytes");
    sys(ECALL_REVERSE, 0xffffffffu, 2);
    exit_with(7);
    CASE("reverse across the last address");
    sys(ECALL_REVERSE, 0xfffff001u, 4096);
    exit_with(7);
    CASE("reverse of 4096 bytes across the last address");
}
#endif /* !LAYOUT_EDGE */

#ifdef LAYOUT_EDGE
/* What only this layout has: two sections that touch, and the two ends of
 * the address space. */
static void edge_cases(void)
{
    uint32_t meet = VH_STACK_ADDR; /* where the data ends */

    /* A buffer over the data and the stack: every byte of it is the
     * guest's, and no section has it all. */
    plant(meet - 4u, 0x64636261u);
    plant(meet, 0x68676665u);
    sys(ECALL_IO_SEND, meet - 4u, 8);
    exit_with(7);
    CASE("send over the data and the stack");
    plant(meet - 4u, 0x64636261u);
    plant(meet, 0x68676665u);
    sys(ECALL_IO_SEND, meet - 4u, 4);
    sys(ECALL_IO_SEND, meet, 4);
    exit_with(7);
    CASE("sends up to the end of the data and from the start of the stack");
    sys(ECALL_IO_RECV, meet - 4u, 8);
    exit_a0();
    emit((const uint8_t *)"01234567", 8, 256, 1000,
         "receive over the data and the stack");
    plant(meet - 4u, 0x64636261u);
    plant(meet, 0x68676665u);
    sys(ECALL_REVERSE, meet - 64u, 128);
    exit_with(7);
    CASE("reverse of 128 bytes, half in the data and half in the stack");
    plant(meet - 4u, 0x64636261u);
    plant(meet - 100u, 0x34333231u);
    plant(meet + 196u, 0x68676665u);
    sys(ECALL_REVERSE, meet - 100u, 300);
    exit_with(7);
    CASE("reverse of 300 bytes, 100 in the data and 200 in the stack");

    /* An instruction over the data and the stack. */
    plant(meet - 4u, addi(A0, ZERO, 77));
    plant(meet, addi(T0, ZERO, ECALL_EXIT));
    plant(meet + 4u, ECALL);
    jump(meet - 4u);
    CASE("instructions up to the end of the data and on in the stack");
    li(T1, meet - 4u);
    li(T2, (addi(A0, ZERO, 21) & 0xffffu) << 16);
    w(store(4, T2, T1, 0));
    plant(meet, addi(A0, ZERO, 21) >> 16);
    jump(meet - 2u);
    CASE("an instruction half in the data and half in the stack");

    /* A message of a hash over the data and the stack. Upstream's
     * harness takes a message in one section. The port reads it a block
     * at a time: the first message has a block on each side, the second
     * one has a block over both. */
    plant(meet - 4u, 0x64636261u);
    plant(meet, 0x68676665u);
    hash_init(VH_HEAP_ADDR);
    hash_update(VH_HEAP_ADDR, meet - 136u, 272);
    hash_final(VH_HEAP_ADDR, VH_HEAP_ADDR + 0x200u);
    sys(ECALL_IO_SEND, VH_HEAP_ADDR + 0x200u, 32);
    exit_with(7);
    CASE("keccak256: a message of 272 bytes, half in the data and half in "
         "the stack");
    plant(meet - 4u, 0x64636261u);
    plant(meet, 0x68676665u);
    hash_init(VH_HEAP_ADDR);
    hash_update(VH_HEAP_ADDR, meet - 100u, 200);
    exit_with(7);
    CASE("keccak256: a message of 200 bytes, half in the data and half in "
         "the stack");

    /* The two ends of the address space. */
    hash_init(0u - 400u);
    hash_update(0u - 400u, 0xfffff000u, 3);
    hash_final(0u - 400u, 0xfffff100u);
    sys(ECALL_IO_SEND, 0xfffff100u, 32);
    exit_with(7);
    CASE("keccak256: a context up to the last address");
    hash_init(VH_HEAP_ADDR);
    hash_update(VH_HEAP_ADDR, 0xfffffff0u, 16);
    hash_final(VH_HEAP_ADDR, 0xffffffe0u);
    sys(ECALL_IO_SEND, 0xffffffe0u, 32);
    exit_with(7);
    CASE("keccak256: a message and a digest up to the last address");
    hash_init(VH_HEAP_ADDR);
    hash_update(VH_HEAP_ADDR, 0xfffffff0u, 17);
    exit_with(7);
    CASE("keccak256: a message across the last address");
    hash_init(VH_HEAP_ADDR);
    hash_final(VH_HEAP_ADDR, 0xffffffe1u);
    exit_with(7);
    CASE("keccak256: a digest across the last address");
    sys(ECALL_IO_SEND, 0xfffffffcu, 8);
    exit_with(7);
    CASE("send across the last address");
    sys(ECALL_REVERSE, 0xffffffffu, 2);
    exit_with(7);
    CASE("reverse across the last address");
    sys(ECALL_REVERSE, 0xfffff001u, 4096);
    exit_with(7);
    CASE("reverse of 4096 bytes across the last address");
    jump(0x00011000u);
    CASE("jump to 0x00011000");
}
#endif /* LAYOUT_EDGE */

static void print_vectors(void)
{
#ifndef LAYOUT_EDGE
    printf(
        "// Copyright the vanadium-rs contributors.\n"
        "// Rust port of ph-vanadium by ZKNox (see NOTICE).\n"
        "// SPDX-License-Identifier: Apache-2.0\n"
        "\n"
        "//! What upstream's C harness leaves after each of a list of guest\n"
        "//! programs, for the tests.\n"
        "//!\n"
        "//! Generated by `tools/flat-vectors/generate.sh` from upstream commit\n"
        "//! `" UPSTREAM_COMMIT "`. Do not edit: run the script again.\n"
        "//!\n"
        "//! Each case was run by upstream's `vh_run`, built for a 32-bit host:\n"
        "//! `vm/tests/hardening/mapper_protected.c`, with\n"
        "//! `vm/src/ecall_dispatcher.c` and `vm/src/cpu.c`. The first set has\n"
        "//! upstream's sections; the second one has sections at the limits of\n"
        "//! the address space and next to each other.\n"
        "\n"
        "/// What upstream's `vh_run` returns.\n"
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n"
        "pub enum Run {\n"
        "    /// `VH_RUN_EXIT`.\n"
        "    Exit,\n"
        "    /// `VH_RUN_TRAP`.\n"
        "    Trap,\n"
        "    /// `VH_RUN_FUEL`.\n"
        "    Fuel,\n"
        "}\n"
        "\n"
        "/// A guest program, and what upstream's harness left after it.\n"
        "pub struct Case {\n"
        "    /// What the case is about.\n"
        "    pub name: &'static str,\n"
        "    /// The program, loaded at the start of the code section: its\n"
        "    /// 32-bit words, in hex.\n"
        "    pub program: &'static str,\n"
        "    /// What the guest can receive: bytes, in hex.\n"
        "    pub input: &'static str,\n"
        "    /// How many bytes the guest can send.\n"
        "    pub capacity: usize,\n"
        "    /// How many instructions the guest can execute.\n"
        "    pub fuel: u32,\n"
        "    /// What `vh_run` returned.\n"
        "    pub result: Run,\n"
        "    /// `vh_halt_cause()`: one of upstream's `VH_CAUSE_*`.\n"
        "    pub cause: u32,\n"
        "    /// `vh_exit_code()`: the exit code, or the detail of the cause.\n"
        "    pub code: u32,\n"
        "    /// What the guest sent: bytes, in hex.\n"
        "    pub output: &'static str,\n"
        "    /// The program counter after the last instruction.\n"
        "    pub pc: u32,\n"
        "    /// The registers that are not zero after the last instruction:\n"
        "    /// number, value.\n"
        "    pub regs: &'static [(usize, u32)],\n"
        "    /// FNV-1a, on 32 bits, of the data, of the stack and of the heap.\n"
        "    pub memory: [u32; 3],\n"
        "    /// If `a0` is what a send call left there: the address that this\n"
        "    /// call was given in `a0`.\n"
        "    pub send_from: Option<u32>,\n"
        "    /// If `a0` is what a Keccak-256 call left there: the address that\n"
        "    /// this call was given in `a0`, and whether it succeeded.\n"
        "    pub hash_from: Option<(u32, bool)>,\n"
        "}\n"
        "\n"
        "/// Sections, and the cases that were run in them.\n"
        "pub struct Set {\n"
        "    /// Address and size of the code section.\n"
        "    pub code: (u32, usize),\n"
        "    /// Address and size of the data section.\n"
        "    pub data: (u32, usize),\n"
        "    /// Address and size of the stack.\n"
        "    pub stack: (u32, usize),\n"
        "    /// Address and size of the heap.\n"
        "    pub heap: (u32, usize),\n"
        "    /// The cases.\n"
        "    pub cases: &'static [Case],\n"
        "}\n"
        "\n"
        "/// What a case has when it does not say: nothing to receive, 256\n"
        "/// bytes to send and 1000 instructions, as upstream's tests, nothing\n"
        "/// sent, and an `a0` that is not the result of a send call or of a\n"
        "/// Keccak-256 call.\n"
        "pub const DEFAULTS: Case = Case {\n"
        "    name: \"\",\n"
        "    program: \"\",\n"
        "    input: \"\",\n"
        "    capacity: 256,\n"
        "    fuel: 1000,\n"
        "    result: Run::Fuel,\n"
        "    cause: 0,\n"
        "    code: 0,\n"
        "    output: \"\",\n"
        "    pc: 0,\n"
        "    regs: &[],\n"
        "    memory: [0; 3],\n"
        "    send_from: None,\n"
        "    hash_from: None,\n"
        "};\n"
        "\n"
        "/// The sets.\n"
        "#[rustfmt::skip]\n"
        "pub const SETS: &[Set] = &[\n");
#endif

    printf("Set { code: (0x%08" PRIx32 ", %u), data: (0x%08" PRIx32 ", %u), "
           "stack: (0x%08" PRIx32 ", %u), heap: (0x%08" PRIx32 ", %u), "
           "cases: &[\n",
           (uint32_t)VH_CODE_ADDR, VH_CODE_SIZE, (uint32_t)VH_DATA_ADDR,
           VH_DATA_SIZE, (uint32_t)VH_STACK_ADDR, VH_STACK_SIZE,
           (uint32_t)VH_HEAP_ADDR, VH_HEAP_SIZE);

#ifndef LAYOUT_EDGE
    upstream_cases();
    access_cases(&code_section, START | END);
    access_cases(&data_section, START | END);
    access_cases(&stack_section, START | END);
    access_cases(&heap_section, START | END);
    buffer_cases(&code_section, START | END);
    buffer_cases(&data_section, START | END);
    buffer_cases(&stack_section, START | END);
    buffer_cases(&heap_section, START | END);
    hash_cases(&code_section, START | END);
    hash_cases(&data_section, START | END);
    hash_cases(&stack_section, START | END);
    hash_cases(&heap_section, START | END);
    fetch_cases(&data_section);
    fetch_cases(&stack_section);
    fetch_cases(&heap_section);
    other_cases();
#else
    /* The ends that are not as in the other layout: before the code is
     * the last address, after the data is the stack, after the heap is
     * address zero. */
    (void)stack_section;
    access_cases(&code_section, START);
    access_cases(&data_section, END);
    access_cases(&heap_section, END);
    buffer_cases(&code_section, START);
    buffer_cases(&data_section, END);
    buffer_cases(&heap_section, END);
    hash_cases(&code_section, START);
    hash_cases(&data_section, END);
    hash_cases(&heap_section, END);
    fetch_cases(&heap_section);
    edge_cases();
#endif

    printf("] },\n");
#ifdef LAYOUT_EDGE
    printf("];\n");
#endif
}

/* ------------------------------------------------------------------ */
/* Cases from the standard input                                       */
/* ------------------------------------------------------------------ */

static int hex_digit(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/*
 * One case a line:
 *
 *   <fuel> <capacity> <input> <word> <word> ...
 *
 * in hexadecimal, the input as a string of bytes ("-" for none). One line
 * of result each:
 *
 *   <result> <cause> <code> <pc> <x0> ... <x31> <data> <stack> <heap>
 *   <send_from> <output>
 *
 * in hexadecimal, the three sections as their FNV-1a, send_from as in the
 * vectors ("-" for none), the output as a string of bytes ("-" for none).
 */
static void run_lines(void)
{
    static char line[1 << 17];
    static uint32_t words[VH_CODE_SIZE / 4u];
    static uint8_t input[1 << 14];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *field = strtok(line, " \n");
        uint32_t fuel, capacity;
        size_t input_size = 0, n_words = 0, i;
        struct outcome o;

        if (field == NULL) {
            continue;
        }
        fuel = (uint32_t)strtoul(field, NULL, 16);
        field = strtok(NULL, " \n");
        if (field == NULL) {
            die("a line without a capacity");
        }
        capacity = (uint32_t)strtoul(field, NULL, 16);
        field = strtok(NULL, " \n");
        if (field == NULL) {
            die("a line without an input");
        }
        if (strcmp(field, "-") != 0) {
            for (; field[0] != '\0' && field[1] != '\0'; field += 2) {
                int high = hex_digit(field[0]), low = hex_digit(field[1]);
                if (high < 0 || low < 0 || input_size == sizeof(input)) {
                    die("a line with a wrong input");
                }
                input[input_size++] = (uint8_t)(high << 4 | low);
            }
        }
        while ((field = strtok(NULL, " \n")) != NULL) {
            if (n_words == sizeof(words) / sizeof(words[0])) {
                die("a line with too many words");
            }
            words[n_words++] = (uint32_t)strtoul(field, NULL, 16);
        }

        o = run(words, n_words, input, input_size, capacity, fuel);

        printf("%x %" PRIx32 " %" PRIx32 " %" PRIx32, (unsigned)o.result,
               o.cause, o.code, seen.cpu.pc);
        for (i = 0; i < RV_REG_COUNT; i++) {
            printf(" %" PRIx32, seen.cpu.regs[i]);
        }
        printf(" %" PRIx32 " %" PRIx32 " %" PRIx32 " ", o.memory[0],
               o.memory[1], o.memory[2]);
        if (seen.a0_is_send) {
            printf("%" PRIx32 " ", seen.send_from);
        } else {
            printf("- ");
        }
        if (o.sent == 0) {
            printf("-");
        }
        for (i = 0; i < o.sent; i++) {
            printf("%02x", output[i]);
        }
        printf("\n");
        fflush(stdout);
    }
}

int main(int argc, char **argv)
{
    if (sizeof(size_t) != 4 || sizeof(uintptr_t) != 4) {
        die("to be built for a 32-bit host (-m32)");
    }
    /* Upstream's library absorbs a block of a message where the harness
     * has it if that is at a multiple of 8: what a guest address is for
     * it has to be the same at every build. */
    if ((uintptr_t)arena.code % 8u != 0 || (uintptr_t)arena.data % 8u != 0 ||
        (uintptr_t)arena.stack % 8u != 0 || (uintptr_t)arena.heap % 8u != 0) {
        die("the sections of the harness are not aligned on 8 bytes");
    }
    gs_set_glitch_handler(on_glitch);

    if (argc == 2 && strcmp(argv[1], "vectors") == 0) {
        print_vectors();
    } else if (argc == 2 && strcmp(argv[1], "run") == 0) {
        run_lines();
    } else {
        fprintf(stderr, "usage: %s vectors | run\n", argv[0]);
        return 2;
    }
    return 0;
}
