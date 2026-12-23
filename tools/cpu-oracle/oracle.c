// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

/*
 * oracle.c: upstream's interpreter as an oracle for src/cpu.rs.
 *
 * Linked with upstream's vm/src/cpu.c, unmodified, this program runs
 * instructions through rv_cpu_decode() and rv_cpu_execute() and prints,
 * for each, what the instruction is and what it did: one case per line.
 * tests/cpu_oracle.rs runs the same cases through the Rust interpreter
 * and compares.
 *
 * A case is an instruction and a seed. The seed gives the state of the
 * processor before the instruction, and how the machine around it answers
 * (memory and system calls). That model is written twice, here and in
 * tests/cpu_oracle.rs: testdata/cpu/README.md is its specification, and
 * the two must be changed together.
 *
 *   oracle vectors          the cases checked in as testdata/cpu/vectors.txt
 *   oracle sweep <count>    every 16-bit encoding on many states, and
 *                           <count> pseudo-random 32-bit words of each kind
 *   oracle model            a few values of the model, for the test of
 *                           the copy in tests/cpu_oracle.rs
 */
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rv_cpu.h"
#include "stream.h"

/* ---------------------------------------------------------------------- */
/* The model: state of the processor and answers of the machine           */
/* ---------------------------------------------------------------------- */

/* A 32-bit mixing function (the finalizer of MurmurHash3). */
static uint32_t mix(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x85ebca6bu;
    x ^= x >> 13;
    x *= 0xc2b2ae35u;
    x ^= x >> 16;
    return x;
}

/* Operands at the limits of what the instructions distinguish. */
#define EDGES 10
static const uint32_t edges[EDGES] = {
    0, 1, 2, 31, 32, 0x7fffffffu, 0x80000000u, 0x80000001u, 0xfffffffeu, 0xffffffffu,
};

/* Seeds from PAIR_SEED on give every pair of edges: the first one to the
 * registers with an odd number, the second one to the others. */
#define PAIR_SEED 0x10000u
#define PAIRS     (EDGES * EDGES)

/* Value of register `index` before the instruction; index 32 is the
 * program counter. */
static uint32_t initial(uint32_t seed, uint32_t index)
{
    if (seed >= PAIR_SEED) {
        uint32_t pair = (seed - PAIR_SEED) % PAIRS;
        return edges[index % 2 ? pair / EDGES : pair % EDGES];
    }
    uint32_t h = mix(mix(seed) + index);
    uint32_t v = mix(h ^ 0x9e3779b9u);
    switch (h & 7) {
    case 0:
        return edges[(h >> 3) % EDGES];
    case 1:
        return v & 0x3f;
    case 2:
        return 0u - (v & 0x3f);
    default:
        return v;
    }
}

/* What the instruction asked of the machine. */
struct access {
    char kind; /* 'l', 's' or 'e' */
    uint32_t size;
    uint32_t addr;
    uint32_t value;
};

#define MAX_ACCESSES 4
static struct access accesses[MAX_ACCESSES];
static unsigned n_accesses;
static uint32_t case_seed;

static void record(char kind, uint32_t size, uint32_t addr, uint32_t value)
{
    if (n_accesses < MAX_ACCESSES) {
        accesses[n_accesses] = (struct access){ kind, size, addr, value };
    }
    n_accesses++;
}

/* A load is refused at one address in 8. Otherwise the value depends on
 * the address and on the size, and is zero-extended. */
bool mem_read(const uint32_t addr, const size_t size, uint32_t *value)
{
    record('l', (uint32_t)size, addr, 0);
    uint32_t h = mix(mix(case_seed ^ 0x4c4f4144u) + addr);
    if ((h & 7) == 0) {
        return false;
    }
    uint32_t v = mix(h + (uint32_t)size);
    *value = size >= 4 ? v : v & ((1u << (8 * size)) - 1);
    return true;
}

/* A store is refused at one address in 8. */
bool mem_write(const uint32_t addr, const size_t size, const uint32_t value)
{
    record('s', (uint32_t)size, addr, value);
    uint32_t h = mix(mix(case_seed ^ 0x53544f52u) + addr);
    return (h & 7) != 0;
}

/* A system call returns in a0 a value that depends on its number and on
 * its three arguments, writes x0 and the program counter, which it should
 * not, and fails for one number in 4. */
bool ecall(struct rv_cpu *cpu)
{
    record('e', 0, 0, 0);
    uint32_t h = mix(mix(case_seed ^ 0x4543414cu) + cpu->regs[RV_REG_T0]);
    cpu->regs[RV_REG_A0] = mix(h + cpu->regs[RV_REG_A0] + 3 * cpu->regs[RV_REG_A1]
                               + 5 * cpu->regs[RV_REG_A2]);
    cpu->regs[RV_REG_ZERO] = h | 1;
    cpu->pc = ~cpu->pc;
    return (h & 3) != 0;
}

/* ---------------------------------------------------------------------- */
/* One case                                                                */
/* ---------------------------------------------------------------------- */

/* Names of upstream's enum rv_op, in its order. */
static const char *const op_names[] = {
    "unknown",   "lui",        "auipc",   "jal",        "jalr",       "beq",     "bne",
    "blt",       "bge",        "bltu",    "bgeu",       "lb",         "lh",      "lw",
    "lbu",       "lhu",        "sb",      "sh",         "sw",         "addi",    "slti",
    "sltiu",     "xori",       "ori",     "andi",       "slli",       "srli",    "srai",
    "add",       "sub",        "sll",     "slt",        "sltu",       "xor",     "srl",
    "sra",       "or",         "and",     "fence",      "fence.tso",  "pause",   "ecall",
    "ebreak",    "mul",        "mulh",    "mulhsu",     "mulhu",      "div",     "divu",
    "rem",       "remu",       "c.addi4spn", "c.lw",    "c.sw",       "c.addi",  "c.j",
    "c.jal",     "c.li",       "c.addi16sp", "c.lui",   "c.slli",     "c.srli",  "c.srai",
    "c.andi",    "c.add",      "c.sub",   "c.xor",      "c.or",       "c.and",   "c.jr",
    "c.beqz",    "c.bnez",     "c.lwsp",  "c.mv",       "c.ebreak",   "c.jalr",  "c.swsp",
};

_Static_assert(sizeof(op_names) / sizeof(op_names[0]) == RV_OP_C_SWSP + 1, "one name for each rv_op");
_Static_assert(RV_OP_REMU == 50 && RV_OP_C_ADDI4SPN == 51, "the order of rv_op changed");

static uint64_t n_cases;

/*
 * Runs `inst` on the state of `seed` and prints the case:
 *
 *   <inst> <seed> <name> <+ or !> <pc> <registers> <accesses>
 */
static void run_case(uint32_t inst, uint32_t seed)
{
    struct rv_cpu cpu, before;

    cpu.pc = initial(seed, 32) & ~1u;
    cpu.regs[0] = 0;
    for (uint32_t i = 1; i < RV_REG_COUNT; i++) {
        cpu.regs[i] = initial(seed, i);
    }
    before = cpu;
    case_seed = seed;
    n_accesses = 0;

    enum rv_op op = rv_cpu_decode(inst);
    bool ok = rv_cpu_execute(&cpu, inst);

    if (cpu.regs[0] != 0 || n_accesses > MAX_ACCESSES) {
        fprintf(stderr, "oracle: %08" PRIx32 " %" PRIx32 ": x0 = %" PRIx32 ", %u accesses\n", inst,
                seed, cpu.regs[0], n_accesses);
        exit(1);
    }

    printf("%08" PRIx32 " %" PRIx32 " %s %c %08" PRIx32 " ", inst, seed, op_names[op],
           ok ? '+' : '!', cpu.pc);

    const char *separator = "";
    for (uint32_t i = 1; i < RV_REG_COUNT; i++) {
        if (cpu.regs[i] != before.regs[i]) {
            printf("%s%" PRIu32 ":%08" PRIx32, separator, i, cpu.regs[i]);
            separator = ",";
        }
    }
    if (*separator == '\0') {
        putchar('-');
    }
    putchar(' ');

    for (unsigned i = 0; i < n_accesses; i++) {
        const struct access *a = &accesses[i];
        if (i != 0) {
            putchar(',');
        }
        switch (a->kind) {
        case 'l':
            printf("l%" PRIu32 ":%08" PRIx32, a->size, a->addr);
            break;
        case 's':
            printf("s%" PRIu32 ":%08" PRIx32 ":%08" PRIx32, a->size, a->addr, a->value);
            break;
        default:
            putchar('e');
            break;
        }
    }
    if (n_accesses == 0) {
        putchar('-');
    }
    putchar('\n');
    n_cases++;
}

/* ---------------------------------------------------------------------- */
/* The cases                                                               */
/* ---------------------------------------------------------------------- */

/* The generator of the cases: xorshift64*, from a fixed seed. */
static uint64_t rng_state = 0x76616e616469756dull;

static uint32_t rng(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return (uint32_t)((rng_state * 0x2545f4914f6cdd1dull) >> 32);
}

/* Runs `inst` on a pseudo-random state. A function, so that the seed is
 * drawn after everything `inst` was made of: C does not order the
 * arguments of a call. */
static void random_case(uint32_t inst)
{
    run_case(inst, rng() % PAIR_SEED);
}

/* The 32-bit instructions: the bits that select the instruction, and the
 * value they have. Every other bit is an operand. */
struct template {
    uint32_t match;
    uint32_t mask;
};

static const struct template templates[] = {
    { 0x00000037, 0x0000007f }, /* lui */
    { 0x00000017, 0x0000007f }, /* auipc */
    { 0x0000006f, 0x0000007f }, /* jal */
    { 0x00000067, 0x0000707f }, /* jalr */
    { 0x00000063, 0x0000707f }, /* beq */
    { 0x00001063, 0x0000707f }, /* bne */
    { 0x00004063, 0x0000707f }, /* blt */
    { 0x00005063, 0x0000707f }, /* bge */
    { 0x00006063, 0x0000707f }, /* bltu */
    { 0x00007063, 0x0000707f }, /* bgeu */
    { 0x00000003, 0x0000707f }, /* lb */
    { 0x00001003, 0x0000707f }, /* lh */
    { 0x00002003, 0x0000707f }, /* lw */
    { 0x00004003, 0x0000707f }, /* lbu */
    { 0x00005003, 0x0000707f }, /* lhu */
    { 0x00000023, 0x0000707f }, /* sb */
    { 0x00001023, 0x0000707f }, /* sh */
    { 0x00002023, 0x0000707f }, /* sw */
    { 0x00000013, 0x0000707f }, /* addi */
    { 0x00002013, 0x0000707f }, /* slti */
    { 0x00003013, 0x0000707f }, /* sltiu */
    { 0x00004013, 0x0000707f }, /* xori */
    { 0x00006013, 0x0000707f }, /* ori */
    { 0x00007013, 0x0000707f }, /* andi */
    { 0x00001013, 0xfe00707f }, /* slli */
    { 0x00005013, 0xfe00707f }, /* srli */
    { 0x40005013, 0xfe00707f }, /* srai */
    { 0x00000033, 0xfe00707f }, /* add */
    { 0x40000033, 0xfe00707f }, /* sub */
    { 0x00001033, 0xfe00707f }, /* sll */
    { 0x00002033, 0xfe00707f }, /* slt */
    { 0x00003033, 0xfe00707f }, /* sltu */
    { 0x00004033, 0xfe00707f }, /* xor */
    { 0x00005033, 0xfe00707f }, /* srl */
    { 0x40005033, 0xfe00707f }, /* sra */
    { 0x00006033, 0xfe00707f }, /* or */
    { 0x00007033, 0xfe00707f }, /* and */
    { 0x02000033, 0xfe00707f }, /* mul */
    { 0x02001033, 0xfe00707f }, /* mulh */
    { 0x02002033, 0xfe00707f }, /* mulhsu */
    { 0x02003033, 0xfe00707f }, /* mulhu */
    { 0x02004033, 0xfe00707f }, /* div */
    { 0x02005033, 0xfe00707f }, /* divu */
    { 0x02006033, 0xfe00707f }, /* rem */
    { 0x02007033, 0xfe00707f }, /* remu */
    { 0x0000000f, 0x0000707f }, /* fence */
    { 0x00000073, 0xffffffff }, /* ecall */
    { 0x00100073, 0xffffffff }, /* ebreak */
};

#define N_TEMPLATES (sizeof(templates) / sizeof(templates[0]))

/* The 16-bit instructions, with x9 and x10 as their registers where they
 * name any, and the bits of their immediate. */
static const struct template compressed[] = {
    { 0x0004, 0x1fe0 }, /* c.addi4spn x9, sp, imm */
    { 0x4088, 0x1c60 }, /* c.lw x10, imm(x9) */
    { 0xc088, 0x1c60 }, /* c.sw x10, imm(x9) */
    { 0x0481, 0x107c }, /* c.addi x9, imm */
    { 0x2001, 0x1ffc }, /* c.jal imm */
    { 0x4481, 0x107c }, /* c.li x9, imm */
    { 0x6101, 0x107c }, /* c.addi16sp sp, imm */
    { 0x6481, 0x107c }, /* c.lui x9, imm */
    { 0x8081, 0x107c }, /* c.srli x9, imm */
    { 0x8481, 0x107c }, /* c.srai x9, imm */
    { 0x8881, 0x107c }, /* c.andi x9, imm */
    { 0x8c89, 0x1000 }, /* c.sub x9, x10 */
    { 0x8ca9, 0x1000 }, /* c.xor x9, x10 */
    { 0x8cc9, 0x1000 }, /* c.or x9, x10 */
    { 0x8ce9, 0x1000 }, /* c.and x9, x10 */
    { 0xa001, 0x1ffc }, /* c.j imm */
    { 0xc081, 0x1c7c }, /* c.beqz x9, imm */
    { 0xe081, 0x1c7c }, /* c.bnez x9, imm */
    { 0x0482, 0x107c }, /* c.slli x9, imm */
    { 0x4482, 0x107c }, /* c.lwsp x9, imm(sp) */
    { 0x8482, 0x0000 }, /* c.jr x9 */
    { 0x84aa, 0x0000 }, /* c.mv x9, x10 */
    { 0x9002, 0x0000 }, /* c.ebreak */
    { 0x9482, 0x0000 }, /* c.jalr x9 */
    { 0x94aa, 0x0000 }, /* c.add x9, x10 */
    { 0xc026, 0x1f80 }, /* c.swsp x9, imm(sp) */
};

#define N_COMPRESSED (sizeof(compressed) / sizeof(compressed[0]))

/* The opcodes of the templates. */
static const uint32_t opcodes[] = {
    0x37, 0x17, 0x6f, 0x67, 0x63, 0x03, 0x23, 0x13, 0x33, 0x0f, 0x73,
};

#define N_OPCODES (sizeof(opcodes) / sizeof(opcodes[0]))

/* Every 32-bit instruction on every pair of edges, `rounds` times, with
 * rd = x10, rs1 = x11, rs2 = x12 where the instruction has them (so that
 * the two source registers get the two edges), and other operand bits at
 * random. */
static void edge_cases_32(unsigned rounds)
{
    const uint32_t registers = (10u << 7) | (11u << 15) | (12u << 20);
    const uint32_t register_bits = (31u << 7) | (31u << 15) | (31u << 20);

    for (size_t t = 0; t < N_TEMPLATES; t++) {
        uint32_t mask = templates[t].mask;
        for (unsigned round = 0; round < rounds; round++) {
            for (uint32_t pair = 0; pair < PAIRS; pair++) {
                uint32_t inst = (registers & register_bits) | (rng() & ~register_bits);
                run_case((inst & ~mask) | templates[t].match, PAIR_SEED + pair);
            }
        }
    }
}

/* Every 16-bit instruction on every pair of edges, `rounds` times, with
 * a pseudo-random immediate. */
static void edge_cases_16(unsigned rounds)
{
    for (size_t t = 0; t < N_COMPRESSED; t++) {
        for (unsigned round = 0; round < rounds; round++) {
            for (uint32_t pair = 0; pair < PAIRS; pair++) {
                uint32_t r = rng();
                uint32_t inst = compressed[t].match | (r & compressed[t].mask);
                run_case((r & 0xffff0000u) | inst, PAIR_SEED + pair);
            }
        }
    }
}

/* Every 32-bit instruction with each operand bit alone, and with every
 * operand bit but one. */
static void walking_bits(void)
{
    for (size_t t = 0; t < N_TEMPLATES; t++) {
        uint32_t mask = templates[t].mask;
        random_case(templates[t].match);
        random_case(templates[t].match | ~mask);
        for (unsigned bit = 0; bit < 32; bit++) {
            uint32_t one = 1u << bit;
            if (mask & one) {
                continue;
            }
            random_case(templates[t].match | one);
            random_case(templates[t].match | (~mask & ~one));
        }
    }
}

/* Words one bit away from an instruction: most are not instructions. */
static void near_misses(void)
{
    for (size_t t = 0; t < N_TEMPLATES; t++) {
        for (unsigned bit = 0; bit < 32; bit++) {
            uint32_t one = 1u << bit;
            if (templates[t].mask & one) {
                random_case((templates[t].match ^ one) | (rng() & ~templates[t].mask));
            }
        }
    }
}

/* System calls with any number and any arguments, and the instructions
 * that stop the guest. */
static void system_cases(unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        random_case(0x00000073);
    }
    for (uint32_t pair = 0; pair < PAIRS; pair++) {
        run_case(0x00000073, PAIR_SEED + pair);
    }
    for (unsigned i = 0; i < 16; i++) {
        random_case(0x00100073); /* ebreak */
        random_case(0x8330000f); /* fence.tso */
        random_case(0x0100000f); /* pause */
        random_case(0x0ff0000f); /* fence iorw, iorw */
        random_case(0x0000100f); /* fence.i */
        random_case(0xc0001073); /* unimp */
        random_case(0x00000000);
        random_case(0xffffffff);
    }
}

/* The 16-bit encodings from `first`, one in `step`, each on `states`
 * pseudo-random states, with pseudo-random high bits. */
static void encodings_16(uint32_t first, uint32_t step, unsigned states)
{
    for (uint32_t low = first; low <= 0xffff; low += step) {
        for (unsigned i = 0; i < states; i++) {
            random_case((rng() << 16) | low);
        }
    }
}

/* Every 16-bit encoding on every pair of edges. */
static void encodings_16_on_edges(void)
{
    for (uint32_t low = 0; low <= 0xffff; low++) {
        for (uint32_t pair = 0; pair < PAIRS; pair++) {
            run_case((rng() << 16) | low, PAIR_SEED + pair);
        }
    }
}

/* Any word: most are not instructions. */
static void random_words(uint64_t count)
{
    for (uint64_t i = 0; i < count; i++) {
        random_case(rng());
    }
}

/* Words with the opcode of an instruction: about half are instructions. */
static void random_words_with_an_opcode(uint64_t count)
{
    for (uint64_t i = 0; i < count; i++) {
        uint32_t opcode = opcodes[rng() % N_OPCODES];
        random_case((rng() & ~0x7fu) | opcode);
    }
}

/* Instructions: a template with pseudo-random operands. */
static void random_instructions(uint64_t count)
{
    for (uint64_t i = 0; i < count; i++) {
        const struct template *t = &templates[rng() % N_TEMPLATES];
        random_case((rng() & ~t->mask) | t->match);
    }
}

int main(int argc, char **argv)
{
    static char buffer[1 << 16];
    setvbuf(stdout, buffer, _IOFBF, sizeof(buffer));

    if (argc == 2 && strcmp(argv[1], "vectors") == 0) {
        puts("# What upstream's interpreter makes of an instruction, for tests/cpu_oracle.rs.");
        puts("# Written by tools/cpu-oracle, not by hand. The format is in README.md:");
        puts("# <inst> <seed> <name> <+ or !> <pc> <registers> <accesses>");
        edge_cases_32(1);
        edge_cases_16(1);
        walking_bits();
        near_misses();
        system_cases(200);
        encodings_16(3, 5, 1);
        random_words(2000);
        random_words_with_an_opcode(3000);
        random_instructions(6000);
    } else if (argc == 3 && strcmp(argv[1], "sweep") == 0) {
        uint64_t count = strtoull(argv[2], NULL, 0);
        edge_cases_32(50);
        edge_cases_16(50);
        walking_bits();
        near_misses();
        system_cases(100000);
        encodings_16(0, 1, 16);
        encodings_16_on_edges();
        random_words(count);
        random_words_with_an_opcode(count);
        random_instructions(count);
    } else if (argc == 2 && strcmp(argv[1], "model") == 0) {
        printf("mix(1) = %08" PRIx32 "\n", mix(1));
        printf("mix(0xdeadbeef) = %08" PRIx32 "\n", mix(0xdeadbeefu));
        for (uint32_t index = 0; index <= 32; index += 4) {
            printf("initial(0x1234, %" PRIu32 ") = %08" PRIx32 "\n", index, initial(0x1234, index));
        }
        printf("initial(PAIR_SEED + 37, 1) = %08" PRIx32 "\n", initial(PAIR_SEED + 37, 1));
        printf("initial(PAIR_SEED + 37, 2) = %08" PRIx32 "\n", initial(PAIR_SEED + 37, 2));
        return 0;
    } else {
        fprintf(stderr, "usage: %s vectors | sweep <count> | model\n", argv[0]);
        return 2;
    }

    /* Closes the list: a reader can tell that it has all of it. */
    printf("# end %" PRIu64 "\n", n_cases);
    if (fflush(stdout) != 0 || ferror(stdout)) {
        perror("oracle");
        return 1;
    }
    fprintf(stderr, "oracle: %" PRIu64 " cases\n", n_cases);
    return 0;
}
