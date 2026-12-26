# RAM budget

Rule 3 of the [roadmap](../ROADMAP.md#rules-of-the-port) gives the port
upstream's budget: about 10 KB of RAM. This page says what the VM takes
of it, how each figure was obtained, and how to obtain it again.

The figures are for the crate as of commit `3b6011b` ("merkle: hash the
entry before the state is checked"), with rustc 1.101.0 (4fe83d837
2026-12-22) and `glitchshield` 0.2.0. Nothing gates them: they move with
the sources, with the compiler and with the build options. This command
prints them for the sources as they are:

```sh
tools/ram-budget/measure.sh
```

What it needs is said at the top of [the script](../tools/ram-budget/measure.sh).
Every table below names the part of its output that it comes from.

## In short

For a VM with the default caches, 4 slots each, on `thumbv6m-none-eabi`:

| | Bytes | How it was obtained |
|---|---|---|
| The VM, without its platform | 5 072 | `core::mem::size_of`, and the size of the `static` in a linked image |
| The handler of `glitchshield`, registered at run time | 8 | the rest of the `.data` of that image |
| The stack of a run, at its deepest | 2 552 to 2 744 | read in that image, for 8 builds: see [The stack](#the-stack) |
| Together | 7 632 to 7 824 | |

This leaves a little over 2 KB of the budget of rule 3 for what is not
counted here: the state of the platform, the stack of its functions (the
hash, the cipher, the transport), the interrupts, and whatever else the
device does.

The first two lines are measured. The third is computed from an image
and has not been measured on a device.

## The VM

Output of `measure.sh sizes`. The size of `Vm<(), CODE, STACK, DATA>`,
where `()` is a platform that takes no room. A VM that owns its platform
is larger by the size of the platform. A VM that borrows it
(`Vm::new(&mut platform)`) holds a reference: with the default caches it
is 5 072 bytes on `thumbv6m-none-eabi`, where the reference takes 4 bytes
that were padding, and 5 080 on a 64-bit host.

| Slots: code / stack / data | Page slots | The rest | `Vm` |
|---|---|---|---|
| 1 / 1 / 1 | 816 | 1 808 | 2 624 |
| 2 / 2 / 2 | 1 632 | 1 808 | 3 440 |
| 2 / 2 / 4 | 2 176 | 1 808 | 3 984 |
| 4 / 4 / 4, the default | 3 264 | 1 808 | 5 072 |
| 4 / 4 / 8 | 4 352 | 1 808 | 6 160 |
| 8 / 8 / 8 | 6 528 | 1 808 | 8 336 |
| 8 / 4 / 16 | 7 616 | 1 808 | 9 424 |

That is `1 808 + 272 × (CODE + STACK + DATA)` bytes. Every row is the
same for `thumbv6m-none-eabi` and for a 64-bit host
(`x86_64-unknown-linux-gnu`): no field of these VMs has the size of a
pointer.

The 5 072 bytes of the roadmap and of the documentation of `src/vm.rs`
are confirmed, for both targets.

Where the bytes of the default VM are, from the layout that the compiler
prints for `thumbv6m-none-eabi` (output of `measure.sh layout`):

| Part | Bytes | |
|---|---|---|
| Page slots | 3 264 | 12 slots of 272: 256 of data, and the address and the counter of the page, 8 each |
| Transport buffer | 1 349 | the longest reply of the host: a page and a proof of 32 nodes |
| Keys | 96 | three keys of 32 bytes |
| Anti-replay tree | 104 | the root and its check (64), the size and the last entry (24), their sum (8), and 8 for "no tree yet" |
| Sections | 48 | the two bounds of each of the three |
| State of the pager | 35 | its state and how far the data and the stack go (24), the slot of the last fetch and the generator of the eviction (4), padding (7) |
| Halt state | 24 | the state, the code, and the word that the run loop tests |
| Processor | 132 | 32 registers and the program counter |
| What the machine adds | 20 | two details of a refusal and its reason (9), padding (11) |
| | 5 072 | |

The pager is the first six lines: 4 896 bytes. A slot is 272 bytes where
rule 3 counts 264 for upstream's: the address and the counter of a cached
page are each stored as `value ‖ !value`, 8 bytes.

These figures are those of the commit named at the top. A change of one
word in the state of the tree moves the line "Anti-replay tree" and every
total, as the sum did, which the tree did not have at first: run the
script again.

### A `static` VM is in `.data`

`Vm::new` is `const`, and its value is not all zeros. In the image of
`measure.sh stack`, the `static` VM is in `.data`, not in `.bss`: its
5 072 bytes are in RAM and their initial value is in flash as well.
`.data` is 5 080 bytes: the VM, and the 8 bytes in which `glitchshield`
keeps the handler that `set_glitch_handler` registers. With the feature
`link-handler` of `glitchshield` there is no such pointer; this was not
built here.

## The stack

Output of `measure.sh stack`, which builds
[a bare-metal image](../tools/ram-budget/image/src/main.rs) for
`thumbv6m-none-eabi`: a `static` VM, the `launch` of the documentation of
`src/vm.rs`, the nine system calls of upstream, and
[a platform](../tools/ram-budget/probe/src/lib.rs) whose functions compute
nothing and are never inlined. Nothing is run. The deepest stack is
[computed from the file](../tools/ram-budget/stack.py): the frame of each function
as the compiler recorded it (`-Z emit-stack-sizes`), summed along the
deepest path of calls that the disassembly shows, from the entry point.

| `opt-level` | Deepest stack | In use when `exchange` is called |
|---|---|---|
| `"s"` | 2 552 | 2 416 |
| `"z"` | 2 560 | 2 416 |
| `2` | 2 728 | 2 504 |
| `3` | 2 744 | 2 504 |

The feature `debug` changes none of these. The other settings are those
of [the profile](../tools/ram-budget/Cargo.toml): `panic = "abort"`, no
LTO, default caches.

- **What is deepest.** Always the receive call, which holds the reply of
  the host, 1 349 bytes, in a frame of about 1 400, while it writes it to
  guest memory. Under it, at every level, a page is created and its
  entry is added to the tree, which copies the new root into its
  protected form: about 400 bytes for the tree, and 120 to 256 for the
  copy.
- **The platform.** `exchange`, `hmac_sha256` and `aes256_cbc_encrypt`
  are called with the stack of the last column in use, `sha256` with
  2 440 to 2 488, `aes256_cbc_decrypt` with 2 008 to 2 144,
  `Platform::debug` with 1 344 to 1 464, `device_seed` and `random` with
  896 to 1 192, `manifest_verify` with 768 to 1 072. The frames of these
  functions are the platform's and come on top.
- **The harness.** Each figure includes the two functions of the image
  that are not the crate's, its entry point and `launch`: 240 to 256
  bytes, of which 88 are what a start returns
  ([below](#what-a-start-returns)).
- **The caches.** With 1 slot a cache and with 8, the deepest stack is
  2 560 bytes at `"s"`, 8 bytes more than with 4, and 2 744 at `3`, as
  with 4.

### What a start returns

`Vm::start` returns a `Start`, 88 bytes: where the guest starts, and the
name, the version and the hash of the application that was started. The
VM does not keep them, and is no larger for them. They are in the frame
of the caller, for as long as that frame lives.

In this image the caller is `launch`, which does not look at the `Start`
and calls `run` next: the 88 bytes are in its frame for the whole run,
and the figures above count them. A device gets them back by starting
the guest in a function of its own that is not inlined, takes what it
needs of the `Start`, and returns before `run` is called. The image does
so with its feature `apart`: the last four lines of the summary of
`measure.sh stack`.

| `opt-level` | Deepest stack | With the start apart | In use when `exchange` is called | With the start apart |
|---|---|---|---|---|
| `"s"` | 2 552 | 2 480 | 2 416 | 2 344 |
| `"z"` | 2 560 | 2 488 | 2 416 | 2 344 |
| `2` | 2 728 | 2 640 | 2 504 | 2 416 |
| `3` | 2 744 | 2 656 | 2 504 | 2 416 |

That is 72 bytes less at `"s"` and `"z"`, and 88 less at `2` and `3`:
with the start apart, `launch` holds neither the `Start` nor what the
start itself needs.

The start is then deeper, and stays far from the deepest path:
`manifest_verify` is called with 808 to 1 128 bytes in use, where it is
768 to 1 072 otherwise, and `device_seed` and `random` with 936 to
1 248, where it is 896 to 1 192.

### What this figure is, and is not

- It is computed, not measured. No image was run, on a device or in a
  simulator.
- The calls are those of the disassembly: direct calls and tail calls.
  The one call through the table of system calls is given the nine
  handlers as targets. The other calls through a register go to
  constants of the calling function, which the tool reads, except the
  call to the handler of a detected fault: the reaction to a fault is not
  counted. No recursion was found; the tool stops if it finds one.
- The functions of the precompiled runtime (`memcpy`, `memmove`, the
  divisions: 16 to 21 an image) have no record: their frame is read in
  their code, the registers pushed and what is subtracted from the stack
  pointer. The same reading gives the compiler's record for every
  function that has one, 109 to 227 of them an image.
- An interrupt adds its own frames, at any point.
- One target, one compiler version. `riscv32imc-unknown-none-elf` was not
  computed: the tool reads Thumb code only.
- `-Z emit-stack-sizes` is not a stable flag: the script sets
  `RUSTC_BOOTSTRAP=1` to ask the stable compiler for it.

### The figure of the roadmap

The roadmap says of milestone 5: "A run takes about 2.6 KB of stack at
its deepest, a receive into a page that has to be created, 1 349 bytes of
which are the reply (thumbv6m, from the frame sizes of one compiler
version, the platform's own functions left out)."

This was derived again for this page, with the tool of this directory and
without the earlier computation. The result agrees: 2 552 to 2 744 bytes
with the harness, 2 296 to 2 504 without it, under the same system call
and on the same path.
It is the same kind of figure as the roadmap's, a static one. A
measurement on a device is still to be done.

## Against rule 3

| VM | Static | Stack | Together | Of about 10 KB |
|---|---|---|---|---|
| 1 / 1 / 1 | 2 632 | 2 560 to 2 744 | 5 192 to 5 376 | about half |
| 4 / 4 / 4 | 5 080 | 2 552 to 2 744 | 7 632 to 7 824 | about three quarters |
| 8 / 8 / 8 | 8 344 | 2 560 to 2 744 | 10 904 to 11 088 | more than the budget |

"Static" is the `.data` of the image. For 1 / 1 / 1 and 8 / 8 / 8 the
stack was computed at `"s"` and `3` only, without `debug`.

The default VM leaves a little over 2 KB of the budget to the platform
and to the rest of the device. Whether that is enough depends on the
platform, which is not measured here: the repository has none for a real
device yet. A VM with 8 slots a cache is over the budget before the
platform is counted.

Flash is not the subject of this page. For scale: the `.text` of these
images is 27.9 to 28.4 KB at `"s"` and 39.1 to 39.8 KB at `3`, with no
cryptographic primitive in it, since the platform computes none.

## What a slot buys

A slot costs 272 bytes. What it saves is exchanges with the host: a page
that is not in its cache is asked for, and the writeable page that leaves
to make room is committed first, changed or not
([decision 7](../ROADMAP.md#decisions-taken)).

Output of `measure.sh traffic`: the example guests of `sdk/guests`,
packaged from their ELF files and served in one process by the page
server of `host/`, each run to its end. `keccak` hashes a message of
3 000 bytes, `echo` receives 3 000 bytes into a buffer of its stack,
reverses them and sends them back, `alloc` fills and reads 100 KiB.

| Exchanges | 1 / 1 / 1 | 2 / 2 / 2 | 4 / 4 / 4 | 8 / 8 / 8 | 8 / 4 / 16 |
|---|---|---|---|---|---|
| `hello` | 4 | 4 | 4 | 4 | 4 |
| `debug` | 55 | 34 | 25 | 21 | 21 |
| `keccak` | 1 270 | 329 | 44 | 44 | 44 |
| `echo` | 349 | 227 | 165 | 113 | 165 |
| `alloc` | 1 608 | 1 607 | 1 605 | 1 601 | 1 593 |

These are five small programs, not a benchmark. They show the two ends:
a guest whose working set fits the caches stops paying for more slots
(`keccak` from 4), and a guest that walks through memory once pays for
every page whatever the caches are (`alloc`). Which cache matters depends
on the guest: the buffer of `echo` is on its stack.

## Refreshing this page

```sh
tools/ram-budget/measure.sh            # everything, a few minutes
tools/ram-budget/measure.sh sizes      # The VM: first table
tools/ram-budget/measure.sh layout     # The VM: second table
tools/ram-budget/measure.sh stack      # The stack, .data, Against rule 3
tools/ram-budget/measure.sh traffic    # What a slot buys
```

The first lines of the output are the last commit that changed the
crate, and the compiler: put them at the top of this page with the new
figures. `stack` ends with one line
an image, which is the table of [The stack](#the-stack).

`tools/ram-budget/` is a Cargo project of its own, as `sdk/` and
`campaign/` are. It is not built or checked by CI.
