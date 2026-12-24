# RAM budget

Rule 3 of the [roadmap](../ROADMAP.md#rules-of-the-port) gives the port
upstream's budget: about 10 KB of RAM. This page says what the VM takes
of it, how each figure was obtained, and how to obtain it again.

The figures are for the crate as of commit `d935724` ("vm: give the text
of the debug call to the platform"), with rustc 1.100.0 (0ef1bc386
2026-11-09) and `glitchshield` 0.2.0. Nothing gates them: they move with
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
| The VM, without its platform | 5 064 | `core::mem::size_of`, and the size of the `static` in a linked image |
| The handler of `glitchshield`, registered at run time | 8 | the rest of the `.data` of that image |
| The stack of a run, at its deepest | 2 512 to 2 792 | read in that image, for 8 builds: see [The stack](#the-stack) |
| Together | 7 584 to 7 864 | |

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
is 5 064 bytes on `thumbv6m-none-eabi`, where the reference takes 4 bytes
that were padding, and 5 072 on a 64-bit host.

| Slots: code / stack / data | Page slots | The rest | `Vm` |
|---|---|---|---|
| 1 / 1 / 1 | 816 | 1 800 | 2 616 |
| 2 / 2 / 2 | 1 632 | 1 800 | 3 432 |
| 2 / 2 / 4 | 2 176 | 1 800 | 3 976 |
| 4 / 4 / 4, the default | 3 264 | 1 800 | 5 064 |
| 4 / 4 / 8 | 4 352 | 1 800 | 6 152 |
| 8 / 8 / 8 | 6 528 | 1 800 | 8 328 |
| 8 / 4 / 16 | 7 616 | 1 800 | 9 416 |

That is `1 800 + 272 × (CODE + STACK + DATA)` bytes. Every row is the
same for `thumbv6m-none-eabi` and for a 64-bit host
(`x86_64-unknown-linux-gnu`): no field of these VMs has the size of a
pointer.

The 5 064 bytes of the roadmap and of the documentation of `src/vm.rs`
are confirmed, for both targets.

Where the bytes of the default VM are, from the layout that the compiler
prints for `thumbv6m-none-eabi` (output of `measure.sh layout`):

| Part | Bytes | |
|---|---|---|
| Page slots | 3 264 | 12 slots of 272: 256 of data, and the address and the counter of the page, 8 each |
| Transport buffer | 1 349 | the longest reply of the host: a page and a proof of 32 nodes |
| Keys | 96 | three keys of 32 bytes |
| Anti-replay tree | 96 | the root and its check (64), the size and the last entry (24), and 8 for "no tree yet" |
| Sections | 48 | the two bounds of each of the three |
| State of the pager | 35 | its state and how far the data and the stack go (24), the slot of the last fetch and the generator of the eviction (4), padding (7) |
| Halt state | 24 | the state, the code, and the word that the run loop tests |
| Processor | 132 | 32 registers and the program counter |
| What the machine adds | 20 | two details of a refusal and its reason (9), padding (11) |
| | 5 064 | |

The pager is the first six lines: 4 888 bytes. A slot is 272 bytes where
rule 3 counts 264 for upstream's: the address and the counter of a cached
page are each stored as `value ‖ !value`, 8 bytes.

These figures are those of the commit named at the top. A change of one
word in the state of the tree, for instance, moves the line "Anti-replay
tree" and every total: run the script again.

### A `static` VM is in `.data`

`Vm::new` is `const`, and its value is not all zeros. In the image of
`measure.sh stack`, the `static` VM is in `.data`, not in `.bss`: its
5 064 bytes are in RAM and their initial value is in flash as well.
`.data` is 5 072 bytes: the VM, and the 8 bytes in which `glitchshield`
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

| `opt-level` | Deepest stack | With the feature `debug` | In use when `exchange` is called |
|---|---|---|---|
| `"s"` | 2 520 | 2 520 | 2 352 |
| `"z"` | 2 512 | 2 512 | 2 352 |
| `2` | 2 728 | 2 784 | 2 456, with `debug` 2 512 |
| `3` | 2 728 | 2 792 | 2 456, with `debug` 2 512 |

The other settings are those of
[the profile](../tools/ram-budget/Cargo.toml): `panic = "abort"`, no LTO, default
caches.

- **What is deepest.** Always the receive call, which holds the reply of
  the host, 1 349 bytes, in a frame of about 1 400, while it writes it to
  guest memory. Under it, at `"s"`, a page leaves the cache and is
  committed (the request of 298 bytes is built on the stack); at the
  other levels a page is created and its entry is added to the tree.
- **The platform.** `exchange`, `hmac_sha256` and `aes256_cbc_encrypt`
  are called with the stack of the last column in use, `sha256` with 16
  to 72 bytes less, `aes256_cbc_decrypt` with 1 944 to 2 152,
  `Platform::debug` with 1 288 to 1 456, `device_seed` and `random` with
  792 to 1 000, `manifest_verify` with 664 to 880. The frames of these
  functions are the platform's and come on top.
- **The harness.** Each figure includes the two functions of the image
  that are not the crate's, its entry point and `launch`: 152 to 208
  bytes.
- **The caches.** With 1 slot a cache and with 8, the deepest stack is
  2 528 bytes at `"s"` and 2 736 at `3`: 8 bytes more than with 4.

### What a start returns

`Vm::start` returns a `Start`, 88 bytes: where the guest starts, and the
name, the version and the hash of the application that was started. The
VM does not keep them, and is the size it was. They are in the frame of
the caller, for as long as that frame lives.

The table above was made before that, at commit `d935724`, when a start
returned nothing. In this image the caller is `launch`, which does not
look at the `Start` and calls `run` next: its frame is 64 bytes larger,
and they are in use for the whole run. A device gets them back by
starting the guest in a function of its own that is not inlined, takes
what it needs of the `Start`, and returns before `run` is called. The
image does so with its feature `apart`: the last four lines of the
summary of `measure.sh stack`.

| `opt-level` | Deepest stack, before | With the `Start` | With the start apart |
|---|---|---|---|
| `"s"`, `"z"` | 2 520 | 2 584 | 2 504 |
| `2`, `3` | 2 712 | 2 720 | 2 632 |

| `opt-level` | In use when `exchange` is called, before | With the `Start` | With the start apart |
|---|---|---|---|
| `"s"`, `"z"` | 2 360 | 2 424 | 2 344 |
| `2`, `3` | 2 424 | 2 488 | 2 400 |

"Before" is commit `36cfe9e`, the last one before the change. Its
figures are not all those of the first table, which other changes had
moved by then. The feature `debug` changes none of these. With the start
apart the stack of a run is smaller than it was before the change:
`launch` no longer holds what the start itself needs.

The start is deeper than it was, and stays far from the deepest path:
`manifest_verify` is called with 752 to 1 128 bytes in use, where it was
680 to 888, and `device_seed` and `random` with 880 to 1 248, where it
was 808 to 1 008.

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
  divisions: 16 to 23 an image) have no record: their frame is read in
  their code, the registers pushed and what is subtracted from the stack
  pointer. The same reading gives the compiler's record for every
  function that has one, 109 to 225 of them an image.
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
without the earlier computation. The result agrees: 2 512 to 2 792 bytes
with the harness, 2 312 to 2 640 without it, under the same system call.
It is the same kind of figure as the roadmap's, a static one. A
measurement on a device is still to be done.

## Against rule 3

| VM | Static | Stack | Together | Of about 10 KB |
|---|---|---|---|---|
| 1 / 1 / 1 | 2 624 | 2 528 to 2 736 | 5 152 to 5 360 | about half |
| 4 / 4 / 4 | 5 072 | 2 512 to 2 792 | 7 584 to 7 864 | about three quarters |
| 8 / 8 / 8 | 8 336 | 2 528 to 2 736 | 10 864 to 11 072 | more than the budget |

"Static" is the `.data` of the image. For 1 / 1 / 1 and 8 / 8 / 8 the
stack was computed at `"s"` and `3` only, without `debug`.

The default VM leaves a little over 2 KB of the budget to the platform
and to the rest of the device. Whether that is enough depends on the
platform, which is not measured here: the repository has none for a real
device yet. A VM with 8 slots a cache is over the budget before the
platform is counted.

Flash is not the subject of this page. For scale: the `.text` of these
images is 27.0 to 27.7 KB at `"s"` and 38.2 to 39.3 KB at `3`, with no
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
