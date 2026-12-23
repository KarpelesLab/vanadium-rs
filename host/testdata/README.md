# Test data computed by upstream's C code

What the C code of ph-vanadium builds, answers and stores, printed as text.
The tests of the host crate compare the port with these files byte for byte.

| File | Content | Read by |
|---|---|---|
| `package-<id>.txt` | a specification, and the package that upstream's `hsm_sim_create` made of it | `tests/package.rs` |
| `refused-specs.txt` | specifications that `hsm_sim_create` refuses | `tests/package.rs` |
| `trace-<id>.txt` | a session with upstream's host: every request, every reply, and the state of the host at the end | `tests/traffic.rs` |

## How it was generated

From ph-vanadium at commit `dad78ec29935a641ffa34b2b54aa6bfd4bd82f84`, with a
C compiler:

```sh
host/tools/upstream/generate.sh <ph-vanadium checkout>
```

The script compiles `host/tools/upstream/vectors.c` with upstream's sources,
outside the checkout, and writes every `.txt` file of this directory again.
The output is the same on every machine and at every run: the random bytes of
the device, from which it draws its keys, are a fixed sequence in `vectors.c`.

Do not edit the files. To check that they are what the script writes, and to
run the sessions that are too large to keep here:

```sh
VANADIUM_UPSTREAM_DIR=<ph-vanadium checkout> cargo test -p vanadium-rs-host --test upstream
```

`.gitattributes` says `-text`: the files are compared byte for byte, so git
must not rewrite their line endings.

## The specifications

| Id | What it is |
|---|---|
| `alloc100k` | the allocation application of upstream's `alloc_app.h`, as `test_stream.c` and `test_tamper.c` provision it: one page of code, one of data, a heap of 100 KiB |
| `alloc8k` | the same application with a heap of 8 KiB: the two instructions that load the end of the heap and the checksum in the data page follow |
| `echo` | a guest that receives and sends back until it receives nothing; no initialized data, so its tree starts empty |
| `five` | three pages of code and five of data, not an application: a tree whose size is not a power of two, no name, a version longer than its field |
| `odd` | what the packager accepts and no device starts: a stack that does not start at a page, an entry point outside the code, a data section that wraps around the address space and covers the code |

## The sessions

| File | Host of | Requests from | Exchanges |
|---|---|---|---|
| `trace-alloc8k.txt` | `alloc8k` | upstream's VM, from the manifest request to the exit | 132 |
| `trace-echo.txt` | `echo`, fed 400 bytes | upstream's VM, from the manifest request to the exit | 12 |
| `trace-raw.txt` | `five` | `vectors.c`: every command, at the edge of each check of the host | 215 |
| `trace-raw-odd.txt` | `odd` | `vectors.c`: a page of code and a page of data at the same address | 13 |
| `trace-upstream-only.txt` | `five` | `vectors.c`: the requests that upstream's host answers and the port refuses (see `PageServer::handle`) | 4 |

The run of `alloc100k` (1 604 exchanges, 1.7 MB) is not kept here: the test
`upstream` records it and replays it.

## Format

Lines `key: value`. A line that starts with `#` is a comment.

Bytes are in hexadecimal. A run of 32 equal bytes or more is written
`count*byte`, and the parts are joined with `+`: `0102+300*5a+03` is 303 bytes.
No bytes is an empty value. Addresses and sizes of the specification are 8
hexadecimal digits; counters and counts are decimal.

A package:

```text
name: <text>                  absent if the specification has no name
version: <text>               absent if it has no version
entry_point: <address>
code_start: <address>
code: <bytes>
data_start: <address>
data: <bytes>
stack_start: <address>
stack_end: <address>
heap_size: <size>
manifest: <160 bytes>
signature: <32 bytes>
app_hash: <32 bytes>
tree_root: <32 bytes>
tree_size: <count>
page: <address> <counter> ro|rw <MAC>    each page that the host stores, in its order
entry: <address> <counter>               each entry of the tree, in its order
```

`refused-specs.txt` is a list of specifications, each after a line
`refused: <check>` that names the check of `hsm_sim_create` it is there for:
`no-code`, `code-length`, `data-length`, `code-start`, `data-start`,
`stack-end`, `stack-range` or `heap-size`.

A session:

```text
package: <id>                 the specification that the host serves
feed: <taken> <bytes>         bytes given to the host for the guest, and how many it took
note: <text>                  what the next request is there for
> <capacity> <request>        a request, and the size of the buffer for its reply
< <reply>                     the reply to it; `< !` if the host refused
verdict: <code>               what stream_run_app returned, if upstream's VM made the requests
exit: <code>|none             the exit code that the host has
sent: <bytes>                 what the host has from the guest
page_requests: <count>
page_commits: <count>
```
