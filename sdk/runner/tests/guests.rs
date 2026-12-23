// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The example guests of the SDK, built for the guest target and run on
//! the interpreter.
//!
//! The first test that needs a guest builds them all, with cargo, into the
//! directory that cargo gives integration tests inside the build
//! directory. Without the Rust target `riscv32imc-unknown-none-elf`, these
//! tests are ignored, and the harness says why: the build script of this
//! crate looks for the target. `cargo test -- --ignored` runs them all the
//! same.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock, PoisonError};

use vanadium_rs::cpu::Trap;
use vanadium_rs_sdk_runner::elf::{PF_R, PF_W, PF_X};
use vanadium_rs_sdk_runner::{End, Image, Machine, Output, Results};

/// The target of a guest.
const TARGET: &str = "riscv32imc-unknown-none-elf";

/// More instructions than any of the guests runs: the longest run, that
/// of the allocation guest, takes fewer than 300 000.
const FUEL: u64 = 5_000_000;

/// The size of a page of guest memory.
const PAGE: u32 = 256;

/// Where the code of a guest is linked.
const CODE_ADDR: u32 = 0x1_0000;

/// Where the data of a guest is linked.
const DATA_ADDR: u32 = 0x2_0000;

/// Every example guest.
const GUESTS: [&str; 9] = [
    "hello",
    "echo",
    "keccak",
    "alloc",
    "debug",
    "fault_panic",
    "fault_illegal",
    "fault_store",
    "fault_load",
];

/// A build of the guests.
#[derive(Clone, Copy)]
enum Build {
    /// With the default features.
    Default,
    /// With the feature `panic-message`.
    PanicMessage,
}

/// Builds the guests with cargo, and returns the directory of the ELF
/// files. A build that fails is a failure of the test, not a skip.
fn build(build: Build) -> PathBuf {
    let guests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../guests");
    let (name, features): (&str, &[&str]) = match build {
        Build::Default => ("default", &[]),
        Build::PanicMessage => ("panic-message", &["--features", "panic-message"]),
    };
    let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("guests")
        .join(name);

    let cargo = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let mut command = Command::new(cargo);
    command
        .current_dir(&guests)
        .args(["build", "--release", "--target", TARGET])
        .arg("--target-dir")
        .arg(&target_dir)
        .args(features)
        // The guests are built as their own project says, not with the
        // flags of the host build that runs this test.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS");
    let output = command.output().expect("cargo runs");
    assert!(
        output.status.success(),
        "the build of the guests failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    target_dir.join(TARGET).join("release")
}

/// The directory of the ELF files of a build, which is made once, and
/// one build at a time.
fn built(which: Build) -> &'static Path {
    static BUILDING: Mutex<()> = Mutex::new(());
    static DEFAULT: OnceLock<PathBuf> = OnceLock::new();
    static PANIC_MESSAGE: OnceLock<PathBuf> = OnceLock::new();
    let cell = match which {
        Build::Default => &DEFAULT,
        Build::PanicMessage => &PANIC_MESSAGE,
    };
    cell.get_or_init(|| {
        let _one_at_a_time = BUILDING.lock().unwrap_or_else(PoisonError::into_inner);
        build(which)
    })
}

/// The ELF file of a guest.
fn elf_of(which: Build, guest: &str) -> Vec<u8> {
    let path = built(which).join(guest);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The image of a guest.
fn image_of(which: Build, guest: &str) -> Image {
    Image::parse(&elf_of(which, guest)).unwrap_or_else(|e| panic!("{guest}: {e}"))
}

/// The image of a guest of the default build.
fn image(guest: &str) -> Image {
    image_of(Build::Default, guest)
}

/// Runs `image` on a machine that `feed` prepared, once for each way a
/// machine writes the results of the system calls. The guest has to do
/// the same every time: the same end, the same output, the same calls,
/// after as many instructions. Returns how it ended, and the machine
/// after it.
fn run_fed(image: &Image, feed: impl Fn(&mut Machine)) -> (End, Machine) {
    let [first, others @ ..] = Results::ALL.map(|results| {
        let mut machine = Machine::new(image).expect("the image is loaded");
        machine.results = results;
        feed(&mut machine);
        let end = machine.run(FUEL);
        (end, machine)
    });
    for (end, machine) in &others {
        let results = machine.results;
        assert_eq!(*end, first.0, "{results:?}");
        assert_eq!(machine.output, first.1.output, "{results:?}");
        assert_eq!(machine.calls, first.1.calls, "{results:?}");
        assert_eq!(machine.instructions, first.1.instructions, "{results:?}");
    }
    first
}

/// Runs `image` with `input` as what the host gives.
fn run(image: &Image, input: &[u8]) -> (End, Machine) {
    run_fed(image, |machine| machine.feed(input))
}

/// Runs `image` with one message for the guest to receive.
fn run_with_message(image: &Image, message: &[u8]) -> (End, Machine) {
    run_fed(image, |machine| machine.feed_message(message))
}

/// The bytes of each send call.
fn sends(machine: &Machine) -> Vec<&[u8]> {
    machine
        .output
        .iter()
        .filter_map(|output| match output {
            Output::Send(bytes) => Some(&bytes[..]),
            Output::Debug(_) => None,
        })
        .collect()
}

/// How many times the guest made the system call `number`.
fn count(machine: &Machine, number: u32) -> usize {
    machine.calls.iter().filter(|&&call| call == number).count()
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

/// A message of `len` bytes that does not repeat with a page or a block.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn hello() {
    let image = image("hello");
    let (end, machine) = run(&image, &[]);
    assert_eq!(end, End::Exit(0));
    assert_eq!(
        machine.output,
        [Output::Send(b"Hello from the guest!".to_vec())]
    );
    // The entry point makes no call of its own: one send, one exit.
    assert_eq!(machine.calls, [20, 2]);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn echo_reverses_a_message() {
    let image = image("echo");
    for len in [0, 1, 2, 21, 255, 256, 511, 512, 513, 1024, 1300, 4095, 4096] {
        let message = pattern(len);
        let (end, machine) = run_with_message(&image, &message);
        assert_eq!(end, End::Exit(0), "{len} bytes");

        let mut reversed = message.clone();
        reversed.reverse();
        assert_eq!(machine.sent(), reversed, "{len} bytes");

        // A message goes out 512 bytes at a time, and an empty one does
        // not go out at all. The machine reverses it in one call.
        let sizes: Vec<usize> = sends(&machine).iter().map(|bytes| bytes.len()).collect();
        let expected: Vec<usize> = reversed.chunks(512).map(<[u8]>::len).collect();
        assert_eq!(sizes, expected, "{len} bytes");
        assert_eq!(count(&machine, 31), usize::from(len > 0), "{len} bytes");
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn echo_refuses_what_it_cannot_hold() {
    let image = image("echo");
    // One byte more than its buffer.
    let (end, machine) = run_with_message(&image, &pattern(4097));
    assert_eq!(end, End::Exit(2));
    assert_eq!(machine.output, []);

    // No message at all, half a length, and a message that stops short.
    for input in [&[][..], &[0, 0], &[0, 0, 0, 5, 1, 2, 3, 4]] {
        let (end, machine) = run(&image, input);
        assert_eq!(end, End::Exit(1), "{input:?}");
        assert_eq!(machine.output, [], "{input:?}");
    }
}

/// Keccak-256 of messages of the known-answer tests of the Keccak team
/// (`ShortMsgKAT_256.txt`, by the length of the message in bits), and of
/// two more that are in wide use. None is a SHA3-256 digest: the padding
/// of the original Keccak differs.
const KECCAK_VECTORS: [(&str, &str, &str); 6] = [
    (
        "Len = 0, the empty message",
        "",
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    ),
    (
        "Len = 8",
        "cc",
        "eead6dbfc7340a56caedc044696a168870549a6a7f6f56961e84a54bd9970b8a",
    ),
    (
        "abc",
        "616263",
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    ),
    (
        "Len = 512",
        "e926ae8b0af6e53176dbffcc2a6b88c6bd765f939d3d178a9bde9ef3aa131c61\
         e31c1e42cdfaf4b4dcde579a37e150efbef5555b4c1cb40439d835a724e2fae7",
        "574271cd13959e8ddeae5bfbdb02a3fdf54f2babfd0cbeb893082a974957d0c1",
    ),
    (
        "Len = 1088, exactly one block of 136 bytes",
        "b32d95b0b9aad2a8816de6d06d1f86008505bd8c14124f6e9a163b5a2ade55f8\
         35d0ec3880ef50700d3b25e42cc0af050ccd1be5e555b23087e04d7bf9813622\
         780c7313a1954f8740b6ee2d3f71f768dd417f520482bd3a08d4f222b4ee9dbd\
         015447b33507dd50f3ab4247c5de9a8abd62a8decea01e3b87c8b927f5b08beb\
         37674c6f8e380c04",
        "e717a7769448abbe5fef8187954a88ac56ded1d22e63940ab80d029585a21921",
    ),
    (
        "Len = 2040, 255 bytes over two blocks",
        "3a3a819c48efde2ad914fbf00e18ab6bc4f14513ab27d0c178a188b61431e7f5\
         623cb66b23346775d386b50e982c493adbbfc54b9a3cd383382336a1a0b2150a\
         15358f336d03ae18f666c7573d55c4fd181c29e6ccfde63ea35f0adf5885cfc0\
         a3d84a2b2e4dd24496db789e663170cef74798aa1bbcd4574ea0bba40489d764\
         b2f83aadc66b148b4a0cd95246c127d5871c4f11418690a5ddf01246a0c80a43\
         c70088b6183639dcfda4125bd113a8f49ee23ed306faac576c3fb0c1e256671d\
         817fc2534a52f5b439f72e424de376f4c565cca82307dd9ef76da5b7c4eb7e08\
         5172e328807c02d011ffbf33785378d79dc266f6a5be6bb0e4a92eceebaeb1",
        "348fb774adc970a16b1105669442625e6adaa8257a89effdb5a802f161b862ea",
    ),
];

/// Keccak-256 of a million times the letter `a`: 7 352 blocks and a part
/// of one.
const KECCAK_MILLION_A: &str = "fadae6b49f129bbb812be8407b7b2894f34aecf6dbd1f9b0f0c7e9853098fc96";

/// Runs the keccak guest on `message`, checks how it called the machine,
/// and returns the digest it sent.
fn keccak_guest(image: &Image, message: &[u8]) -> Vec<u8> {
    let (end, machine) = run_with_message(image, message);
    assert_eq!(end, End::Exit(0));
    // The guest hashes 100 bytes at a time.
    assert_eq!(count(&machine, 10), 1);
    assert_eq!(count(&machine, 11), message.len().div_ceil(100));
    assert_eq!(count(&machine, 12), 1);
    let sends = sends(&machine);
    assert_eq!(sends.len(), 1);
    sends[0].to_vec()
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak_published_vectors() {
    let image = image("keccak");
    for (name, message, digest) in KECCAK_VECTORS {
        let message = hex(message);
        assert_eq!(keccak_guest(&image, &message), hex(digest), "{name}");
        // The reference agrees with the vector.
        assert_eq!(
            purecrypto::hash::keccak256(&message)[..],
            hex(digest),
            "{name}"
        );
    }

    let million = vec![b'a'; 1_000_000];
    assert_eq!(keccak_guest(&image, &million), hex(KECCAK_MILLION_A));
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak_every_length_around_the_blocks() {
    let image = image("keccak");
    for len in (0..=280).chain([399, 400, 401, 407, 408, 409, 1000, 4096]) {
        let message = pattern(len);
        assert_eq!(
            keccak_guest(&image, &message),
            purecrypto::hash::keccak256(&message),
            "{len} bytes"
        );
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak_stops_on_a_short_message() {
    let image = image("keccak");
    // 250 bytes announced, 249 given.
    let mut input = 250u32.to_be_bytes().to_vec();
    input.extend_from_slice(&pattern(249));
    let (end, machine) = run(&image, &input);
    assert_eq!(end, End::Exit(1));
    assert_eq!(sends(&machine), [&[][..]; 0]);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn alloc() {
    let image = image("alloc");
    // The memory of upstream's application: one page of initialized data
    // at 0x20000, then 100 KiB that are not in the file, which makes 400
    // pages, up to 0x39100.
    let [_, data] = &image.segments[..] else {
        panic!("a code segment and a data segment");
    };
    assert_eq!(data.addr, DATA_ADDR);
    assert_eq!(data.data.len(), 256);
    assert_eq!(data.data[..8], [0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0]);
    assert_eq!(data.mem_size, 256 + 100 * 1024);

    // The sum that upstream's host expects: that of the addresses of the
    // words of the 100 KiB.
    let expected = (0x2_0100u32..0x3_9100)
        .step_by(4)
        .fold(0u32, |sum, addr| sum.wrapping_add(addr));

    let (end, machine) = run(&image, &[]);
    assert_eq!(end, End::Exit(0));
    assert_eq!(
        machine.output,
        [Output::Send(expected.to_le_bytes().to_vec())]
    );
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn debug() {
    let image = image("debug");
    let (end, machine) = run(&image, &[]);
    assert_eq!(end, End::Exit(0));

    let long = "0123456789abcdefghijklmnopqrstuvwxyz +!\n".repeat(40);
    let expected = format!("debug: a line\n{long}debug: 42 + 100 = 142\n");
    assert_eq!(String::from_utf8(machine.debug_text()).unwrap(), expected);
    assert_eq!(machine.sent(), 142u32.to_le_bytes());

    // The first calls: the line, then the 1 600 bytes in two calls.
    let sizes: Vec<usize> = machine
        .output
        .iter()
        .filter_map(|output| match output {
            Output::Debug(text) => Some(text.len()),
            Output::Send(_) => None,
        })
        .collect();
    assert_eq!(sizes[..3], [14, 1023, 577]);
    assert_eq!(count(&machine, 30), 1);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn panic_exits_with_101() {
    let image = image("fault_panic");
    let (end, machine) = run(&image, &[]);
    assert_eq!(end, End::Exit(101));
    // Without the feature, the handler says nothing.
    assert_eq!(machine.output, []);
    assert_eq!(machine.calls, [30, 2]);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn panic_message_goes_to_debug() {
    let image = image_of(Build::PanicMessage, "fault_panic");
    let (end, machine) = run(&image, &[]);
    assert_eq!(end, End::Exit(101));
    let text = String::from_utf8(machine.debug_text()).unwrap();
    assert!(
        text.starts_with("panicked at src/bin/fault_panic.rs:"),
        "{text:?}"
    );
    assert!(
        text.ends_with(":\nthe guest panics on purpose: 1 + 100 = 101\n"),
        "{text:?}"
    );
    assert_eq!(machine.sent(), []);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn panic_message_build_runs_the_other_guests() {
    let hello = image_of(Build::PanicMessage, "hello");
    let (end, machine) = run(&hello, &[]);
    assert_eq!(end, End::Exit(0));
    assert_eq!(machine.sent(), b"Hello from the guest!");

    let keccak = image_of(Build::PanicMessage, "keccak");
    assert_eq!(keccak_guest(&keccak, b"abc"), hex(KECCAK_VECTORS[2].2));
}

/// The address of the instruction that stopped the guest, which is in its
/// code.
fn stopped_by(image: &Image, expected: Trap) -> u32 {
    let (end, machine) = run(image, &[]);
    let End::Stopped { trap, pc } = end else {
        panic!("the guest was not stopped: {end:?}");
    };
    assert_eq!(trap, expected);
    assert_eq!(machine.output, []);
    assert_eq!(machine.calls, [0u32; 0]);
    let code = &image.segments[0];
    assert!((code.addr..code.addr + code.mem_size).contains(&pc));
    pc
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn illegal_instruction_stops_the_guest() {
    let image = image("fault_illegal");
    let pc = stopped_by(&image, Trap::IllegalInstruction);
    // The all-zero word.
    let at = (pc - image.segments[0].addr) as usize;
    assert_eq!(image.segments[0].data[at..at + 4], [0; 4]);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn store_to_code_stops_the_guest() {
    let image = image("fault_store");
    stopped_by(&image, Trap::Store);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn load_from_an_unmapped_address_stops_the_guest() {
    let image = image("fault_load");
    stopped_by(&image, Trap::Load);
}

/// What upstream's loader and packaging expect of an image, for every
/// guest of both builds.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn layout_of_the_images() {
    for which in [Build::Default, Build::PanicMessage] {
        for guest in GUESTS {
            let image = image_of(which, guest);
            // The code first, and the entry point at its first byte.
            let (code, data) = match &image.segments[..] {
                [code] => (code, None),
                [code, data] => (code, Some(data)),
                segments => panic!("{guest}: {} segments", segments.len()),
            };
            assert_eq!(code.flags, PF_R | PF_X, "{guest}");
            assert_eq!(code.addr, CODE_ADDR, "{guest}");
            assert_eq!(image.entry, CODE_ADDR, "{guest}");
            // Whole pages, all of them in the file.
            assert!(!code.data.is_empty(), "{guest}");
            assert_eq!(code.data.len() as u32 % PAGE, 0, "{guest}");
            assert_eq!(code.mem_size as usize, code.data.len(), "{guest}");

            if let Some(data) = data {
                assert_eq!(data.flags, PF_R | PF_W, "{guest}");
                assert_eq!(data.addr, DATA_ADDR, "{guest}");
                assert!(code.addr + code.mem_size <= data.addr, "{guest}");
                // Whole pages of initialized data, then whole pages of
                // zeroed memory.
                assert_eq!(data.data.len() as u32 % PAGE, 0, "{guest}");
                assert_eq!(data.mem_size % PAGE, 0, "{guest}");
                assert!(data.mem_size > 0, "{guest}");
            }
        }
    }
}

/// Whether `text` is somewhere in `file`: in the names of its symbols, for
/// one.
fn mentions(file: &[u8], text: &str) -> bool {
    file.windows(text.len())
        .any(|window| window == text.as_bytes())
}

/// A guest that cannot panic carries no panic handler and no formatting
/// code, with or without the feature `panic-message`: `hello` is its
/// entry point, one call and its message, in one page, and none of its
/// symbols is one of `core::panicking` or of `core::fmt`.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn hello_has_no_panic_machinery() {
    for which in [Build::Default, Build::PanicMessage] {
        let file = elf_of(which, "hello");
        for name in ["panic", "fmt"] {
            assert!(!mentions(&file, name), "{name}");
        }
        let image = Image::parse(&file).unwrap();
        assert_eq!(image.segments.len(), 1);
        assert_eq!(image.segments[0].data.len(), 256);
    }

    // The files do have the names of their symbols: a guest that panics
    // has the handler, and the formatting code with the feature only.
    let plain = elf_of(Build::Default, "fault_panic");
    assert!(mentions(&plain, "panicking"));
    assert!(!mentions(&plain, "core3fmt"));
    let message = elf_of(Build::PanicMessage, "fault_panic");
    assert!(mentions(&message, "panicking"));
    assert!(mentions(&message, "core3fmt"));
}
