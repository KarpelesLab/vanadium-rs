// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The command-line tool, `vanadium-host`, as a process: what it prints
//! for a file, what it says of a wrong one, and what it serves to a
//! device.
//!
//! Where there is a POSIX shell, the device is a script that writes the
//! frames of a run. With `VANADIUM_UPSTREAM_DIR` set to a checkout of
//! ph-vanadium, it is also upstream's C VM, as in the test `upstream`.

mod elf_file;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use elf_file::{Loaded, PageGuest, file_of, guest, guest_without_data};
use vanadium_rs_host::elf::{self, Options};
use vanadium_rs_host::pipe::hex;

/// The tool, built by cargo for this test.
const TOOL: &str = env!("CARGO_BIN_EXE_vanadium-host");

/// Writes a file of the test `test` in the temporary directory of the
/// tests, and returns its path.
fn write(test: &str, name: &str, bytes: &[u8]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli")
        .join(test);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Runs the tool to its end.
fn tool<S: AsRef<OsStr>>(arguments: &[S]) -> Output {
    Command::new(TOOL)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .expect("the tool starts")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("text")
}

/// The lines `key: value` that `info` printed.
fn fields(output: &Output) -> HashMap<String, String> {
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stderr), "");
    text(&output.stdout)
        .lines()
        .map(|line| {
            let (key, value) = line.split_once(':').expect("a line `key: value`");
            (key.to_owned(), value.trim().to_owned())
        })
        .collect()
}

#[test]
fn info_says_what_the_package_is() {
    let path = write("info", "guest.elf", &guest());
    let output = tool(&[OsStr::new("info"), path.as_os_str()]);
    let fields = fields(&output);

    let package = elf::package(&guest(), &Options::default()).unwrap();
    let manifest = package.manifest();
    let expected = [
        ("name", "app".to_owned()),
        ("version", "0.1".to_owned()),
        ("entry", "0x00010000".to_owned()),
        ("code", "0x00010000..0x00010200  2 pages".to_owned()),
        (
            "data",
            "0x00020000..0x00020400  1 page initialized, 3 pages zeroed".to_owned(),
        ),
        ("bss", "0x00020100".to_owned()),
        ("stack", "0x7fff0000..0x80000000  256 pages".to_owned()),
        ("pages", "3 provisioned (2 code, 1 data)".to_owned()),
        ("app hash", hex(&manifest.app_hash)),
        ("tree size", "1".to_owned()),
        ("tree root", hex(&manifest.tree_root)),
        ("manifest", hex(&manifest.to_bytes())),
        ("signature", hex(package.signature())),
        (
            "signed with",
            "the public test key of the simulator".to_owned(),
        ),
    ];
    for (key, value) in &expected {
        assert_eq!(fields.get(*key), Some(value), "{key}");
    }
    assert_eq!(fields.len(), expected.len());
}

#[test]
fn the_options_are_those_of_the_library() {
    let path = write("options", "guest.elf", &guest_without_data());
    let mut arguments = vec![OsStr::new("info"), path.as_os_str()];
    // Decimal, and hexadecimal in both cases.
    arguments.extend(
        [
            "--name",
            "guest",
            "--app-version",
            "1.0",
            "--stack-start",
            "0xdead0000",
            "--stack-end",
            "3735920640",
            "--heap",
            "0X300",
            "--data-start",
            "0x30000",
        ]
        .map(OsStr::new),
    );
    let fields = fields(&tool(&arguments));

    let options = Options {
        name: Some("guest"),
        version: Some("1.0"),
        stack_start: 0xdead_0000,
        stack_end: 0xdead_a000,
        heap_size: 0x300,
        data_start: 0x3_0000,
    };
    let package = elf::package(&guest_without_data(), &options).unwrap();
    assert_eq!(fields["manifest"], hex(&package.manifest().to_bytes()));
    assert_eq!(fields["signature"], hex(package.signature()));
    assert_eq!(fields["name"], "guest");
    assert_eq!(fields["version"], "1.0");
    assert_eq!(
        fields["data"],
        "0x00030000..0x00030300  0 pages initialized, 3 pages zeroed"
    );
    assert_eq!(fields["stack"], "0xdead0000..0xdeada000  160 pages");
    assert_eq!(fields["tree size"], "0");

    // The options may come before the file.
    let before = tool(&[
        OsStr::new("info"),
        OsStr::new("--name"),
        OsStr::new("first"),
        path.as_os_str(),
    ]);
    assert_eq!(self::fields(&before)["name"], "first");
}

/// The tool refuses, with status 2 and one line that says why.
fn refused<S: AsRef<OsStr>>(arguments: &[S]) -> String {
    let output = tool(arguments);
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "");
    let errors = text(&output.stderr);
    let first = errors.lines().next().expect("a message");
    first
        .strip_prefix("vanadium-host: ")
        .unwrap_or_else(|| panic!("{first}"))
        .to_owned()
}

#[test]
fn a_file_that_is_not_an_application_is_refused() {
    let test = "refused";
    let ends_with = |name: &str, bytes: &[u8], why: &str| {
        let path = write(test, name, bytes);
        let message = refused(&[OsStr::new("info"), path.as_os_str()]);
        assert_eq!(message, format!("{}: {why}", path.display()));
        // `run` says the same, before it starts anything.
        let message = refused(&[
            OsStr::new("run"),
            path.as_os_str(),
            OsStr::new("--"),
            OsStr::new("no-such-device"),
        ]);
        assert_eq!(message, format!("{}: {why}", path.display()));
    };
    ends_with("text", b"not a guest\n", "not an ELF file");
    ends_with("empty", b"", "not an ELF file");
    ends_with(
        "cut",
        &guest()[..120],
        "the file ends before the end of its program headers",
    );
    let mut odd = guest();
    odd[elf_file::header::ENTRY] = 1;
    ends_with("odd", &odd, "the entry point is an odd address");
    let mut shared = guest();
    shared[elf_file::header::TYPE] = 3;
    ends_with("shared", &shared, "not an executable file (ELF type 3)");

    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli/no-such-file");
    let message = refused(&[OsStr::new("info"), missing.as_os_str()]);
    assert!(
        message.starts_with(&format!("{}: ", missing.display())),
        "{message}"
    );

    // What the options make impossible.
    let path = write(test, "guest.elf", &guest());
    let with = |options: &[&str]| {
        let mut arguments = vec![OsStr::new("info"), path.as_os_str()];
        arguments.extend(options.iter().map(OsStr::new));
        refused(&arguments)
    };
    let said = |why: &str| format!("{}: {why}", path.display());
    assert_eq!(
        with(&["--heap", "100"]),
        said("the heap is not a whole number of pages")
    );
    assert_eq!(
        with(&["--stack-start", "0x10000", "--stack-end", "0x10100"]),
        said("the stack section overlaps the code or the data section")
    );
    assert_eq!(
        with(&["--stack-end", "0"]),
        said("the stack section does not start below its end")
    );
}

#[test]
fn a_wrong_command_line_is_refused() {
    let path = write("usage", "guest.elf", &guest());
    let path = path.to_str().unwrap();

    assert_eq!(refused::<&str>(&[]), "no command");
    assert_eq!(refused(&["serve", path]), "unknown command serve");
    assert_eq!(refused(&["info"]), "no ELF file");
    assert_eq!(refused(&["info", path, path]), "more than one ELF file");
    assert_eq!(
        refused(&["info", path, "--verbose"]),
        "unknown option --verbose"
    );
    assert_eq!(refused(&["info", path, "--heap"]), "--heap needs a value");
    for bad in ["", "0x", "12k", "-1", "4294967296", "0x100000000", "1e3"] {
        assert_eq!(
            refused(&["info", path, "--heap", bad]),
            format!("--heap: {bad} is not a 32-bit number")
        );
    }
    // A name that the manifest would cut: 31 bytes fit, and 15 of a
    // version.
    let long = "a".repeat(32);
    assert_eq!(
        refused(&["info", path, "--name", &long]),
        "--name: longer than the 31 bytes that the manifest keeps"
    );
    assert_eq!(
        refused(&["info", path, "--app-version", &long[..16]]),
        "--app-version: longer than the 15 bytes that the manifest keeps"
    );
    assert!(
        tool(&["info", path, "--name", &long[..31]])
            .status
            .success()
    );
    assert!(
        tool(&["info", path, "--app-version", &long[..15]])
            .status
            .success()
    );

    // What is of `run` only, and what `run` needs.
    assert_eq!(refused(&["info", path, "--", "vm"]), "info takes no device");
    assert_eq!(
        refused(&["info", path, "--feed", path]),
        "unknown option --feed"
    );
    assert_eq!(
        refused(&["info", path, "--timeout", "1"]),
        "unknown option --timeout"
    );
    assert_eq!(
        refused(&["run", path, "--timeout", "soon", "--", "vm"]),
        "--timeout: soon is not a 32-bit number"
    );
    assert_eq!(
        refused(&["run", path, "--timeout"]),
        "--timeout needs a value"
    );
    assert_eq!(refused(&["run", path]), "no device: it comes after --");
    assert_eq!(
        refused(&["run", path, "--"]),
        "no device: it comes after --"
    );

    // The second line says where the usage is.
    let output = tool(&["info"]);
    assert_eq!(
        text(&output.stderr).lines().nth(1),
        Some("vanadium-host --help says how it is used")
    );
}

#[test]
fn help_prints_the_usage() {
    for flag in ["--help", "-h", "help"] {
        let output = tool(&[flag]);
        assert!(output.status.success());
        let usage = text(&output.stdout);
        assert!(
            usage.starts_with("usage: vanadium-host info <elf>"),
            "{usage}"
        );
        assert!(usage.contains("public test key"), "{usage}");
        assert!(usage.contains("--timeout <seconds>"), "{usage}");
        assert_eq!(text(&output.stderr), "");
    }
}

#[test]
fn a_device_that_cannot_be_started_is_status_1() {
    let path = write("no-device", "guest.elf", &guest());
    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli/no-such-device");
    let output = tool(&[
        OsStr::new("run"),
        path.as_os_str(),
        OsStr::new("--"),
        missing.as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).starts_with(&format!("vanadium-host: {}: ", missing.display())),
        "{}",
        text(&output.stderr)
    );
}

/// A device written for a POSIX shell: each test says which frames it
/// writes.
#[cfg(unix)]
mod with_a_shell {
    use vanadium_rs::wire::{exit_request, manifest_request, recv_request};

    use super::*;

    /// The command of the shell that writes `bytes`.
    fn printf(bytes: &[u8]) -> String {
        let escapes: String = bytes.iter().map(|byte| format!("\\{byte:03o}")).collect();
        format!("printf '{escapes}'\n")
    }

    /// The commands that write the frame of `request`, and read the
    /// `reply` bytes of its reply, length included: `to` says where they
    /// go.
    fn exchange(request: &[u8], reply: usize, to: &str) -> String {
        let mut frame = (request.len() as u32).to_le_bytes().to_vec();
        frame.extend(1349u32.to_le_bytes());
        frame.extend(request);
        format!("{}dd bs=1 count={reply} 2>/dev/null {to}\n", printf(&frame))
    }

    /// The command that writes the last frame.
    fn last(started: u32, verdict: i32) -> String {
        let mut frame = 0xffff_ffff_u32.to_le_bytes().to_vec();
        frame.extend(started.to_le_bytes());
        frame.extend(verdict.to_le_bytes());
        printf(&frame)
    }

    /// A send request: the device crate builds this one in place, in a
    /// buffer of its own.
    fn send_request(data: &[u8]) -> Vec<u8> {
        let mut request = vec![0x01, 0x63];
        request.extend((data.len() as u32).to_le_bytes());
        request.extend(data);
        request
    }

    /// Runs the tool on the guest of the test `test`, with `options`,
    /// and the script as its device.
    fn run(test: &str, options: &[&OsStr], script: &str) -> Output {
        let path = write(test, "guest.elf", &guest());
        let mut arguments = vec![OsStr::new("run"), path.as_os_str()];
        arguments.extend(options);
        arguments.extend(["--", "sh", "-c", script, "device", "one argument"].map(OsStr::new));
        tool(&arguments)
    }

    #[test]
    fn run_serves_the_package_and_prints_what_the_guest_gave() {
        let package = elf::package(&guest(), &Options::default()).unwrap();
        // The device says what it was started with, asks for the
        // manifest and shows it, sends twice, and exits with 7.
        let script = [
            "echo \"arguments: $*\" >&2\n".to_owned(),
            exchange(&manifest_request(), 164, "| od -An -v -tx1 >&2"),
            exchange(&send_request(b"hi"), 4, ">/dev/null"),
            exchange(&send_request(b"!"), 4, ">/dev/null"),
            exchange(&exit_request(7), 4, ">/dev/null"),
            last(1, 7),
        ]
        .concat();
        let output = run("run", &[], &script);

        let errors = text(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{errors}");
        assert_eq!(text(&output.stdout), "Send 3 \n686921\nExit 7\n");

        // The signature comes after the arguments of the device.
        let (first, rest) = errors.split_once('\n').unwrap();
        assert_eq!(
            first,
            format!("arguments: one argument {}", hex(package.signature()))
        );
        // The reply to the first request: 160 bytes, the manifest.
        let (dump, traffic) = rest.split_once("vanadium-host: ").unwrap();
        let dump: String = dump.split_whitespace().collect();
        let mut reply = 160u32.to_le_bytes().to_vec();
        reply.extend(package.manifest().to_bytes());
        assert_eq!(dump, hex(&reply));
        assert_eq!(traffic, "verdict 7, 0 page requests, 0 page commits\n");
    }

    #[test]
    fn run_feeds_the_guest() {
        let test = "feed";
        let raw = write(test, "raw", b"abc");
        let message = write(test, "message", b"defgh");
        // Two receives: of at most 5 bytes, then of at most 64.
        let script = [
            exchange(&recv_request(5), 9, "| od -An -v -tx1 >&2"),
            exchange(&recv_request(64), 11, "| od -An -v -tx1 >&2"),
            exchange(&exit_request(0), 4, ">/dev/null"),
            last(1, 0),
        ]
        .concat();
        let options = [
            OsStr::new("--feed"),
            raw.as_os_str(),
            OsStr::new("--message"),
            message.as_os_str(),
        ];
        let output = run(test, &options, &script);

        let errors = text(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{errors}");
        assert_eq!(text(&output.stdout), "Exit 0\n");
        let (dump, _) = errors.split_once("vanadium-host: ").unwrap();
        let dump: String = dump.split_whitespace().collect();
        // The file as it is, then the length of the message, big-endian,
        // and the message: 5 bytes, then the 7 that are left.
        let mut replies = 5u32.to_le_bytes().to_vec();
        replies.extend(b"abc\0\0");
        replies.extend(7u32.to_le_bytes());
        replies.extend(b"\0\x05defgh");
        assert_eq!(dump, hex(&replies));

        // More than the host keeps.
        let large = write(test, "large", &vec![0; 64 * 1024 + 1]);
        let output = run(test, &[OsStr::new("--feed"), large.as_os_str()], &script);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            text(&output.stderr).contains("more than the 65536 bytes"),
            "{}",
            text(&output.stderr)
        );
    }

    /// The status and the last line of the standard error of a run
    /// whose device is `script`.
    fn outcome(test: &str, script: &str) -> (Option<i32>, String, String) {
        let output = run(test, &[], script);
        let errors = text(&output.stderr);
        let last = errors.lines().last().unwrap_or_default().to_owned();
        (output.status.code(), text(&output.stdout), last)
    }

    #[test]
    fn a_run_that_does_not_end_with_an_exit_is_status_1() {
        let exit = exchange(&exit_request(3), 4, ">/dev/null");

        // The device stopped the guest: no exit reached the host.
        let (status, output, error) = outcome("stopped", &last(1, -1));
        assert_eq!(status, Some(1));
        assert_eq!(output, "");
        assert_eq!(error, "vanadium-host: the device stopped the guest");

        // The device refused the application.
        let (status, _, error) = outcome("not-started", &last(0, 0));
        assert_eq!(status, Some(1));
        assert_eq!(error, "vanadium-host: the device refused the application");

        // The device and the host do not agree on the exit code.
        let (status, output, error) = outcome("disagree", &[&exit[..], &last(1, 4)].concat());
        assert_eq!(status, Some(1));
        assert_eq!(output, "Exit 3\n");
        assert_eq!(
            error,
            "vanadium-host: the guest exited with 3, and the device says 4"
        );

        // The device failed after its last frame.
        let failing = [&exit[..], &last(1, 3), "exit 9\n"].concat();
        let (status, output, error) = outcome("failed", &failing);
        assert_eq!(status, Some(1));
        assert_eq!(output, "Exit 3\n");
        assert!(
            error.starts_with("vanadium-host: the device ended with "),
            "{error}"
        );

        // The device stopped in the middle of a frame: what the guest
        // gave before is printed all the same.
        let (status, output, error) = outcome("short", &[&exit[..], "printf 'ab'\n"].concat());
        assert_eq!(status, Some(1));
        assert_eq!(output, "Exit 3\n");
        assert!(
            error.starts_with("vanadium-host: the device stopped in the middle of a frame"),
            "{error}"
        );

        // The device writes something that is not a frame.
        let (status, _, error) = outcome("text", "echo 'hello, host'\nexec sleep 60\n");
        assert_eq!(status, Some(1));
        assert!(error.starts_with("vanadium-host: not a frame"), "{error}");
    }

    /// A device that never answers is killed when its time is over, and
    /// the tool says so: it does not wait for ever.
    #[test]
    fn a_device_that_never_answers_is_stopped() {
        use std::time::{Duration, Instant};

        // The device writes its process identifier, and sleeps for
        // longer than any test.
        let script = "echo $$ >&2\nexec sleep 600\n";
        let started = Instant::now();
        let output = run("timeout", &["--timeout", "1"].map(OsStr::new), script);
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(300), "{elapsed:?}");

        let errors = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{errors}");
        assert_eq!(text(&output.stdout), "");
        let (pid, error) = errors.split_once('\n').unwrap();
        assert!(
            error.starts_with("vanadium-host: the device did not end within 1s: it was killed ("),
            "{error}"
        );
        // The device is no more.
        let alive = Command::new("sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid])
            .status()
            .unwrap();
        assert!(!alive.success(), "the process {pid} is still there");

        // What the guest gave before is printed all the same.
        let script = [
            &exchange(&send_request(b"hi"), 4, ">/dev/null")[..],
            "exec sleep 600\n",
        ]
        .concat();
        let output = run("timeout", &["--timeout", "0x2"].map(OsStr::new), &script);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(text(&output.stdout), "Send 2 \n6869\n");

        // No limit, for a device that ends.
        let script = [exchange(&exit_request(3), 4, ">/dev/null"), last(1, 3)].concat();
        let output = run("timeout", &["--timeout", "0"].map(OsStr::new), &script);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(text(&output.stdout), "Exit 3\n");
    }

    /// An exit code is printed as upstream's test VM prints it: signed.
    #[test]
    fn a_negative_exit_code() {
        let script = [
            exchange(&exit_request(0xffff_fffe), 4, ">/dev/null"),
            last(1, -2),
        ]
        .concat();
        let (status, output, _) = outcome("negative", &script);
        assert_eq!(status, Some(0));
        assert_eq!(output, "Exit -2\n");
    }
}

/// The device of this repository, `vanadium-device`: the guest of the
/// tests is three instructions that exit with 7. No C code is needed.
#[test]
fn run_serves_the_device_of_this_repository() {
    let device = OsStr::new(env!("CARGO_BIN_EXE_vanadium-device"));
    for (name, file) in [
        ("guest.elf", guest()),
        ("no-data.elf", guest_without_data()),
    ] {
        let path = write("device", name, &file);
        let output = tool(&[
            OsStr::new("run"),
            path.as_os_str(),
            OsStr::new("--"),
            device,
        ]);
        let errors = text(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{errors}");
        assert_eq!(text(&output.stdout), "Exit 7\n");
        // The page of the three instructions, and no other: what
        // upstream's VM asks for too.
        assert_eq!(
            errors,
            "vanadium-host: verdict 7, 1 page requests, 0 page commits\n"
        );
    }
}

/// A guest that is not laid out in pages, on the device of this
/// repository: its code and its data start and end inside pages, and it
/// reads and writes the zeros that complete them.
#[test]
fn run_serves_a_guest_that_is_not_laid_out_in_pages() {
    let device = OsStr::new(env!("CARGO_BIN_EXE_vanadium-device"));
    let path = write("pages", "guest.elf", &PageGuest::file());

    let fields = fields(&tool(&[OsStr::new("info"), path.as_os_str()]));
    assert_eq!(fields["entry"], "0x000100ba");
    assert_eq!(fields["code"], "0x00010000..0x00010200  2 pages");
    assert_eq!(
        fields["data"],
        "0x00011100..0x00011500  2 pages initialized, 2 pages zeroed"
    );
    assert_eq!(fields["pages"], "4 provisioned (2 code, 2 data)");

    let output = tool(&[
        OsStr::new("run"),
        path.as_os_str(),
        OsStr::new("--"),
        device,
    ]);
    let errors = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    assert_eq!(
        text(&output.stdout),
        format!(
            "Send 8 \n{}\nExit {}\n",
            hex(&PageGuest::SENT),
            PageGuest::EXIT_CODE
        )
    );
    assert_eq!(
        errors,
        "vanadium-host: verdict 84, 4 page requests, 2 page commits\n"
    );

    // With its data in the last page of its code, the file is refused.
    let [code, data] = PageGuest::segments();
    let shared = Loaded {
        addr: 0x1_01e0,
        ..data
    };
    let path = write(
        "pages",
        "shared.elf",
        &file_of(PageGuest::ENTRY, &[code, shared]),
    );
    assert_eq!(
        refused(&[OsStr::new("info"), path.as_os_str()]),
        format!(
            "{}: the data segment starts in a page of the code segment: \
             a page of 256 bytes is either read-only or writable",
            path.display()
        )
    );
}

/// A guest that does not end, on the device of this repository: one
/// instruction that jumps to itself. The device runs it until the host
/// stops waiting, and is killed.
#[test]
fn a_guest_that_does_not_end_is_stopped_with_its_device() {
    let device = OsStr::new(env!("CARGO_BIN_EXE_vanadium-device"));
    // jal x0, 0
    let code = Loaded::code(0x1_0000, 0x0000_006f_u32.to_le_bytes().to_vec());
    let path = write("loop", "guest.elf", &file_of(0x1_0000, &[code]));
    let output = tool(&[
        OsStr::new("run"),
        path.as_os_str(),
        OsStr::new("--timeout"),
        OsStr::new("1"),
        OsStr::new("--"),
        device,
    ]);
    let errors = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{errors}");
    assert_eq!(text(&output.stdout), "");
    assert!(
        errors.starts_with("vanadium-host: the device did not end within 1s: it was killed"),
        "{errors}"
    );
}

/// The device takes one argument, the signature in hexadecimal, and
/// writes nothing on the pipe of the frames when it is not given that.
#[test]
fn the_device_wants_a_command_line() {
    let device = env!("CARGO_BIN_EXE_vanadium-device");
    for arguments in [&[][..], &["zz"], &["0"], &["00", "00"]] {
        let output = Command::new(device)
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .expect("the device starts");
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert_eq!(text(&output.stdout), "");
    }
}

/// Upstream's C VM as the device: the guest of the tests is three
/// instructions that exit with 7.
#[test]
fn run_serves_upstreams_vm() {
    use vanadium_rs_host::upstream::{CHECKOUT_VAR, Programs};

    let build = Path::new(env!("CARGO_TARGET_TMPDIR")).join("upstream-cli");
    let Some(programs) = Programs::from_env(&build).expect("the programs of host/tools/upstream")
    else {
        use std::io::Write;
        // Not `eprintln!`: the harness would keep it for itself.
        let note = format!("skipped: run_serves_upstreams_vm: {CHECKOUT_VAR} is not set\n");
        std::io::stderr().write_all(note.as_bytes()).unwrap();
        return;
    };
    let path = write("upstream", "guest.elf", &guest());
    let vm = programs.path("vm");
    let output = tool(&[
        OsStr::new("run"),
        path.as_os_str(),
        OsStr::new("--"),
        vm.as_os_str(),
    ]);
    let errors = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    assert_eq!(text(&output.stdout), "Exit 7\n");
    // The page of the three instructions, and no other.
    assert_eq!(
        errors,
        "vanadium-host: verdict 7, 1 page requests, 0 page commits\n"
    );

    // Without its data, the guest runs the same.
    let path = write("upstream", "no-data.elf", &guest_without_data());
    let output = tool(&[
        OsStr::new("run"),
        path.as_os_str(),
        OsStr::new("--"),
        vm.as_os_str(),
    ]);
    assert_eq!(text(&output.stdout), "Exit 7\n");
    assert_eq!(output.status.code(), Some(0));

    // The guest that is not laid out in pages: upstream's VM is served
    // the pages that the packager made of it, sends what the VM of this
    // repository sends, and asks for the same pages.
    let path = write("upstream", "pages.elf", &PageGuest::file());
    let output = tool(&[
        OsStr::new("run"),
        path.as_os_str(),
        OsStr::new("--"),
        vm.as_os_str(),
    ]);
    let errors = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    assert_eq!(
        text(&output.stdout),
        format!(
            "Send 8 \n{}\nExit {}\n",
            hex(&PageGuest::SENT),
            PageGuest::EXIT_CODE
        )
    );
    assert_eq!(
        errors,
        "vanadium-host: verdict 84, 4 page requests, 2 page commits\n"
    );
}
