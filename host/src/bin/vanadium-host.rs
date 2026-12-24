// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The host simulator on the command line: packages the ELF file of a
//! guest, and says what the package is or serves it to a device.
//!
//! ```text
//! vanadium-host info <elf> [<option>...]
//! vanadium-host run <elf> [<option>...] -- <device> [<argument>...]
//! ```
//!
//! **The package is signed with the public test key of the simulator**
//! ([`vanadium_rs_host::test_keys`]): this tool is for tests and
//! simulation, and nothing that it signs is to be trusted.
//!
//! `info` prints the package: the sections, the entry point, the number
//! of pages, the hash of the application, the root and the size of the
//! tree, the manifest and its stand-in signature.
//!
//! `run` starts the program `<device>` with its arguments, then one
//! more: the signature of the manifest, in hexadecimal. It serves it the
//! package over its standard output and input, in the framing of
//! [`vanadium_rs_host::pipe`]. This is how `host/tools/upstream/vm.c`,
//! upstream's C VM, is started:
//!
//! ```text
//! host/tools/upstream/build.sh <ph-vanadium checkout> <directory>
//! vanadium-host run guest.elf --message input.bin -- <directory>/vm
//! ```
//!
//! `vanadium-device`, the other tool of this package, is the VM of this
//! repository as such a program:
//!
//! ```text
//! vanadium-host run guest.elf --message input.bin -- vanadium-device
//! ```
//!
//! The standard output then has what the guest sent, as one line
//! `Send <size>` and one of hexadecimal, and `Exit <code>` if the guest
//! exited: what upstream's test VM prints. The standard error has what
//! the device writes there, and the traffic.
//!
//! The device has five minutes to end, or what `--timeout` says: after
//! that it is killed, and the run has failed.
//!
//! The status is 0 if the guest exited and the device agrees on its
//! code, 1 if the device refused the application, stopped the guest,
//! failed or did not end in time, and 2 if the command line is wrong or
//! the file is not an application.
//!
//! The file need not be laid out in pages of 256 bytes: see
//! [`vanadium_rs_host::elf`] for the pages that a file becomes.
//!
//! There is no package file: a package lives for one command.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::wire::{MANIFEST_NAME_SIZE, MANIFEST_VERSION_STRING_SIZE, Section};
use vanadium_rs_host::elf::{self, Options};
use vanadium_rs_host::package::{DEFAULT_NAME, DEFAULT_VERSION, Package};
use vanadium_rs_host::pipe;
use vanadium_rs_host::server::{FEED_MAX, PageServer};

const USAGE: &str = "\
usage: vanadium-host info <elf> [<option>...]
       vanadium-host run <elf> [<option>...] -- <device> [<argument>...]

Packages the ELF file of a guest, signed with the public test key of
the simulator: for tests and simulation only.

  info   prints what the package is
  run    starts <device> with its arguments and the signature of the
         manifest, in hexadecimal, and serves it the package over its
         standard output and input

options:
  --name <text>             name of the application (default: app)
  --app-version <text>      version of the application (default: 0.1)
  --stack-start <address>   first address of the stack (default: 0x7fff0000)
  --stack-end <address>     first address after it (default: 0x80000000)
  --heap <size>             heap after the memory of the file (default: 0)
  --data-start <address>    data section of a file without data
                            (default: 0x20000)

options of run:
  --feed <file>             bytes for the guest to receive
  --message <file>          the same, after their length on 4 bytes,
                            big-endian
  --timeout <seconds>       time that the device has to end, after which
                            it is killed; 0 for no limit (default: 300)

Addresses, sizes and seconds are decimal, or hexadecimal after 0x.
";

/// Why the tool stops, and with which status.
enum Failure {
    /// The command line is wrong: status 2.
    Usage(String),
    /// A file cannot be read, or is not an application: status 2.
    File(String),
    /// The device refused the application, stopped the guest, failed or
    /// did not end in time: status 1.
    Run(String),
}

impl Failure {
    fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }
}

/// What the command line says.
struct Arguments {
    elf: PathBuf,
    name: Option<String>,
    version: Option<String>,
    stack_start: u32,
    stack_end: u32,
    heap_size: u32,
    data_start: u32,
    /// What the guest is given to receive: each file, and whether its
    /// length comes first.
    feeds: Vec<(PathBuf, bool)>,
    /// The time that the device has to end. `None` for no limit.
    timeout: Option<Duration>,
    /// The device and its arguments, after `--`.
    device: Vec<OsString>,
}

/// An address, a size or a number of seconds: decimal, or hexadecimal
/// after `0x`.
fn number(option: &str, text: &OsStr) -> Result<u32, Failure> {
    let parsed = text.to_str().and_then(|text| {
        match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            Some(digits) => u32::from_str_radix(digits, 16).ok(),
            None => text.parse().ok(),
        }
    });
    parsed.ok_or_else(|| {
        Failure::usage(format!(
            "{option}: {} is not a 32-bit number",
            text.to_string_lossy()
        ))
    })
}

/// A name for a field of `size` bytes of the manifest, which keeps a C
/// string: refused here if the packager would cut it.
fn text(option: &str, value: &OsStr, size: usize) -> Result<String, Failure> {
    let Some(value) = value.to_str() else {
        return Err(Failure::usage(format!("{option}: not UTF-8")));
    };
    if value.len() >= size || value.contains('\0') {
        return Err(Failure::usage(format!(
            "{option}: longer than the {} bytes that the manifest keeps",
            size - 1
        )));
    }
    Ok(value.to_owned())
}

impl Arguments {
    /// Reads the arguments that follow the subcommand. `run` says
    /// whether the options of `run` and a device are expected.
    fn parse(mut args: impl Iterator<Item = OsString>, run: bool) -> Result<Self, Failure> {
        let defaults = Options::default();
        let mut parsed = Self {
            elf: PathBuf::new(),
            name: None,
            version: None,
            stack_start: defaults.stack_start,
            stack_end: defaults.stack_end,
            heap_size: defaults.heap_size,
            data_start: defaults.data_start,
            feeds: Vec::new(),
            timeout: Some(pipe::DEFAULT_TIMEOUT),
            device: Vec::new(),
        };
        let mut elf = None;
        while let Some(arg) = args.next() {
            let name = arg.to_str().unwrap_or_default();
            if !name.starts_with("--") {
                if elf.replace(PathBuf::from(&arg)).is_some() {
                    return Err(Failure::usage("more than one ELF file"));
                }
                continue;
            }
            if name == "--" {
                if !run {
                    return Err(Failure::usage("info takes no device"));
                }
                parsed.device = args.collect();
                break;
            }
            let mut value = || {
                args.next()
                    .ok_or_else(|| Failure::usage(format!("{name} needs a value")))
            };
            match name {
                "--name" => parsed.name = Some(text(name, &value()?, MANIFEST_NAME_SIZE)?),
                "--app-version" => {
                    parsed.version = Some(text(name, &value()?, MANIFEST_VERSION_STRING_SIZE)?);
                }
                "--stack-start" => parsed.stack_start = number(name, &value()?)?,
                "--stack-end" => parsed.stack_end = number(name, &value()?)?,
                "--heap" => parsed.heap_size = number(name, &value()?)?,
                "--data-start" => parsed.data_start = number(name, &value()?)?,
                "--feed" if run => parsed.feeds.push((value()?.into(), false)),
                "--message" if run => parsed.feeds.push((value()?.into(), true)),
                "--timeout" if run => {
                    let seconds = number(name, &value()?)?;
                    // No time at all is no limit, not a run that cannot
                    // start.
                    parsed.timeout = (seconds != 0).then(|| Duration::from_secs(seconds.into()));
                }
                _ => return Err(Failure::usage(format!("unknown option {name}"))),
            }
        }
        parsed.elf = elf.ok_or_else(|| Failure::usage("no ELF file"))?;
        if run && parsed.device.is_empty() {
            return Err(Failure::usage("no device: it comes after --"));
        }
        Ok(parsed)
    }

    /// Reads the file, and builds its package.
    fn package(&self) -> Result<Package, Failure> {
        let file = read(&self.elf)?;
        let options = Options {
            name: self.name.as_deref(),
            version: self.version.as_deref(),
            stack_start: self.stack_start,
            stack_end: self.stack_end,
            heap_size: self.heap_size,
            data_start: self.data_start,
        };
        elf::package(&file, &options)
            .map_err(|error| Failure::File(format!("{}: {error}", self.elf.display())))
    }
}

fn read(path: &PathBuf) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|error| Failure::File(format!("{}: {error}", path.display())))
}

/// A number of pages, in words.
fn pages(bytes: u32) -> String {
    match bytes / PAGE_SIZE as u32 {
        1 => "1 page".to_owned(),
        count => format!("{count} pages"),
    }
}

fn range(section: Section) -> String {
    format!("{:#010x}..{:#010x}", section.start, section.end)
}

/// A field of the manifest that holds a C string.
fn c_string(field: &[u8]) -> String {
    let end = field.iter().position(|&byte| byte == 0);
    String::from_utf8_lossy(&field[..end.unwrap_or(field.len())]).into_owned()
}

/// What `info` prints.
fn describe(package: &Package) -> String {
    let manifest = package.manifest();
    let code_pages = package.pages().iter().filter(|page| page.read_only).count();
    let data_pages = package.pages().len() - code_pages;
    let mut text = String::new();
    let mut line = |key: &str, value: String| {
        // Writing to a string does not fail.
        let _ = writeln!(text, "{key:<12} {value}");
    };
    line("name:", c_string(&manifest.name));
    line("version:", c_string(&manifest.version));
    line("entry:", format!("{:#010x}", manifest.pc));
    line(
        "code:",
        format!(
            "{}  {}",
            range(manifest.code),
            pages(manifest.code.end.wrapping_sub(manifest.code.start))
        ),
    );
    line(
        "data:",
        format!(
            "{}  {} initialized, {} zeroed",
            range(manifest.data),
            pages(manifest.bss.wrapping_sub(manifest.data.start)),
            pages(manifest.data.end.wrapping_sub(manifest.bss))
        ),
    );
    line("bss:", format!("{:#010x}", manifest.bss));
    line(
        "stack:",
        format!(
            "{}  {}",
            range(manifest.stack),
            pages(manifest.stack.end.wrapping_sub(manifest.stack.start))
        ),
    );
    line(
        "pages:",
        format!(
            "{} provisioned ({code_pages} code, {data_pages} data)",
            package.pages().len()
        ),
    );
    line("app hash:", pipe::hex(&manifest.app_hash));
    line("tree size:", manifest.tree_size.to_string());
    line("tree root:", pipe::hex(&manifest.tree_root));
    line("manifest:", pipe::hex(&manifest.to_bytes()));
    line("signature:", pipe::hex(package.signature()));
    line(
        "signed with:",
        "the public test key of the simulator".to_owned(),
    );
    text
}

fn info(arguments: &Arguments) -> Result<(), Failure> {
    let text = describe(&arguments.package()?);
    print(&text)
}

/// Writes to the standard output. A reader that left is not an error
/// worth a panic.
fn print(text: &str) -> Result<(), Failure> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|error| Failure::Run(format!("standard output: {error}")))
}

fn run(arguments: &Arguments) -> Result<(), Failure> {
    let mut server = PageServer::new(arguments.package()?);
    for (path, framed) in &arguments.feeds {
        let mut bytes = read(path)?;
        if *framed {
            let len = u32::try_from(bytes.len())
                .map_err(|_| Failure::File(format!("{}: too long", path.display())))?;
            bytes.splice(0..0, len.to_be_bytes());
        }
        if server.feed(&bytes) != bytes.len() {
            return Err(Failure::File(format!(
                "{}: more than the {FEED_MAX} bytes that the host keeps for the guest to receive",
                path.display()
            )));
        }
    }

    let [program, device_arguments @ ..] = &arguments.device[..] else {
        return Err(Failure::usage("no device: it comes after --"));
    };
    let mut device = Command::new(program);
    device
        .args(device_arguments)
        .arg(pipe::hex(server.signature()));
    let outcome = pipe::run_within(&mut device, &mut server, arguments.timeout)
        .map_err(|error| Failure::Run(format!("{}: {error}", program.to_string_lossy())))?;

    // What the guest gave, whatever became of the device.
    let mut text = String::new();
    let sent = server.sent();
    if !sent.is_empty() {
        let _ = writeln!(text, "Send {} \n{}", sent.len(), pipe::hex(sent));
    }
    if let Some(code) = server.exit_code() {
        // Upstream prints the code as a signed number.
        let _ = writeln!(text, "Exit {}", code.cast_signed());
    }
    print(&text)?;

    let end = outcome
        .end
        .map_err(|error| Failure::Run(format!("{error} ({})", outcome.status)))?;
    eprintln!(
        "vanadium-host: verdict {}, {} page requests, {} page commits",
        end.verdict,
        server.page_requests(),
        server.page_commits()
    );
    if !end.started {
        return Err(Failure::Run("the device refused the application".into()));
    }
    if !outcome.status.success() {
        return Err(Failure::Run(format!(
            "the device ended with {}",
            outcome.status
        )));
    }
    match server.exit_code() {
        Some(code) if code.cast_signed() == end.verdict => Ok(()),
        Some(code) => Err(Failure::Run(format!(
            "the guest exited with {}, and the device says {}",
            code.cast_signed(),
            end.verdict
        ))),
        None => Err(Failure::Run("the device stopped the guest".into())),
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let result = match command.as_deref().and_then(OsStr::to_str) {
        Some("info") => Arguments::parse(args, false).and_then(|arguments| info(&arguments)),
        Some("run") => Arguments::parse(args, true).and_then(|arguments| run(&arguments)),
        Some("help" | "--help" | "-h") => print(USAGE),
        Some(other) => Err(Failure::usage(format!("unknown command {other}"))),
        None => Err(Failure::usage("no command")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Run(message)) => {
            eprintln!("vanadium-host: {message}");
            ExitCode::from(1)
        }
        Err(Failure::File(message)) => {
            eprintln!("vanadium-host: {message}");
            ExitCode::from(2)
        }
        Err(Failure::Usage(message)) => {
            eprintln!("vanadium-host: {message}\nvanadium-host --help says how it is used");
            ExitCode::from(2)
        }
    }
}

// The defaults that the usage text gives are those of the library.
const _: () = {
    let (name, version) = (DEFAULT_NAME.as_bytes(), DEFAULT_VERSION.as_bytes());
    assert!(name.len() == 3 && name[0] == b'a' && name[1] == b'p' && name[2] == b'p');
    assert!(version.len() == 3 && version[0] == b'0' && version[1] == b'.' && version[2] == b'1');
    assert!(elf::DEFAULT_STACK_START == 0x7fff_0000 && elf::DEFAULT_STACK_END == 0x8000_0000);
    assert!(elf::DEFAULT_HEAP_SIZE == 0 && elf::DEFAULT_DATA_START == 0x2_0000);
    assert!(pipe::DEFAULT_TIMEOUT.as_secs() == 300 && pipe::DEFAULT_TIMEOUT.subsec_nanos() == 0);
};
