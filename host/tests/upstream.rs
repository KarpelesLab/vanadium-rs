// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Upstream's C code against the host crate.
//!
//! These tests need a checkout of ph-vanadium, a C compiler and a POSIX
//! shell: they build the programs of `host/tools/upstream/` in the
//! temporary directory of the test and run them. Set
//! `VANADIUM_UPSTREAM_DIR` to the path of the checkout:
//!
//! ```text
//! VANADIUM_UPSTREAM_DIR=/path/to/ph-vanadium cargo test -p vanadium-rs-host --test upstream
//! ```
//!
//! Without the variable each test says on the standard error that it is
//! skipped, and passes. CI does not set it.

mod common;

use std::cell::Cell;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::OnceLock;

use common::{Answer, PackageData, Trace, flip_first_page, hex, replay_first_commit, testdata};
use vanadium_rs::wire::{PAGE_RESPONSE_SIZE, Request};
use vanadium_rs_host::server::PageServer;

/// The variable that holds the path of a checkout of ph-vanadium.
const UPSTREAM_DIR: &str = "VANADIUM_UPSTREAM_DIR";

/// What `stream_run_app` returns when a page is refused
/// (`STREAM_RUN_ERROR_FETCH`).
const ERROR_FETCH: i32 = -1;

/// The length that ends the frames of `vm.c`, and that stands for a
/// transport error in a reply.
const FRAME_END: u32 = 0xffff_ffff;

/// The directory of the programs of `host/tools/upstream/`, built once
/// for all the tests, or `None` if the variable is not set: `test` is
/// then reported as skipped.
fn programs(test: &str) -> Option<&'static Path> {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();

    let Some(checkout) = std::env::var_os(UPSTREAM_DIR) else {
        // Not `eprintln!`: the harness would keep it for itself.
        let note = format!("skipped: {test}: {UPSTREAM_DIR} is not set\n");
        std::io::stderr().write_all(note.as_bytes()).unwrap();
        return None;
    };
    let built = BUILT.get_or_init(|| {
        let build = Path::new(env!("CARGO_TARGET_TMPDIR")).join("upstream");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/upstream/build.sh");
        let status = Command::new("sh")
            .arg(script)
            .arg(checkout)
            .arg(&build)
            .status()
            .expect("a POSIX shell");
        assert!(status.success(), "build.sh failed: {status}");
        build
    });
    Some(built)
}

/// Runs a program to its end, and returns what it wrote on its standard
/// error. It must succeed.
fn execute(program: &Path, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{}: {error}", program.display()));
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "{} {arguments:?}: {}\n{errors}",
        program.display(),
        output.status
    );
    errors
}

/// A child process that does not outlive the test.
struct Vm(Child);

impl Drop for Vm {
    fn drop(&mut self) {
        // Both fail if the child has ended, which is what is wanted.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A run of upstream's VM.
struct Run {
    /// Whether `stream_init_app` accepted the manifest.
    started: bool,
    /// What `stream_run_app` returned.
    verdict: i32,
    /// What upstream wrote on its standard error.
    errors: String,
    /// The host, after the run.
    server: PageServer,
    /// Every exchange: the request, and the reply if there was one.
    exchanges: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

fn read_u32(from: &mut impl Read) -> std::io::Result<u32> {
    let mut word = [0; 4];
    from.read_exact(&mut word)?;
    Ok(u32::from_le_bytes(word))
}

/// Runs upstream's VM (`vm.c`) with `server` as its host: every
/// `platform_io_exchange` of the VM is one call of `PageServer::handle`.
fn run_vm(programs: &Path, mut server: PageServer) -> Run {
    let mut vm = Vm(Command::new(programs.join("vm"))
        .arg(hex(server.signature()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the VM"));
    let mut to_vm = vm.0.stdin.take().unwrap();
    let mut from_vm = BufReader::new(vm.0.stdout.take().unwrap());
    // Read apart, so that the VM never waits for room to write an error.
    let mut stderr = vm.0.stderr.take().unwrap();
    let errors = std::thread::spawn(move || {
        let mut errors = String::new();
        stderr.read_to_string(&mut errors).unwrap();
        errors
    });

    let mut exchanges = Vec::new();
    let mut serve = || -> std::io::Result<(bool, i32)> {
        loop {
            let len = read_u32(&mut from_vm)?;
            if len == FRAME_END {
                let started = read_u32(&mut from_vm)? != 0;
                let verdict = read_u32(&mut from_vm)?.cast_signed();
                return Ok((started, verdict));
            }
            let capacity = read_u32(&mut from_vm)?;
            assert!(len < 1 << 20 && capacity < 1 << 20, "not a frame");
            let mut request = vec![0; len as usize];
            from_vm.read_exact(&mut request)?;

            let mut response = vec![0; capacity as usize];
            let reply = match server.handle(&request, &mut response) {
                Ok(len) => {
                    response.truncate(len);
                    to_vm.write_all(&u32::try_from(len).unwrap().to_le_bytes())?;
                    to_vm.write_all(&response)?;
                    Some(response)
                }
                Err(_) => {
                    to_vm.write_all(&FRAME_END.to_le_bytes())?;
                    None
                }
            };
            to_vm.flush()?;
            exchanges.push((request, reply));
        }
    };
    let served = serve();

    let status = vm.0.wait().expect("the end of the VM");
    let errors = errors.join().unwrap();
    let (started, verdict) = served.unwrap_or_else(|error| {
        panic!("the VM stopped in the middle of a frame ({error}, {status}):\n{errors}")
    });
    assert!(status.success(), "the VM ended with {status}:\n{errors}");
    Run {
        started,
        verdict,
        errors,
        server,
        exchanges,
    }
}

/// A server for the specification of upstream's `test_stream.c` and
/// `test_tamper.c`: the allocation application with a heap of 100 KiB.
fn allocation_server() -> (PackageData, PageServer) {
    let package = PackageData::load(&testdata(), "alloc100k");
    let server = PageServer::new(package.build());
    (package, server)
}

/// What an exchange has that does not depend on the keys of the device,
/// which are drawn at each run: all of it, but the page and the MAC that
/// the device computed.
fn without_ciphertext(request: &[u8], reply: Option<&[u8]>) -> (Vec<u8>, Option<Vec<u8>>) {
    match Request::parse(request) {
        // The address and the counter; the reply is a proof.
        Ok(Request::CommitPage { .. }) => (request[..10].to_vec(), reply.map(<[u8]>::to_vec)),
        // A page that the device wrote comes back as it sent it: the
        // counter and the proof stay.
        Ok(Request::RequestPage { .. }) => {
            let reply = reply.map(|reply| {
                let written = reply.len() > PAGE_RESPONSE_SIZE;
                let from = if written { 256 } else { 0 };
                let mut kept = reply[from..260].to_vec();
                kept.extend_from_slice(&reply[if written { 292 } else { 260 }..]);
                kept
            });
            (request.to_vec(), reply)
        }
        _ => (request.to_vec(), reply.map(<[u8]>::to_vec)),
    }
}

/// Upstream's VM runs the allocation application to its end against the
/// page server, as it does against upstream's host in `test_stream.c`.
#[test]
fn upstreams_vm_runs_the_allocation_application() {
    let Some(programs) = programs("upstreams_vm_runs_the_allocation_application") else {
        return;
    };
    let (package, server) = allocation_server();

    let run = run_vm(programs, server);

    assert!(run.started, "{}", run.errors);
    assert_eq!(run.verdict, 0, "{}", run.errors);
    assert_eq!(run.errors, "");
    assert_eq!(run.server.exit_code(), Some(0));
    // The checksum that the guest computed over its heap, and that
    // test_stream.c expects.
    assert_eq!(run.server.sent(), 0x1683_3800_u32.to_le_bytes());
    assert_eq!(run.server.sent(), &package.spec.data[4..8]);
    assert_eq!(run.server.page_requests(), 403);
    assert_eq!(run.server.page_commits(), 1198);

    // The same run against upstream's host: but for what the keys of the
    // run encrypt and authenticate, the VM asked the same and was
    // answered the same, exchange for exchange.
    let path = programs.join("trace-alloc100k-shape.txt");
    execute(
        &programs.join("vectors"),
        &["trace", "alloc100k", path.to_str().unwrap(), "--os-random"],
    );
    let upstream = Trace::load(&path);
    assert_eq!(upstream.verdict, Some(0));
    let upstream: Vec<_> = upstream
        .exchanges()
        .map(|(request, reply)| without_ciphertext(request, reply))
        .collect();
    let here: Vec<_> = run
        .exchanges
        .iter()
        .map(|(request, reply)| without_ciphertext(request, reply.as_deref()))
        .collect();
    assert_eq!(here.len(), 1604);
    assert_eq!(here.len(), upstream.len());
    for (index, (here, upstream)) in here.iter().zip(&upstream).enumerate() {
        assert!(here == upstream, "exchange {index} is not upstream's");
    }
}

/// A tamper hook that does what `hook` does, and counts in `changed` the
/// replies that it changed.
fn counting(
    mut hook: impl FnMut(&[u8], &mut [u8], Answer) -> Answer + 'static,
    changed: Rc<Cell<usize>>,
) -> impl FnMut(&[u8], &mut [u8], Answer) -> Answer + 'static {
    move |request: &[u8], response: &mut [u8], honest: Answer| {
        let before = response.to_vec();
        let answer = hook(request, response, honest);
        if *response != before[..] || answer != honest {
            changed.set(changed.get() + 1);
        }
        answer
    }
}

/// What upstream's own `test_tamper.c` writes on its standard error for
/// `scenario`, with upstream's VM and upstream's host: the errors of the
/// VM, in order. The test itself must pass.
fn upstreams_errors(programs: &Path, scenario: &str) -> String {
    execute(&programs.join("test_tamper"), &[scenario])
}

/// The `flip` scenario of upstream's `test_tamper.c`: one bit of the
/// first page is flipped. Upstream's VM refuses the page on its MAC, and
/// the guest does not run.
#[test]
fn upstreams_vm_refuses_a_flipped_page() {
    let Some(programs) = programs("upstreams_vm_refuses_a_flipped_page") else {
        return;
    };
    let (_, mut server) = allocation_server();
    let changed = Rc::new(Cell::new(0));
    server.set_tamper(counting(flip_first_page(), Rc::clone(&changed)));

    let run = run_vm(programs, server);

    // As upstream's test asks: the page is not fetched, and no exit
    // reaches the host.
    assert!(run.started, "{}", run.errors);
    assert_eq!(run.verdict, ERROR_FETCH);
    assert_eq!(run.server.exit_code(), None);
    assert!(run.server.sent().is_empty());
    assert_eq!(changed.get(), 1);
    // Refused by the MAC, as with upstream's host.
    assert!(run.errors.starts_with("invalid hmac\n"), "{}", run.errors);
    assert_eq!(run.errors, upstreams_errors(programs, "flip"));
    // The manifest and the page: the VM asked nothing after it.
    assert_eq!(run.exchanges.len(), 2);
}

/// The `replay` scenario of upstream's `test_tamper.c`: the first commit
/// of the first page of the heap is served again once the page has moved
/// on, with the honest proof of its current entry. The MAC is genuine:
/// upstream's VM refuses the page on the tree.
#[test]
fn upstreams_vm_refuses_a_replayed_page() {
    let Some(programs) = programs("upstreams_vm_refuses_a_replayed_page") else {
        return;
    };
    let (package, mut server) = allocation_server();
    // The first page of the heap, as in upstream's test.
    let target = package.build().manifest().bss;
    assert_eq!(target, 0x2_0100);
    let changed = Rc::new(Cell::new(0));
    server.set_tamper(counting(replay_first_commit(target), Rc::clone(&changed)));

    let run = run_vm(programs, server);

    assert!(run.started, "{}", run.errors);
    assert_eq!(run.verdict, ERROR_FETCH);
    assert_eq!(run.server.exit_code(), None);
    assert!(run.server.sent().is_empty());
    assert_eq!(changed.get(), 1);
    // Refused by the tree, not by the MAC, as with upstream's host.
    assert!(
        run.errors.starts_with("invalid iv (merkle proof)\n"),
        "{}",
        run.errors
    );
    assert_eq!(run.errors, upstreams_errors(programs, "replay"));
    // The stale page was the last thing that the VM asked for.
    let (last, _) = run.exchanges.last().unwrap();
    assert_eq!(
        Request::parse(last),
        Ok(Request::RequestPage { addr: target })
    );
}

/// The checked-in test data is what upstream's code generates: the files
/// of `host/testdata/` are those that `generate.sh` writes.
#[test]
fn the_test_data_is_what_upstream_generates() {
    let Some(programs) = programs("the_test_data_is_what_upstream_generates") else {
        return;
    };
    let fresh = programs.join("testdata");
    std::fs::create_dir_all(&fresh).unwrap();
    let vectors = programs.join("vectors");
    execute(&vectors, &["packages", fresh.to_str().unwrap()]);
    for id in ["alloc8k", "echo", "raw", "raw-odd", "upstream-only"] {
        let path = fresh.join(format!("trace-{id}.txt"));
        execute(&vectors, &["trace", id, path.to_str().unwrap()]);
    }

    let mut checked_in: Vec<_> = std::fs::read_dir(testdata())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".txt"))
        .collect();
    checked_in.sort();
    assert_eq!(checked_in.len(), 11);
    for name in &checked_in {
        let ours = std::fs::read(testdata().join(name)).unwrap();
        let theirs = std::fs::read(fresh.join(name)).unwrap();
        assert!(ours == theirs, "{name} is not what upstream generates");
    }
}

/// The run of `test_stream.c` in full, which is too large to check in:
/// upstream's VM against upstream's host with a heap of 100 KiB, every
/// exchange recorded, then given to the page server. Twice: with the
/// fixed random bytes of the test data, and with those of the system.
#[test]
fn a_full_size_run_is_upstreams_byte_for_byte() {
    let Some(programs) = programs("a_full_size_run_is_upstreams_byte_for_byte") else {
        return;
    };
    let package = PackageData::load(&testdata(), "alloc100k");
    let vectors = programs.join("vectors");

    let mut requests = Vec::new();
    for options in [&[][..], &["--os-random"][..]] {
        let path = programs.join("trace-alloc100k.txt");
        let mut arguments = vec!["trace", "alloc100k", path.to_str().unwrap()];
        arguments.extend_from_slice(options);
        execute(&vectors, &arguments);

        let trace = Trace::load(&path);
        assert_eq!(trace.verdict, Some(0));
        assert_eq!(trace.exchanges().count(), 1604);
        assert_eq!((trace.page_requests, trace.page_commits), (403, 1198));
        assert_eq!(trace.sent, 0x1683_3800_u32.to_le_bytes());

        let server = trace.replay(&package);

        assert_eq!(server.exit_code(), Some(0));
        // The page of data and the 400 pages of the heap.
        assert_eq!(server.tree().len(), 401);
        let commit = trace.exchanges().find(|(request, _)| request.len() > 6);
        requests.push(commit.unwrap().0.to_vec());
    }
    // The two runs did not have the same keys.
    assert_ne!(requests[0], requests[1]);
}
