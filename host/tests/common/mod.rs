// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What the integration tests share: the two dishonest hosts of upstream's
//! `vm/tests/streaming/test_tamper.c`, as tamper hooks, and the readers of
//! the test data of `host/testdata/`.

// Each test binary uses a part of this module.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::{Entry, ProofNode};
use vanadium_rs::wire::{PAGE_RESPONSE_SIZE, PageResponse, Request};
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::server::PageServer;

/// What a tamper hook is given, and what it returns.
pub type Answer = Result<usize, TransportError>;

/// The `flip` host: one flipped bit in the data of the first page that is
/// served. Upstream's `tamper_flip`.
///
/// The device must refuse the page on its MAC.
pub fn flip_first_page() -> impl FnMut(&[u8], &mut [u8], Answer) -> Answer {
    let mut done = false;
    move |request, response, honest| {
        let served = matches!(honest, Ok(len) if len >= PAGE_RESPONSE_SIZE);
        if let (Ok(Request::RequestPage { .. }), true, false) =
            (Request::parse(request), served, done)
        {
            response[0] ^= 0x01;
            done = true;
        }
        honest
    }
}

/// The `replay` host: it keeps the first commit of the page at `target`
/// (data, counter and MAC), and once the page has moved on, serves that
/// version in place of the current one, with the honest proof of the
/// current entry. Upstream's `tamper_replay`.
///
/// The MAC is genuine: the device must refuse the page on the tree.
pub fn replay_first_commit(target: u32) -> impl FnMut(&[u8], &mut [u8], Answer) -> Answer {
    let mut captured: Option<(Entry, [u8; PAGE_SIZE], [u8; 32])> = None;
    move |request, response, honest| {
        match Request::parse(request) {
            Ok(Request::CommitPage { entry, data, mac }) => {
                if entry.addr == target && captured.is_none() {
                    captured = Some((entry, *data, *mac));
                }
            }
            Ok(Request::RequestPage { addr }) if addr == target => {
                if let (Some((stale, data, mac)), Ok(len)) = (&captured, honest) {
                    let stale = PageResponse {
                        data,
                        counter: stale.counter,
                        mac,
                    };
                    return replace_stale_page(response, len, stale);
                }
            }
            _ => {}
        }
        honest
    }
}

/// Puts `stale` in place of the page of the reply `response[..len]` if
/// that page is at a later counter, and keeps the proof that follows it.
/// Returns the length of the reply.
fn replace_stale_page(response: &mut [u8], len: usize, stale: PageResponse<'_>) -> Answer {
    let Some(Ok((current, proof))) = response.get(..len).map(PageResponse::parse_writeable) else {
        return Ok(len);
    };
    if current.counter <= stale.counter {
        return Ok(len);
    }
    // The proof borrows the reply that is about to be written again.
    let proof: Vec<_> = proof.iter().map(|node| (node.side, *node.digest)).collect();
    let nodes = proof.iter().map(|(side, digest)| ProofNode {
        side: *side,
        digest,
    });
    stale
        .write_writeable(response, nodes)
        .map_err(|_| TransportError)
}

// ---------------------------------------------------------------------
// The test data of host/testdata/: see its README.md for the formats.
// ---------------------------------------------------------------------

/// The directory of the checked-in test data.
pub fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Bytes as the test data writes them: hexadecimal, a run of equal bytes
/// as `count*byte`, and the parts joined with `+`.
pub fn bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in text.split('+').filter(|part| !part.is_empty()) {
        if let Some((count, byte)) = part.split_once('*') {
            let count: usize = count.parse().expect("a count");
            let byte = u8::from_str_radix(byte, 16).expect("a byte");
            bytes.resize(bytes.len() + count, byte);
        } else {
            assert!(part.len().is_multiple_of(2), "an odd number of digits");
            for index in (0..part.len()).step_by(2) {
                let byte = u8::from_str_radix(&part[index..index + 2], 16);
                bytes.push(byte.expect("hexadecimal"));
            }
        }
    }
    bytes
}

/// An address or a size: eight hexadecimal digits.
fn word(text: &str) -> u32 {
    u32::from_str_radix(text, 16).expect("a 32-bit word in hexadecimal")
}

/// The lines `key: value` of a file, in order. Comments start with `#`.
pub struct Fields(Vec<(String, String)>);

impl Fields {
    pub fn parse(text: &str) -> Self {
        let lines = text.lines().filter(|line| !line.starts_with('#'));
        Self(
            lines
                .map(|line| {
                    let (key, value) = line.split_once(':').expect("a line `key: value`");
                    (key.to_owned(), value.trim().to_owned())
                })
                .collect(),
        )
    }

    /// The values of `key`, in order.
    pub fn all<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a str> + use<'a> {
        let key = key.to_owned();
        let fields = self.0.iter().filter(move |(k, _)| *k == key);
        fields.map(|(_, value)| value.as_str())
    }

    /// The value of `key`, if the file has it.
    pub fn find(&self, key: &str) -> Option<&str> {
        self.all(key).next()
    }

    /// The value of `key`, which the file has.
    pub fn get(&self, key: &str) -> &str {
        self.find(key).unwrap_or_else(|| panic!("no line `{key}:`"))
    }

    /// Cuts the fields in blocks that each start with a line `key:`.
    pub fn blocks(self, key: &str) -> Vec<Self> {
        let mut blocks: Vec<Self> = Vec::new();
        for field in self.0 {
            if field.0 == key {
                blocks.push(Self(Vec::new()));
            }
            blocks.last_mut().expect("a block").0.push(field);
        }
        blocks
    }
}

/// A specification, as upstream's `struct hsm_app_spec` had it.
pub struct SpecData {
    pub name: Option<String>,
    pub version: Option<String>,
    pub entry_point: u32,
    pub code_start: u32,
    pub code: Vec<u8>,
    pub data_start: u32,
    pub data: Vec<u8>,
    pub stack_start: u32,
    pub stack_end: u32,
    pub heap_size: u32,
}

impl SpecData {
    pub fn from_fields(fields: &Fields) -> Self {
        Self {
            name: fields.find("name").map(str::to_owned),
            version: fields.find("version").map(str::to_owned),
            entry_point: word(fields.get("entry_point")),
            code_start: word(fields.get("code_start")),
            code: bytes(fields.get("code")),
            data_start: word(fields.get("data_start")),
            data: bytes(fields.get("data")),
            stack_start: word(fields.get("stack_start")),
            stack_end: word(fields.get("stack_end")),
            heap_size: word(fields.get("heap_size")),
        }
    }

    /// The specification, for the packager.
    pub fn spec(&self) -> AppSpec<'_> {
        AppSpec {
            name: self.name.as_deref(),
            version: self.version.as_deref(),
            entry_point: self.entry_point,
            code_start: self.code_start,
            code: &self.code,
            data_start: self.data_start,
            data: &self.data,
            stack_start: self.stack_start,
            stack_end: self.stack_end,
            heap_size: self.heap_size,
        }
    }
}

/// A page of upstream's package: its address, its counter, whether it is
/// read-only, and its MAC.
#[derive(Debug, PartialEq, Eq)]
pub struct PageData {
    pub addr: u32,
    pub counter: u32,
    pub read_only: bool,
    pub mac: Vec<u8>,
}

/// A file `package-<id>.txt`: a specification, and what upstream's
/// `hsm_sim_create` made of it.
pub struct PackageData {
    pub spec: SpecData,
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
    pub app_hash: Vec<u8>,
    pub tree_root: Vec<u8>,
    pub tree_size: u32,
    pub pages: Vec<PageData>,
    pub entries: Vec<Entry>,
}

impl PackageData {
    /// The package `id` of the directory `dir`.
    pub fn load(dir: &Path, id: &str) -> Self {
        let fields = Fields::parse(&read(&dir.join(format!("package-{id}.txt"))));
        let pages = fields.all("page").map(|line| {
            let parts: Vec<&str> = line.split(' ').collect();
            let [addr, counter, kind, mac] = parts[..] else {
                panic!("a page is an address, a counter, ro or rw, and a MAC: {line}");
            };
            PageData {
                addr: word(addr),
                counter: counter.parse().expect("a counter"),
                read_only: match kind {
                    "ro" => true,
                    "rw" => false,
                    _ => panic!("ro or rw: {line}"),
                },
                mac: bytes(mac),
            }
        });
        let entries = fields.all("entry").map(|line| {
            let (addr, counter) = line.split_once(' ').expect("an address and a counter");
            Entry::new(word(addr), counter.parse().expect("a counter"))
        });
        Self {
            spec: SpecData::from_fields(&fields),
            manifest: bytes(fields.get("manifest")),
            signature: bytes(fields.get("signature")),
            app_hash: bytes(fields.get("app_hash")),
            tree_root: bytes(fields.get("tree_root")),
            tree_size: fields.get("tree_size").parse().expect("a size"),
            pages: pages.collect(),
            entries: entries.collect(),
        }
    }

    /// What the packager of the host crate makes of the specification.
    pub fn build(&self) -> Package {
        Package::build(&self.spec.spec()).expect("upstream accepts this specification")
    }
}

/// One step of a session with upstream's host.
pub enum Event {
    /// The host was given bytes for the guest to receive, and took the
    /// first `taken`.
    Feed { taken: usize, data: Vec<u8> },
    /// One exchange: the request, the size of the buffer for the reply,
    /// and upstream's reply, `None` for a transport error.
    Exchange {
        note: String,
        capacity: usize,
        request: Vec<u8>,
        response: Option<Vec<u8>>,
    },
}

/// A file `trace-<id>.txt`: a session with upstream's host, and the state
/// of that host at the end.
pub struct Trace {
    /// The package that the host served.
    pub package: String,
    pub events: Vec<Event>,
    /// What `stream_run_app` returned, if upstream's VM made the requests.
    pub verdict: Option<i32>,
    pub exit: Option<u32>,
    pub sent: Vec<u8>,
    pub page_requests: u64,
    pub page_commits: u64,
}

impl Trace {
    pub fn load(path: &Path) -> Self {
        let text = read(path);
        let mut events = Vec::new();
        let mut fields = String::new();
        let mut note = String::new();
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            if let Some(request) = line.strip_prefix('>') {
                let request = request.trim();
                let (capacity, request) = request.split_once(' ').unwrap_or((request, ""));
                events.push(Event::Exchange {
                    note: core::mem::take(&mut note),
                    capacity: capacity.parse().expect("the size of a buffer"),
                    request: bytes(request),
                    response: None,
                });
            } else if let Some(reply) = line.strip_prefix('<') {
                let Some(Event::Exchange { response, .. }) = events.last_mut() else {
                    panic!("a reply without a request");
                };
                let reply = reply.trim();
                *response = (reply != "!").then(|| bytes(reply));
            } else if let Some(text) = line.strip_prefix("note: ") {
                note = text.to_owned();
            } else if let Some(feed) = line.strip_prefix("feed: ") {
                let (taken, data) = feed.split_once(' ').expect("a count and bytes");
                events.push(Event::Feed {
                    taken: taken.parse().expect("a count"),
                    data: bytes(data),
                });
            } else {
                fields.push_str(line);
                fields.push('\n');
            }
        }
        let fields = Fields::parse(&fields);
        let number = |key| fields.get(key).parse().expect("a count");
        Self {
            package: fields.get("package").to_owned(),
            events,
            verdict: fields
                .find("verdict")
                .map(|verdict| verdict.parse().expect("a verdict")),
            exit: match fields.get("exit") {
                "none" => None,
                code => Some(code.parse().expect("an exit code")),
            },
            sent: bytes(fields.get("sent")),
            page_requests: number("page_requests"),
            page_commits: number("page_commits"),
        }
    }

    /// The exchanges of the session.
    pub fn exchanges(&self) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
        self.events.iter().filter_map(|event| match event {
            Event::Exchange {
                request, response, ..
            } => Some((request.as_slice(), response.as_deref())),
            Event::Feed { .. } => None,
        })
    }

    /// Gives the session to a server built here from the same
    /// specification: every reply must be upstream's, byte for byte, and
    /// so must the state at the end. Returns the server.
    pub fn replay(&self, package: &PackageData) -> PageServer {
        let mut server = PageServer::new(package.build());
        for (index, event) in self.events.iter().enumerate() {
            match event {
                Event::Feed { taken, data } => {
                    assert_eq!(server.feed(data), *taken, "event {index}: bytes taken");
                }
                Event::Exchange {
                    note,
                    capacity,
                    request,
                    response,
                } => {
                    let mut buffer = vec![0xa5; *capacity];
                    let answer = server.handle(request, &mut buffer);
                    let reply = answer.ok().map(|len| &buffer[..len]);
                    assert!(
                        reply == response.as_deref(),
                        "event {index} ({note}): request {}\n  upstream: {}\n  here:     {}",
                        hex(request),
                        response.as_deref().map_or("refused".into(), hex),
                        reply.map_or("refused".into(), hex),
                    );
                }
            }
        }
        assert_eq!(server.exit_code(), self.exit, "exit code");
        assert_eq!(server.sent(), self.sent, "what the guest sent");
        assert_eq!(server.page_requests(), self.page_requests, "page requests");
        assert_eq!(server.page_commits(), self.page_commits, "page commits");
        server
    }
}

/// Bytes in hexadecimal, for a message.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
