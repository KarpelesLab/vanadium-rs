// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The wire format: every parser of `vanadium_rs::wire` and
//! `vanadium_rs::proof` on arbitrary bytes, and every builder on arbitrary
//! fields.
//!
//! # What is checked
//!
//! * No parser panics, whatever the bytes and their length.
//! * A parser accepts exactly what its documentation says, and refuses
//!   the rest with the documented error. The target decides this on its
//!   own, from the lengths and the count byte, before it asks the parser.
//! * What parses is serialized again to the same bytes. One format has
//!   two spellings: the side of a node of a proof, where any byte but `L`
//!   means right. There the bytes that come back are the input with those
//!   sides spelled `R`, and they parse to the same value.
//! * A request that the host-side parser accepts is, byte for byte, what
//!   the device-side builder makes of its fields, and what a builder makes
//!   parses to the fields it was given.
//! * A builder refuses a buffer that is too small, a send that is too
//!   long and a proof of more than 32 nodes, with the documented error,
//!   and writes nothing past what it returns.
//!
//! # The input
//!
//! The bytes are given as they are to every parser: the fuzzer finds the
//! lengths and the commands. The builders take their fields from the
//! start of the same bytes.
//!
//! A proof of 33 nodes is 1090 bytes that a mutation does not write by
//! chance. The start of the input is also read as a count and a few
//! flags, from which the replies that carry a proof are made at each
//! length around the right one, and given to their parsers.

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::proof::{
    Entry, MAX_PROOF_NODES, MAX_PROOF_SIZE, PROOF_NODE_SIZE, Proof, ProofNode, Side,
};
use vanadium_rs::wire::{
    COMMIT_REQUEST_SIZE, Command, CommitRequest, EXIT_REQUEST_SIZE, FATAL_REQUEST_SIZE,
    MANIFEST_REQUEST_SIZE, MANIFEST_SIZE, MAX_REQUEST_SIZE, MAX_RESPONSE_SIZE, Manifest,
    PAGE_REQUEST_SIZE, PAGE_RESPONSE_SIZE, PageResponse, RECV_REQUEST_SIZE, Request, SEND_MAX_SIZE,
    SEND_REQUEST_HEADER_SIZE, SEND_REQUEST_MAX_SIZE, Section, SectionId, SendRequest, WireError,
    exit_request, fatal_request, manifest_request, page_request, parse_commit_response,
    parse_empty_response, parse_recv_response, recv_request, write_commit_response,
    write_recv_response,
};

use crate::input::{Input, filler};
use crate::tamper::spelled;

/// The little-endian word at `at`.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// A section, read from where the layout of the manifest puts it.
fn section(bytes: &[u8], at: usize) -> Section {
    Section::new(word(bytes, at), word(bytes, at + 4))
}

/// Is `bytes` a proof as it is framed: a count of at most 32, and exactly
/// that many nodes?
fn framed_proof(bytes: &[u8]) -> bool {
    match bytes.split_first() {
        Some((&count, nodes)) => {
            usize::from(count) <= MAX_PROOF_NODES
                && nodes.len() == usize::from(count) * PROOF_NODE_SIZE
        }
        None => false,
    }
}

/// The nodes of a proof, as the documentation reads them from `bytes`:
/// a side byte, where `L` is left and anything else is right, and a
/// digest.
fn nodes_of(bytes: &[u8]) -> Vec<(Side, [u8; 32])> {
    let (nodes, _) = bytes.as_chunks::<PROOF_NODE_SIZE>();
    let read = |node: &[u8; PROOF_NODE_SIZE]| {
        let side = if node[0] == b'L' {
            Side::Left
        } else {
            Side::Right
        };
        (side, node[1..].try_into().expect("a digest"))
    };
    nodes.iter().map(read).collect()
}

fn check_proof(proof: &Proof<'_>, nodes: &[u8]) {
    let expected = nodes_of(nodes);
    assert_eq!(proof.len(), expected.len());
    assert_eq!(proof.is_empty(), expected.is_empty());
    let read: Vec<(Side, [u8; 32])> = proof.iter().map(|node| (node.side, *node.digest)).collect();
    assert_eq!(read, expected);
    for index in 0..expected.len() + 2 {
        let node = proof.get(index).map(|node| (node.side, *node.digest));
        assert_eq!(node, expected.get(index).copied());
    }
    assert_eq!(proof.get(usize::MAX), None);

    // Split anywhere: every node is on one side, in order.
    for mid in (0..expected.len() + 2).chain([usize::MAX]) {
        match proof.split_at(mid) {
            Some((low, high)) => {
                assert!(mid <= expected.len());
                assert_eq!((low.len(), high.len()), (mid, expected.len() - mid));
                assert!(low.iter().chain(high.iter()).eq(proof.iter()));
            }
            None => assert!(mid > expected.len()),
        }
    }
}

fn proofs(bytes: &[u8]) {
    match Proof::parse(bytes) {
        Ok(proof) => {
            assert!(framed_proof(bytes));
            check_proof(&proof, &bytes[1..]);
        }
        Err(_) => assert!(!framed_proof(bytes)),
    }
    // The nodes alone, without their count.
    let whole = bytes.len().is_multiple_of(PROOF_NODE_SIZE)
        && bytes.len() / PROOF_NODE_SIZE <= MAX_PROOF_NODES;
    match Proof::new(bytes) {
        Ok(proof) => {
            assert!(whole);
            check_proof(&proof, bytes);
        }
        Err(_) => assert!(!whole),
    }
    assert!(Proof::EMPTY.is_empty());

    if let Some(entry) = bytes.first_chunk::<8>() {
        let parsed = Entry::from_bytes(*entry);
        assert_eq!(parsed, Entry::new(word(entry, 0), word(entry, 4)));
        assert_eq!(parsed.to_bytes(), *entry);
        assert_eq!(section(entry, 0).to_bytes(), *entry);
    }
}

fn manifest(bytes: &[u8]) {
    let manifest = match Manifest::parse(bytes) {
        Ok(manifest) => manifest,
        Err(error) => {
            assert_eq!(error, WireError::Length);
            assert_ne!(bytes.len(), MANIFEST_SIZE);
            return;
        }
    };
    assert_eq!(bytes.len(), MANIFEST_SIZE);
    // Each field is where upstream's struct has it.
    assert_eq!(manifest.manifest_version, word(bytes, 0));
    assert_eq!(manifest.name, bytes[4..36]);
    assert_eq!(manifest.version, bytes[36..52]);
    assert_eq!(manifest.app_hash, bytes[52..84]);
    assert_eq!(manifest.pc, word(bytes, 84));
    assert_eq!(manifest.bss, word(bytes, 88));
    assert_eq!(manifest.code, section(bytes, 92));
    assert_eq!(manifest.stack, section(bytes, 100));
    assert_eq!(manifest.data, section(bytes, 108));
    assert_eq!(manifest.tree_root, bytes[116..148]);
    assert_eq!(manifest.tree_size, word(bytes, 148));
    let last = Entry::new(word(bytes, 152), word(bytes, 156));
    assert_eq!(manifest.last_entry, last);
    let sections = [manifest.code, manifest.stack, manifest.data];
    for (id, section) in SectionId::ALL.into_iter().zip(sections) {
        assert_eq!(manifest.section(id), section);
    }

    // One spelling.
    assert_eq!(manifest.to_bytes(), bytes);
    assert_eq!(Manifest::parse(&manifest.to_bytes()), Ok(manifest.clone()));
    let mut out = [0x5a; MANIFEST_SIZE + 8];
    assert_eq!(manifest.write(&mut out), Ok(MANIFEST_SIZE));
    assert_eq!(out[..MANIFEST_SIZE], *bytes);
    assert_eq!(out[MANIFEST_SIZE..], [0x5a; 8]);
    let short = &mut out[..MANIFEST_SIZE - 1];
    assert_eq!(manifest.write(short), Err(WireError::Buffer));
}

/// Whether `bytes` is a request, decided from the table of the protocol:
/// the command, then the exact length of its request.
pub fn expected_request(bytes: &[u8]) -> Result<Command, WireError> {
    let Some(id) = bytes.first_chunk::<2>() else {
        return Err(WireError::Length);
    };
    let command = match u16::from_le_bytes(*id) {
        0x6101 => Command::RequestPage,
        0x6201 => Command::CommitPage,
        0x6301 => Command::SendBuffer,
        0x6401 => Command::RecvBuffer,
        0x6501 => Command::Exit,
        0x6601 => Command::Fatal,
        0x6701 => Command::RequestManifest,
        _ => return Err(WireError::Command),
    };
    let length = match command {
        Command::RequestPage | Command::Exit => 6,
        Command::CommitPage => 2 + 8 + PAGE_SIZE + 32,
        Command::RecvBuffer => 4,
        Command::Fatal | Command::RequestManifest => 2,
        Command::SendBuffer => {
            // The size that the request announces is the size it has.
            let announced = match bytes.len() {
                0..6 => return Err(WireError::Length),
                _ => word(bytes, 2) as usize,
            };
            let carried = bytes.len() - 6;
            if carried > SEND_MAX_SIZE || announced != carried {
                return Err(WireError::Length);
            }
            bytes.len()
        }
        _ => unreachable!("a command that the table above does not have"),
    };
    if bytes.len() != length {
        return Err(WireError::Length);
    }
    Ok(command)
}

/// `request` as the device builds it.
fn built(request: &Request<'_>) -> Vec<u8> {
    match *request {
        Request::RequestPage { addr } => page_request(addr).to_vec(),
        Request::CommitPage { entry, data, mac } => {
            let mut buf = [0; COMMIT_REQUEST_SIZE];
            let mut commit = CommitRequest::new(&mut buf, entry).expect("the size of a commit");
            *commit.data_mut() = *data;
            *commit.mac_mut() = *mac;
            buf.to_vec()
        }
        Request::SendBuffer { data } => {
            let mut buf = [0; SEND_REQUEST_MAX_SIZE];
            let mut send = SendRequest::new(&mut buf, data.len()).expect("a send that parsed");
            send.push(data).expect("the size that was announced");
            send.finish().expect("a complete send").to_vec()
        }
        Request::RecvBuffer { max_size } => recv_request(max_size).to_vec(),
        Request::Exit { code } => exit_request(code).to_vec(),
        Request::Fatal => fatal_request().to_vec(),
        Request::RequestManifest => manifest_request().to_vec(),
        _ => unreachable!("a request that the table of the protocol does not have"),
    }
}

fn request(bytes: &[u8]) {
    let expected = expected_request(bytes);
    let parsed = Request::parse(bytes);
    assert_eq!(parsed.map(|request| request.command()), expected);
    let Ok(request) = parsed else {
        return;
    };
    assert!(bytes.len() <= MAX_REQUEST_SIZE);
    assert_eq!(request.command().to_bytes(), bytes[..2]);
    // The builders of the device give these bytes for these fields.
    assert_eq!(built(&request), bytes);
    match request {
        Request::RequestPage { addr } => assert_eq!(addr, word(bytes, 2)),
        Request::CommitPage { entry, data, mac } => {
            assert_eq!(entry, Entry::new(word(bytes, 2), word(bytes, 6)));
            assert_eq!(data[..], bytes[10..10 + PAGE_SIZE]);
            assert_eq!(mac[..], bytes[10 + PAGE_SIZE..]);
        }
        Request::SendBuffer { data } => assert_eq!(data, &bytes[6..]),
        Request::RecvBuffer { max_size } => {
            assert_eq!(max_size.to_le_bytes(), bytes[2..]);
        }
        Request::Exit { code } => assert_eq!(code, word(bytes, 2)),
        Request::Fatal | Request::RequestManifest => {}
        _ => unreachable!("a request that the table of the protocol does not have"),
    }
}

fn check_page(page: &PageResponse<'_>, bytes: &[u8]) {
    assert_eq!(page.data[..], bytes[..PAGE_SIZE]);
    assert_eq!(page.counter, word(bytes, PAGE_SIZE));
    assert_eq!(page.mac[..], bytes[PAGE_SIZE + 4..PAGE_RESPONSE_SIZE]);
    let addr = word(bytes, 0);
    assert_eq!(page.entry(addr), Entry::new(addr, page.counter));
}

fn page_responses(bytes: &[u8]) {
    // A page of the code: the page, and nothing else.
    match PageResponse::parse_read_only(bytes) {
        Ok(page) => {
            assert_eq!(bytes.len(), PAGE_RESPONSE_SIZE);
            check_page(&page, bytes);
            let mut out = [0x5a; PAGE_RESPONSE_SIZE + 8];
            assert_eq!(page.write_read_only(&mut out), Ok(PAGE_RESPONSE_SIZE));
            assert_eq!(out[..PAGE_RESPONSE_SIZE], *bytes);
            assert_eq!(out[PAGE_RESPONSE_SIZE..], [0x5a; 8]);
            let short = &mut out[..PAGE_RESPONSE_SIZE - 1];
            assert_eq!(page.write_read_only(short), Err(WireError::Buffer));
        }
        Err(error) => {
            assert_eq!(error, WireError::Length);
            assert_ne!(bytes.len(), PAGE_RESPONSE_SIZE);
        }
    }

    // A writeable page: the page, then a proof.
    let expected = match bytes.split_at_checked(PAGE_RESPONSE_SIZE) {
        None => Err(WireError::Length),
        Some((_, proof)) if !framed_proof(proof) => Err(WireError::Proof),
        Some(_) => Ok(()),
    };
    let parsed = PageResponse::parse_writeable(bytes);
    assert_eq!(parsed.map(drop), expected);
    let Ok((page, proof)) = parsed else {
        return;
    };
    check_page(&page, bytes);
    check_proof(&proof, &bytes[PAGE_RESPONSE_SIZE + 1..]);

    // Written again: the same bytes, the sides spelled `L` or `R`.
    let mut out = [0x5a; MAX_RESPONSE_SIZE];
    let len = page.write_writeable(&mut out, proof.iter());
    assert_eq!(len, Ok(bytes.len()));
    assert_eq!(out[..bytes.len()], spelled(bytes, PAGE_RESPONSE_SIZE));
    assert!(out[bytes.len()..].iter().all(|byte| *byte == 0x5a));
    let again = PageResponse::parse_writeable(&out[..bytes.len()]).expect("what was written");
    assert_eq!(again.0, page);
    assert!(again.1.iter().eq(proof.iter()));
    let short = &mut out[..bytes.len() - 1];
    let refused = page.write_writeable(short, proof.iter());
    assert_eq!(refused, Err(WireError::Buffer));
}

fn other_responses(bytes: &[u8]) {
    // The reply to a commit: a proof.
    let parsed = parse_commit_response(bytes);
    match &parsed {
        Ok(proof) => {
            assert!(framed_proof(bytes));
            check_proof(proof, &bytes[1..]);
            let mut out = [0x5a; MAX_PROOF_SIZE];
            let len = write_commit_response(&mut out, proof.iter());
            assert_eq!(len, Ok(bytes.len()));
            assert_eq!(out[..bytes.len()], spelled(bytes, 0));
            let again = parse_commit_response(&out[..bytes.len()]).expect("what was written");
            assert!(again.iter().eq(proof.iter()));
            let short = &mut out[..bytes.len() - 1];
            let refused = write_commit_response(short, proof.iter());
            assert_eq!(refused, Err(WireError::Buffer));
        }
        Err(error) => {
            assert_eq!(*error, WireError::Proof);
            assert!(!framed_proof(bytes));
        }
    }

    // The reply to a receive: at most what was asked for.
    let len = bytes.len();
    let asked = [
        0,
        1,
        len.saturating_sub(1),
        len,
        len + 1,
        usize::from(u16::MAX),
    ];
    for max in asked.into_iter().filter_map(|max| u16::try_from(max).ok()) {
        let fits = len <= usize::from(max);
        let expected = fits.then_some(bytes).ok_or(WireError::Length);
        assert_eq!(parse_recv_response(bytes, max), expected);
        let mut out = vec![0x5a; len + 4];
        let written = write_recv_response(&mut out, bytes, max);
        assert_eq!(written, expected.map(<[u8]>::len));
        if fits {
            assert_eq!(out[..len], *bytes);
            assert_eq!(out[len..], [0x5a; 4]);
            if len > 0 {
                let short = &mut out[..len - 1];
                let refused = write_recv_response(short, bytes, max);
                assert_eq!(refused, Err(WireError::Buffer));
            }
        }
    }

    // The reply to a send, to an exit and to a fatal request: nothing.
    let expected = bytes.is_empty().then_some(()).ok_or(WireError::Length);
    assert_eq!(parse_empty_response(bytes), expected);
}

/// The builders of the device, on fields that the input gives, and the
/// host-side parser on what they build.
fn requests(input: &mut Input<'_>) -> Option<()> {
    let addr = input.u32()?;
    let counter = input.u32()?;
    assert_eq!(
        Request::parse(&page_request(addr)),
        Ok(Request::RequestPage { addr })
    );
    assert_eq!(
        Request::parse(&exit_request(counter)),
        Ok(Request::Exit { code: counter })
    );
    assert_eq!(Request::parse(&fatal_request()), Ok(Request::Fatal));
    assert_eq!(
        Request::parse(&manifest_request()),
        Ok(Request::RequestManifest)
    );
    let max_size = addr as u16;
    assert_eq!(
        Request::parse(&recv_request(max_size)),
        Ok(Request::RecvBuffer { max_size })
    );
    assert_eq!(page_request(addr).len(), PAGE_REQUEST_SIZE);
    assert_eq!(exit_request(counter).len(), EXIT_REQUEST_SIZE);
    assert_eq!(recv_request(max_size).len(), RECV_REQUEST_SIZE);
    assert_eq!(fatal_request().len(), FATAL_REQUEST_SIZE);
    assert_eq!(manifest_request().len(), MANIFEST_REQUEST_SIZE);

    // A command is its identifier, and nothing else is one.
    let id = input.u16()?;
    match Command::from_id(id) {
        Some(command) => {
            assert_eq!(command.id(), id);
            assert_eq!(command.to_bytes(), id.to_le_bytes());
            assert!(Command::ALL.contains(&command));
        }
        None => assert!(Command::ALL.iter().all(|command| command.id() != id)),
    }

    // A commit, in a buffer of the right size or of another one.
    let entry = Entry::new(addr, counter);
    let size = match input.u8()? {
        0..0xc0 => COMMIT_REQUEST_SIZE,
        other => COMMIT_REQUEST_SIZE - 0xe0 + usize::from(other),
    };
    let mut buf = vec![0x5a; size];
    match CommitRequest::new(&mut buf, entry) {
        Ok(mut commit) => {
            assert_eq!(size, COMMIT_REQUEST_SIZE);
            // The data and the MAC are the caller's to fill.
            assert_eq!(*commit.data_mut(), [0x5a; PAGE_SIZE]);
            assert_eq!(*commit.mac_mut(), [0x5a; 32]);
            let data: [u8; PAGE_SIZE] = filler(u64::from(addr), PAGE_SIZE)
                .try_into()
                .expect("a page");
            let mac: [u8; 32] = filler(u64::from(counter), 32).try_into().expect("a MAC");
            *commit.data_mut() = data;
            *commit.mac_mut() = mac;
            let covered = commit.mac_input().concat();
            assert_eq!(covered, [&data[..], &entry.to_bytes()].concat());
            let expected = Request::CommitPage {
                entry,
                data: &data,
                mac: &mac,
            };
            assert_eq!(Request::parse(&buf), Ok(expected));
        }
        Err(error) => {
            assert_eq!(error, WireError::Buffer);
            assert_ne!(size, COMMIT_REQUEST_SIZE);
            assert!(buf.iter().all(|byte| *byte == 0x5a), "a refusal that wrote");
        }
    }

    // A send of `size` bytes, pushed in pieces, in a buffer that may be
    // too small.
    let size = usize::from(input.u16()?) % 700;
    let room = match input.u8()? {
        0..0xc0 => SEND_REQUEST_MAX_SIZE,
        other => (SEND_REQUEST_HEADER_SIZE + size + usize::from(other)).saturating_sub(0xe0),
    };
    let mut buf = vec![0x5a; room];
    let bytes = filler(u64::from(addr) ^ 0x73, size);
    let mut send = match SendRequest::new(&mut buf, size) {
        Ok(send) => {
            assert!(size <= SEND_MAX_SIZE && SEND_REQUEST_HEADER_SIZE + size <= room);
            send
        }
        Err(WireError::Length) => {
            assert!(size > SEND_MAX_SIZE);
            return Some(());
        }
        Err(error) => {
            assert_eq!(error, WireError::Buffer);
            assert!(SEND_REQUEST_HEADER_SIZE + size > room);
            return Some(());
        }
    };
    let mut pushed = 0;
    while send.remaining() > 0 {
        assert_eq!(send.remaining(), size - pushed);
        let Some(piece) = input.u8() else {
            // Not all of it was pushed: the request is not complete.
            assert_eq!(send.finish(), Err(WireError::Length));
            return Some(());
        };
        let piece = usize::from(piece);
        match bytes.get(pushed..pushed + piece) {
            Some(piece) => {
                assert_eq!(send.push(piece), Ok(()));
                pushed += piece.len();
            }
            // More than was announced: refused, and nothing is appended.
            None => {
                let more = vec![0xee; piece];
                assert_eq!(send.push(&more), Err(WireError::Length));
                assert_eq!(send.remaining(), size - pushed);
            }
        }
    }
    assert_eq!(send.push(&[1]), Err(WireError::Length));
    assert_eq!(send.push(&[]), Ok(()));
    let request = send.finish().expect("a complete send");
    assert_eq!(request.len(), SEND_REQUEST_HEADER_SIZE + size);
    assert_eq!(
        Request::parse(request),
        Ok(Request::SendBuffer { data: &bytes })
    );
    assert!(
        buf[SEND_REQUEST_HEADER_SIZE + size..]
            .iter()
            .all(|byte| *byte == 0x5a)
    );
    Some(())
}

/// The builders of the host, on a page and nodes that the input gives,
/// and the device-side parsers on what they build.
fn responses(input: &mut Input<'_>) -> Option<()> {
    let seed = input.u32()?;
    let counter = input.u32()?;
    let count = usize::from(input.u8()?) % 40;
    let room = usize::from(input.u16()?);
    let data: [u8; PAGE_SIZE] = filler(u64::from(seed), PAGE_SIZE)
        .try_into()
        .expect("a page");
    let mac: [u8; 32] = filler(u64::from(seed) ^ 0x6d, 32)
        .try_into()
        .expect("a MAC");
    let digests = filler(u64::from(seed) ^ 0x70, 32 * count);
    let (digests, _) = digests.as_chunks::<32>();
    let sides = input.up_to(count);
    let nodes = digests.iter().enumerate().map(|(index, digest)| ProofNode {
        side: match sides.get(index).is_some_and(|side| side & 1 == 1) {
            true => Side::Left,
            false => Side::Right,
        },
        digest,
    });
    let nodes: Vec<ProofNode<'_>> = nodes.collect();
    let page = PageResponse {
        data: &data,
        counter,
        mac: &mac,
    };

    // In a buffer that is large enough for anything, then in one of
    // `room` bytes.
    let mut out = [0x5a; MAX_RESPONSE_SIZE + 64];
    for room in [out.len(), room.min(out.len())] {
        let out = &mut out[..room];
        out.fill(0x5a);
        let size = PAGE_RESPONSE_SIZE + 1 + count * PROOF_NODE_SIZE;
        match page.write_writeable(out, nodes.iter().copied()) {
            Ok(len) => {
                assert!(count <= MAX_PROOF_NODES && size <= room);
                assert_eq!(len, size);
                let (parsed, proof) = PageResponse::parse_writeable(&out[..len]).expect("built");
                assert_eq!(parsed, page);
                assert!(proof.iter().eq(nodes.iter().copied()));
                assert!(out[len..].iter().all(|byte| *byte == 0x5a));
            }
            // More nodes than a proof has: refused, as is a buffer that
            // is too small, whichever is found first.
            Err(WireError::Proof) => assert!(count > MAX_PROOF_NODES),
            Err(error) => {
                assert_eq!(error, WireError::Buffer);
                assert!(size > room);
            }
        }
        let size = 1 + count * PROOF_NODE_SIZE;
        match write_commit_response(out, nodes.iter().copied()) {
            Ok(len) => {
                assert!(count <= MAX_PROOF_NODES && size <= room);
                assert_eq!(len, size);
                let proof = parse_commit_response(&out[..len]).expect("built");
                assert!(proof.iter().eq(nodes.iter().copied()));
            }
            Err(WireError::Proof) => assert!(count > MAX_PROOF_NODES),
            Err(error) => {
                assert_eq!(error, WireError::Buffer);
                assert!(size > room);
            }
        }
    }
    Some(())
}

/// The replies that carry a proof, made from a count that the input
/// gives: that many nodes, or some bytes less or more, behind a count
/// byte that says so or says otherwise.
fn framed(input: &mut Input<'_>) -> Option<()> {
    let count = input.u8()?;
    let [length, said, seed] = input.array()?;
    let nodes = usize::from(count) * PROOF_NODE_SIZE;
    let len = match length % 8 {
        0..4 => nodes,
        4 => nodes.saturating_sub(1),
        5 => nodes + 1,
        6 => nodes.saturating_sub(PROOF_NODE_SIZE),
        _ => nodes + PROOF_NODE_SIZE,
    };
    let said = match said % 4 {
        0..3 => count,
        _ => said,
    };
    let proof = [vec![said], filler(u64::from(seed), len)].concat();
    proofs(&proof);
    proofs(&proof[1..]);
    other_responses(&proof);
    let page = [filler(u64::from(seed) ^ 0x70, PAGE_RESPONSE_SIZE), proof].concat();
    page_responses(&page);
    Some(())
}

/// The target: see the [module documentation](self).
pub fn run(data: &[u8]) {
    manifest(data);
    request(data);
    page_responses(data);
    other_responses(data);
    proofs(data);
    let mut input = Input::new(data);
    let _ = requests(&mut input);
    let mut input = Input::new(data);
    let _ = responses(&mut input);
    let mut input = Input::new(data);
    let _ = framed(&mut input);
}
