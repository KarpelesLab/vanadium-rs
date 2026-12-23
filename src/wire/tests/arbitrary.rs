// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary input: every parser accepts or refuses any bytes of any
//! length, without a panic, and accepts no message of a wrong length.
//!
//! The inputs come from a fixed seed, so that a failure can be reproduced.

use super::*;

/// A small deterministic generator (xorshift), so that a failure can be
/// reproduced.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        ((self.next() >> 16) % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 24) as u8).collect()
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// Which parsers accepted an input.
#[derive(Default, Debug, PartialEq, Eq)]
struct Accepted {
    manifest: usize,
    read_only: usize,
    writeable: usize,
    commit_response: usize,
    recv_response: usize,
    empty_response: usize,
    request: usize,
}

impl Accepted {
    fn add(&mut self, other: &Accepted) {
        self.manifest += other.manifest;
        self.read_only += other.read_only;
        self.writeable += other.writeable;
        self.commit_response += other.commit_response;
        self.recv_response += other.recv_response;
        self.empty_response += other.empty_response;
        self.request += other.request;
    }
}

/// Whether `bytes` is a count byte and exactly that many proof nodes, at
/// most 32: written from the layout, without the parser.
fn is_a_proof(bytes: &[u8]) -> bool {
    match bytes.split_first() {
        Some((&count, nodes)) => count <= 32 && nodes.len() == usize::from(count) * 33,
        None => false,
    }
}

/// `proof` with its side bytes as the builders write them: `R` for any
/// byte that is not `L`.
fn canonical_proof(proof: &[u8]) -> Vec<u8> {
    let mut proof = proof.to_vec();
    for node in proof[1..].chunks_mut(PROOF_NODE_SIZE) {
        if node[0] != b'L' {
            node[0] = b'R';
        }
    }
    proof
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Gives `bytes` to every parser. Each must accept it exactly when a model
/// written from the layout says so, must refuse it with the right error
/// otherwise, and must give values that are the bytes at their offsets
/// and that build back into `bytes`.
fn check_every_parser(bytes: &[u8], max_size: u16) -> Accepted {
    let len = bytes.len();
    let mut accepted = Accepted::default();

    // The manifest.
    match Manifest::parse(bytes) {
        Ok(manifest) => {
            assert_eq!(len, 160);
            assert_eq!(manifest.to_bytes(), bytes);
            assert_eq!(manifest.manifest_version, u32_at(bytes, 0));
            assert_eq!(manifest.name, bytes[4..36]);
            assert_eq!(manifest.version, bytes[36..52]);
            assert_eq!(manifest.app_hash, bytes[52..84]);
            assert_eq!(manifest.pc, u32_at(bytes, 84));
            assert_eq!(manifest.bss, u32_at(bytes, 88));
            assert_eq!(manifest.code.start, u32_at(bytes, 92));
            assert_eq!(manifest.code.end, u32_at(bytes, 96));
            assert_eq!(manifest.stack.start, u32_at(bytes, 100));
            assert_eq!(manifest.stack.end, u32_at(bytes, 104));
            assert_eq!(manifest.data.start, u32_at(bytes, 108));
            assert_eq!(manifest.data.end, u32_at(bytes, 112));
            assert_eq!(manifest.tree_root, bytes[116..148]);
            assert_eq!(manifest.tree_size, u32_at(bytes, 148));
            assert_eq!(manifest.last_entry.addr, u32_at(bytes, 152));
            assert_eq!(manifest.last_entry.counter, u32_at(bytes, 156));
            accepted.manifest = 1;
        }
        Err(error) => {
            assert_ne!(len, 160);
            assert_eq!(error, WireError::Length);
        }
    }

    // The page of a read-only section.
    match PageResponse::parse_read_only(bytes) {
        Ok(page) => {
            assert_eq!(len, 292);
            assert_eq!(page.data, &bytes[..256]);
            assert_eq!(page.counter, u32_at(bytes, 256));
            assert_eq!(page.mac, &bytes[260..292]);
            assert_eq!(build_read_only(&page), bytes);
            accepted.read_only = 1;
        }
        Err(error) => {
            assert_ne!(len, 292);
            assert_eq!(error, WireError::Length);
        }
    }

    // The page of a writeable section.
    match PageResponse::parse_writeable(bytes) {
        Ok((page, proof)) => {
            assert!(len >= 293 && is_a_proof(&bytes[292..]));
            assert_eq!(page.data, &bytes[..256]);
            assert_eq!(page.counter, u32_at(bytes, 256));
            assert_eq!(page.mac, &bytes[260..292]);
            assert_eq!(proof.len(), usize::from(bytes[292]));
            for (index, node) in proof.iter().enumerate() {
                let at = 293 + index * 33;
                assert_eq!(node.side == Side::Left, bytes[at] == b'L');
                assert_eq!(node.digest, &bytes[at + 1..at + 33]);
            }
            let mut expected = bytes[..292].to_vec();
            expected.extend(canonical_proof(&bytes[292..]));
            assert_eq!(build_writeable(&page, proof), expected);
            accepted.writeable = 1;
        }
        Err(WireError::Length) => assert!(len < 292),
        Err(WireError::Proof) => assert!(len >= 292 && !is_a_proof(&bytes[292..])),
        Err(error) => panic!("{error:?}"),
    }

    // The reply to a commit.
    match parse_commit_response(bytes) {
        Ok(proof) => {
            assert!(is_a_proof(bytes));
            assert_eq!(proof.len(), usize::from(bytes[0]));
            for (index, node) in proof.iter().enumerate() {
                let at = 1 + index * 33;
                assert_eq!(node.side == Side::Left, bytes[at] == b'L');
                assert_eq!(node.digest, &bytes[at + 1..at + 33]);
            }
            assert_eq!(build_commit_response(proof), canonical_proof(bytes));
            accepted.commit_response = 1;
        }
        Err(error) => {
            assert!(!is_a_proof(bytes));
            assert_eq!(error, WireError::Proof);
        }
    }

    // The reply to a receive.
    match parse_recv_response(bytes, max_size) {
        Ok(data) => {
            assert!(len <= usize::from(max_size));
            assert_eq!(data, bytes);
            let mut out = vec![0xee; len + 1];
            assert_eq!(write_recv_response(&mut out, data, max_size), Ok(len));
            assert_eq!(out[..len], *bytes);
            assert_eq!(out[len], 0xee);
            accepted.recv_response = 1;
        }
        Err(error) => {
            assert!(len > usize::from(max_size));
            assert_eq!(error, WireError::Length);
        }
    }

    // The empty reply.
    match parse_empty_response(bytes) {
        Ok(()) => {
            assert_eq!(len, 0);
            accepted.empty_response = 1;
        }
        Err(error) => {
            assert_ne!(len, 0);
            assert_eq!(error, WireError::Length);
        }
    }

    // A request.
    let command = (len >= 2).then(|| u16::from_le_bytes([bytes[0], bytes[1]]));
    let well_formed = match command {
        Some(0x6101) => len == 6,
        Some(0x6201) => len == 298,
        Some(0x6301) => (6..=518).contains(&len) && u32_at(bytes, 2) as usize == len - 6,
        Some(0x6401) => len == 4,
        Some(0x6501) => len == 6,
        Some(0x6601 | 0x6701) => len == 2,
        _ => false,
    };
    match Request::parse(bytes) {
        Ok(request) => {
            assert!(well_formed);
            assert_eq!(Some(request.command().id()), command);
            match request {
                Request::RequestPage { addr } => assert_eq!(addr, u32_at(bytes, 2)),
                Request::CommitPage { entry, data, mac } => {
                    assert_eq!(entry.addr, u32_at(bytes, 2));
                    assert_eq!(entry.counter, u32_at(bytes, 6));
                    assert_eq!(data, &bytes[10..266]);
                    assert_eq!(mac, &bytes[266..298]);
                }
                Request::SendBuffer { data } => assert_eq!(data, &bytes[6..]),
                Request::RecvBuffer { max_size } => {
                    assert_eq!(max_size, u16::from_le_bytes([bytes[2], bytes[3]]));
                }
                Request::Exit { code } => assert_eq!(code, u32_at(bytes, 2)),
                Request::Fatal | Request::RequestManifest => {}
            }
            assert_eq!(build_request(&request), bytes);
            accepted.request = 1;
        }
        Err(error) => {
            assert!(!well_formed);
            let known = matches!(command, Some(id) if Command::from_id(id).is_some());
            let expected = if len >= 2 && !known {
                WireError::Command
            } else {
                WireError::Length
            };
            assert_eq!(error, expected);
        }
    }

    accepted
}

/// The parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Manifest,
    ReadOnly,
    Writeable,
    CommitResponse,
    RecvResponse,
    EmptyResponse,
    Request,
}

/// Whether the parser `kind` accepts `bytes`. A receive reply is parsed as
/// if the guest had asked for the most.
fn accepts(kind: Kind, bytes: &[u8]) -> bool {
    match kind {
        Kind::Manifest => Manifest::parse(bytes).is_ok(),
        Kind::ReadOnly => PageResponse::parse_read_only(bytes).is_ok(),
        Kind::Writeable => PageResponse::parse_writeable(bytes).is_ok(),
        Kind::CommitResponse => parse_commit_response(bytes).is_ok(),
        Kind::RecvResponse => parse_recv_response(bytes, u16::MAX).is_ok(),
        Kind::EmptyResponse => parse_empty_response(bytes).is_ok(),
        Kind::Request => Request::parse(bytes).is_ok(),
    }
}

/// Well-formed messages of random content: one for each parser, and one
/// for each command.
fn valid_messages(rng: &mut Rng) -> Vec<(Kind, Vec<u8>)> {
    fn proof(rng: &mut Rng) -> Vec<u8> {
        let count = rng.below(MAX_PROOF_NODES + 1);
        let mut proof = vec![count as u8];
        proof.extend(rng.bytes(count * PROOF_NODE_SIZE));
        proof
    }
    fn request(id: u16, body: Vec<u8>) -> (Kind, Vec<u8>) {
        let mut request = id.to_le_bytes().to_vec();
        request.extend(body);
        (Kind::Request, request)
    }

    let mut writeable = rng.bytes(PAGE_RESPONSE_SIZE);
    writeable.extend(proof(rng));
    let size = rng.below(SEND_MAX_SIZE + 1);
    let mut send = (size as u32).to_le_bytes().to_vec();
    send.extend(rng.bytes(size));
    let received = rng.below(MAX_RESPONSE_SIZE + 1);

    vec![
        (Kind::Manifest, rng.bytes(MANIFEST_SIZE)),
        (Kind::ReadOnly, rng.bytes(PAGE_RESPONSE_SIZE)),
        (Kind::Writeable, writeable),
        (Kind::CommitResponse, proof(rng)),
        (Kind::RecvResponse, rng.bytes(received)),
        (Kind::EmptyResponse, vec![]),
        request(0x6101, rng.bytes(4)),
        request(0x6201, rng.bytes(296)),
        request(0x6301, send),
        request(0x6401, rng.bytes(2)),
        request(0x6501, rng.bytes(4)),
        request(0x6601, vec![]),
        request(0x6701, vec![]),
    ]
}

#[test]
fn every_truncation_and_extension_of_a_message_is_refused() {
    let mut rng = Rng(0x5eed_0001);
    let mut messages = vec![
        (Kind::Manifest, c::MANIFEST.to_vec()),
        (Kind::ReadOnly, c::PAGE_RESPONSE_READ_ONLY.to_vec()),
        (Kind::Writeable, c::PAGE_RESPONSE_WRITEABLE.to_vec()),
        (Kind::Writeable, c::PAGE_RESPONSE_WRITEABLE_NO_NODE.to_vec()),
        (Kind::Writeable, c::PAGE_RESPONSE_MAX.to_vec()),
        (Kind::CommitResponse, c::COMMIT_RESPONSE.to_vec()),
        (Kind::CommitResponse, c::COMMIT_RESPONSE_NO_NODE.to_vec()),
        (Kind::Request, c::REQUEST_PAGE.to_vec()),
        (Kind::Request, c::COMMIT_PAGE.to_vec()),
        (Kind::Request, c::REQUEST_MANIFEST.to_vec()),
        (Kind::Request, c::SEND_BUFFER.to_vec()),
        (Kind::Request, c::SEND_BUFFER_EMPTY.to_vec()),
        (Kind::Request, c::SEND_BUFFER_MAX.to_vec()),
        (Kind::Request, c::RECV_BUFFER.to_vec()),
        (Kind::Request, c::EXIT.to_vec()),
        (Kind::Request, c::FATAL.to_vec()),
    ];
    for _ in 0..8 {
        messages.extend(valid_messages(&mut rng));
    }

    let mut refused = 0;
    for (kind, message) in messages {
        assert!(accepts(kind, &message), "{kind:?} {message:02x?}");
        if kind == Kind::RecvResponse {
            // Raw bytes: the only wrong length is one above what was asked
            // for, which `check_every_parser` covers.
            continue;
        }
        // Every prefix.
        for len in 0..message.len() {
            let cut = &message[..len];
            assert!(!accepts(kind, cut), "{kind:?} cut at {len}: {message:02x?}");
            check_every_parser(cut, rng.below(0x1_0000) as u16);
            refused += 1;
        }
        // The message followed by up to 70 bytes: more than two proof
        // nodes. Zeros and `L` look like a count byte and like a side byte.
        let mut longer = message.clone();
        for more in 1..=70 {
            let any = (rng.next() >> 8) as u8;
            longer.push(rng.pick(&[0, 0, 1, 2, b'L', any]));
            assert!(
                !accepts(kind, &longer),
                "{kind:?} with {more} more: {longer:02x?}"
            );
            check_every_parser(&longer, rng.below(0x1_0000) as u16);
            refused += 1;
        }
    }
    // Not vacuous.
    assert!(refused > 10_000, "{refused}");
}

#[test]
fn arbitrary_bytes_are_accepted_or_refused_and_never_panic() {
    // Lengths at and around those that a parser accepts.
    let interesting = [
        0, 1, 2, 3, 4, 5, 6, 7, 34, 67, 159, 160, 161, 291, 292, 293, 294, 297, 298, 299, 325, 326,
        327, 358, 359, 360, 517, 518, 519, 1057, 1058, 1348, 1349, 1350,
    ];
    // The commands, and ids that are not commands.
    let ids = [
        0x6101u16, 0x6201, 0x6301, 0x6401, 0x6501, 0x6601, 0x6701, 0x6001, 0x6801, 0x0161,
    ];
    let mut rng = Rng(0x5eed_0002);
    let mut accepted = Accepted::default();
    let rounds = 40_000;

    for _ in 0..rounds {
        let mut bytes = match rng.below(5) {
            // A well-formed message.
            0 => {
                let valid = valid_messages(&mut rng);
                let index = rng.below(valid.len());
                valid[index].1.clone()
            }
            // A well-formed message with one byte changed.
            1 => {
                let valid = valid_messages(&mut rng);
                let index = rng.below(valid.len());
                let mut bytes = valid[index].1.clone();
                if !bytes.is_empty() {
                    let at = rng.below(bytes.len());
                    bytes[at] ^= 1 << rng.below(8);
                }
                bytes
            }
            // Arbitrary bytes of a length that matters.
            2 => {
                let len = rng.pick(&interesting);
                rng.bytes(len)
            }
            // A whole number of proof nodes, after a count byte or after a
            // page and a count byte.
            3 => {
                let nodes = rng.below(MAX_PROOF_NODES + 3);
                let before = rng.pick(&[1, PAGE_RESPONSE_SIZE + 1]);
                rng.bytes(before + nodes * PROOF_NODE_SIZE)
            }
            // Arbitrary bytes of any length.
            _ => {
                let len = rng.below(MAX_RESPONSE_SIZE + 40);
                rng.bytes(len)
            }
        };
        // Then, sometimes, what makes arbitrary bytes look like a message:
        // a command, a size or a count that agrees with the length, or
        // is one off.
        let one_off = rng.pick(&[0, 0, 0, 1]);
        match rng.below(8) {
            0 if bytes.len() >= 2 => {
                bytes[..2].copy_from_slice(&rng.pick(&ids).to_le_bytes());
            }
            1 if bytes.len() >= 6 => {
                bytes[..2].copy_from_slice(&0x6301u16.to_le_bytes());
                let size = (bytes.len() - 6 + one_off) as u32;
                bytes[2..6].copy_from_slice(&size.to_le_bytes());
            }
            2 if !bytes.is_empty() => {
                bytes[0] = ((bytes.len() - 1) / PROOF_NODE_SIZE + one_off) as u8;
            }
            3 if bytes.len() > PAGE_RESPONSE_SIZE => {
                let nodes = (bytes.len() - PAGE_RESPONSE_SIZE - 1) / PROOF_NODE_SIZE;
                bytes[PAGE_RESPONSE_SIZE] = (nodes + one_off) as u8;
            }
            _ => {}
        }
        // What the guest asked for: the length, one less, or anything.
        let max_size = match rng.below(3) {
            0 => bytes.len().min(0xffff) as u16,
            1 => bytes.len().saturating_sub(1).min(0xffff) as u16,
            _ => rng.below(0x1_0000) as u16,
        };
        accepted.add(&check_every_parser(&bytes, max_size));
    }

    // Not vacuous: every parser accepted many inputs and refused many.
    for count in [
        accepted.manifest,
        accepted.read_only,
        accepted.writeable,
        accepted.commit_response,
        accepted.recv_response,
        accepted.empty_response,
        accepted.request,
    ] {
        assert!(count > 200 && count < rounds - 200, "{accepted:?}");
    }
}
