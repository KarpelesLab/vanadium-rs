// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the wire format: the sizes, the bytes of upstream's C structs
//! (`vectors.rs`), round trips, the places where a parser is stricter than
//! upstream, and arbitrary input.

use std::vec;
use std::vec::Vec;

use super::vectors as c;
use super::*;
use crate::platform::{Platform, TransportError};
use crate::proof::{MAX_PROOF_NODES, PROOF_NODE_SIZE, Proof, ProofNode, Side};
use crate::testutil::{TestPlatform, hmac_sha256};

mod arbitrary;

/// A proof node that owns its digest.
type Node = (Side, [u8; SHA256_SIZE]);

/// The bytes `start + i * step`, modulo 256: `fill()` of
/// `tools/wire-vectors/vectors.c`.
fn fill<const N: usize>(start: u8, step: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add((i as u8).wrapping_mul(step)))
}

/// The proof of `count` nodes of `tools/wire-vectors/vectors.c`: node `k`
/// is on the left when `k` is a multiple of 3, and its digest is
/// `fill(start + 8 * k, 1)`.
fn c_nodes(count: usize, start: u8) -> Vec<Node> {
    (0..count)
        .map(|k| {
            let side = if k % 3 == 0 { Side::Left } else { Side::Right };
            (side, fill(start.wrapping_add((8 * k) as u8), 1))
        })
        .collect()
}

fn borrowed(nodes: &[Node]) -> impl Iterator<Item = ProofNode<'_>> {
    nodes.iter().map(|(side, digest)| ProofNode {
        side: *side,
        digest,
    })
}

fn owned(proof: Proof<'_>) -> Vec<Node> {
    proof.iter().map(|node| (node.side, *node.digest)).collect()
}

/// The request that `request` was parsed from, built as the device builds
/// it.
fn build_request(request: &Request<'_>) -> Vec<u8> {
    match *request {
        Request::RequestPage { addr } => page_request(addr).to_vec(),
        Request::CommitPage { entry, data, mac } => {
            // Not zeros: the builder must not depend on what the buffer holds.
            let mut buf = [0xee; COMMIT_REQUEST_SIZE];
            let mut commit = CommitRequest::new(&mut buf, entry).unwrap();
            *commit.data_mut() = *data;
            *commit.mac_mut() = *mac;
            buf.to_vec()
        }
        Request::SendBuffer { data } => {
            let mut buf = [0xee; SEND_REQUEST_MAX_SIZE];
            let mut send = SendRequest::new(&mut buf, data.len()).unwrap();
            // Page by page, as the device takes them from guest memory.
            for chunk in data.chunks(PAGE_SIZE) {
                send.push(chunk).unwrap();
            }
            send.finish().unwrap().to_vec()
        }
        Request::RecvBuffer { max_size } => recv_request(max_size).to_vec(),
        Request::Exit { code } => exit_request(code).to_vec(),
        Request::Fatal => fatal_request().to_vec(),
        Request::RequestManifest => manifest_request().to_vec(),
    }
}

/// The reply for a read-only page, built as the host builds it.
fn build_read_only(page: &PageResponse<'_>) -> Vec<u8> {
    let mut out = [0xee; MAX_RESPONSE_SIZE];
    let len = page.write_read_only(&mut out).unwrap();
    out[..len].to_vec()
}

/// The reply for a writeable page, built as the host builds it.
fn build_writeable(page: &PageResponse<'_>, proof: Proof<'_>) -> Vec<u8> {
    let mut out = [0xee; MAX_RESPONSE_SIZE];
    let len = page.write_writeable(&mut out, proof.iter()).unwrap();
    out[..len].to_vec()
}

/// The reply to a commit, built as the host builds it.
fn build_commit_response(proof: Proof<'_>) -> Vec<u8> {
    let mut out = [0xee; MAX_PROOF_SIZE];
    let len = write_commit_response(&mut out, proof.iter()).unwrap();
    out[..len].to_vec()
}

// ---------------------------------------------------------------------
// Sizes and command ids
// ---------------------------------------------------------------------

#[test]
fn sizes_are_those_of_the_protocol() {
    assert_eq!(COMMAND_SIZE, 2);
    assert_eq!(MANIFEST_SIZE, 160);
    assert_eq!(PAGE_REQUEST_SIZE, 6);
    assert_eq!(COMMIT_REQUEST_SIZE, 298);
    assert_eq!(SEND_REQUEST_HEADER_SIZE, 6);
    assert_eq!(SEND_MAX_SIZE, 512);
    assert_eq!(SEND_REQUEST_MAX_SIZE, 518);
    assert_eq!(RECV_REQUEST_SIZE, 4);
    assert_eq!(EXIT_REQUEST_SIZE, 6);
    assert_eq!(FATAL_REQUEST_SIZE, 2);
    assert_eq!(MANIFEST_REQUEST_SIZE, 2);
    assert_eq!(MAX_REQUEST_SIZE, 518);
    assert_eq!(PAGE_RESPONSE_SIZE, 292);
    assert_eq!(MAX_RESPONSE_SIZE, 292 + 1 + 32 * 33);
    assert_eq!(MAX_RESPONSE_SIZE, 1349);
    assert_eq!(Section::SIZE, 8);
    assert_eq!(MANIFEST_NAME_SIZE, 32);
    assert_eq!(MANIFEST_VERSION_STRING_SIZE, 16);
}

#[test]
fn sizes_are_those_of_the_c_structs() {
    assert_eq!(PAGE_SIZE, c::PAGE_SIZE);
    assert_eq!(SECTION_COUNT, c::NUM_SECTIONS);
    assert_eq!(MANIFEST_VERSION, c::MANIFEST_VERSION);
    assert_eq!(MAX_PROOF_NODES, c::MAX_PROOF_COUNT);
    assert_eq!(MAX_RESPONSE_SIZE, c::IO_RESP_SIZE);
    assert_eq!(SEND_MAX_SIZE, c::SEND_BUFFER_MAX_SIZE);
    assert_eq!(Section::SIZE, c::SIZEOF_SECTION);
    assert_eq!(Entry::SIZE, c::SIZEOF_ENTRY);
    assert_eq!(PROOF_NODE_SIZE, c::SIZEOF_PROOF);
    assert_eq!(MANIFEST_SIZE, c::SIZEOF_MANIFEST);
    assert_eq!(PAGE_REQUEST_SIZE, c::SIZEOF_CMD_REQUEST_PAGE);
    assert_eq!(COMMIT_REQUEST_SIZE, c::SIZEOF_CMD_COMMIT_PAGE);
    assert_eq!(MANIFEST_REQUEST_SIZE, c::SIZEOF_CMD_REQUEST_MANIFEST);
    assert_eq!(SEND_REQUEST_HEADER_SIZE, c::SIZEOF_CMD_SEND_BUFFER);
    assert_eq!(RECV_REQUEST_SIZE, c::SIZEOF_CMD_RECV_BUFFER);
    assert_eq!(EXIT_REQUEST_SIZE, c::SIZEOF_CMD_EXIT);
    assert_eq!(PAGE_RESPONSE_SIZE, c::SIZEOF_PAGE_RESPONSE);
}

#[test]
fn command_ids_are_those_of_upstream() {
    assert_eq!(Command::RequestPage.id(), 0x6101);
    assert_eq!(Command::CommitPage.id(), 0x6201);
    assert_eq!(Command::SendBuffer.id(), 0x6301);
    assert_eq!(Command::RecvBuffer.id(), 0x6401);
    assert_eq!(Command::Exit.id(), 0x6501);
    assert_eq!(Command::Fatal.id(), 0x6601);
    assert_eq!(Command::RequestManifest.id(), 0x6701);

    assert_eq!(Command::RequestPage.id(), c::CMD_REQUEST_PAGE);
    assert_eq!(Command::CommitPage.id(), c::CMD_COMMIT_PAGE);
    assert_eq!(Command::SendBuffer.id(), c::CMD_SEND_BUFFER);
    assert_eq!(Command::RecvBuffer.id(), c::CMD_RECV_BUFFER);
    assert_eq!(Command::Exit.id(), c::CMD_EXIT);
    assert_eq!(Command::Fatal.id(), c::CMD_FATAL);
    assert_eq!(Command::RequestManifest.id(), c::CMD_REQUEST_MANIFEST);
}

#[test]
fn a_command_is_found_by_its_id_and_by_no_other() {
    let mut found = 0;
    for id in 0..=u16::MAX {
        match Command::from_id(id) {
            Some(command) => {
                assert_eq!(command.id(), id);
                assert_eq!(command.to_bytes(), id.to_le_bytes());
                assert!(Command::ALL.contains(&command));
                found += 1;
            }
            None => assert!(Command::ALL.iter().all(|command| command.id() != id)),
        }
    }
    assert_eq!(found, Command::ALL.len());
}

// ---------------------------------------------------------------------
// The bytes of upstream's C structs
// ---------------------------------------------------------------------

/// The manifest of `tools/wire-vectors/vectors.c`.
fn c_manifest() -> Manifest {
    Manifest {
        manifest_version: 0x0302_0100,
        name: fill(0x04, 1),
        version: fill(0x24, 1),
        app_hash: fill(0x34, 1),
        pc: 0x5756_5554,
        bss: 0x5b5a_5958,
        code: Section::new(0x5f5e_5d5c, 0x6362_6160),
        stack: Section::new(0x6766_6564, 0x6b6a_6968),
        data: Section::new(0x6f6e_6d6c, 0x7372_7170),
        tree_root: fill(0x74, 1),
        tree_size: 0x9796_9594,
        last_entry: Entry::new(0x9b9a_9998, 0x9f9e_9d9c),
    }
}

#[test]
fn manifest_is_the_c_struct() {
    // Each byte is its own offset: no two fields can be confused, and none
    // is skipped.
    assert_eq!(c::MANIFEST, fill(0, 1));

    let manifest = Manifest::parse(&c::MANIFEST).unwrap();
    assert_eq!(manifest, c_manifest());
    assert_eq!(manifest.to_bytes(), c::MANIFEST);
    assert_eq!(c_manifest().to_bytes(), c::MANIFEST);

    let mut out = [0xee; MANIFEST_SIZE + 3];
    assert_eq!(manifest.write(&mut out), Ok(MANIFEST_SIZE));
    assert_eq!(out[..MANIFEST_SIZE], c::MANIFEST);
    assert_eq!(out[MANIFEST_SIZE..], [0xee; 3]);
    assert_eq!(
        manifest.write(&mut out[..MANIFEST_SIZE - 1]),
        Err(WireError::Buffer)
    );
}

#[test]
fn sections_are_in_the_order_of_upstream() {
    assert_eq!(SectionId::ALL[c::SECTION_CODE], SectionId::Code);
    assert_eq!(SectionId::ALL[c::SECTION_STACK], SectionId::Stack);
    assert_eq!(SectionId::ALL[c::SECTION_DATA], SectionId::Data);

    let manifest = Manifest::parse(&c::MANIFEST).unwrap();
    assert_eq!(manifest.section(SectionId::Code), manifest.code);
    assert_eq!(manifest.section(SectionId::Stack), manifest.stack);
    assert_eq!(manifest.section(SectionId::Data), manifest.data);
    // The sections of the manifest, as `struct section_s sections[]`.
    let sections = &c::MANIFEST[92..116];
    for (index, id) in SectionId::ALL.into_iter().enumerate() {
        assert_eq!(
            manifest.section(id).to_bytes(),
            sections[index * Section::SIZE..][..Section::SIZE]
        );
    }
}

#[test]
fn small_requests_are_the_c_structs() {
    assert_eq!(page_request(0xa4a3_a2a1), c::REQUEST_PAGE);
    assert_eq!(
        Request::parse(&c::REQUEST_PAGE),
        Ok(Request::RequestPage { addr: 0xa4a3_a2a1 })
    );

    assert_eq!(manifest_request(), c::REQUEST_MANIFEST);
    assert_eq!(
        Request::parse(&c::REQUEST_MANIFEST),
        Ok(Request::RequestManifest)
    );

    assert_eq!(recv_request(0xe2e1), c::RECV_BUFFER);
    assert_eq!(
        Request::parse(&c::RECV_BUFFER),
        Ok(Request::RecvBuffer { max_size: 0xe2e1 })
    );

    assert_eq!(exit_request(0xf4f3_f2f1), c::EXIT);
    assert_eq!(
        Request::parse(&c::EXIT),
        Ok(Request::Exit { code: 0xf4f3_f2f1 })
    );

    assert_eq!(fatal_request(), c::FATAL);
    assert_eq!(Request::parse(&c::FATAL), Ok(Request::Fatal));
}

#[test]
fn commit_request_is_the_c_struct() {
    let entry = Entry::new(0xb4b3_b2b1, 0xc4c3_c2c1);
    let data: [u8; PAGE_SIZE] = fill(0x00, 3);
    let mac: [u8; SHA256_SIZE] = fill(0xd0, 1);

    let mut buf = [0xee; COMMIT_REQUEST_SIZE];
    let mut commit = CommitRequest::new(&mut buf, entry).unwrap();
    *commit.data_mut() = data;
    *commit.mac_mut() = mac;
    assert_eq!(buf, c::COMMIT_PAGE);

    assert_eq!(
        Request::parse(&c::COMMIT_PAGE),
        Ok(Request::CommitPage {
            entry,
            data: &data,
            mac: &mac
        })
    );
}

#[test]
fn send_requests_are_the_c_structs() {
    let data: [u8; SEND_MAX_SIZE] = fill(0x05, 7);
    for (vector, data) in [
        (&c::SEND_BUFFER[..], &fill::<13>(0x30, 1)[..]),
        (&c::SEND_BUFFER_EMPTY[..], &[][..]),
        (&c::SEND_BUFFER_MAX[..], &data[..]),
    ] {
        let request = Request::SendBuffer { data };
        assert_eq!(Request::parse(vector), Ok(request));
        assert_eq!(build_request(&request), vector);
    }
}

#[test]
fn page_responses_are_the_c_structs() {
    // A read-only page.
    let page = PageResponse {
        data: &fill(0x11, 5),
        counter: 0,
        mac: &fill(0x90, 1),
    };
    assert_eq!(
        PageResponse::parse_read_only(&c::PAGE_RESPONSE_READ_ONLY),
        Ok(page)
    );
    assert_eq!(build_read_only(&page), c::PAGE_RESPONSE_READ_ONLY);

    // A writeable page, with three nodes and with none.
    let page = PageResponse {
        data: &fill(0x22, 9),
        counter: 0x0d0c_0b0a,
        mac: &fill(0x70, 3),
    };
    for (vector, count) in [
        (&c::PAGE_RESPONSE_WRITEABLE[..], 3),
        (&c::PAGE_RESPONSE_WRITEABLE_NO_NODE[..], 0),
    ] {
        let nodes = c_nodes(count, 0x40);
        let (parsed, proof) = PageResponse::parse_writeable(vector).unwrap();
        assert_eq!(parsed, page);
        assert_eq!(owned(proof), nodes);
        // From what was parsed, and from the values.
        assert_eq!(build_writeable(&parsed, proof), vector);
        let mut out = [0xee; MAX_RESPONSE_SIZE];
        let len = page.write_writeable(&mut out, borrowed(&nodes)).unwrap();
        assert_eq!(out[..len], *vector);
    }

    // The largest response.
    assert_eq!(c::PAGE_RESPONSE_MAX.len(), MAX_RESPONSE_SIZE);
    let page = PageResponse {
        data: &fill(0x33, 11),
        counter: 0xfffe_fdfc,
        mac: &fill(0x08, 5),
    };
    let nodes = c_nodes(MAX_PROOF_NODES, 0x01);
    let (parsed, proof) = PageResponse::parse_writeable(&c::PAGE_RESPONSE_MAX).unwrap();
    assert_eq!(parsed, page);
    assert_eq!(owned(proof), nodes);
    assert_eq!(build_writeable(&parsed, proof), c::PAGE_RESPONSE_MAX);
    let mut out = [0xee; MAX_RESPONSE_SIZE];
    assert_eq!(
        page.write_writeable(&mut out, borrowed(&nodes)),
        Ok(MAX_RESPONSE_SIZE)
    );
    assert_eq!(out, c::PAGE_RESPONSE_MAX);
}

#[test]
fn commit_responses_are_the_c_bytes() {
    for (vector, count) in [
        (&c::COMMIT_RESPONSE[..], 2),
        (&c::COMMIT_RESPONSE_NO_NODE[..], 0),
    ] {
        let nodes = c_nodes(count, 0xa0);
        let proof = parse_commit_response(vector).unwrap();
        assert_eq!(owned(proof), nodes);
        assert_eq!(build_commit_response(proof), vector);
        let mut out = [0xee; MAX_PROOF_SIZE];
        let len = write_commit_response(&mut out, borrowed(&nodes)).unwrap();
        assert_eq!(out[..len], *vector);
    }
}

// ---------------------------------------------------------------------
// The builders
// ---------------------------------------------------------------------

#[test]
fn commit_request_is_built_in_place() {
    let entry = Entry::new(0x0001_2300, 7);
    let mut buf = [0xee; COMMIT_REQUEST_SIZE];
    let mut commit = CommitRequest::new(&mut buf, entry).unwrap();
    // The two fields that the caller fills are left as they were.
    assert_eq!(*commit.data_mut(), [0xee; PAGE_SIZE]);
    assert_eq!(*commit.mac_mut(), [0xee; SHA256_SIZE]);
    commit.data_mut()[0] = 0x11;
    commit.data_mut()[PAGE_SIZE - 1] = 0x22;
    commit.mac_mut()[0] = 0x33;
    commit.mac_mut()[SHA256_SIZE - 1] = 0x44;

    // What the MAC covers: the data field, then addr ‖ counter.
    let [data, trailer] = commit.mac_input();
    assert_eq!(data.len(), PAGE_SIZE);
    assert_eq!((data[0], data[PAGE_SIZE - 1]), (0x11, 0x22));
    assert_eq!(trailer, entry.to_bytes());
    assert_eq!(trailer, [0x00, 0x23, 0x01, 0x00, 7, 0, 0, 0]);

    // The fields are where the layout puts them.
    assert_eq!(buf[..2], [0x01, 0x62]);
    assert_eq!(buf[2..10], entry.to_bytes());
    assert_eq!((buf[10], buf[265]), (0x11, 0x22));
    assert_eq!((buf[266], buf[297]), (0x33, 0x44));
}

#[test]
fn commit_request_wants_a_buffer_of_its_size() {
    let entry = Entry::new(0x100, 1);
    let mut buf = [0u8; COMMIT_REQUEST_SIZE + 2];
    for len in 0..buf.len() {
        let built = CommitRequest::new(&mut buf[..len], entry).map(|_| ());
        if len == COMMIT_REQUEST_SIZE {
            assert_eq!(built, Ok(()));
        } else {
            assert_eq!(built, Err(WireError::Buffer), "length {len}");
        }
    }
}

#[test]
fn the_mac_of_a_commit_is_that_of_the_page_served_back() {
    let key = [0x5a; 32];
    let entry = Entry::new(0x0001_2300, 7);
    let plain: [u8; PAGE_SIZE] = fill(9, 5);

    // The device commits the page.
    let mut request = [0u8; COMMIT_REQUEST_SIZE];
    let mut commit = CommitRequest::new(&mut request, entry).unwrap();
    *commit.data_mut() = plain;
    let mac = hmac_sha256(&key, &commit.mac_input());
    *commit.mac_mut() = mac;
    assert_eq!(
        mac,
        hmac_sha256(
            &key,
            &[
                &plain,
                &entry.addr.to_le_bytes(),
                &entry.counter.to_le_bytes()
            ]
        )
    );

    // The host stores it, and serves it back.
    let Ok(Request::CommitPage {
        entry: stored,
        data,
        mac,
    }) = Request::parse(&request)
    else {
        panic!("not a commit");
    };
    let mut response = [0u8; MAX_RESPONSE_SIZE];
    let served = PageResponse {
        data,
        counter: stored.counter,
        mac,
    };
    let len = served
        .write_writeable(&mut response, Proof::EMPTY.iter())
        .unwrap();

    // The device verifies the same MAC on what it gets.
    let (page, proof) = PageResponse::parse_writeable(&response[..len]).unwrap();
    assert!(proof.is_empty());
    assert_eq!(page.entry(entry.addr), entry);
    assert_eq!(
        *page.mac,
        hmac_sha256(&key, &[page.data, &page.entry(entry.addr).to_bytes()])
    );
}

#[test]
fn send_request_is_filled_page_by_page() {
    let data: [u8; 300] = fill(1, 3);
    let mut buf = [0xee; SEND_REQUEST_MAX_SIZE];
    let mut send = SendRequest::new(&mut buf, data.len()).unwrap();
    assert_eq!(send.remaining(), 300);
    send.push(&data[..44]).unwrap();
    assert_eq!(send.remaining(), 256);
    send.push(&[]).unwrap();
    // One byte too many: refused, and nothing is appended.
    assert_eq!(send.push(&[0; 257]), Err(WireError::Length));
    assert_eq!(send.remaining(), 256);
    send.push(&data[44..]).unwrap();
    assert_eq!(send.remaining(), 0);
    assert_eq!(send.push(&[0]), Err(WireError::Length));

    let request = send.finish().unwrap();
    assert_eq!(request.len(), SEND_REQUEST_HEADER_SIZE + 300);
    assert_eq!(request[..6], [0x01, 0x63, 0x2c, 0x01, 0x00, 0x00]);
    assert_eq!(request[6..], data);
    assert_eq!(
        Request::parse(request),
        Ok(Request::SendBuffer { data: &data })
    );
    // Nothing is written after the request.
    assert!(
        buf[SEND_REQUEST_HEADER_SIZE + 300..]
            .iter()
            .all(|&b| b == 0xee)
    );
}

#[test]
fn send_request_refuses_what_does_not_fit() {
    let mut buf = [0u8; SEND_REQUEST_MAX_SIZE + 8];

    // More than a send request carries.
    for size in [SEND_MAX_SIZE + 1, 0x1_0000, usize::MAX] {
        assert_eq!(
            SendRequest::new(&mut buf, size).map(|_| ()),
            Err(WireError::Length)
        );
    }
    assert!(SendRequest::new(&mut buf, SEND_MAX_SIZE).is_ok());

    // A buffer smaller than the request.
    for size in [0, 1, 255, SEND_MAX_SIZE] {
        let needed = SEND_REQUEST_HEADER_SIZE + size;
        for len in 0..needed {
            assert_eq!(
                SendRequest::new(&mut buf[..len], size).map(|_| ()),
                Err(WireError::Buffer)
            );
        }
        assert!(SendRequest::new(&mut buf[..needed], size).is_ok());
    }

    // A request that is not complete.
    let mut send = SendRequest::new(&mut buf, 2).unwrap();
    send.push(&[1]).unwrap();
    assert_eq!(send.finish(), Err(WireError::Length));

    // An empty send is complete as it starts.
    let send = SendRequest::new(&mut buf, 0).unwrap();
    assert_eq!(send.finish().unwrap(), c::SEND_BUFFER_EMPTY);
}

#[test]
fn response_builders_refuse_a_buffer_too_small() {
    let page = PageResponse {
        data: &fill(1, 1),
        counter: 9,
        mac: &fill(2, 1),
    };
    let nodes = c_nodes(2, 0);
    let mut out = [0u8; MAX_RESPONSE_SIZE];

    for len in 0..PAGE_RESPONSE_SIZE {
        assert_eq!(
            page.write_read_only(&mut out[..len]),
            Err(WireError::Buffer)
        );
    }
    assert_eq!(
        page.write_read_only(&mut out[..PAGE_RESPONSE_SIZE]),
        Ok(PAGE_RESPONSE_SIZE)
    );

    let needed = PAGE_RESPONSE_SIZE + 1 + 2 * PROOF_NODE_SIZE;
    for len in 0..needed {
        assert_eq!(
            page.write_writeable(&mut out[..len], borrowed(&nodes)),
            Err(WireError::Buffer)
        );
    }
    assert_eq!(
        page.write_writeable(&mut out[..needed], borrowed(&nodes)),
        Ok(needed)
    );

    let needed = 1 + 2 * PROOF_NODE_SIZE;
    for len in 0..needed {
        assert_eq!(
            write_commit_response(&mut out[..len], borrowed(&nodes)),
            Err(WireError::Buffer)
        );
    }
    assert_eq!(
        write_commit_response(&mut out[..needed], borrowed(&nodes)),
        Ok(needed)
    );

    assert_eq!(
        write_recv_response(&mut out[..2], &[1, 2, 3], 3),
        Err(WireError::Buffer)
    );
    assert_eq!(write_recv_response(&mut out[..3], &[1, 2, 3], 3), Ok(3));
    assert_eq!(out[..3], [1, 2, 3]);
    assert_eq!(write_recv_response(&mut out, &[], 0), Ok(0));
}

#[test]
fn response_builders_refuse_what_the_device_would_refuse() {
    let page = PageResponse {
        data: &fill(1, 1),
        counter: 9,
        mac: &fill(2, 1),
    };
    let mut out = [0u8; MAX_RESPONSE_SIZE + 2 * PROOF_NODE_SIZE];

    // A proof of 33 nodes.
    let nodes = c_nodes(MAX_PROOF_NODES + 1, 0);
    assert_eq!(
        page.write_writeable(&mut out, borrowed(&nodes)),
        Err(WireError::Proof)
    );
    assert_eq!(
        write_commit_response(&mut out, borrowed(&nodes)),
        Err(WireError::Proof)
    );
    assert_eq!(
        write_commit_response(&mut out, borrowed(&nodes[..MAX_PROOF_NODES])),
        Ok(MAX_PROOF_SIZE)
    );

    // More bytes than the guest asked for.
    assert_eq!(
        write_recv_response(&mut out, &[1, 2, 3], 2),
        Err(WireError::Length)
    );
}

// ---------------------------------------------------------------------
// Where a parser is stricter than upstream's
// ---------------------------------------------------------------------

#[test]
fn a_read_only_page_has_nothing_after_it() {
    let mut bytes = c::PAGE_RESPONSE_READ_ONLY.to_vec();
    assert!(PageResponse::parse_read_only(&bytes).is_ok());
    bytes.push(0);
    assert_eq!(
        PageResponse::parse_read_only(&bytes),
        Err(WireError::Length)
    );
    // Not even a well-formed proof: that is the reply for a writeable page.
    assert_eq!(
        PageResponse::parse_read_only(&c::PAGE_RESPONSE_WRITEABLE),
        Err(WireError::Length)
    );
    assert_eq!(
        PageResponse::parse_read_only(&c::PAGE_RESPONSE_WRITEABLE_NO_NODE),
        Err(WireError::Length)
    );
}

#[test]
fn a_writeable_page_has_a_proof_after_it() {
    // The reply for a read-only page has not even the count byte.
    assert_eq!(
        PageResponse::parse_writeable(&c::PAGE_RESPONSE_READ_ONLY),
        Err(WireError::Proof)
    );
    assert_eq!(
        PageResponse::parse_writeable(&c::PAGE_RESPONSE_READ_ONLY[..PAGE_RESPONSE_SIZE - 1]),
        Err(WireError::Length)
    );

    // The count byte and the length must agree.
    let mut bytes = c::PAGE_RESPONSE_WRITEABLE.to_vec();
    bytes[PAGE_RESPONSE_SIZE] = 2;
    assert_eq!(PageResponse::parse_writeable(&bytes), Err(WireError::Proof));
    bytes[PAGE_RESPONSE_SIZE] = 4;
    assert_eq!(PageResponse::parse_writeable(&bytes), Err(WireError::Proof));

    // 33 nodes, well framed, are one too many.
    let mut bytes = c::PAGE_RESPONSE_MAX.to_vec();
    bytes[PAGE_RESPONSE_SIZE] = 33;
    bytes.extend([0; PROOF_NODE_SIZE]);
    assert_eq!(PageResponse::parse_writeable(&bytes), Err(WireError::Proof));
    assert_eq!(
        parse_commit_response(&bytes[PAGE_RESPONSE_SIZE..]),
        Err(WireError::Proof)
    );
}

#[test]
fn a_receive_reply_is_not_longer_than_asked() {
    let bytes = [7u8; 20];
    assert_eq!(parse_recv_response(&bytes, 20), Ok(&bytes[..]));
    assert_eq!(parse_recv_response(&bytes, u16::MAX), Ok(&bytes[..]));
    assert_eq!(parse_recv_response(&bytes[..0], 0), Ok(&bytes[..0]));
    assert_eq!(parse_recv_response(&bytes, 19), Err(WireError::Length));
    assert_eq!(parse_recv_response(&bytes[..1], 0), Err(WireError::Length));
}

#[test]
fn an_empty_reply_is_empty() {
    assert_eq!(parse_empty_response(&[]), Ok(()));
    assert_eq!(parse_empty_response(&[0]), Err(WireError::Length));
    assert_eq!(
        parse_empty_response(&[0; MAX_RESPONSE_SIZE]),
        Err(WireError::Length)
    );
}

#[test]
fn a_request_has_nothing_after_it() {
    for vector in [
        &c::REQUEST_PAGE[..],
        &c::COMMIT_PAGE[..],
        &c::REQUEST_MANIFEST[..],
        &c::SEND_BUFFER[..],
        &c::SEND_BUFFER_EMPTY[..],
        &c::RECV_BUFFER[..],
        &c::EXIT[..],
        &c::FATAL[..],
    ] {
        assert!(Request::parse(vector).is_ok());
        let mut bytes = vector.to_vec();
        bytes.push(0);
        assert_eq!(Request::parse(&bytes), Err(WireError::Length));
    }
}

#[test]
fn a_send_request_carries_what_it_says_and_at_most_512_bytes() {
    // The size field and the length must agree.
    let mut bytes = c::SEND_BUFFER.to_vec();
    bytes[2] = 12;
    assert_eq!(Request::parse(&bytes), Err(WireError::Length));
    bytes[2] = 14;
    assert_eq!(Request::parse(&bytes), Err(WireError::Length));
    // In its four bytes.
    bytes[2] = 13;
    bytes[5] = 1;
    assert_eq!(Request::parse(&bytes), Err(WireError::Length));

    // 513 bytes, announced as 513.
    let mut bytes = vec![0x01, 0x63, 0x01, 0x02, 0x00, 0x00];
    bytes.extend([0; SEND_MAX_SIZE + 1]);
    assert_eq!(Request::parse(&bytes), Err(WireError::Length));
    // 512 is the most.
    bytes.pop();
    bytes[2] = 0x00;
    assert_eq!(
        Request::parse(&bytes),
        Ok(Request::SendBuffer {
            data: &[0; SEND_MAX_SIZE]
        })
    );
}

#[test]
fn a_request_starts_with_a_command() {
    assert_eq!(Request::parse(&[]), Err(WireError::Length));
    assert_eq!(Request::parse(&[0x01]), Err(WireError::Length));
    // Big-endian, or one off.
    assert_eq!(Request::parse(&[0x67, 0x01]), Err(WireError::Command));
    assert_eq!(Request::parse(&[0x02, 0x67]), Err(WireError::Command));
    assert_eq!(Request::parse(&[0x01, 0x68]), Err(WireError::Command));
    assert_eq!(Request::parse(&[0; 6]), Err(WireError::Command));
}

#[test]
fn a_side_byte_that_is_not_l_is_written_back_as_r() {
    // `Proof` reads any byte but `L` as the right side, as upstream does:
    // such a proof parses, and is not rebuilt byte for byte.
    let mut bytes = c::COMMIT_RESPONSE.to_vec();
    assert_eq!(bytes[1 + PROOF_NODE_SIZE], b'R');
    bytes[1 + PROOF_NODE_SIZE] = b'X';
    let proof = parse_commit_response(&bytes).unwrap();
    assert_eq!(owned(proof), c_nodes(2, 0xa0));
    assert_eq!(build_commit_response(proof), c::COMMIT_RESPONSE);
}

// ---------------------------------------------------------------------
// A session
// ---------------------------------------------------------------------

/// A host that serves one read-only page, one writeable page and a
/// manifest, with what this module gives a host.
fn tiny_host(request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
    let code: [u8; PAGE_SIZE] = fill(0x10, 1);
    let heap: [u8; PAGE_SIZE] = fill(0x20, 1);
    let mac = [0xaa; SHA256_SIZE];
    let nodes = c_nodes(5, 0);
    let written = match Request::parse(request).map_err(|_| TransportError)? {
        Request::RequestManifest => c_manifest().write(response),
        Request::RequestPage { addr: 0x1000 } => PageResponse {
            data: &code,
            counter: 0,
            mac: &mac,
        }
        .write_read_only(response),
        Request::RequestPage { addr: 0x2000 } => PageResponse {
            data: &heap,
            counter: 3,
            mac: &mac,
        }
        .write_writeable(response, borrowed(&nodes)),
        Request::RequestPage { .. } => return Err(TransportError),
        Request::CommitPage { entry, .. } if entry == Entry::new(0x2000, 4) => {
            write_commit_response(response, borrowed(&nodes))
        }
        Request::CommitPage { .. } => return Err(TransportError),
        Request::SendBuffer { data } if data == b"ping" => Ok(0),
        Request::SendBuffer { .. } => return Err(TransportError),
        Request::RecvBuffer { max_size } => {
            // As upstream's host: what it has, cut to what was asked for.
            let data = &b"pong"[..usize::from(max_size).min(4)];
            write_recv_response(response, data, max_size)
        }
        Request::Exit { code: 42 } | Request::Fatal => Ok(0),
        Request::Exit { .. } => return Err(TransportError),
    };
    written.map_err(|_| TransportError)
}

#[test]
fn a_session_over_the_test_platform() {
    let mut platform = TestPlatform::with_host(tiny_host);
    let mut response = [0u8; MAX_RESPONSE_SIZE];

    let len = platform
        .exchange(&manifest_request(), &mut response)
        .unwrap();
    assert_eq!(Manifest::parse(&response[..len]), Ok(c_manifest()));

    let len = platform
        .exchange(&page_request(0x1000), &mut response)
        .unwrap();
    let page = PageResponse::parse_read_only(&response[..len]).unwrap();
    assert_eq!((page.data, page.counter), (&fill(0x10, 1), 0));

    let len = platform
        .exchange(&page_request(0x2000), &mut response)
        .unwrap();
    let (page, proof) = PageResponse::parse_writeable(&response[..len]).unwrap();
    assert_eq!((page.data, page.counter), (&fill(0x20, 1), 3));
    assert_eq!(page.entry(0x2000), Entry::new(0x2000, 3));
    assert_eq!(proof.len(), 5);

    let mut request = [0u8; COMMIT_REQUEST_SIZE];
    let mut commit = CommitRequest::new(&mut request, Entry::new(0x2000, 4)).unwrap();
    *commit.data_mut() = fill(0x30, 1);
    *commit.mac_mut() = [0xbb; SHA256_SIZE];
    let len = platform.exchange(&request, &mut response).unwrap();
    assert_eq!(parse_commit_response(&response[..len]).unwrap().len(), 5);

    let mut request = [0u8; SEND_REQUEST_MAX_SIZE];
    let mut send = SendRequest::new(&mut request, 4).unwrap();
    send.push(b"pi").unwrap();
    send.push(b"ng").unwrap();
    let len = platform
        .exchange(send.finish().unwrap(), &mut response)
        .unwrap();
    assert_eq!(parse_empty_response(&response[..len]), Ok(()));

    let len = platform.exchange(&recv_request(16), &mut response).unwrap();
    assert_eq!(parse_recv_response(&response[..len], 16), Ok(&b"pong"[..]));
    let len = platform.exchange(&recv_request(3), &mut response).unwrap();
    assert_eq!(parse_recv_response(&response[..len], 3), Ok(&b"pon"[..]));

    for request in [&exit_request(42)[..], &fatal_request()[..]] {
        let len = platform.exchange(request, &mut response).unwrap();
        assert_eq!(parse_empty_response(&response[..len]), Ok(()));
    }
    assert_eq!(platform.exchanges, 9);
}

/// The two requests that are built in place hold guest memory in clear:
/// printing one shows what it is about, and none of its bytes.
#[test]
fn a_request_being_built_is_printed_without_its_bytes() {
    let mut buf = [0; COMMIT_REQUEST_SIZE];
    let mut request = CommitRequest::new(&mut buf, Entry::new(0x2000_0100, 7)).unwrap();
    request.data_mut().fill(0x5a);
    request.mac_mut().fill(0xa5);
    assert_eq!(
        std::format!("{request:?}"),
        "CommitRequest { entry: Entry { addr: 536871168, counter: 7 }, .. }"
    );

    let mut buf = [0; SEND_REQUEST_MAX_SIZE];
    let mut request = SendRequest::new(&mut buf, 5).unwrap();
    request.push(&[0x5a; 3]).unwrap();
    assert_eq!(
        std::format!("{request:?}"),
        "SendRequest { remaining: 2, .. }"
    );
}
