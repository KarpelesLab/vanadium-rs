// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Against upstream's C code: the bytes of [`vectors`](crate::pager::vectors).
//!
//! First what one page becomes under fixed keys, the keys of a launch and
//! the choice of the page to evict. Then a whole session: the pager is
//! given the operations that upstream's device was given, and the replies
//! that upstream's host gave. It must send the same requests, byte for
//! byte and in the same order, answer the guest the same, and end in the
//! same state.

use std::collections::VecDeque;

use glitchshield::ct;

use super::*;
use crate::pager::keys::Keys;
use crate::pager::vectors::{
    CODE_START, CachedPage, DATA_START, DRAWN, END, FED, KEYS, LFSR, Op, PAGES, PAGES_AES_DYNAMIC,
    PAGES_HMAC_DYNAMIC, PAGES_HMAC_STATIC, PC, PageVector, SEED, SESSION, SIGNATURE, SP, STACK_END,
};
use crate::pager::{authenticate, page_iv, send_commit};
use crate::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
};
use crate::testutil::TEST_APP_HMAC_SEED;
use crate::wire::{Command, MAX_RESPONSE_SIZE, PageResponse};

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "an even number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("the length of the array")
}

/// A [`TestPlatform`] whose random source gives what upstream's gave: the
/// keys of a launch are then upstream's.
struct Drawing {
    platform: TestPlatform,
    drawn: VecDeque<u8>,
}

impl Drawing {
    fn new(platform: TestPlatform, drawn: &str) -> Self {
        Self {
            platform,
            drawn: hex(drawn).into(),
        }
    }
}

impl Platform for Drawing {
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        self.platform.sha256(parts)
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        self.platform.hmac_sha256(key, parts)
    }

    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        self.platform.aes256_cbc_encrypt(key, iv, page);
    }

    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        self.platform.aes256_cbc_decrypt(key, iv, page);
    }

    fn random(&mut self, buf: &mut [u8]) {
        for byte in buf {
            *byte = self.drawn.pop_front().expect("more than upstream drew");
        }
    }

    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        self.platform.device_seed(seed)
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        self.platform.manifest_verify(manifest, signature)
    }

    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.platform.exchange(request, response)
    }
}

// --------------------------------------------------------------- one page

/// The keys of [`PAGES`].
fn fixed_keys() -> Keys {
    let mut keys = Keys::new();
    keys.hmac_static = array(PAGES_HMAC_STATIC);
    keys.aes_dynamic = array(PAGES_AES_DYNAMIC);
    keys.hmac_dynamic = array(PAGES_HMAC_DYNAMIC);
    keys
}

fn entry_of(vector: &PageVector) -> Entry {
    Entry::new(vector.addr, vector.counter)
}

fn response<'a>(
    data: &'a [u8; PAGE_SIZE],
    counter: u32,
    mac: &'a [u8; SHA256_SIZE],
) -> PageResponse<'a> {
    PageResponse { data, counter, mac }
}

#[test]
fn the_iv_of_a_page_is_upstreams() {
    for vector in PAGES {
        let iv = page_iv(entry_of(vector));
        assert_eq!(iv, array(vector.iv), "{:#x}", vector.addr);
        assert_eq!(iv[..4], vector.addr.to_le_bytes());
        assert_eq!(iv[4..8], vector.counter.to_le_bytes());
    }
}

/// The request of a commit is upstream's: the page encrypted under the
/// dynamic key with the IV of its address and counter, and the MAC of the
/// encrypted page.
#[test]
fn a_page_is_committed_as_upstream_commits_it() {
    let keys = fixed_keys();
    let mut committed = 0;
    for vector in PAGES.iter().filter(|vector| vector.counter != 0) {
        let plain: [u8; PAGE_SIZE] = array(vector.plain);
        let sent = Rc::new(RefCell::new(Vec::new()));
        let record = Rc::clone(&sent);
        let mut platform = TestPlatform::with_host(move |request, _| {
            record.borrow_mut().extend_from_slice(request);
            Ok(0)
        });
        let mut io = [0; MAX_RESPONSE_SIZE];

        let entry = entry_of(vector);
        assert_eq!(
            send_commit(&mut platform, &keys, &mut io, entry, Some(&plain)),
            Ok(0)
        );
        let expected = [
            &Command::CommitPage.to_bytes()[..],
            &vector.addr.to_le_bytes(),
            &vector.counter.to_le_bytes(),
            &hex(vector.encrypted),
            &hex(vector.mac_encrypted),
        ]
        .concat();
        assert!(*sent.borrow() == expected, "commit of {:#x}", vector.addr);

        // A page that does not exist yet is committed as zeros.
        if plain == [0; PAGE_SIZE] {
            sent.borrow_mut().clear();
            assert_eq!(
                send_commit(&mut platform, &keys, &mut io, entry, None),
                Ok(0)
            );
            assert!(*sent.borrow() == expected, "zeros at {:#x}", vector.addr);
        }
        committed += 1;
    }
    assert!(committed >= 6);
}

/// The MAC of a page is upstream's, under the key that upstream takes for
/// its counter, and of nothing else.
#[test]
fn the_mac_of_a_page_is_upstreams() {
    let keys = fixed_keys();
    let mut platform = TestPlatform::new();
    let (mut under_static, mut under_dynamic) = (0, 0);
    for vector in PAGES {
        let plain: [u8; PAGE_SIZE] = array(vector.plain);
        let encrypted: [u8; PAGE_SIZE] = array(vector.encrypted);
        for (data, mac) in [(&plain, vector.mac), (&encrypted, vector.mac_encrypted)] {
            let mac: [u8; SHA256_SIZE] = array(mac);
            let mut authentic = |response: PageResponse<'_>, addr: u32| {
                authenticate(&mut platform, &keys, &response, addr)
            };
            let (addr, counter) = (vector.addr, vector.counter);
            assert_eq!(authentic(response(data, counter, &mac), addr), GsBool::TRUE);

            // Another address, another counter, other data, another MAC.
            let other = addr ^ 0x100;
            assert_eq!(
                authentic(response(data, counter, &mac), other),
                GsBool::FALSE
            );
            let next = counter.wrapping_add(1);
            assert_eq!(authentic(response(data, next, &mac), addr), GsBool::FALSE);
            let mut changed = *data;
            changed[255] ^= 0x80;
            assert_eq!(
                authentic(response(&changed, counter, &mac), addr),
                GsBool::FALSE
            );
            let mut forged = mac;
            forged[0] ^= 1;
            assert_eq!(
                authentic(response(data, counter, &forged), addr),
                GsBool::FALSE
            );

            // The key is the one that the counter selects.
            let key = if counter == 0 {
                under_static += 1;
                &keys.hmac_static
            } else {
                under_dynamic += 1;
                &keys.hmac_dynamic
            };
            let entry = Entry::new(addr, counter).to_bytes();
            assert_eq!(platform.hmac_sha256(key, &[data, &entry]), mac);
        }
    }
    assert!(under_static >= 4 && under_dynamic >= 12);
}

/// Decryption undoes upstream's encryption, and gives what upstream's
/// gives for bytes that were never encrypted.
#[test]
fn a_page_is_decrypted_as_upstream_decrypts_it() {
    let keys = fixed_keys();
    let mut platform = TestPlatform::new();
    for vector in PAGES {
        let iv = page_iv(entry_of(vector));
        let mut page: [u8; PAGE_SIZE] = array(vector.encrypted);
        platform.aes256_cbc_decrypt(keys.aes(), &iv, &mut page);
        assert!(
            page == array::<PAGE_SIZE>(vector.plain),
            "{:#x}",
            vector.addr
        );

        platform.aes256_cbc_decrypt(keys.aes(), &iv, &mut page);
        assert!(
            page == array::<PAGE_SIZE>(vector.deciphered),
            "{:#x}",
            vector.addr
        );
    }
}

/// The same content at another address or another counter is other bytes
/// on the wire.
#[test]
fn the_vectors_of_a_page_tell_addresses_and_counters_apart() {
    let (first, counter, addr) = (&PAGES[0], &PAGES[1], &PAGES[2]);
    assert_eq!(first.plain, counter.plain);
    assert_eq!(first.plain, addr.plain);
    assert_eq!(
        (first.addr, first.counter + 1),
        (counter.addr, counter.counter)
    );
    assert_eq!(
        (first.addr + 0x100, first.counter),
        (addr.addr, addr.counter)
    );
    for other in [counter, addr] {
        assert_ne!(first.encrypted[..32], other.encrypted[..32]);
        assert_ne!(first.mac, other.mac);
    }
}

// ------------------------------------------------------------------- keys

/// The static key is upstream's for the same seed and application, and
/// the dynamic keys are drawn in upstream's order.
#[test]
fn the_keys_are_derived_and_drawn_as_upstream_does() {
    assert_eq!(
        TEST_APP_HMAC_SEED,
        array(SEED),
        "the seed of upstream's platform"
    );
    for vector in KEYS {
        let mut platform = Drawing::new(TestPlatform::new(), vector.drawn);
        let mut keys = Keys::new();
        assert_eq!(keys.derive(&mut platform, &array(vector.app_hash)), Ok(()));
        assert!(platform.drawn.is_empty(), "upstream drew more");
        assert_eq!(keys.hmac_static, array(vector.hmac_static));
        assert_eq!(keys.aes_dynamic, array(vector.aes_dynamic));
        assert_eq!(keys.hmac_dynamic, array(vector.hmac_dynamic));
        assert_eq!(keys.present(), GsBool::TRUE);

        // SHA256(seed ‖ app hash), and the two halves of what was drawn.
        let expected = crate::testutil::sha256(&[&hex(SEED), &hex(vector.app_hash)]);
        assert_eq!(keys.hmac_static, expected);
        assert_eq!(vector.drawn[..64], *vector.aes_dynamic);
        assert_eq!(vector.drawn[64..], *vector.hmac_dynamic);
        assert_eq!(ct::eq(&keys.aes_dynamic, &keys.hmac_dynamic), GsBool::FALSE);
    }
    assert_eq!(KEYS.len(), 4);
}

/// The page to evict is picked by upstream's generator.
#[test]
fn the_generator_of_evictions_is_upstreams() {
    let mut lfsr = Lfsr::new();
    for (draw, expected) in LFSR.iter().enumerate() {
        assert_eq!(lfsr.next(), *expected, "draw {draw}");
    }
    assert_eq!(LFSR.len(), 40);
}

// ------------------------------------------------------------ the session

/// What the host of the session is asked and answers, for one operation.
#[derive(Default)]
struct Traffic {
    /// The replies of upstream's host that are still to give.
    replies: VecDeque<Vec<u8>>,
    /// The requests of the pager.
    requests: Vec<Vec<u8>>,
}

/// The pager at the start of the session, with a host that answers what
/// upstream's answered.
fn replay() -> (Box<Pager>, Drawing, Rc<RefCell<Traffic>>) {
    panic_on_glitch();
    let traffic = Rc::new(RefCell::new(Traffic::default()));
    let host = Rc::clone(&traffic);
    let platform = TestPlatform::with_host(move |request, response| {
        let mut traffic = host.borrow_mut();
        traffic.requests.push(request.to_vec());
        let reply = traffic.replies.pop_front().ok_or(TransportError)?;
        let room = response.get_mut(..reply.len()).ok_or(TransportError)?;
        room.copy_from_slice(&reply);
        Ok(reply.len())
    });
    (
        Box::new(Pager::new()),
        Drawing::new(platform, DRAWN),
        traffic,
    )
}

fn width(size: u32) -> Width {
    match size {
        1 => Width::Byte,
        2 => Width::Half,
        4 => Width::Word,
        _ => panic!("a size that the CPU does not have: {size}"),
    }
}

/// Runs `op` on the pager: `None` if it is refused, else its result, 0 if
/// it has none.
fn run(pager: &mut Pager, platform: &mut Drawing, op: &Op) -> Option<u32> {
    match *op {
        Op::Start => {
            let start = pager.start(platform, &hex(SIGNATURE), &mut FlowSig::new());
            let start = start.expect("upstream starts on this manifest");
            assert_eq!((start.pc(), start.sp()), (PC, SP));
            Some(0)
        }
        Op::Fetch(addr) => pager.fetch(platform, addr).ok(),
        Op::Load(addr, size) => pager.load(platform, addr, width(size)).ok(),
        Op::Store(addr, size, value) => pager
            .store(platform, addr, width(size), value)
            .ok()
            .map(|()| 0),
        Op::Send(addr, size) => pager.send(platform, addr, size).ok().map(|()| 0),
        Op::Receive(addr, size) => pager.receive(platform, addr, size).ok(),
        Op::Exit(code) => pager.report_exit(platform, code).ok().map(|()| 0),
    }
}

/// The pages of a cache, as the vectors give them.
fn cached(slots: &[crate::pager::cache::Slot]) -> Vec<(u32, u32, Vec<u8>)> {
    let pages = slots.iter().filter(|slot| slot.addr.get() != FREE);
    pages
        .map(|slot| (slot.addr.get(), slot.counter.get(), slot.data.to_vec()))
        .collect()
}

fn expected(pages: &[CachedPage]) -> Vec<(u32, u32, Vec<u8>)> {
    let pages = pages.iter();
    pages
        .map(|&(addr, counter, data)| (addr, counter, hex(data)))
        .collect()
}

/// For the operations that upstream's device was given and the replies
/// that upstream's host gave, the pager sends upstream's requests, gives
/// upstream's results and ends in upstream's state.
#[test]
fn a_session_of_upstream_is_the_same_byte_for_byte() {
    let (mut pager, mut platform, traffic) = replay();
    let (mut page_requests, mut commits) = (0u64, 0u64);

    for (number, step) in SESSION.iter().enumerate() {
        {
            let mut traffic = traffic.borrow_mut();
            traffic.requests.clear();
            traffic.replies = step.exchanges.iter().map(|(_, reply)| hex(reply)).collect();
        }

        let result = run(&mut pager, &mut platform, &step.op);

        let traffic = traffic.borrow();
        let sent = &traffic.requests;
        for (index, (request, _)) in step.exchanges.iter().enumerate() {
            let sent = sent.get(index).unwrap_or_else(|| {
                panic!("step {number}: request {index} of upstream was not sent")
            });
            assert!(*sent == hex(request), "step {number}: request {index}");
            match Request::parse(sent) {
                Ok(Request::RequestPage { .. }) => page_requests += 1,
                Ok(Request::CommitPage { .. }) => commits += 1,
                _ => {}
            }
        }
        assert_eq!(sent.len(), step.exchanges.len(), "step {number}");
        assert_eq!(result, step.result, "step {number}");
    }
    assert!(platform.drawn.is_empty(), "upstream drew more for its keys");

    // The state at the end: the tree, where the data and the stack that
    // exist end and start, and the caches, page for page.
    let tree = pager.tree.as_ref().expect("a tree");
    let last = Entry::new(END.last.0, END.last.1);
    assert!(tree.holds(&array(END.root), END.size, last));
    assert_eq!(pager.data_top.get(), END.bss_max);
    assert_eq!(pager.stack_bottom.get(), END.stack_min);
    assert_eq!((page_requests, commits), (END.page_requests, END.commits));
    for (section, pages) in [
        (SectionId::Code, END.code),
        (SectionId::Stack, END.stack),
        (SectionId::Data, END.data),
    ] {
        assert!(
            cached(pager.caches.of(section)) == expected(pages),
            "{section:?}"
        );
    }
    // And the next page to evict would be the same.
    assert_eq!(pager.lfsr.next(), END.next_eviction);
    assert_eq!(pager.state.get(), RUNNING);
}

/// The session has everything that the test above is there for: a
/// generated file that lost a part fails here.
#[test]
fn the_session_covers_what_it_should() {
    assert!(matches!(SESSION[0].op, Op::Start));
    assert_eq!(SESSION[0].exchanges.len(), 1);
    assert!(matches!(SESSION[SESSION.len() - 1].op, Op::Exit(0x2a)));

    let (mut code, mut provided, mut committed) = (0, 0, 0);
    let (mut creations, mut updates, mut growths) = (0, 0, 0);
    for step in SESSION {
        let mut created = 0;
        for (request, reply) in step.exchanges {
            let reply = hex(reply);
            match Request::parse(&hex(request)).expect("a request") {
                Request::RequestPage { addr } if (CODE_START..DATA_START).contains(&addr) => {
                    assert_eq!(reply.len(), 292, "a page of the code has no proof");
                    code += 1;
                }
                Request::RequestPage { .. } if reply[256..260] == [0; 4] => provided += 1,
                Request::RequestPage { .. } => committed += 1,
                Request::CommitPage { entry, .. } if entry.counter == 1 => {
                    creations += 1;
                    created += 1;
                }
                Request::CommitPage { .. } => updates += 1,
                _ => {}
            }
        }
        if created > 1 {
            growths += 1;
        }
    }
    assert!(code >= 8, "{code} pages of the code");
    assert!(provided >= 3, "{provided} pages of the package");
    assert!(committed >= 8, "{committed} pages read back");
    assert!(creations >= 8, "{creations} pages created");
    assert!(updates >= 8, "{updates} pages committed again");
    assert!(growths >= 2, "{growths} growths of several pages");

    let count = |wanted: fn(&Op) -> bool| SESSION.iter().filter(|step| wanted(&step.op)).count();
    assert!(count(|op| matches!(op, Op::Send(..))) >= 3);
    assert!(count(|op| matches!(op, Op::Receive(..))) >= 2);
    // An instruction across two pages, and one on a 16-bit boundary.
    assert!(count(|op| matches!(op, Op::Fetch(addr) if addr & 0xff == 0xfe)) >= 2);
    assert!(count(|op| matches!(op, Op::Fetch(addr) if addr & 3 == 2)) >= 3);
    let refused = SESSION.iter().filter(|step| step.result.is_none());
    assert!(refused.clone().count() >= 8);
    assert!(refused.clone().all(|step| step.exchanges.is_empty()));
    // The bytes that the guest received are the first that the host had.
    let received = SESSION
        .iter()
        .find(|step| matches!(step.op, Op::Receive(_, 64)));
    let received = received.expect("a receive of 64 bytes");
    assert_eq!(received.result, Some(64));
    assert_eq!(received.exchanges[0].1, &FED[..128]);
    assert_eq!(STACK_END, 0x8000_0000);
}
