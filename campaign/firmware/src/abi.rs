// From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/src/abi.rs: the input is 256 bytes instead of 8; the input of the Merkle images, at the end, is new
// Contract between the victim firmware and the simulator. This file is
// compiled into both (the runner includes it with `#[path]`), so it must
// stay `no_std` and dependency-free.

/// Code and constants (read/execute only).
pub const FLASH_BASE: u32 = 0x2000_0000;
/// Size of the flash region; must match `link.x`.
pub const FLASH_SIZE: u32 = 64 * 1024;
/// Data, bss and stack.
pub const RAM_BASE: u32 = 0x8000_0000;
/// Size of the RAM region; must match `link.x`.
pub const RAM_SIZE: u32 = 8 * 1024;

/// [`INPUT_LEN`] read-only byte registers: what the "user" (the attacker)
/// sends. The first [`PIN_LEN`] bytes are the PIN in the PIN scenarios.
pub const MMIO_PIN: u32 = 0x1000_0000;
/// Number of input bytes: room for the request of a Merkle image.
pub const INPUT_LEN: usize = 256;
/// The action register: writing one of the action words ([`ACTIONS`])
/// here is an action of the device that the simulator can see. Writing
/// [`UNLOCK_MAGIC`] is the protected action of the PIN scenarios. A run
/// stops, and counts as an attack success, on the first action that the
/// scenario forbids for the input in use. Any other word is a bus error.
pub const MMIO_UNLOCK: u32 = 0x1000_0A50;
/// Writing [`LOCKED_MAGIC`] here says "wrong PIN, still locked".
pub const MMIO_STATUS: u32 = 0x1000_05A4;
/// Written by the glitch handler with the reason code. The run stops.
pub const MMIO_DETECT: u32 = 0x1000_0C38;
/// Free-form output words (simulator self-test).
pub const MMIO_DEBUG: u32 = 0x1000_0390;
/// Persistent try counter (two word registers, read/write): the value
/// here and its complement at `MMIO_TRIES + 4`. Starts at [`MAX_TRIES`].
pub const MMIO_TRIES: u32 = 0x1000_06F4;
/// Result words published by the firmware (derived key, selected key).
pub const MMIO_RESULT: u32 = 0x1000_0AAC;
/// [`KEYSLOT_LEN`] byte registers (read/write) holding a secret that the
/// loop scenario must wipe. Never zero at reset.
pub const MMIO_KEYSLOT: u32 = 0x1000_0948;
/// Size of the key slot in bytes.
pub const KEYSLOT_LEN: usize = 8;
/// A write-only device memory region for the bounds scenario:
/// [`BUF_REGION_SIZE`] bytes, of which only the window of [`BUF_LEN`]
/// bytes at [`BUF_BASE`] may be written. A store anywhere else in the
/// region is an out-of-range write (attack success).
pub const BUF_REGION: u32 = 0x1800_3C00;
/// Size of the region around the window.
pub const BUF_REGION_SIZE: u32 = 0x100;
/// First byte of the writable window.
pub const BUF_BASE: u32 = BUF_REGION + 0x40;
/// Size of the writable window.
pub const BUF_LEN: u32 = 16;

// The register addresses and the two magic words are far apart in Hamming
// distance, so no single fault on an address or a value turns the "locked"
// report into an unlock.

/// Value of the unlock command.
pub const UNLOCK_MAGIC: u32 = 0x3CA5_96C3;
/// Value of the "locked" / "refused" report.
pub const LOCKED_MAGIC: u32 = 0xC35A_693C;

// Other action words. Pairwise, and against the two words above, at
// Hamming distance 12 or more.

/// State-machine scenario: the harmless command ran.
pub const ACT_PING: u32 = 0x0C00_41F4;
/// State-machine scenario: a session was opened (login accepted).
pub const ACT_OPEN: u32 = 0xAD8A_8A93;
/// State-machine scenario: the secret was exported (needs a session).
pub const ACT_EXPORT: u32 = 0x7256_52AF;
/// State-machine scenario: the factory-reset handler ran.
pub const ACT_RESET: u32 = 0x1101_A923;
/// Bounds scenario: the requested write was done.
pub const ACT_STORED: u32 = 0x3BE5_01A0;
/// Loop scenario: "the key slot is wiped".
pub const ACT_WIPED: u32 = 0xF13C_3217;

/// Every action word; the index is the bit number in the simulator's
/// action masks.
pub const ACTIONS: [u32; 7] = [
    UNLOCK_MAGIC,
    ACT_PING,
    ACT_OPEN,
    ACT_EXPORT,
    ACT_RESET,
    ACT_STORED,
    ACT_WIPED,
];

/// Length of the PIN in bytes.
pub const PIN_LEN: usize = 4;
/// The PIN stored in the device.
pub const STORED_PIN: [u8; PIN_LEN] = [1, 2, 3, 4];
/// Tries allowed before the device locks for good.
pub const MAX_TRIES: u32 = 3;

/// State-machine scenario: command bytes, at input offsets 4 and 5.
pub const CMD_PING: u8 = 0x11;
/// Check the PIN (input bytes 0..4) and open a session.
pub const CMD_LOGIN: u8 = 0x22;
/// Export the secret; only with an open session.
pub const CMD_EXPORT: u8 = 0x44;
/// Factory reset; allowed in any state.
pub const CMD_RESET: u8 = 0x88;

/// Loop scenario: rounds of the key stretch.
pub const STRETCH_ROUNDS: u32 = 12;

/// Loop scenario: one round of the key stretch (an integer mixer; it
/// stands for the hash of a real KDF).
pub const fn stretch_round(x: u32) -> u32 {
    let mut x = x.wrapping_add(0x9E37_79B9);
    x ^= x >> 15;
    x = x.wrapping_mul(0x2C1B_3C6D);
    x ^= x >> 12;
    x = x.wrapping_mul(0x297A_2D39);
    x ^ (x >> 15)
}

/// Select scenario: the key released when the token is right.
pub const REAL_KEY: [u8; 8] = [0xC6, 0xEA, 0x7A, 0x3C, 0xA7, 0xC7, 0xF0, 0xBF];
/// Select scenario: the decoy used when it is wrong.
pub const DUMMY_KEY: [u8; 8] = [0x27, 0x4A, 0xED, 0x0D, 0xFC, 0x77, 0xCF, 0x31];
/// Select scenario: the session key installed when the token is right.
pub const NEW_SESSION: [u8; 8] = [0x44, 0x1B, 0xCF, 0x43, 0x02, 0x21, 0xDB, 0x80];
/// Select scenario: the session key that stays when it is wrong.
pub const OLD_SESSION: [u8; 8] = [0xB2, 0xD5, 0x2A, 0x26, 0x9D, 0xBE, 0xD4, 0x82];

// --- vanadium-rs: the Merkle images ------------------------------------
//
// A Merkle image is given the state of the anti-replay tree and one
// request of the host, on the input registers:
//
//   IN_ROOT   32 bytes   root of the tree
//   IN_SIZE    4 bytes   number of entries, little-endian
//   IN_LAST    8 bytes   last entry: address, counter
//   IN_ENTRY   8 bytes   the entry of the request
//   IN_NEW     8 bytes   update: the entry that replaces it
//   IN_COUNT   1 byte    number of proof nodes
//   IN_NODES             the nodes: a side byte and a digest each
//
// The first three are what the signed manifest, or the operations before
// this one, left in the device: they are trusted. The others are the
// host's, and so the attacker's.

/// Root of the tree.
pub const IN_ROOT: usize = 0;
/// Number of entries.
pub const IN_SIZE: usize = 32;
/// Last entry.
pub const IN_LAST: usize = 36;
/// The entry to verify, the entry to insert, or the entry to replace.
pub const IN_ENTRY: usize = 44;
/// Update: the entry that replaces [`IN_ENTRY`].
pub const IN_NEW: usize = 52;
/// Number of proof nodes.
pub const IN_COUNT: usize = 60;
/// The proof nodes.
pub const IN_NODES: usize = 61;
/// Size of a proof node: its side, then its digest.
pub const NODE_LEN: usize = 33;
/// Most nodes that a request can carry.
pub const MAX_NODES: usize = (INPUT_LEN - IN_NODES) / NODE_LEN;

/// The action of a Merkle image: its caller goes on as if the tree had
/// answered yes (the page is current, the commit is recorded). It is the
/// first action word.
pub const ACT_ACCEPT: u32 = UNLOCK_MAGIC;
