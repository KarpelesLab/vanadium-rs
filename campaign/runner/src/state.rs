// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The trusted state of the tree, read from the RAM of the device.
//!
//! An image keeps its state in a `static` named `STATE`. The runner reads
//! it there when a run has ended, without any code of the image: a fault
//! cannot change what the runner sees of it.
//!
//! The crate gives no access to the fields of its state, and their order
//! in memory is the compiler's choice. So the place of each field is
//! found, once per image, in a fault-free run that leaves a known state:
//! the encoding of each of its values must be in the object exactly
//! once. The encodings are those of `glitchshield` 0.2; if one changes,
//! the search fails and the campaign stops.
//!
//! The state of the crate has a fifth word, the sum of the size and of
//! the last entry, which every operation checks before anything else: a
//! state whose sum is not the one of its words is no more a state than
//! one with a broken pair. The plain twin has no such word.

use crate::abi::RAM_BASE;
use crate::elf::Symbol;
use crate::merkle::{Digest, Entry, State};

/// What `SecBytes` adds to a byte to make its check copy.
const TWEAK: u8 = 0x5B;

/// What the sum of the state of the crate starts from
/// (`vanadium_rs::merkle`, `SUM_SEED`).
const SUM_SEED: u32 = 0x7707_E3E5;

/// The sum that the crate keeps with `state`.
fn sum_of(state: &State) -> u32 {
    SUM_SEED ^ state.size ^ state.last.addr ^ state.last.counter
}

/// How an image stores the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// A plain array and plain words.
    Plain,
    /// `SecBytes<32>`: the bytes, then each byte plus `0x5B`. `SecU32`:
    /// the word, then its complement.
    Hardened,
}

impl Encoding {
    fn digest(self, value: &Digest) -> Vec<u8> {
        let mut bytes = value.to_vec();
        if self == Encoding::Hardened {
            bytes.extend(value.iter().map(|byte| byte.wrapping_add(TWEAK)));
        }
        bytes
    }

    fn word(self, value: u32) -> Vec<u8> {
        let mut bytes = value.to_le_bytes().to_vec();
        if self == Encoding::Hardened {
            bytes.extend((!value).to_le_bytes());
        }
        bytes
    }

    /// The digest at the start of `bytes`, if it is a valid encoding.
    fn read_digest(self, bytes: &[u8]) -> Option<Digest> {
        let value: Digest = bytes.get(..32)?.try_into().ok()?;
        (bytes.get(..self.digest(&value).len())? == self.digest(&value)).then_some(value)
    }

    /// The word at the start of `bytes`, if it is a valid encoding.
    fn read_word(self, bytes: &[u8]) -> Option<u32> {
        let value = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        (bytes.get(..self.word(value).len())? == self.word(value)).then_some(value)
    }
}

/// Where the fields of the state are: offsets in the RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub encoding: Encoding,
    root: usize,
    size: usize,
    addr: usize,
    counter: usize,
    /// The sum of the three words above; the plain state has none.
    sum: Option<usize>,
}

impl Layout {
    /// Finds the fields of `state` in the `STATE` object of an image,
    /// one of its data `objects`, in the RAM that a fault-free run left
    /// with `state` in it.
    pub fn find(
        objects: &[Symbol],
        ram: &[u8],
        state: &State,
        encoding: Encoding,
    ) -> Result<Self, String> {
        let object = objects
            .iter()
            .find(|symbol| symbol.name == "STATE" || symbol.name.ends_with("::STATE"))
            .ok_or("the image has no STATE object")?;
        let start = object.addr.wrapping_sub(RAM_BASE) as usize;
        let end = start + object.size as usize;
        if end > ram.len() {
            return Err("the STATE object is not in RAM".into());
        }

        // The offset of the one place where `pattern` is, on a multiple
        // of `align`, and outside `taken`.
        let place = |what: &str, pattern: Vec<u8>, align: usize, taken: &[(usize, usize)]| {
            let free = |at: usize| {
                taken
                    .iter()
                    .all(|(from, to)| at + pattern.len() <= *from || at >= *to)
            };
            let found: Vec<usize> = (start..=end.saturating_sub(pattern.len()))
                .filter(|at| at % align == 0 && free(*at))
                .filter(|at| ram[*at..*at + pattern.len()] == pattern[..])
                .collect();
            match found[..] {
                [at] => Ok((at, at + pattern.len())),
                _ => Err(format!(
                    "the {what} of the expected state is {} times in the STATE object \
                     ({:#x}, {} bytes), and must be there once",
                    found.len(),
                    object.addr,
                    object.size
                )),
            }
        };
        let root = place("root", encoding.digest(&state.root), 1, &[])?;
        let size = place("size", encoding.word(state.size), 4, &[root])?;
        let addr = place(
            "address of the last entry",
            encoding.word(state.last.addr),
            4,
            &[root, size],
        )?;
        let counter = place(
            "counter of the last entry",
            encoding.word(state.last.counter),
            4,
            &[root, size, addr],
        )?;
        let sum = match encoding {
            Encoding::Plain => None,
            Encoding::Hardened => Some(
                place(
                    "sum of the size and of the last entry",
                    encoding.word(sum_of(state)),
                    4,
                    &[root, size, addr, counter],
                )?
                .0,
            ),
        };
        Ok(Self {
            encoding,
            root: root.0,
            size: size.0,
            addr: addr.0,
            counter: counter.0,
            sum,
        })
    }

    /// The state that `ram` holds. `None` if it is not a valid one: a
    /// protected value whose two copies disagree, or a size and a last
    /// entry that are not those of the sum.
    pub fn decode(&self, ram: &[u8]) -> Option<State> {
        let encoding = self.encoding;
        let state = State {
            root: encoding.read_digest(ram.get(self.root..)?)?,
            size: encoding.read_word(ram.get(self.size..)?)?,
            last: Entry {
                addr: encoding.read_word(ram.get(self.addr..)?)?,
                counter: encoding.read_word(ram.get(self.counter..)?)?,
            },
        };
        if let Some(sum) = self.sum
            && encoding.read_word(ram.get(sum..)?)? != sum_of(&state)
        {
            return None;
        }
        Some(state)
    }
}

/// The state that a run must end with, and where to read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    pub layout: Layout,
    /// The state that the fault-free run leaves.
    pub state: State,
    /// For a commit that the fault-free run accepts: the state before
    /// it. `None` for a request of the attacker, which no run may accept.
    pub before: Option<State>,
}

impl Watch {
    /// `ram` holds a valid state that the attacker wants.
    ///
    /// For a request of his, which no run may accept: any other state
    /// than the one before it.
    ///
    /// For a commit that is accepted without a fault: the run `accepted`
    /// and the root is still the one before. The device goes on with the
    /// new version of the page while the tree has the old one, which the
    /// host can then serve again. Nothing else is counted there. A run
    /// that refuses an honest commit stops the device, whatever the
    /// state. A fault in what is hashed gives a root that no proof leads
    /// to, and the device stops at its next request.
    ///
    /// A state that is not valid (a broken pair, a sum that is not the
    /// one of its words) is not counted: every operation of the crate
    /// starts by reporting it to the glitch handler.
    pub fn changed(&self, ram: &[u8], accepted: bool) -> bool {
        let Some(state) = self.layout.decode(ram) else {
            return false;
        };
        match self.before {
            Some(before) => accepted && state.root == before.root,
            None => state != self.state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> State {
        let mut root = [0; 32];
        for (index, byte) in root.iter_mut().enumerate() {
            *byte = 0xA0 ^ (7 * index as u8);
        }
        State {
            root,
            size: 6,
            last: Entry {
                addr: 0x3000_0500,
                counter: 5,
            },
        }
    }

    /// The data objects of an image whose `STATE` is `size` bytes at
    /// offset 16 of the RAM.
    fn image(size: u32) -> Vec<Symbol> {
        vec![Symbol {
            addr: RAM_BASE + 16,
            size,
            name: "verify_protected::STATE".into(),
        }]
    }

    /// The RAM with the fields of `state` in the order `size`, `counter`,
    /// `root`, `addr`, from offset 16; then the sum, if the encoding has
    /// one.
    fn ram(state: &State, encoding: Encoding) -> Vec<u8> {
        let mut ram = vec![0; 16];
        ram.extend(encoding.word(state.size));
        ram.extend(encoding.word(state.last.counter));
        ram.extend(encoding.digest(&state.root));
        ram.extend(encoding.word(state.last.addr));
        if encoding == Encoding::Hardened {
            ram.extend(encoding.word(sum_of(state)));
        }
        ram.resize(256, 0);
        ram
    }

    /// Where `ram` puts the sum of a hardened state.
    const SUM_AT: usize = 16 + 88;

    #[test]
    fn the_fields_are_found_and_read_back() {
        for (encoding, size) in [(Encoding::Plain, 44), (Encoding::Hardened, 96)] {
            let state = state();
            let mut ram = ram(&state, encoding);
            let layout = Layout::find(&image(size + 4), &ram, &state, encoding).unwrap();
            assert_eq!(layout.decode(&ram), Some(state));
            let watch = Watch {
                layout,
                state,
                before: None,
            };
            assert!(!watch.changed(&ram, false));

            // another size, validly encoded...
            let other = State { size: 7, ..state };
            ram[16..16 + encoding.word(7).len()].copy_from_slice(&encoding.word(7));
            if encoding == Encoding::Hardened {
                // ...is not a state while the sum is the one of the size
                // before
                assert_eq!(layout.decode(&ram), None);
                assert!(!watch.changed(&ram, false));
                ram[SUM_AT..SUM_AT + 8].copy_from_slice(&encoding.word(sum_of(&other)));
            }
            // ...the state changed
            assert_eq!(layout.decode(&ram), Some(other));
            assert!(watch.changed(&ram, false));

            // the object is too small to hold the state
            assert!(Layout::find(&image(size - 4), &ram, &other, encoding).is_err());
        }
    }

    #[test]
    fn a_broken_pair_is_not_a_state() {
        let state = state();
        let ram = ram(&state, Encoding::Hardened);
        let layout = Layout::find(&image(96), &ram, &state, Encoding::Hardened).unwrap();
        let watch = Watch {
            layout,
            state,
            before: None,
        };
        // one bit in one copy of each field in turn: 4 + 4, 4 + 4, 32 + 32,
        // 4 + 4, and the sum, 4 + 4
        for byte in 16..16 + 96 {
            let mut broken = ram.clone();
            broken[byte] ^= 0x10;
            assert_eq!(layout.decode(&broken), None, "byte {byte}");
            assert!(!watch.changed(&broken, false));
        }
        // the plain encoding has no such thing: every bit is another state
        let ram = self::ram(&state, Encoding::Plain);
        let layout = Layout::find(&image(44), &ram, &state, Encoding::Plain).unwrap();
        let watch = Watch {
            layout,
            state,
            before: None,
        };
        for byte in 16..16 + 44 {
            let mut other = ram.clone();
            other[byte] ^= 0x10;
            assert!(watch.changed(&other, false), "byte {byte}");
        }
    }

    /// What a call that lands in a function that writes one word leaves:
    /// each word of the state is a valid pair, and they are not those of
    /// the sum.
    #[test]
    fn a_word_that_changed_alone_is_not_a_state() {
        let state = state();
        let ram = ram(&state, Encoding::Hardened);
        let layout = Layout::find(&image(96), &ram, &state, Encoding::Hardened).unwrap();
        let watch = Watch {
            layout,
            state,
            before: None,
        };
        // the size, the counter, the address, the sum: one more
        for (at, value) in [
            (16, state.size),
            (24, state.last.counter),
            (96, state.last.addr),
            (SUM_AT, sum_of(&state)),
        ] {
            let mut other = ram.clone();
            other[at..at + 8].copy_from_slice(&Encoding::Hardened.word(value + 1));
            assert_eq!(layout.decode(&other), None, "offset {at}");
            assert!(!watch.changed(&other, false));
        }
    }

    /// A commit that is accepted without a fault: what counts is a run
    /// that accepts and leaves the root before it.
    #[test]
    fn the_state_of_a_commit_goes_with_the_answer() {
        let before = state();
        let mut root = before.root;
        root[31] ^= 0x80;
        let after = State {
            root,
            size: before.size + 1,
            ..before
        };
        for encoding in [Encoding::Plain, Encoding::Hardened] {
            let size = if encoding == Encoding::Plain { 44 } else { 96 };
            let committed = ram(&after, encoding);
            let untouched = ram(&before, encoding);
            let layout = Layout::find(&image(size), &committed, &after, encoding).unwrap();
            let watch = Watch {
                layout,
                state: after,
                before: Some(before),
            };
            assert!(!watch.changed(&committed, true));
            assert!(!watch.changed(&untouched, false));
            // accepted, and the commit is not in the root
            assert!(watch.changed(&untouched, true));
            let stale = ram(
                &State {
                    root: before.root,
                    ..after
                },
                encoding,
            );
            assert!(watch.changed(&stale, true));
            // refused, and the commit is in the state: the signal was lost
            assert!(!watch.changed(&committed, false));
            // a root that is neither
            let mut root = after.root;
            root[0] ^= 1;
            let other = ram(&State { root, ..after }, encoding);
            assert!(!watch.changed(&other, true));
            assert!(!watch.changed(&other, false));
        }
    }

    #[test]
    fn a_value_that_is_there_twice_is_refused() {
        // the counter of the last entry is the size of the tree
        let mut state = state();
        state.last.counter = state.size;
        let ram = ram(&state, Encoding::Plain);
        let error = Layout::find(&image(44), &ram, &state, Encoding::Plain).unwrap_err();
        assert!(error.contains("2 times"), "{error}");
        // no STATE object
        assert!(Layout::find(&[], &ram, &state, Encoding::Plain).is_err());
    }
}
