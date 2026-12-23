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
//! the encoding of each of its four values must be in the object exactly
//! once. The encodings are those of `glitchshield` 0.2; if one changes,
//! the search fails and the campaign stops.

use crate::abi::RAM_BASE;
use crate::elf::Symbol;
use crate::merkle::{Digest, Entry, State};

/// What `SecBytes` adds to a byte to make its check copy.
const TWEAK: u8 = 0x5B;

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
        Ok(Self {
            encoding,
            root: root.0,
            size: size.0,
            addr: addr.0,
            counter: counter.0,
        })
    }

    /// The state that `ram` holds. `None` if one of its fields is not a
    /// valid encoding: a protected value whose two copies disagree.
    pub fn decode(&self, ram: &[u8]) -> Option<State> {
        let encoding = self.encoding;
        Some(State {
            root: encoding.read_digest(ram.get(self.root..)?)?,
            size: encoding.read_word(ram.get(self.size..)?)?,
            last: Entry {
                addr: encoding.read_word(ram.get(self.addr..)?)?,
                counter: encoding.read_word(ram.get(self.counter..)?)?,
            },
        })
    }
}

/// The state that a run must end with, and where to read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    pub layout: Layout,
    pub state: State,
}

impl Watch {
    /// `ram` holds a valid state that is not the expected one.
    ///
    /// A state that is not a valid encoding is not counted: every
    /// operation of the crate starts by reporting it to the glitch
    /// handler.
    pub fn changed(&self, ram: &[u8]) -> bool {
        self.layout
            .decode(ram)
            .is_some_and(|state| state != self.state)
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
    /// `root`, `addr`, from offset 16.
    fn ram(state: &State, encoding: Encoding) -> Vec<u8> {
        let mut ram = vec![0; 16];
        ram.extend(encoding.word(state.size));
        ram.extend(encoding.word(state.last.counter));
        ram.extend(encoding.digest(&state.root));
        ram.extend(encoding.word(state.last.addr));
        ram.resize(256, 0);
        ram
    }

    #[test]
    fn the_fields_are_found_and_read_back() {
        for (encoding, size) in [(Encoding::Plain, 44), (Encoding::Hardened, 88)] {
            let state = state();
            let mut ram = ram(&state, encoding);
            let layout = Layout::find(&image(size + 4), &ram, &state, encoding).unwrap();
            assert_eq!(layout.decode(&ram), Some(state));
            let watch = Watch { layout, state };
            assert!(!watch.changed(&ram));

            // another size, validly encoded: the state changed
            let other = State { size: 7, ..state };
            ram[16..16 + encoding.word(7).len()].copy_from_slice(&encoding.word(7));
            assert_eq!(layout.decode(&ram), Some(other));
            assert!(watch.changed(&ram));

            // the object is too small to hold the state
            assert!(Layout::find(&image(size - 4), &ram, &other, encoding).is_err());
        }
    }

    #[test]
    fn a_broken_pair_is_not_a_state() {
        let state = state();
        let ram = ram(&state, Encoding::Hardened);
        let layout = Layout::find(&image(88), &ram, &state, Encoding::Hardened).unwrap();
        let watch = Watch { layout, state };
        // one bit in one copy of each field in turn: 4 + 4, 4 + 4, 32 + 32, 4 + 4
        for byte in 16..16 + 88 {
            let mut broken = ram.clone();
            broken[byte] ^= 0x10;
            assert_eq!(layout.decode(&broken), None, "byte {byte}");
            assert!(!watch.changed(&broken));
        }
        // the plain encoding has no such thing: every bit is another state
        let ram = self::ram(&state, Encoding::Plain);
        let layout = Layout::find(&image(44), &ram, &state, Encoding::Plain).unwrap();
        let watch = Watch { layout, state };
        for byte in 16..16 + 44 {
            let mut other = ram.clone();
            other[byte] ^= 0x10;
            assert!(watch.changed(&other), "byte {byte}");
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
