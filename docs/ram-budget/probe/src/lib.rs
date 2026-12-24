// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What `docs/ram-budget.md` is measured with.
//!
//! - The size of each type the document names, as `core::mem::size_of`
//!   gives it: in [`TABLE`] for a program of the host, and as the size of
//!   a symbol `SIZE_*` for a target on which nothing runs
//!   (`llvm-nm --print-size` on the library).
//! - [`Device`], a platform for the image whose stack is measured: its
//!   functions are in this crate and are never inlined, so that the frames
//!   of the image are those of the VM, and the calls to the platform are
//!   calls.

#![no_std]

use core::mem::{align_of, size_of};

use glitchshield::GsBool;
use vanadium_rs::cpu::Cpu;
use vanadium_rs::halt::Halt;
use vanadium_rs::merkle::MerkleTree;
use vanadium_rs::pager::Pager;
use vanadium_rs::platform::{Platform, Seed, SeedUnavailable, TransportError};
use vanadium_rs::vm::{Paged, Vm};
use vanadium_rs::wire::MAX_RESPONSE_SIZE;

/// Declares, for each type, a symbol that has its size, and [`TABLE`].
macro_rules! sizes {
    ($($name:ident: $ty:ty),* $(,)?) => {
        $(
            #[doc = concat!("As many bytes as `", stringify!($ty), "`.")]
            #[unsafe(no_mangle)]
            #[allow(unsafe_code)]
            pub static $name: [u8; size_of::<$ty>()] = [0; size_of::<$ty>()];
        )*

        /// The name of each symbol, the size of its type and its alignment.
        pub const TABLE: &[(&str, usize, usize)] = &[
            $((stringify!($name), size_of::<$ty>(), align_of::<$ty>()),)*
        ];
    };
}

// The platform of these VMs is `()`, which takes no room: the sizes are
// those of the VM alone. One VM is lent its platform.
sizes! {
    SIZE_VM_LENT_4_4_4: Vm<&'static mut (), 4, 4, 4>,
    SIZE_VM_1_1_1: Vm<(), 1, 1, 1>,
    SIZE_VM_2_2_2: Vm<(), 2, 2, 2>,
    SIZE_VM_2_2_4: Vm<(), 2, 2, 4>,
    SIZE_VM_4_4_4: Vm<(), 4, 4, 4>,
    SIZE_VM_4_4_8: Vm<(), 4, 4, 8>,
    SIZE_VM_8_8_8: Vm<(), 8, 8, 8>,
    SIZE_VM_8_4_16: Vm<(), 8, 4, 16>,
    SIZE_PAGED_4_4_4: Paged<(), 4, 4, 4>,
    SIZE_PAGER_4_4_4: Pager<4, 4, 4>,
    SIZE_PAGER_1_1_1: Pager<1, 1, 1>,
    SIZE_PAGER_2_1_1: Pager<2, 1, 1>,
    SIZE_PAGER_1_2_1: Pager<1, 2, 1>,
    SIZE_PAGER_1_1_2: Pager<1, 1, 2>,
    SIZE_TRANSPORT_BUFFER: [u8; MAX_RESPONSE_SIZE],
    SIZE_TREE: MerkleTree,
    SIZE_TREE_OR_NONE: Option<MerkleTree>,
    SIZE_HALT: Halt,
    SIZE_CPU: Cpu,
}

/// A platform that computes nothing of what a platform has to compute.
///
/// What its functions do does not matter, and no guest runs on it: the
/// image is read, never run. Each function reads its arguments and the
/// state, so that the compiler keeps the call and what the VM passes.
pub struct Device {
    /// What the functions read and change.
    pub word: u32,
}

impl Platform for Device {
    #[inline(never)]
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; 32] {
        let mut out = [0; 32];
        for part in parts {
            for (to, from) in out.iter_mut().zip(part.iter()) {
                *to ^= *from ^ self.word as u8;
            }
        }
        out
    }

    #[inline(never)]
    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut out = [0; 32];
        for part in parts {
            for ((to, from), key) in out.iter_mut().zip(part.iter()).zip(key) {
                *to ^= *from ^ *key ^ self.word as u8;
            }
        }
        out
    }

    #[inline(never)]
    fn aes256_cbc_encrypt(&mut self, key: &[u8; 32], iv: &[u8; 16], page: &mut [u8; 256]) {
        for (at, byte) in page.iter_mut().enumerate() {
            *byte ^= key[at % 32] ^ iv[at % 16] ^ self.word as u8;
        }
    }

    // Not the body of the function above: the compiler would make one
    // function of the two, and the image would not say which is called.
    #[inline(never)]
    fn aes256_cbc_decrypt(&mut self, key: &[u8; 32], iv: &[u8; 16], page: &mut [u8; 256]) {
        for (at, byte) in page.iter_mut().enumerate() {
            *byte = byte.wrapping_sub(key[at % 32] ^ iv[at % 16] ^ self.word as u8);
        }
    }

    #[inline(never)]
    fn random(&mut self, buf: &mut [u8]) {
        for byte in buf {
            self.word = self.word.wrapping_mul(1_103_515_245).wrapping_add(12345);
            *byte = (self.word >> 16) as u8;
        }
    }

    #[inline(never)]
    fn device_seed(&mut self, _: Seed) -> Result<[u8; 32], SeedUnavailable> {
        if self.word == 0 {
            return Err(SeedUnavailable);
        }
        Ok([self.word as u8; 32])
    }

    #[inline(never)]
    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        glitchshield::ct::eq(manifest, signature)
    }

    #[inline(never)]
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let mut len = 0;
        for (to, from) in response.iter_mut().zip(request) {
            *to = *from ^ self.word as u8;
            len += 1;
        }
        if self.word & 1 == 0 {
            return Err(TransportError);
        }
        Ok(len)
    }

    #[inline(never)]
    fn debug(&mut self, text: &[u8]) {
        self.word ^= text.len() as u32;
    }
}

/// A signature for the manifest, from where the optimizer of the image
/// does not see.
#[inline(never)]
pub fn signature(device: &Device) -> [u8; 32] {
    [device.word as u8; 32]
}
