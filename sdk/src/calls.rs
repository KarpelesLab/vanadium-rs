// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The system calls that take values and byte buffers: debug, exit, send,
//! receive, and the two demonstration calls.
//!
//! A call that the machine refuses does not return an error: the machine
//! stops the guest. The wrappers keep to what every machine accepts, so
//! that a safe call does not stop the guest for its size or for an empty
//! buffer.

use core::fmt;

use crate::{arch, nr};

/// The most bytes that one debug call carries: upstream's machine copies
/// the text into a buffer of 1024 bytes and terminates it.
pub const DEBUG_MAX_SIZE: usize = 1023;

/// The most bytes that one send call carries: the size of the transport
/// buffer of the streaming machine.
pub const SEND_MAX_SIZE: usize = 512;

/// The most bytes that [`reverse`] takes: upstream's `ECALL_IO_MAX_SIZE`,
/// the bound of one transfer between the host and the guest.
pub const IO_MAX_SIZE: usize = 4096;

/// Sends `text` to the debug output of the machine.
///
/// A machine built without debug output ignores the call. A text longer
/// than [`DEBUG_MAX_SIZE`] goes out in several calls. The machine prints
/// it as a C string: it stops at a zero byte.
pub fn debug(text: &str) {
    for chunk in text.as_bytes().chunks(DEBUG_MAX_SIZE) {
        // SAFETY: the machine reads `chunk.len()` bytes at
        // `chunk.as_ptr()`, which the borrow keeps readable, and writes
        // no guest memory.
        unsafe { arch::ecall(nr::DEBUG, chunk.as_ptr() as usize, chunk.len(), 0) };
    }
}

/// The debug output of the machine as a [`fmt::Write`], for `write!` and
/// `writeln!`. Each piece of the formatted text is one [`debug`] call.
///
/// Formatting links the code of `core::fmt` into the guest.
#[derive(Clone, Copy, Debug, Default)]
pub struct DebugWriter;

impl fmt::Write for DebugWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        debug(text);
        Ok(())
    }
}

/// Stops the guest with the exit code `code`. Returning `code` from the
/// main function does the same.
pub fn exit(code: u32) -> ! {
    arch::exit(code)
}

/// Sends `data` to the host.
///
/// The host receives a stream of bytes: data longer than
/// [`SEND_MAX_SIZE`] goes out in several calls, and empty data in none.
/// When the machine cannot send, it stops the guest: the function returns
/// once the host has the bytes.
pub fn send(data: &[u8]) {
    for chunk in data.chunks(SEND_MAX_SIZE) {
        // SAFETY: the machine reads `chunk.len()` bytes at
        // `chunk.as_ptr()`, which the borrow keeps readable, and writes
        // no guest memory.
        unsafe { arch::ecall(nr::SEND, chunk.as_ptr() as usize, chunk.len(), 0) };
    }
}

/// Receives bytes from the host into `buf`, in one call, and returns how
/// many: at most `buf.len()`, and 0 when the host has nothing to give.
///
/// How much comes back is the machine's choice. The streaming machine
/// returns what the host answered, which may be less than asked. Upstream's
/// test machines return the whole of `buf` or nothing. See [`recv_exact`].
pub fn recv(buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    // SAFETY: the machine writes the bytes it received at
    // `buf.as_mut_ptr()`, at most the `buf.len()` it was asked for: this
    // is the memory that the exclusive borrow covers. It reads no guest
    // memory.
    let received = unsafe { arch::ecall(nr::RECV, buf.as_mut_ptr() as usize, buf.len(), 0) };
    // No more than the buffer, whatever the machine returned.
    received.min(buf.len())
}

/// Fills `buf` with bytes from the host, in as many [`recv`] calls as it
/// takes. Returns `false` if the host ran out first: the start of `buf`
/// then holds what was received.
#[must_use]
pub fn recv_exact(buf: &mut [u8]) -> bool {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..)
        && !rest.is_empty()
    {
        let received = recv(rest);
        if received == 0 {
            return false;
        }
        filled += received;
    }
    true
}

/// Demonstration call: returns `value + 100`, wrapping, computed by the
/// machine.
#[must_use]
pub fn host_add(value: u32) -> u32 {
    // SAFETY: the call takes a value and returns one. The machine touches
    // no guest memory.
    unsafe { arch::ecall(nr::HOST_ADD, value as usize, 0, 0) as u32 }
}

/// Demonstration call: the machine reverses the bytes of `buf`, in place.
///
/// Returns `false`, with `buf` as it was, if `buf` is longer than
/// [`IO_MAX_SIZE`]: the machine would stop the guest.
///
/// The call is made for machines on flat memory. Upstream's streaming
/// machine serves it for a buffer inside one page of 256 bytes, and stops
/// a guest that passes one that crosses a page.
#[must_use]
pub fn reverse(buf: &mut [u8]) -> bool {
    if buf.len() > IO_MAX_SIZE {
        return false;
    }
    if !buf.is_empty() {
        // SAFETY: the machine reads and writes `buf.len()` bytes at
        // `buf.as_mut_ptr()`: this is the memory that the exclusive
        // borrow covers.
        unsafe { arch::ecall(nr::REVERSE, buf.as_mut_ptr() as usize, buf.len(), 0) };
    }
    true
}
