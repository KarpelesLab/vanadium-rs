// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Requests: built by the device, parsed by the host.

use core::fmt;

use super::{
    COMMAND_SIZE, EXIT_REQUEST_SIZE, FATAL_REQUEST_SIZE, MANIFEST_REQUEST_SIZE, PAGE_REQUEST_SIZE,
    RECV_REQUEST_SIZE, Reader, SEND_MAX_SIZE, SEND_REQUEST_HEADER_SIZE, WireError, Writer,
};
use crate::PAGE_SIZE;
use crate::platform::SHA256_SIZE;
use crate::proof::Entry;

/// The commands of the protocol: the 16-bit id that starts a request.
///
/// The protocol is upstream's, and these are its commands today. One that
/// upstream adds is a variant more: a `match` outside of this crate has
/// an arm for the commands that it does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u16)]
pub enum Command {
    /// Asks for a page of guest memory.
    RequestPage = 0x6101,
    /// Gives the host a new version of a writeable page to store.
    CommitPage = 0x6201,
    /// Gives the host bytes that the guest sends.
    SendBuffer = 0x6301,
    /// Asks the host for bytes that the guest receives.
    RecvBuffer = 0x6401,
    /// Tells the host that the guest exited, and with which code.
    Exit = 0x6501,
    /// Reports a fatal error to the host. Upstream's host answers it, and
    /// upstream's VM never sends it.
    Fatal = 0x6601,
    /// Asks for the manifest of the application.
    RequestManifest = 0x6701,
}

impl Command {
    /// Every command. A slice: how many there are is not in its type.
    pub const ALL: &'static [Self] = &[
        Self::RequestPage,
        Self::CommitPage,
        Self::SendBuffer,
        Self::RecvBuffer,
        Self::Exit,
        Self::Fatal,
        Self::RequestManifest,
    ];

    /// The id of the command.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The command whose id is `id`, if there is one.
    pub const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            0x6101 => Self::RequestPage,
            0x6201 => Self::CommitPage,
            0x6301 => Self::SendBuffer,
            0x6401 => Self::RecvBuffer,
            0x6501 => Self::Exit,
            0x6601 => Self::Fatal,
            0x6701 => Self::RequestManifest,
            _ => return None,
        })
    }

    /// The id as it starts a request: little-endian.
    pub const fn to_bytes(self) -> [u8; COMMAND_SIZE] {
        self.id().to_le_bytes()
    }
}

/// A command followed by one 32-bit integer.
const fn command_u32(command: Command, value: u32) -> [u8; COMMAND_SIZE + 4] {
    let [c0, c1] = command.to_bytes();
    let [v0, v1, v2, v3] = value.to_le_bytes();
    [c0, c1, v0, v1, v2, v3]
}

/// Builds the request for the page at `addr`.
///
/// The reply is parsed with
/// [`PageResponse::parse_read_only`](super::PageResponse::parse_read_only)
/// or
/// [`PageResponse::parse_writeable`](super::PageResponse::parse_writeable),
/// according to the section of `addr`.
pub const fn page_request(addr: u32) -> [u8; PAGE_REQUEST_SIZE] {
    command_u32(Command::RequestPage, addr)
}

/// Builds the request for the manifest. The reply is parsed with
/// [`Manifest::parse`](super::Manifest::parse).
pub const fn manifest_request() -> [u8; MANIFEST_REQUEST_SIZE] {
    Command::RequestManifest.to_bytes()
}

/// Builds the request for at most `max_size` bytes that the guest
/// receives. The reply is parsed with
/// [`parse_recv_response`](super::parse_recv_response).
///
/// A reply is never longer than the buffer it is received in: there is no
/// use asking for more than that.
pub const fn recv_request(max_size: u16) -> [u8; RECV_REQUEST_SIZE] {
    let [c0, c1] = Command::RecvBuffer.to_bytes();
    let [m0, m1] = max_size.to_le_bytes();
    [c0, c1, m0, m1]
}

/// Builds the request that tells the host that the guest exited with
/// `code`. The reply is empty.
pub const fn exit_request(code: u32) -> [u8; EXIT_REQUEST_SIZE] {
    command_u32(Command::Exit, code)
}

/// Builds the request that reports a fatal error to the host. The reply is
/// empty.
pub const fn fatal_request() -> [u8; FATAL_REQUEST_SIZE] {
    Command::Fatal.to_bytes()
}

/// A commit request, being built in place in a buffer of the caller.
///
/// The page is copied once, from where the caller keeps it in clear into
/// the request, and nowhere else: [`new`](Self::new) writes the command,
/// the address and the counter, and the caller then
///
/// 1. writes the page in [`data_mut`](Self::data_mut) and encrypts it
///    there;
/// 2. computes the MAC of [`mac_input`](Self::mac_input) and writes it in
///    [`mac_mut`](Self::mac_mut);
/// 3. sends the buffer, whole.
///
/// The reply is parsed with
/// [`parse_commit_response`](super::parse_commit_response).
///
/// Port of upstream's `struct cmd_commit_page_s`.
pub struct CommitRequest<'a> {
    /// `addr ‖ counter`, as it is in the request and under the MAC.
    entry: &'a [u8; Entry::SIZE],
    data: &'a mut [u8; PAGE_SIZE],
    mac: &'a mut [u8; SHA256_SIZE],
}

impl<'a> CommitRequest<'a> {
    /// Starts the commit of the page `entry.addr` at its new version
    /// `entry.counter`, in `buf`.
    ///
    /// `buf` is the request: it must be exactly
    /// [`COMMIT_REQUEST_SIZE`](super::COMMIT_REQUEST_SIZE) bytes, or this
    /// is [`WireError::Buffer`]. Its data and MAC fields are left as they
    /// were: the caller fills both.
    pub fn new(buf: &'a mut [u8], entry: Entry) -> Result<Self, WireError> {
        let (command, rest) = buf.split_first_chunk_mut().ok_or(WireError::Buffer)?;
        let (entry_field, rest) = rest.split_first_chunk_mut().ok_or(WireError::Buffer)?;
        let (data, rest) = rest.split_first_chunk_mut().ok_or(WireError::Buffer)?;
        let (mac, rest) = rest.split_first_chunk_mut().ok_or(WireError::Buffer)?;
        if !rest.is_empty() {
            return Err(WireError::Buffer);
        }
        *command = Command::CommitPage.to_bytes();
        *entry_field = entry.to_bytes();
        Ok(Self {
            entry: entry_field,
            data,
            mac,
        })
    }

    /// The data field: the page is written and encrypted here.
    pub fn data_mut(&mut self) -> &mut [u8; PAGE_SIZE] {
        self.data
    }

    /// The MAC field.
    pub fn mac_mut(&mut self) -> &mut [u8; SHA256_SIZE] {
        self.mac
    }

    /// Exactly what the MAC of the page covers, in order: the data field,
    /// then `addr ‖ counter`.
    ///
    /// This is the list of segments that
    /// [`Platform::hmac_sha256`](crate::platform::Platform::hmac_sha256)
    /// takes.
    pub fn mac_input(&self) -> [&[u8]; 2] {
        [&*self.data, self.entry]
    }
}

/// Shows which page is committed and at which counter, and not the page:
/// it is guest memory in clear until the caller has encrypted it.
impl fmt::Debug for CommitRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitRequest")
            .field("entry", &Entry::from_bytes(*self.entry))
            .finish_non_exhaustive()
    }
}

/// A send request, being built in place in a buffer of the caller.
///
/// The guest's bytes are copied once, from guest memory into the request:
/// [`new`](Self::new) writes the command and the size, the caller
/// [`push`](Self::push)es the bytes, page after page, and
/// [`finish`](Self::finish) gives the request to send. The reply is empty:
/// [`parse_empty_response`](super::parse_empty_response).
///
/// Port of upstream's `struct cmd_send_buffer_s`.
pub struct SendRequest<'a> {
    /// Over exactly the bytes of the request.
    writer: Writer<'a>,
}

impl<'a> SendRequest<'a> {
    /// Starts a request that sends `size` bytes, at the start of `buf`.
    ///
    /// [`WireError::Length`] if `size` is more than
    /// [`SEND_MAX_SIZE`]; [`WireError::Buffer`] if `buf` is smaller than
    /// the request, which is [`SEND_REQUEST_HEADER_SIZE`] + `size` bytes. A
    /// buffer of
    /// [`SEND_REQUEST_MAX_SIZE`](super::SEND_REQUEST_MAX_SIZE) bytes is
    /// large enough for any `size`.
    pub fn new(buf: &'a mut [u8], size: usize) -> Result<Self, WireError> {
        if size > SEND_MAX_SIZE {
            return Err(WireError::Length);
        }
        let announced = u32::try_from(size).map_err(|_| WireError::Length)?;
        let total = SEND_REQUEST_HEADER_SIZE
            .checked_add(size)
            .ok_or(WireError::Length)?;
        let request = buf.get_mut(..total).ok_or(WireError::Buffer)?;
        let mut writer = Writer::new(request);
        writer.put(&Command::SendBuffer.to_bytes())?;
        writer.put(&announced.to_le_bytes())?;
        Ok(Self { writer })
    }

    /// Number of bytes still to [`push`](Self::push).
    pub fn remaining(&self) -> usize {
        self.writer.remaining()
    }

    /// Appends `bytes` to the data of the request.
    ///
    /// [`WireError::Length`] if that is more than the size given to
    /// [`new`](Self::new); nothing is appended then.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        self.writer.put(bytes).map_err(|_| WireError::Length)
    }

    /// The request, ready to be sent.
    ///
    /// [`WireError::Length`] if fewer bytes were pushed than the size
    /// given to [`new`](Self::new).
    pub fn finish(self) -> Result<&'a [u8], WireError> {
        if !self.writer.is_full() {
            return Err(WireError::Length);
        }
        Ok(self.writer.into_buf())
    }
}

/// Shows how many bytes are still to come, and not those that are there:
/// they are guest memory.
impl fmt::Debug for SendRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendRequest")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

/// A request, as the host receives it.
///
/// The variants are those of [`Command`], and there is one more when the
/// protocol has a command more: a host has an arm for the requests that
/// it does not know, and refuses them. The fields of a variant are the
/// layout of its request, which does not change. They borrow the bytes
/// that were parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request<'a> {
    /// The device asks for the page at `addr`.
    RequestPage {
        /// Address of the page.
        addr: u32,
    },
    /// The device gives a new version of a writeable page.
    CommitPage {
        /// Address of the page and counter of its new version.
        entry: Entry,
        /// The page, encrypted.
        data: &'a [u8; PAGE_SIZE],
        /// MAC of the page: of `data ‖ addr ‖ counter`.
        mac: &'a [u8; SHA256_SIZE],
    },
    /// The guest sends bytes.
    SendBuffer {
        /// The bytes: at most [`SEND_MAX_SIZE`].
        data: &'a [u8],
    },
    /// The guest receives bytes.
    RecvBuffer {
        /// Most bytes that the reply may carry.
        max_size: u16,
    },
    /// The guest exited.
    Exit {
        /// Its exit code.
        code: u32,
    },
    /// The device reports a fatal error.
    Fatal,
    /// The device asks for the manifest.
    RequestManifest,
}

impl<'a> Request<'a> {
    /// Host side: parses a request.
    ///
    /// [`WireError::Length`] if `bytes` is shorter than a command or does
    /// not have exactly the length of its command's request;
    /// [`WireError::Command`] if the command is not one of the protocol.
    /// Field values are not judged: an address that is not that of a page
    /// parses.
    ///
    /// Upstream's host accepts more than upstream's device sends in two
    /// places, and this parser does not:
    ///
    /// * a manifest request or a fatal request with bytes after the
    ///   command: upstream's host does not look at their length, and the
    ///   device sends the command alone;
    /// * a send request of more than [`SEND_MAX_SIZE`] bytes: upstream's
    ///   host takes any size that agrees with the length of the request,
    ///   and the device never sends more.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        let command = Command::from_id(reader.u16()?).ok_or(WireError::Command)?;
        let request = match command {
            Command::RequestPage => Self::RequestPage {
                addr: reader.u32()?,
            },
            Command::CommitPage => Self::CommitPage {
                entry: Entry::from_bytes(*reader.array()?),
                data: reader.array()?,
                mac: reader.array()?,
            },
            Command::SendBuffer => {
                let size = reader.u32()?;
                let data = reader.rest();
                if data.len() > SEND_MAX_SIZE || usize::try_from(size) != Ok(data.len()) {
                    return Err(WireError::Length);
                }
                return Ok(Self::SendBuffer { data });
            }
            Command::RecvBuffer => Self::RecvBuffer {
                max_size: reader.u16()?,
            },
            Command::Exit => Self::Exit {
                code: reader.u32()?,
            },
            Command::Fatal => Self::Fatal,
            Command::RequestManifest => Self::RequestManifest,
        };
        reader.end()?;
        Ok(request)
    }

    /// The command of the request.
    pub const fn command(&self) -> Command {
        match self {
            Self::RequestPage { .. } => Command::RequestPage,
            Self::CommitPage { .. } => Command::CommitPage,
            Self::SendBuffer { .. } => Command::SendBuffer,
            Self::RecvBuffer { .. } => Command::RecvBuffer,
            Self::Exit { .. } => Command::Exit,
            Self::Fatal => Command::Fatal,
            Self::RequestManifest => Command::RequestManifest,
        }
    }
}
