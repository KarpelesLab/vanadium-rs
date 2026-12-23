// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A device and its host in two processes, joined by two pipes.
//!
//! The framing is that of `host/tools/upstream/vm.c`, the program that
//! runs upstream's C VM as a process of its own. Integers are 32 bits,
//! little-endian. An exchange is one frame each way:
//!
//! | Direction | Frame |
//! |---|---|
//! | device to host | the length of the request, the size of the buffer for the reply, the request |
//! | host to device | the length of the reply, the reply; [`FRAME_END`] alone for a transport error |
//!
//! The device ends with one last frame: [`FRAME_END`], then the two
//! words of an [`End`].
//!
//! * [`serve`] is the host end: it answers the frames of a device with a
//!   [`Transport`], a [`PageServer`](crate::server::PageServer) for one,
//!   until the last frame.
//! * [`run`] starts the device as a child process, whose standard output
//!   and standard input are the two pipes, and serves it.
//! * [`Remote`] is the device end: the host at the other end of the
//!   pipes, as the [`Transport`] of a
//!   [`SoftwarePlatform`](crate::platform::SoftwarePlatform).
//!
//! The signature of the manifest does not travel on the pipes: the host
//! is not trusted with it. `vm.c` takes it on its command line, in
//! hexadecimal ([`hex`]).
//!
//! ```
//! use std::io::Cursor;
//!
//! use vanadium_rs::wire::{MANIFEST_SIZE, manifest_request};
//! use vanadium_rs_host::package::{AppSpec, Package};
//! use vanadium_rs_host::pipe::{End, FRAME_END, serve};
//! use vanadium_rs_host::server::PageServer;
//!
//! # let spec = AppSpec {
//! #     name: None,
//! #     version: None,
//! #     entry_point: 0x0001_0000,
//! #     code_start: 0x0001_0000,
//! #     code: &[0x13; 256],
//! #     data_start: 0x0002_0000,
//! #     data: &[],
//! #     stack_start: 0x7fff_0000,
//! #     stack_end: 0x8000_0000,
//! #     heap_size: 0,
//! # };
//! let mut server = PageServer::new(Package::build(&spec)?);
//!
//! // What a device writes: a request for the manifest, with a buffer of
//! // 1349 bytes for the reply, then its last frame.
//! let mut from_device = Vec::new();
//! from_device.extend(2u32.to_le_bytes());
//! from_device.extend(1349u32.to_le_bytes());
//! from_device.extend(manifest_request());
//! from_device.extend(FRAME_END.to_le_bytes());
//! from_device.extend(1u32.to_le_bytes());
//! from_device.extend(7u32.to_le_bytes());
//!
//! let mut to_device = Vec::new();
//! let end = serve(&mut server, &mut Cursor::new(from_device), &mut to_device)?;
//! assert_eq!(end, End { started: true, verdict: 7 });
//! // What the device reads: the length of the manifest, and the manifest.
//! assert_eq!(to_device.len(), 4 + MANIFEST_SIZE);
//! assert_eq!(to_device[4..], server.manifest().to_bytes());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};

use vanadium_rs::platform::TransportError;

use crate::platform::Transport;

/// The length that starts the last frame of a device, and that stands
/// for a transport error in place of the length of a reply.
pub const FRAME_END: u32 = 0xffff_ffff;

/// Most bytes of a request, and of a buffer for a reply, that [`serve`]
/// takes: far more than any request of the protocol, and little enough
/// to allocate for whatever a device writes.
pub const FRAME_MAX: u32 = 1 << 20;

/// The last frame of a device: how its run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    /// Whether the device started the application: upstream's
    /// `stream_init_app` accepted the manifest and its signature.
    pub started: bool,
    /// What the run returned, 0 if the application was not started.
    /// Upstream's `stream_run_app` returns the exit code of the guest,
    /// or a negative number when the VM stopped it.
    pub verdict: i32,
}

/// Why [`serve`] stopped before the last frame of the device.
#[derive(Debug)]
#[non_exhaustive]
pub enum PipeError {
    /// A pipe failed, or ended in the middle of a frame: the device is
    /// gone.
    Io(io::Error),
    /// The device announced a request or a reply buffer of more than
    /// [`FRAME_MAX`] bytes: what it writes is not this framing.
    Frame {
        /// The length of the request, as announced.
        request: u32,
        /// The size of the buffer for the reply, as announced.
        capacity: u32,
    },
}

impl fmt::Display for PipeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "the device stopped in the middle of a frame: {error}"),
            Self::Frame { request, capacity } => write!(
                f,
                "not a frame: a request of {request} bytes, for a reply of at most {capacity}"
            ),
        }
    }
}

impl std::error::Error for PipeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Frame { .. } => None,
        }
    }
}

impl From<io::Error> for PipeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn read_u32<R: Read + ?Sized>(from: &mut R) -> io::Result<u32> {
    let mut word = [0; 4];
    from.read_exact(&mut word)?;
    Ok(u32::from_le_bytes(word))
}

/// A length of at most [`FRAME_MAX`], as a size.
fn frame_size(len: u32) -> Option<usize> {
    usize::try_from(len).ok().filter(|_| len <= FRAME_MAX)
}

/// Answers the frames that a device writes to `from_device` with `host`,
/// on `to_device`, up to the last frame of the device, which is
/// returned.
///
/// Each request is one [`Transport::exchange`] of `host`, with a reply
/// buffer of the size that the device announced. A refusal of the host,
/// and a reply that it claims longer than the buffer, go to the device
/// as a transport error.
///
/// # Errors
///
/// [`PipeError::Io`] when a pipe fails or ends before the last frame,
/// [`PipeError::Frame`] when the device announces more than
/// [`FRAME_MAX`] bytes. Nothing that a device writes makes this function
/// panic.
pub fn serve<T, R, W>(
    host: &mut T,
    from_device: &mut R,
    to_device: &mut W,
) -> Result<End, PipeError>
where
    T: Transport + ?Sized,
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    let mut request = Vec::new();
    let mut reply = Vec::new();
    loop {
        let len = read_u32(from_device)?;
        if len == FRAME_END {
            let started = read_u32(from_device)? != 0;
            let verdict = read_u32(from_device)?.cast_signed();
            return Ok(End { started, verdict });
        }
        let capacity = read_u32(from_device)?;
        let (Some(request_size), Some(reply_size)) = (frame_size(len), frame_size(capacity)) else {
            return Err(PipeError::Frame {
                request: len,
                capacity,
            });
        };
        request.resize(request_size, 0);
        from_device.read_exact(&mut request)?;

        // The length, then the reply, written at once.
        reply.clear();
        reply.resize(4 + reply_size, 0);
        let (length, buffer) = reply.split_at_mut(4);
        let answered = host
            .exchange(&request, buffer)
            .ok()
            .and_then(|len| Some((u32::try_from(len).ok()?, len)))
            .filter(|&(_, len)| len <= reply_size);
        match answered {
            Some((len, size)) => {
                length.copy_from_slice(&len.to_le_bytes());
                reply.truncate(4 + size);
            }
            None => {
                length.copy_from_slice(&FRAME_END.to_le_bytes());
                reply.truncate(4);
            }
        }
        to_device.write_all(&reply)?;
        to_device.flush()?;
    }
}

/// A run of a device in a child process: see [`run`].
#[derive(Debug)]
pub struct Run {
    /// The last frame of the device, or why [`serve`] did not get one.
    pub end: Result<End, PipeError>,
    /// How the process ended.
    pub status: ExitStatus,
    /// What the process wrote on its standard error, if `device` had it
    /// piped. Empty otherwise.
    pub stderr: Vec<u8>,
}

/// A child process that does not outlive its owner.
struct Owned(Child);

impl Drop for Owned {
    fn drop(&mut self) {
        // Both fail if the child has ended, which is what is wanted.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the device `device`, serves it with `host` over its standard
/// output and its standard input ([`serve`]), and waits for its end.
///
/// The standard error of the device is left as `device` says: inherited
/// by default, and collected in [`Run::stderr`] if it is piped. A device
/// that is still running when its frames stop making sense is killed.
///
/// # Errors
///
/// An error when the process cannot be started or waited for. A device
/// that stops in the middle of a frame is not an error of this function:
/// it is in [`Run::end`], with the status and the errors of the process.
pub fn run<T: Transport + ?Sized>(device: &mut Command, host: &mut T) -> io::Result<Run> {
    let child = device
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut child = Owned(child);
    let missing = || io::Error::other("the device has no pipe");
    let mut to_device = child.0.stdin.take().ok_or_else(missing)?;
    let mut from_device = BufReader::new(child.0.stdout.take().ok_or_else(missing)?);
    // Read apart, so that the device never waits for room to write an
    // error.
    let errors = child.0.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut errors = Vec::new();
            // What was read before a failure is still what the device
            // wrote.
            let _ = stderr.read_to_end(&mut errors);
            errors
        })
    });

    let end = serve(host, &mut from_device, &mut to_device);
    drop(to_device);
    if end.is_err() {
        // The device may be waiting for a reply that will not come.
        let _ = child.0.kill();
    }
    let status = child.0.wait()?;
    let stderr = errors
        .and_then(|errors| errors.join().ok())
        .unwrap_or_default();
    Ok(Run {
        end,
        status,
        stderr,
    })
}

/// The host at the other end of two pipes: the device end of the
/// framing, for a device that is a process of its own.
///
/// ```no_run
/// use vanadium_rs_host::pipe::{End, Remote};
/// use vanadium_rs_host::platform::SoftwarePlatform;
///
/// // As `vm.c`: the frames on the standard output and input.
/// let host = Remote::new(std::io::stdin().lock(), std::io::stdout().lock());
/// let mut device = SoftwarePlatform::with_test_keys(host);
/// // ... start and run the application on `device` ...
/// let end = End { started: true, verdict: 0 };
/// device.into_transport().end(end)?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Remote<R, W> {
    from_host: R,
    to_host: W,
}

impl<R: Read, W: Write> Remote<R, W> {
    /// The host that reads the frames written to `to_host`, and whose
    /// replies are read from `from_host`.
    pub fn new(from_host: R, to_host: W) -> Self {
        Self { from_host, to_host }
    }

    /// Writes the last frame: the host stops serving.
    pub fn end(mut self, end: End) -> io::Result<()> {
        let mut frame = Vec::with_capacity(12);
        frame.extend(FRAME_END.to_le_bytes());
        frame.extend(u32::from(end.started).to_le_bytes());
        frame.extend(end.verdict.cast_unsigned().to_le_bytes());
        self.to_host.write_all(&frame)?;
        self.to_host.flush()
    }

    /// One exchange, or why there was none.
    fn try_exchange(&mut self, request: &[u8], response: &mut [u8]) -> io::Result<Option<usize>> {
        let (Some(len), Some(capacity)) = (frame_len(request.len()), frame_len(response.len()))
        else {
            return Ok(None);
        };
        let mut frame = Vec::with_capacity(8 + request.len());
        frame.extend(len.to_le_bytes());
        frame.extend(capacity.to_le_bytes());
        frame.extend(request);
        self.to_host.write_all(&frame)?;
        self.to_host.flush()?;

        let len = read_u32(&mut self.from_host)?;
        if len == FRAME_END {
            return Ok(None);
        }
        // A reply that is longer than its buffer is no reply.
        let Some(reply) = usize::try_from(len)
            .ok()
            .and_then(|len| response.get_mut(..len))
        else {
            return Ok(None);
        };
        self.from_host.read_exact(reply)?;
        Ok(Some(reply.len()))
    }
}

/// A size as the length of a frame: at most [`FRAME_MAX`].
fn frame_len(size: usize) -> Option<u32> {
    u32::try_from(size).ok().filter(|&len| len <= FRAME_MAX)
}

impl<R: Read, W: Write> Transport for Remote<R, W> {
    /// A request or a reply buffer of more than [`FRAME_MAX`] bytes, a
    /// pipe that fails, a refusal of the host and a reply longer than
    /// `response` are all a transport error.
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        match self.try_exchange(request, response) {
            Ok(Some(len)) => Ok(len),
            Ok(None) | Err(_) => Err(TransportError),
        }
    }
}

/// Bytes in hexadecimal, lower case: how `vm.c` takes the signature of
/// the manifest on its command line.
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;

    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        // Writing to a string does not fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::platform::from_fn;

    /// The frame of a request.
    fn frame(request: &[u8], capacity: u32) -> Vec<u8> {
        let mut frame = (request.len() as u32).to_le_bytes().to_vec();
        frame.extend(capacity.to_le_bytes());
        frame.extend(request);
        frame
    }

    /// The last frame.
    fn last(started: u32, verdict: i32) -> Vec<u8> {
        let mut frame = FRAME_END.to_le_bytes().to_vec();
        frame.extend(started.to_le_bytes());
        frame.extend(verdict.to_le_bytes());
        frame
    }

    /// A host that sends back the request, reversed, and refuses an
    /// empty one.
    fn reverser() -> impl Transport {
        from_fn(|request, response| {
            if request.is_empty() {
                return Err(TransportError);
            }
            for (to, from) in response.iter_mut().zip(request.iter().rev()) {
                *to = *from;
            }
            // More than the buffer holds, when the request is longer.
            Ok(request.len())
        })
    }

    #[test]
    fn frames_are_answered_up_to_the_last() {
        let mut input = frame(&[1, 2, 3], 8);
        input.extend(frame(&[], 8));
        input.extend(frame(&[4, 5], 2));
        // A reply that the host claims longer than its buffer.
        input.extend(frame(&[6, 7, 8], 2));
        input.extend(frame(&[9], 0));
        input.extend(last(1, -3));
        // What follows the last frame is not read.
        input.extend([0xee; 5]);
        let mut input = Cursor::new(input);

        let mut output = Vec::new();
        let end = serve(&mut reverser(), &mut input, &mut output).unwrap();
        assert_eq!(
            end,
            End {
                started: true,
                verdict: -3
            }
        );
        assert_eq!(input.position(), input.get_ref().len() as u64 - 5);

        let mut expected = vec![3, 0, 0, 0, 3, 2, 1];
        expected.extend(FRAME_END.to_le_bytes());
        expected.extend([2, 0, 0, 0, 5, 4]);
        expected.extend(FRAME_END.to_le_bytes());
        expected.extend(FRAME_END.to_le_bytes());
        assert_eq!(output, expected);
    }

    #[test]
    fn the_last_frame_says_how_the_run_ended() {
        for (started, verdict, expected) in [
            (0, 0, (false, 0)),
            (1, 0, (true, 0)),
            (1, 142, (true, 142)),
            (1, -1, (true, -1)),
            (0xffff_ffff, i32::MIN, (true, i32::MIN)),
        ] {
            let mut input = Cursor::new(last(started, verdict));
            let end = serve(&mut reverser(), &mut input, &mut Vec::new()).unwrap();
            assert_eq!((end.started, end.verdict), expected);
        }
    }

    #[test]
    fn a_device_that_stops_short_is_an_error() {
        let mut whole = frame(&[1, 2, 3], 8);
        whole.extend(last(1, 0));
        for len in 0..whole.len() {
            let mut input = Cursor::new(&whole[..len]);
            let error = serve(&mut reverser(), &mut input, &mut Vec::new()).unwrap_err();
            let PipeError::Io(error) = error else {
                panic!("{len} bytes: {error}");
            };
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{len} bytes");
        }
    }

    #[test]
    fn a_frame_that_is_too_long_is_refused_before_it_is_read() {
        for (request, capacity) in [
            (FRAME_MAX + 1, 8),
            (3, FRAME_MAX + 1),
            (0xffff_fffe, 0),
            (0, FRAME_END),
        ] {
            let mut input = request.to_le_bytes().to_vec();
            input.extend(capacity.to_le_bytes());
            let error = serve(&mut reverser(), &mut Cursor::new(input), &mut Vec::new());
            match error {
                Err(PipeError::Frame {
                    request: r,
                    capacity: c,
                }) => assert_eq!((r, c), (request, capacity)),
                other => panic!("{other:?}"),
            }
        }
        // The largest frame is served.
        let request = vec![0x5a; FRAME_MAX as usize];
        let mut input = frame(&request, FRAME_MAX);
        input.extend(last(1, 0));
        let mut output = Vec::new();
        serve(&mut reverser(), &mut Cursor::new(input), &mut output).unwrap();
        assert_eq!(output.len(), 4 + FRAME_MAX as usize);
    }

    #[test]
    fn a_pipe_that_cannot_be_written_is_an_error() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut input = Cursor::new(frame(&[1], 1));
        let error = serve(&mut reverser(), &mut input, &mut Closed).unwrap_err();
        assert!(matches!(error, PipeError::Io(error) if error.kind() == io::ErrorKind::BrokenPipe));
    }

    /// The device end writes what the host end reads, and reads what it
    /// writes: the two ends, each in its thread, over two pipes.
    #[test]
    fn the_two_ends_agree() {
        let (mut from_device, to_host) = io::pipe().unwrap();
        let (from_host, mut to_device) = io::pipe().unwrap();

        let device = std::thread::spawn(move || {
            let mut host = Remote::new(from_host, to_host);
            let mut reply = [0xaa; 4];
            assert_eq!(host.exchange(&[1, 2, 3], &mut reply), Ok(3));
            assert_eq!(reply, [3, 2, 1, 0xaa]);
            // Refused by the host.
            assert_eq!(host.exchange(&[], &mut reply), Err(TransportError));
            // Longer than the buffer.
            assert_eq!(
                host.exchange(&[1, 2, 3, 4, 5], &mut reply),
                Err(TransportError)
            );
            assert_eq!(host.exchange(&[7], &mut []), Err(TransportError));
            assert_eq!(host.exchange(&[7, 8], &mut reply), Ok(2));
            assert_eq!(reply[..2], [8, 7]);
            // Not a frame: nothing is written.
            let long = vec![0; FRAME_MAX as usize + 1];
            assert_eq!(host.exchange(&long, &mut reply), Err(TransportError));
            host.end(End {
                started: true,
                verdict: -2,
            })
            .unwrap();
        });

        let mut requests = Vec::new();
        let mut host = from_fn(|request: &[u8], response: &mut [u8]| {
            requests.push(request.to_vec());
            reverser().exchange(request, response)
        });
        let end = serve(&mut host, &mut from_device, &mut to_device).unwrap();
        device.join().unwrap();
        assert_eq!(
            end,
            End {
                started: true,
                verdict: -2
            }
        );
        assert_eq!(
            requests,
            [
                vec![1, 2, 3],
                vec![],
                vec![1, 2, 3, 4, 5],
                vec![7],
                vec![7, 8]
            ]
        );
    }

    #[test]
    fn a_host_that_is_gone_is_a_transport_error() {
        // Nothing to read.
        let mut host = Remote::new(io::empty(), Vec::new());
        assert_eq!(host.exchange(&[1], &mut [0; 4]), Err(TransportError));
        // Half a length, and a reply that stops short.
        for reply in [&[2, 0][..], &[2, 0, 0, 0, 9]] {
            let mut host = Remote::new(reply, Vec::new());
            assert_eq!(host.exchange(&[1], &mut [0; 4]), Err(TransportError));
        }
    }

    #[test]
    fn hexadecimal() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x1f, 0xa0, 0xff]), "001fa0ff");
    }
}
