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
//!   and standard input are the two pipes, and serves it. The device has
//!   a limited time to end, [`DEFAULT_TIMEOUT`] unless [`run_within`]
//!   is given another: a device that never answers is killed, and the
//!   run says so.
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

use std::cell::Cell;
use std::fmt;
use std::io::{self, Read, Write};
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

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

/// Why [`serve`] stopped before the last frame of the device, or why
/// [`run`] stopped the device.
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
    /// The device had not ended when its time was over, and [`run`]
    /// killed it: the time that it was given. [`serve`] has no limit
    /// and does not return this.
    Timeout(Duration),
}

impl fmt::Display for PipeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "the device stopped in the middle of a frame: {error}"),
            Self::Frame { request, capacity } => write!(
                f,
                "not a frame: a request of {request} bytes, for a reply of at most {capacity}"
            ),
            Self::Timeout(limit) => {
                write!(f, "the device did not end within {limit:?}: it was killed")
            }
        }
    }
}

impl std::error::Error for PipeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Frame { .. } | Self::Timeout(_) => None,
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

/// The time that [`run`] gives a device, from its start to its end: five
/// minutes.
///
/// The runs of the tests take seconds on a slow machine. The limit is
/// for a run that would not end: a device that waits for a reply that it
/// was sent, a guest that loops for ever. It is long enough to be no
/// part of a run that ends, and short enough that a job whose device
/// hangs fails with an error that says so.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// What [`run`] still waits, once the device has ended or was killed,
/// for the end of a standard error that another process holds open.
const ERRORS_GRACE: Duration = Duration::from_secs(1);

/// Most bytes that are read from a pipe at once.
const CHUNK: usize = 16 * 1024;

/// How many chunks the thread of the standard output reads ahead of
/// [`serve`]: a device that writes without end waits after these.
const CHUNKS_AHEAD: usize = 4;

/// The longest that [`run`] sleeps between two looks at something that
/// it cannot wait for: the end of a process, with a limit.
const LONGEST_PAUSE: Duration = Duration::from_millis(10);

/// A run of a device in a child process: see [`run`].
#[derive(Debug)]
pub struct Run {
    /// The last frame of the device, or why there was none:
    /// [`PipeError::Timeout`] whenever the device was killed for its
    /// time, whatever it had written before.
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

/// The time that a run has, and whether it ran out.
struct Limit {
    /// The time that was given. `None` for all the time there is.
    given: Option<Duration>,
    /// When it is over.
    deadline: Option<Instant>,
    /// Whether something was given up because it was over.
    exceeded: Cell<bool>,
}

impl Limit {
    /// A run that starts now. A time that the clock cannot count is all
    /// the time there is.
    fn starting(given: Option<Duration>) -> Self {
        let deadline = given.and_then(|given| Instant::now().checked_add(given));
        Self {
            given: deadline.and(given),
            deadline,
            exceeded: Cell::new(false),
        }
    }

    /// The time that is left: zero once it is over, `None` without a
    /// limit.
    fn left(&self) -> Option<Duration> {
        let deadline = self.deadline?;
        Some(deadline.saturating_duration_since(Instant::now()))
    }

    /// Records that the time is over, and gives the error of what was
    /// given up.
    fn exceed(&self) -> io::Error {
        self.exceeded.set(true);
        io::ErrorKind::TimedOut.into()
    }

    /// Sleeps for `pause`, or for the time that is left if that is
    /// less. An error once the time is over.
    fn sleep(&self, pause: Duration) -> io::Result<()> {
        let pause = match self.left() {
            Some(left) if left.is_zero() => return Err(self.exceed()),
            Some(left) => pause.min(left),
            None => pause,
        };
        thread::sleep(pause);
        Ok(())
    }

    /// The time that the run was given, if it ran out.
    fn exceeded(&self) -> Option<Duration> {
        self.given.filter(|_| self.exceeded.get())
    }
}

/// The pauses between two looks at something: short at first, then
/// longer, up to [`LONGEST_PAUSE`].
struct Pauses(Duration);

impl Pauses {
    fn new() -> Self {
        Self(Duration::from_micros(100))
    }

    /// The next pause.
    fn next(&mut self) -> Duration {
        let pause = self.0;
        self.0 = pause.saturating_mul(2).min(LONGEST_PAUSE);
        pause
    }
}

/// A thread of [`run`], with a name that says whose it is.
fn spawn(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name(format!("vanadium pipe: {name}"))
        .spawn(work)
        .map(drop)
}

/// The standard output of a device, read by a thread of its own, so
/// that the wait for its bytes has an end.
struct Incoming<'a> {
    chunks: Receiver<io::Result<Vec<u8>>>,
    /// The chunk that is being read, and how much of it was.
    chunk: Vec<u8>,
    read: usize,
    limit: &'a Limit,
}

impl<'a> Incoming<'a> {
    /// Starts the thread that reads `pipe`. It ends with the pipe, or
    /// with this reader at the next bytes that it reads.
    fn new<R: Read + Send + 'static>(mut pipe: R, limit: &'a Limit) -> io::Result<Self> {
        let (ahead, chunks) = mpsc::sync_channel(CHUNKS_AHEAD);
        spawn("the output of the device", move || {
            let mut buffer = vec![0; CHUNK];
            loop {
                let chunk = match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(len) => Ok(buffer.get(..len).unwrap_or_default().to_vec()),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => Err(error),
                };
                let failed = chunk.is_err();
                if ahead.send(chunk).is_err() || failed {
                    break;
                }
            }
        })?;
        Ok(Self {
            chunks,
            chunk: Vec::new(),
            read: 0,
            limit,
        })
    }
}

impl Read for Incoming<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read >= self.chunk.len() {
            let next = match self.limit.left() {
                Some(left) => self.chunks.recv_timeout(left),
                None => self
                    .chunks
                    .recv()
                    .map_err(|_| RecvTimeoutError::Disconnected),
            };
            match next {
                Ok(chunk) => {
                    self.chunk = chunk?;
                    self.read = 0;
                }
                // The thread has ended: the pipe has.
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
                Err(RecvTimeoutError::Timeout) => return Err(self.limit.exceed()),
            }
        }
        let rest = self.chunk.get(self.read..).unwrap_or_default();
        let count = rest.len().min(buf.len());
        for (to, from) in buf.iter_mut().zip(rest) {
            *to = *from;
        }
        self.read += count;
        Ok(count)
    }
}

/// The standard input of a device, written by a thread of its own, so
/// that a device that does not read does not hold its host for ever.
struct Outgoing<'a> {
    replies: SyncSender<Vec<u8>>,
    limit: &'a Limit,
}

impl<'a> Outgoing<'a> {
    /// Starts the thread that writes `pipe`. It closes the pipe when
    /// this writer is dropped, or when the device no longer reads.
    fn new<W: Write + Send + 'static>(mut pipe: W, limit: &'a Limit) -> io::Result<Self> {
        // One reply waits while the one before it is written: a device
        // reads a reply before it asks again, so that in a run that
        // goes well there is always room.
        let (replies, written) = mpsc::sync_channel::<Vec<u8>>(1);
        spawn("the input of the device", move || {
            for reply in written {
                if pipe.write_all(&reply).and_then(|()| pipe.flush()).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self { replies, limit })
    }
}

impl Write for Outgoing<'_> {
    /// All of `buf`, or nothing: it is written when the thread gets to
    /// it. An error of the pipe shows at the next write, and at the
    /// next read, which finds a device that is gone.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut reply = buf.to_vec();
        let mut pauses = Pauses::new();
        loop {
            match self.replies.try_send(reply) {
                Ok(()) => return Ok(buf.len()),
                Err(TrySendError::Disconnected(_)) => return Err(io::ErrorKind::BrokenPipe.into()),
                // The device has two replies to read, and reads neither.
                Err(TrySendError::Full(back)) => reply = back,
            }
            self.limit.sleep(pauses.next())?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The standard error of a device, collected by a thread of its own, so
/// that the device never waits for room to write an error.
struct Errors {
    text: Arc<Mutex<Vec<u8>>>,
    /// Closed when the pipe has ended.
    ended: Receiver<()>,
}

impl Errors {
    /// Starts the thread that reads `pipe` to its end.
    fn new(mut pipe: ChildStderr) -> io::Result<Self> {
        let text = Arc::new(Mutex::new(Vec::new()));
        let (end, ended) = mpsc::channel();
        let collected = Arc::clone(&text);
        spawn("the errors of the device", move || {
            // Dropped when the thread ends, however it does.
            let _end = end;
            let mut buffer = [0; 4096];
            loop {
                match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(len) => {
                        let mut text = collected.lock().unwrap_or_else(PoisonError::into_inner);
                        text.extend(buffer.get(..len).unwrap_or_default());
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    // What was read before a failure is still what the
                    // device wrote.
                    Err(_) => break,
                }
            }
        })?;
        Ok(Self { text, ended })
    }

    /// What the device wrote, once the pipe has ended or `limit` and
    /// [`ERRORS_GRACE`] are both over: another process may hold the
    /// pipe open for longer than the device lives.
    fn collect(self, limit: &Limit) -> Vec<u8> {
        // An error either way: the pipe has ended, or the wait has.
        let _ = match limit.left() {
            Some(left) => self.ended.recv_timeout(left.max(ERRORS_GRACE)).ok(),
            None => self.ended.recv().ok(),
        };
        let mut text = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *text)
    }
}

/// Waits for the end of `child` as long as `limit` leaves time: `None`
/// when the time is over and the process still runs.
fn wait_within(child: &mut Child, limit: &Limit) -> io::Result<Option<ExitStatus>> {
    if limit.left().is_none() {
        return child.wait().map(Some);
    }
    // The standard library has no wait with a limit: look, and sleep.
    let mut pauses = Pauses::new();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if limit.sleep(pauses.next()).is_err() {
            return Ok(None);
        }
    }
}

/// Starts the device `device`, serves it with `host` over its standard
/// output and its standard input ([`serve`]), and waits for its end, for
/// [`DEFAULT_TIMEOUT`] at most: [`run_within`] with that limit.
///
/// # Errors
///
/// An error when the process cannot be started or waited for. A device
/// that stops in the middle of a frame, and one that is killed for its
/// time, are not errors of this function: they are in [`Run::end`], with
/// the status and the errors of the process.
pub fn run<T: Transport + ?Sized>(device: &mut Command, host: &mut T) -> io::Result<Run> {
    run_within(device, host, Some(DEFAULT_TIMEOUT))
}

/// Starts the device `device`, serves it with `host` over its standard
/// output and its standard input ([`serve`]), and waits for its end, for
/// `timeout` at most. `None` is no limit.
///
/// The standard error of the device is left as `device` says: inherited
/// by default, and collected in [`Run::stderr`] if it is piped. A device
/// that is still running when its frames stop making sense is killed.
///
/// # The limit
///
/// The time runs from the start of the process to its end, last frame
/// and exit included. A device that has not ended by then is killed and
/// waited for: no process is left, [`Run::end`] is
/// [`PipeError::Timeout`], and [`Run::status`] is that of a process that
/// was killed. It does not matter what the device was doing: waiting
/// for a reply that it had been sent, not reading its replies, running
/// a guest that does not end, or staying after its last frame.
///
/// The function returns then, and does not wait for a pipe either: a
/// process that the device started, and that holds a pipe of the device
/// open, is not waited for. What that process writes to the standard
/// error later is not in [`Run::stderr`].
///
/// # Errors
///
/// An error when the process or one of the threads that read and write
/// its pipes cannot be started, or when the process cannot be waited
/// for. A device that stops in the middle of a frame, and one that is
/// killed for its time, are not errors of this function: they are in
/// [`Run::end`], with the status and the errors of the process.
pub fn run_within<T: Transport + ?Sized>(
    device: &mut Command,
    host: &mut T,
    timeout: Option<Duration>,
) -> io::Result<Run> {
    let child = device
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut child = Owned(child);
    let limit = Limit::starting(timeout);
    let missing = || io::Error::other("the device has no pipe");
    let to_device = child.0.stdin.take().ok_or_else(missing)?;
    let from_device = child.0.stdout.take().ok_or_else(missing)?;
    let errors = child.0.stderr.take().map(Errors::new).transpose()?;
    // No pipe is read or written here: a read and a write have no limit
    // of their own, and nothing unblocks them while another process
    // holds the other end.
    let mut from_device = Incoming::new(from_device, &limit)?;
    let mut to_device = Outgoing::new(to_device, &limit)?;

    let served = serve(host, &mut from_device, &mut to_device);
    // The device reads the end of its standard input, and is told by
    // its standard output if it writes on.
    drop(to_device);
    drop(from_device);
    let ended = match served {
        Ok(_) => wait_within(&mut child.0, &limit)?,
        // The device may be waiting for a reply that will not come.
        Err(_) => None,
    };
    let status = match ended {
        Some(status) => status,
        None => {
            // Fails if the device has just ended, which is what is
            // wanted.
            let _ = child.0.kill();
            child.0.wait()?
        }
    };
    let stderr = errors
        .map(|errors| errors.collect(&limit))
        .unwrap_or_default();
    let end = match limit.exceeded() {
        Some(given) => Err(PipeError::Timeout(given)),
        None => served,
    };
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

    #[test]
    fn errors_are_displayed() {
        assert_eq!(
            PipeError::Timeout(Duration::from_secs(300)).to_string(),
            "the device did not end within 300s: it was killed"
        );
        assert_eq!(
            PipeError::Timeout(Duration::from_millis(250)).to_string(),
            "the device did not end within 250ms: it was killed"
        );
        assert_eq!(
            PipeError::Frame {
                request: 7,
                capacity: 0xffff_ffff
            }
            .to_string(),
            "not a frame: a request of 7 bytes, for a reply of at most 4294967295"
        );
    }

    #[test]
    fn a_limit_counts_down_and_says_when_it_ran_out() {
        // No limit: there is always time, and it never runs out.
        let none = Limit::starting(None);
        assert_eq!(none.left(), None);
        none.sleep(Duration::ZERO).unwrap();
        assert_eq!(none.exceeded(), None);

        // A time that no clock counts is no limit.
        let for_ever = Limit::starting(Some(Duration::MAX));
        assert_eq!(for_ever.left(), None);
        for_ever.exceeded.set(true);
        assert_eq!(for_ever.exceeded(), None);

        let hour = Duration::from_secs(3600);
        let long = Limit::starting(Some(hour));
        assert!(
            long.left()
                .is_some_and(|left| left <= hour && left > hour / 2)
        );
        long.sleep(Duration::ZERO).unwrap();
        assert_eq!(long.exceeded(), None);

        // Over from the start.
        let over = Limit::starting(Some(Duration::ZERO));
        assert_eq!(over.left(), Some(Duration::ZERO));
        // Passing the deadline is not giving something up for it.
        assert_eq!(over.exceeded(), None);
        let error = over.sleep(Duration::from_secs(3600)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(over.exceeded(), Some(Duration::ZERO));
    }

    #[test]
    fn pauses_grow_up_to_the_longest() {
        let mut pauses = Pauses::new();
        let first: Vec<Duration> = (0..12).map(|_| pauses.next()).collect();
        assert_eq!(first[0], Duration::from_micros(100));
        assert_eq!(first[1], Duration::from_micros(200));
        assert!(first.is_sorted());
        assert_eq!(first[11], LONGEST_PAUSE);
    }

    /// The reader with a limit gives the bytes of its pipe, in the sizes
    /// that are asked for, then the end of the pipe; and an error when
    /// the time is over and the pipe has neither bytes nor an end.
    #[test]
    fn a_read_has_an_end() {
        let limit = Limit::starting(Some(Duration::from_secs(3600)));
        let bytes: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
        let mut from = Incoming::new(Cursor::new(bytes.clone()), &limit).unwrap();
        let mut read = vec![0; 7];
        from.read_exact(&mut read).unwrap();
        assert_eq!(read, bytes[..7]);
        let mut rest = Vec::new();
        from.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, bytes[7..]);
        assert_eq!(from.read(&mut read).unwrap(), 0);
        assert_eq!(limit.exceeded(), None);

        // A pipe that nothing is written to, and that is not closed.
        let (silent, _held) = io::pipe().unwrap();
        let given = Duration::from_millis(50);
        let limit = Limit::starting(Some(given));
        let mut from = Incoming::new(silent, &limit).unwrap();
        let error = from.read(&mut read).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(limit.exceeded(), Some(given));
    }

    /// The writer with a limit hands what it is given to its pipe, in
    /// order, and gives up when the time is over and the pipe takes
    /// nothing.
    #[test]
    fn a_write_has_an_end() {
        let limit = Limit::starting(None);
        let (mut read, pipe) = io::pipe().unwrap();
        let mut to = Outgoing::new(pipe, &limit).unwrap();
        to.write_all(b"one, ").unwrap();
        to.write_all(b"two").unwrap();
        to.flush().unwrap();
        // The pipe is closed when the writer is dropped.
        drop(to);
        let mut written = String::new();
        read.read_to_string(&mut written).unwrap();
        assert_eq!(written, "one, two");

        // A pipe that nothing reads holds a megabyte back: the first
        // write is in the thread, the second waits for it, and the
        // third has nowhere to go.
        let (_held, pipe) = io::pipe().unwrap();
        let given = Duration::from_millis(50);
        let limit = Limit::starting(Some(given));
        let mut to = Outgoing::new(pipe, &limit).unwrap();
        let large = vec![0x5a; 1 << 20];
        let results: Vec<Option<io::ErrorKind>> = (0..4)
            .map(|_| to.write_all(&large).err().map(|error| error.kind()))
            .collect();
        assert_eq!(results[0], None);
        assert_eq!(results[3], Some(io::ErrorKind::TimedOut));
        assert!(results.contains(&Some(io::ErrorKind::TimedOut)));
        assert_eq!(limit.exceeded(), Some(given));

        // A pipe whose reader is gone.
        let (read, pipe) = io::pipe().unwrap();
        drop(read);
        let limit = Limit::starting(Some(Duration::from_secs(3600)));
        let mut to = Outgoing::new(pipe, &limit).unwrap();
        let broken = (0..1000).find_map(|_| {
            thread::sleep(Duration::from_millis(1));
            to.write_all(b"reply").err()
        });
        assert_eq!(
            broken.map(|error| error.kind()),
            Some(io::ErrorKind::BrokenPipe)
        );
        assert_eq!(limit.exceeded(), None);
    }

    /// Devices written for a POSIX shell: what [`run_within`] does with
    /// one that ends, and with each way of not ending.
    #[cfg(unix)]
    mod with_a_shell {
        use std::os::unix::process::ExitStatusExt;

        use super::*;

        /// Longer than any of these tests is given: a device that
        /// sleeps for this long does not end by itself.
        const FOR_EVER: &str = "exec sleep 600\n";

        /// What the devices that do not end are given: enough for a
        /// shell to start and to write a few frames on a machine that is
        /// busy with other things.
        const SHORT: Duration = Duration::from_secs(1);

        /// The device that runs `script`, with its standard error
        /// collected.
        fn shell(script: &str) -> Command {
            let mut device = Command::new("sh");
            device.args(["-c", script]).stderr(Stdio::piped());
            device
        }

        /// The command of the shell that writes `bytes`.
        fn printf(bytes: &[u8]) -> String {
            let escapes: String = bytes.iter().map(|byte| format!("\\{byte:03o}")).collect();
            format!("printf '{escapes}'\n")
        }

        /// Whether a process has the identifier that the device wrote
        /// first on its standard error.
        fn still_there(stderr: &[u8]) -> bool {
            let text = String::from_utf8_lossy(stderr);
            let pid = text.lines().next().expect("the identifier of the device");
            assert!(pid.parse::<u32>().is_ok(), "{pid}");
            Command::new("sh")
                .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid])
                .status()
                .expect("a shell")
                .success()
        }

        /// Runs `script` as a device that has [`SHORT`] to end and does
        /// not, and returns its run with the requests that the host
        /// got: the device was killed, in time, and is no more.
        fn stopped(script: &str) -> (Run, Vec<Vec<u8>>) {
            let mut requests = Vec::new();
            let mut host = from_fn(|request: &[u8], response: &mut [u8]| {
                requests.push(request.to_vec());
                // A reply as long as the device has room for.
                response.fill(0x5a);
                Ok(response.len())
            });
            let script = format!("echo $$ >&2\n{script}");
            let started = Instant::now();
            let run = run_within(&mut shell(&script), &mut host, Some(SHORT)).unwrap();
            let elapsed = started.elapsed();

            assert!(
                matches!(run.end, Err(PipeError::Timeout(given)) if given == SHORT),
                "{:?}",
                run.end
            );
            assert_eq!(run.status.signal(), Some(9), "{}", run.status);
            assert!(!run.status.success());
            // Not before its time, and long before the device would
            // have ended by itself.
            assert!(elapsed >= SHORT, "{elapsed:?}");
            assert!(elapsed < Duration::from_secs(120), "{elapsed:?}");
            assert!(!still_there(&run.stderr), "the device was not waited for");
            (run, requests)
        }

        #[test]
        fn a_device_that_ends_is_served_with_or_without_a_limit() {
            let script = [
                "echo 'a line of errors' >&2\n",
                &printf(&frame(&[1, 2, 3], 8)),
                &printf(&last(1, 7)),
            ]
            .concat();
            for limit in [None, Some(Duration::from_secs(3600)), Some(Duration::MAX)] {
                let run = run_within(&mut shell(&script), &mut reverser(), limit).unwrap();
                let end = run.end.unwrap();
                assert_eq!((end.started, end.verdict), (true, 7));
                assert!(run.status.success());
                assert_eq!(run.stderr, b"a line of errors\n");
            }
            // The limit of `run`.
            let run = run(&mut shell(&script), &mut reverser()).unwrap();
            assert_eq!(run.end.unwrap().verdict, 7);

            // A device that fails after its last frame is not one that
            // was stopped.
            let failing = [&script[..], "exit 3\n"].concat();
            let limit = Some(Duration::from_secs(600));
            let run = run_within(&mut shell(&failing), &mut reverser(), limit).unwrap();
            assert_eq!(run.end.unwrap().verdict, 7);
            assert_eq!(run.status.code(), Some(3));
        }

        /// The device writes nothing, and does not end.
        #[test]
        fn a_device_that_never_answers_is_killed() {
            let (_, requests) = stopped(FOR_EVER);
            assert!(requests.is_empty());
        }

        /// The device asks once, is answered, and does not go on.
        #[test]
        fn a_device_that_stops_asking_is_killed() {
            let script = [&printf(&frame(&[1, 2, 3], 8)), FOR_EVER].concat();
            let (_, requests) = stopped(&script);
            assert_eq!(requests, [vec![1, 2, 3]]);

            // In the middle of a frame.
            let script = [&printf(&frame(&[1, 2, 3], 8)[..9]), FOR_EVER].concat();
            let (_, requests) = stopped(&script);
            assert!(requests.is_empty());
        }

        /// The device writes its last frame, and stays.
        #[test]
        fn a_device_that_does_not_exit_is_killed() {
            let script = [&printf(&last(1, 7)), FOR_EVER].concat();
            let (_, requests) = stopped(&script);
            assert!(requests.is_empty());
        }

        /// The device asks for replies of a megabyte and reads none:
        /// the pipe takes the start of the first one, and no more.
        #[test]
        fn a_device_that_does_not_read_is_killed() {
            let ask = printf(&frame(&[9], FRAME_MAX));
            let script = [&ask[..], &ask, &ask, &ask, FOR_EVER].concat();
            let (_, requests) = stopped(&script);
            // The host answered until its replies had nowhere to go.
            assert!(
                (2..=3).contains(&requests.len()),
                "{} requests",
                requests.len()
            );
        }

        /// The device starts a process that keeps its three pipes open
        /// for longer than the device lives: the run ends with the
        /// device, not with the pipes.
        #[test]
        fn a_pipe_that_another_process_holds_is_not_waited_for() {
            let script = ["sleep 30 &\n", "echo 'before the end' >&2\n", FOR_EVER].concat();
            let started = Instant::now();
            let (run, _) = stopped(&script);
            assert!(started.elapsed() < Duration::from_secs(25));
            // What the device wrote before it was killed is collected.
            let errors = String::from_utf8_lossy(&run.stderr).into_owned();
            assert!(errors.ends_with("before the end\n"), "{errors}");

            // The same when the device ends by itself, long before its
            // time is over: its status is its own, and its last frame is
            // read. The other process holds the two pipes of the frames.
            let script = ["sleep 30 &\n", &printf(&last(1, 5))].concat();
            let mut device = Command::new("sh");
            device.args(["-c", &script]);
            let started = Instant::now();
            let limit = Some(Duration::from_secs(600));
            let run = run_within(&mut device, &mut reverser(), limit).unwrap();
            assert!(started.elapsed() < Duration::from_secs(25));
            assert_eq!(run.end.unwrap().verdict, 5);
            assert!(run.status.success());
        }
    }
}
