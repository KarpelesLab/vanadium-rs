// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Upstream's C programs, for the tests that run them against this
//! crate.
//!
//! `host/tools/upstream/build.sh` compiles them from a checkout of
//! ph-vanadium, outside of it. They are not part of a normal build: a
//! test that needs them asks for the checkout in the environment
//! variable [`CHECKOUT_VAR`], and is skipped without it.
//!
//! ```no_run
//! use std::path::Path;
//!
//! use vanadium_rs_host::pipe;
//! use vanadium_rs_host::server::PageServer;
//! use vanadium_rs_host::upstream::Programs;
//!
//! # fn server() -> PageServer { unimplemented!() }
//! let Some(programs) = Programs::from_env(Path::new("target/tmp/upstream"))? else {
//!     return Ok(()); // skipped
//! };
//! // Upstream's VM runs the application that the server has.
//! let mut server = server();
//! let run = pipe::run(&mut programs.vm(server.signature()), &mut server)?;
//! assert_eq!(server.exit_code(), Some(0));
//! # let _ = run;
//! # Ok::<(), std::io::Error>(())
//! ```

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::pipe::hex;

/// The environment variable that holds the path of a checkout of
/// ph-vanadium, at the commit of `tools/upstream-commit`.
pub const CHECKOUT_VAR: &str = "VANADIUM_UPSTREAM_DIR";

/// The script that builds the programs, in the source tree that this
/// crate was compiled from.
const BUILD_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/upstream/build.sh");

/// The programs of `host/tools/upstream/`, built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Programs {
    dir: PathBuf,
}

impl Programs {
    /// Builds the programs into `dir`, from the checkout that
    /// [`CHECKOUT_VAR`] names. `None` if the variable is not set.
    ///
    /// # Errors
    ///
    /// As [`build`](Self::build).
    pub fn from_env(dir: &Path) -> io::Result<Option<Self>> {
        match std::env::var_os(CHECKOUT_VAR) {
            Some(checkout) => Self::build(Path::new(&checkout), dir).map(Some),
            None => Ok(None),
        }
    }

    /// Builds the programs into `dir`, from the checkout of ph-vanadium
    /// at `checkout`: runs `build.sh`, which needs a POSIX shell and a C
    /// compiler, and writes nothing in the checkout.
    ///
    /// # Errors
    ///
    /// An error when the shell cannot be started, and when the script
    /// fails: what it wrote on its standard error is in the message.
    pub fn build(checkout: &Path, dir: &Path) -> io::Result<Self> {
        let output = Command::new("sh")
            .arg(BUILD_SCRIPT)
            .arg(checkout)
            .arg(dir)
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{BUILD_SCRIPT} failed ({}):\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    /// The directory of the programs.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The path of the program `name`: `vm`, `host`, `vectors` or
    /// `test_tamper`.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Upstream's VM, `vm.c`, ready to be started with
    /// [`pipe::run`](crate::pipe::run): it is given `signature`, the
    /// signature of the manifest of the application that its host
    /// serves, and its standard error is piped.
    pub fn vm(&self, signature: &[u8]) -> Command {
        let mut command = Command::new(self.path("vm"));
        command
            .arg(OsString::from(hex(signature)))
            .stderr(Stdio::piped());
        command
    }
}
