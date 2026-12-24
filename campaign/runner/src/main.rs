// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/main.rs: the firmware is built into a directory that is given and depends on the root crate; the fault window (`--hash`), the state of the tree and the wording are this project's; the inputs are 256 bytes
// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Fault-injection campaign for the `vanadium-rs` crate.
//!
//! Builds the victim firmware (`../firmware`) for RV32IMC and, on
//! request, for ARMv6-M Thumb, runs it in a small simulator and injects
//! faults into the *compiled machine code*: skipped instructions,
//! bit-flips in fetched instruction words and in registers. See
//! `../README.md`.
//!
//! The simulator, the fault models and the campaign loop are those of
//! the campaign of the `glitchshield` crate; what is specific to this
//! crate is in `merkle.rs`, `state.rs` and `window.rs`.

#[path = "../../firmware/src/abi.rs"]
#[allow(dead_code)]
mod abi;
mod campaign;
mod cost;
mod cpu;
mod elf;
mod merkle;
mod scenario;
#[path = "../../firmware/src/selftest_algo.rs"]
mod selftest_algo;
mod sha256;
mod state;
mod structure;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cost;
#[cfg(test)]
mod tests_thumb;
mod thumb;
mod window;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use campaign::{Combined, Hit, Model, campaign, reference};
use cost::{ConfigCost, ImageCost};
use cpu::{Arch, Fault, Goal, Policy, Stop};
use elf::Image;
use scenario::{Role, SCENARIOS, Scenario};
use state::{Encoding, Layout, Watch};
use window::Window;

const USAGE: &str = "\
vanadium-rs fault-injection campaign

USAGE: vanadium-campaign --target-dir DIR [OPTIONS]

  --target-dir DIR      where the firmware is built: never in the source tree
                        [default: $CARGO_TARGET_DIR/firmware]
  --quick               CI mode: two build configurations, small samples of
                        the large models
  --arch ARCH           instruction set of the victim: riscv32 (RV32IMC),
                        thumbv6m (ARMv6-M Thumb, Cortex-M0) or all
                        [default: riscv32]
  --configs LIST        build configurations, comma separated: an opt-level
                        (0 1 2 3 s z) optionally followed by +lto
                        [default: 1,2,3,s,z,3+lto,s+lto; quick: 3,s]
  --only LIST           only the scenarios with an image whose name contains
                        one of these comma separated words (e.g. verify)
  --hash in|out         whether the steps of SHA-256 are faulted. out: the
                        faults are injected at the other steps only, and
                        models a, b and c are exhaustive over them
                        [default: out]
  --setup in|out        whether the steps before the function under attack
                        are faulted: the image reads its input and builds
                        the trusted state there [default: out]
  --reg-samples N       trial budget of model d, per image and input
                        [default: 100000; quick: 40000; 0: exhaustive]
  --pair-samples N      trial budget of model e, per image and input
                        [default: 100000; quick: 40000; 0: exhaustive]
  --baseline FILE       known successful SINGLE faults (models a and c) per
                        gated image and configuration; the gate then only
                        fails when one of them gets WORSE than that.
                        Without it, any successful single fault fails the gate
  --write-baseline FILE record the measured numbers in FILE (and pass the gate)
  --baseline-thumb FILE, --write-baseline-thumb FILE
                        the same for thumbv6m. A baseline file belongs to one
                        architecture: --baseline is the file of the --arch
                        that runs, and of riscv32 with --arch all, where the
                        thumbv6m file defaults to baseline-thumbv6m.txt next
                        to it
  --cost                measure instead of attacking: code size, static RAM,
                        stack high-water mark, executed instructions (and
                        Cortex-M0 cycles on thumbv6m) of every image on its
                        fault-free runs, protected against unprotected. No
                        fault is injected
  --cost-baseline FILE  (implies --cost) the recorded cost of the gated
                        images; the run fails when one of them costs more
                        than that, beyond a tolerance of 2 % (sizes: and of
                        16 bytes)
  --write-cost-baseline FILE
                        (implies --cost) record the measured cost in FILE
  --cost-baseline-thumb FILE, --write-cost-baseline-thumb FILE
                        the same for thumbv6m; with --arch all both default
                        to cost-baseline-thumbv6m.txt next to the RV32 file
  --cost-json FILE      also write the cost report to FILE as JSON (with or
                        without --cost)
  --top N               library functions listed per cost table [default: 10]
  --list N              successful fault sites listed per model [default: 30]
  --threads N           worker threads [default: number of CPUs, at most 8]
  --seed N              seed of the sampled models [default: 1]
  --firmware-dir DIR    firmware crate [default: next to the runner]
  --firmware-features LIST
                        cargo features of the firmware, comma separated.
                        weakened: the caller of verify_sealed takes the
                        answer of the tree as a bool, to check that the gate
                        sees it
  --keep-images DIR     copy the ELF file of every image to
                        DIR/<arch>/<configuration>/<image>: the build of the
                        next configuration overwrites them
  --no-symbolize        do not call llvm-addr2line / llvm-symbolizer
  --trace ELF           debugging: run the image ELF without any fault and
                        print one line per executed instruction (pc, word,
                        registers before it), then how the run ended: the
                        stop, the debug words, the actions done (a bit
                        mask) and the bytes of the STATE object
  --trace-input HEX     the first input bytes of --trace; the others are
                        zero [default: all zero]
  --trace-fault PC:WHAT[:N]
                        one fault in the run of --trace, at the Nth time
                        [default: the first] that the instruction at PC
                        (hex) is reached. WHAT is the word skip, or the
                        number of the instruction bit to flip. The line of
                        the faulted instruction ends with << fault
  --inputs              debugging: print the inputs of every scenario as
                        hex, as --trace-input takes them, and exit
  -h, --help            this text

Exit status: 0 pass, 1 a gated image lost to a single fault (more often than
the baseline allows), has a panic path or a decision on one branch or, with
--cost-baseline, costs more than its baseline allows, 2 usage / build /
simulator self-test error.
";

struct Options {
    quick: bool,
    archs: Vec<Arch>,
    /// `--arch all`: an architecture whose target is missing is skipped.
    all_archs: bool,
    baseline_thumb: Option<PathBuf>,
    write_baseline_thumb: Option<PathBuf>,
    trace: Option<PathBuf>,
    trace_input: [u8; abi::INPUT_LEN],
    trace_fault: Option<(u32, Fault, u64)>,
    inputs: bool,
    configs: Vec<Config>,
    only: Vec<String>,
    reg_samples: u64,
    pair_samples: u64,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    list: usize,
    threads: usize,
    seed: u64,
    firmware_dir: PathBuf,
    /// Cargo features of the firmware.
    firmware_features: Option<String>,
    /// Where the firmware is built.
    target_dir: Option<PathBuf>,
    /// Where the images are copied to.
    keep_images: Option<PathBuf>,
    /// `--hash in`: the steps of the hash are faulted too.
    hash_in: bool,
    /// `--setup in`: the steps before the function under attack too.
    setup_in: bool,
    symbolize: bool,
    cost: bool,
    cost_baseline: Option<PathBuf>,
    cost_baseline_thumb: Option<PathBuf>,
    write_cost_baseline: Option<PathBuf>,
    write_cost_baseline_thumb: Option<PathBuf>,
    cost_json: Option<PathBuf>,
    top: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Config {
    opt_level: String,
    lto: bool,
}

impl Config {
    fn parse(text: &str) -> Result<Self, String> {
        let (opt_level, lto) = match text.strip_suffix("+lto") {
            Some(level) => (level, true),
            None => (text, false),
        };
        if !["0", "1", "2", "3", "s", "z"].contains(&opt_level) {
            return Err(format!("unknown build configuration '{text}'"));
        }
        Ok(Self {
            opt_level: opt_level.to_string(),
            lto,
        })
    }

    /// The spelling used on the command line and in the baseline file.
    fn key(&self) -> String {
        format!("{}{}", self.opt_level, if self.lto { "+lto" } else { "" })
    }

    fn label(&self) -> String {
        format!(
            "opt-level={}{}",
            self.opt_level,
            if self.lto { " lto=fat" } else { "" }
        )
    }
}

fn parse_args() -> Result<Options, String> {
    let mut quick = false;
    let mut archs = vec![Arch::Riscv32];
    let mut all_archs = false;
    let mut baseline_thumb = None;
    let mut write_baseline_thumb = None;
    let mut trace = None;
    let mut trace_input = [0; abi::INPUT_LEN];
    let mut trace_fault = None;
    let mut inputs = false;
    let mut configs = None;
    let mut only = Vec::new();
    let mut reg_samples = None;
    let mut pair_samples = None;
    let mut baseline = None;
    let mut write_baseline = None;
    let mut list = 30;
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let mut seed = 1;
    let mut firmware_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../firmware");
    let mut target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(&dir).join("firmware"));
    let mut hash_in = false;
    let mut setup_in = false;
    let mut firmware_features = None;
    let mut keep_images: Option<PathBuf> = None;
    let mut symbolize = true;
    let mut cost = false;
    let mut cost_baseline = None;
    let mut cost_baseline_thumb = None;
    let mut write_cost_baseline = None;
    let mut write_cost_baseline_thumb = None;
    let mut cost_json = None;
    let mut top = 10;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        fn number(name: &str, text: String) -> Result<u64, String> {
            text.parse()
                .map_err(|_| format!("{name}: '{text}' is not a number"))
        }
        match arg.as_str() {
            "--quick" => quick = true,
            "--arch" => {
                let name = value(&arg)?;
                all_archs = name == "all";
                archs = match name.as_str() {
                    "riscv32" => vec![Arch::Riscv32],
                    "thumbv6m" => vec![Arch::Thumbv6m],
                    "all" => vec![Arch::Riscv32, Arch::Thumbv6m],
                    _ => {
                        return Err(format!(
                            "unknown architecture '{name}' (riscv32, thumbv6m or all)"
                        ));
                    }
                };
            }
            "--baseline-thumb" => baseline_thumb = Some(value(&arg)?.into()),
            "--write-baseline-thumb" => write_baseline_thumb = Some(value(&arg)?.into()),
            "--trace" => trace = Some(value(&arg)?.into()),
            "--trace-fault" => trace_fault = Some(parse_trace_fault(&value(&arg)?)?),
            "--inputs" => inputs = true,
            "--trace-input" => {
                let text = value(&arg)?;
                let bad = || format!("--trace-input: '{text}' is not hex bytes");
                if text.len() % 2 != 0 || text.len() > 2 * abi::INPUT_LEN || !text.is_ascii() {
                    return Err(bad());
                }
                for (i, slot) in trace_input.iter_mut().take(text.len() / 2).enumerate() {
                    *slot = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
                }
            }
            "--target-dir" => target_dir = Some(value(&arg)?.into()),
            "--firmware-features" => firmware_features = Some(value(&arg)?),
            "--keep-images" => keep_images = Some(value(&arg)?.into()),
            "--hash" | "--setup" => {
                let inside = match value(&arg)?.as_str() {
                    "in" => true,
                    "out" => false,
                    other => return Err(format!("{arg}: '{other}' is neither in nor out")),
                };
                if arg == "--hash" {
                    hash_in = inside;
                } else {
                    setup_in = inside;
                }
            }
            "--configs" => {
                let parsed: Result<Vec<_>, _> =
                    value("--configs")?.split(',').map(Config::parse).collect();
                configs = Some(parsed?);
            }
            "--only" => only = value(&arg)?.split(',').map(str::to_string).collect(),
            "--reg-samples" => reg_samples = Some(number(&arg, value(&arg)?)?),
            "--pair-samples" => pair_samples = Some(number(&arg, value(&arg)?)?),
            "--baseline" => baseline = Some(value(&arg)?.into()),
            "--write-baseline" => write_baseline = Some(value(&arg)?.into()),
            "--list" => list = number(&arg, value(&arg)?)? as usize,
            "--threads" => threads = (number(&arg, value(&arg)?)? as usize).max(1),
            "--seed" => seed = number(&arg, value(&arg)?)?,
            "--firmware-dir" => firmware_dir = value(&arg)?.into(),
            "--no-symbolize" => symbolize = false,
            "--cost" => cost = true,
            "--cost-baseline" => cost_baseline = Some(value(&arg)?.into()),
            "--cost-baseline-thumb" => cost_baseline_thumb = Some(value(&arg)?.into()),
            "--write-cost-baseline" => write_cost_baseline = Some(value(&arg)?.into()),
            "--write-cost-baseline-thumb" => {
                write_cost_baseline_thumb = Some(value(&arg)?.into());
            }
            "--cost-json" => cost_json = Some(value(&arg)?.into()),
            "--top" => top = number(&arg, value(&arg)?)? as usize,
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let default_configs = if quick {
        "3,s"
    } else {
        // Not 0: unoptimized, a run is seven times longer, and so is
        // its campaign. `--configs 0` runs it.
        "1,2,3,s,z,3+lto,s+lto"
    };
    Ok(Options {
        quick,
        archs,
        all_archs,
        baseline_thumb,
        write_baseline_thumb,
        trace,
        trace_input,
        trace_fault,
        inputs,
        configs: match configs {
            Some(configs) => configs,
            None => default_configs
                .split(',')
                .map(Config::parse)
                .collect::<Result<_, _>>()?,
        },
        only,
        reg_samples: budget(reg_samples, quick),
        pair_samples: budget(pair_samples, quick),
        baseline,
        write_baseline,
        list,
        threads,
        seed,
        firmware_dir,
        firmware_features,
        target_dir,
        keep_images,
        hash_in,
        setup_in,
        symbolize,
        cost: cost
            || cost_baseline.is_some()
            || cost_baseline_thumb.is_some()
            || write_cost_baseline.is_some()
            || write_cost_baseline_thumb.is_some(),
        cost_baseline,
        cost_baseline_thumb,
        write_cost_baseline,
        write_cost_baseline_thumb,
        cost_json,
        top,
    })
}

/// Trial budget of a sampled model; 0 on the command line is "no limit".
fn budget(given: Option<u64>, quick: bool) -> u64 {
    match given {
        Some(0) => u64::MAX,
        Some(n) => n,
        None if quick => 40_000,
        None => 100_000,
    }
}

/// A built firmware image and where its ELF file is.
struct Built {
    path: PathBuf,
    image: Image,
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

/// Create `<firmware>/vanadium-rs`, the directory of links through which
/// the firmware depends on the crate (see the firmware's `Cargo.toml`).
///
/// It is not checked in: a second `Cargo.toml` of the `vanadium-rs`
/// package inside the repository confuses tools that scan it for
/// manifests.
fn link_library(dir: &Path) -> Result<(), String> {
    let root = dir.join("vanadium-rs");
    std::fs::create_dir_all(&root).map_err(|e| format!("cannot create {}: {e}", root.display()))?;
    for name in ["Cargo.toml", "README.md", "src"] {
        let link = root.join(name);
        if link.symlink_metadata().is_ok() {
            continue;
        }
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(Path::new("../../..").join(name), &link);
        #[cfg(not(unix))]
        let made: std::io::Result<()> = Err(std::io::Error::other(
            "symbolic links are needed; run the campaign on a Unix host",
        ));
        match made {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(format!("cannot create {}: {e}", link.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Build every firmware binary in one configuration, into the directory
/// that the runner was given. The ELF files are parsed right away: the
/// next configuration overwrites them.
fn build_firmware(
    options: &Options,
    config: &Config,
    arch: Arch,
) -> Result<BTreeMap<String, Built>, String> {
    let dir = &options.firmware_dir;
    let target = arch.target();
    let target_dir = options.target_dir.as_ref().ok_or(
        "where to build the firmware? Give --target-dir DIR or set CARGO_TARGET_DIR: \
         nothing is built in the source tree",
    )?;
    link_library(dir)?;
    let mut build = cargo();
    build.args(["build", "--release", "--target", target]);
    if let Some(features) = &options.firmware_features {
        build.args(["--features", features]);
    }
    let output = build
        .arg("--message-format=json")
        .arg("--target-dir")
        .arg(target_dir)
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", &config.opt_level)
        .env(
            "CARGO_PROFILE_RELEASE_LTO",
            if config.lto { "fat" } else { "false" },
        )
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "building the firmware failed ({}); is the {target} target installed? \
             (rustup target add {target})",
            output.status
        ));
    }

    let mut built = BTreeMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(path) = json_string_field(line, "executable") else {
            continue;
        };
        let path = PathBuf::from(path);
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let image = Image::parse(&data).map_err(|e| format!("{}: {e}", path.display()))?;
        if image.arch != arch {
            return Err(format!("{}: not a {target} image", path.display()));
        }
        let path = match &options.keep_images {
            Some(keep) => {
                let dir = keep.join(arch.name()).join(config.key());
                let copy = dir.join(&name);
                std::fs::create_dir_all(&dir)
                    .and_then(|()| std::fs::write(&copy, &data))
                    .map_err(|e| format!("{}: {e}", copy.display()))?;
                copy
            }
            None => path,
        };
        built.insert(name, Built { path, image });
    }
    Ok(built)
}

/// Value of the string field `key` in one line of JSON, if present.
/// Enough for cargo's `--message-format=json` output.
fn json_string_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut value = String::new();
    let mut chars = line[start..].chars();
    loop {
        match chars.next()? {
            '"' => return Some(value),
            '\\' => value.push(chars.next()?),
            c => value.push(c),
        }
    }
}

fn rustc() -> Command {
    Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
}

/// Whether the standard library of `target` is installed.
fn target_installed(target: &str) -> bool {
    rustc()
        .args(["--print", "target-libdir", "--target", target])
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()))
        .and_then(|libdir| std::fs::read_dir(libdir).ok())
        .is_some_and(|entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with("libcore-"))
        })
}

fn rustc_version() -> String {
    rustc()
        .arg("-V")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "rustc (unknown version)".into())
}

/// Validate the simulator: the same workload natively and simulated.
fn selftest(image: &Image) -> Result<u64, String> {
    let mut steps = 0;
    for seed in [0x0903_0201u32, 0xEFBE_ADDE, 0, 0xFFFF_FFFF, 0x8000_0001] {
        let mut expected = Vec::new();
        selftest_algo::run(seed, |word| expected.push(word));
        let input = scenario::input(&seed.to_le_bytes());
        let (stop, machine, trace) = reference(image, input, Policy::default(), 50_000_000);
        // ARMv6-M has no divide instruction: the workload must have gone
        // through the division routines of compiler-builtins.
        if image.arch == Arch::Thumbv6m
            && !trace
                .iter()
                .any(|site| image.locate(site.pc).contains("div"))
        {
            return Err(format!(
                "seed {seed:#010x}: the run never entered a division routine (__aeabi_uidiv, ...)"
            ));
        }
        if stop != Stop::Exit {
            return Err(format!(
                "seed {seed:#010x}: stopped with {stop:?} at pc {:#x}",
                machine.pc
            ));
        }
        if machine.debug != expected {
            return Err(format!(
                "seed {seed:#010x}: simulated {:08x?}, native {expected:08x?}",
                machine.debug
            ));
        }
        steps += machine.steps;
    }
    Ok(steps)
}

/// Step budget of a fault-free run.
const REFERENCE_STEPS: u64 = 1_000_000;

/// Run `input` without any fault and compare what the device did with
/// the native model of the scenario. Returns the executed instructions.
fn check_reference(
    name: &str,
    image: &Image,
    scenario: &Scenario,
    input: &scenario::Input,
    policy: Policy,
    layout: Option<&Layout>,
) -> Result<Vec<cpu::Site>, String> {
    let (stop, machine, trace) = reference(image, *input, policy, REFERENCE_STEPS);
    let fail = |what: String| {
        Err(format!(
            "{name}, input [{}], no fault: {what}",
            merkle::describe(input)
        ))
    };
    if stop != Stop::Exit {
        return fail(format!("the run ends with {stop:?}"));
    }
    let expected = (scenario.expect)(input);
    let results = &machine.results[..(machine.result_count as usize).min(cpu::MAX_RESULTS)];
    let seen = scenario::Expected {
        locked: machine.locked_reported,
        actions: machine.actions,
        results: results.to_vec(),
        tries: machine.tries[0],
        wiped: machine.keyslot == [0; abi::KEYSLOT_LEN],
        state: layout.and_then(|layout| layout.decode(&machine.ram)),
    };
    if seen != expected || machine.result_count as usize != expected.results.len() {
        return fail(format!(
            "the device did {seen:x?}, the model says {expected:x?}"
        ));
    }
    if machine.tries[1] != !machine.tries[0] {
        return fail("the stored try counter is not a value and its complement".into());
    }
    if policy.free_verdict && machine.verdict_was_free() {
        return fail("the verdict is given without counting the attempt".into());
    }
    Ok(trace)
}

/// Where a victim keeps the state of the tree: looked for in the memory
/// that the first honest input leaves, whose state the model gives.
/// `None` for a scenario without a state.
fn find_layout(
    name: &str,
    role: Role,
    image: &Image,
    scenario: &Scenario,
) -> Result<Option<Layout>, String> {
    let known = scenario
        .legit
        .first()
        .and_then(|input| Some((input, (scenario.expect)(input).state?)));
    let Some((input, state)) = known else {
        return Ok(None);
    };
    let (stop, machine, _) = reference(image, *input, Policy::default(), REFERENCE_STEPS);
    if stop != Stop::Exit {
        return Err(format!(
            "{name}, first honest input, no fault: the run ends with {stop:?}"
        ));
    }
    let encoding = match role {
        Role::Unprotected => Encoding::Plain,
        Role::Protected | Role::Unsealed => Encoding::Hardened,
    };
    Layout::find(&image.objects, &machine.ram, &state, encoding)
        .map(Some)
        .map_err(|e| format!("{name}, first honest input, no fault: {e}"))
}

/// What counts as an attack success on `input` for a victim whose state
/// is at `layout`: what the scenario says, and a run that ends normally
/// with another state than the one that goes with its answer.
fn attack_policy(scenario: &Scenario, input: &scenario::Input, layout: Option<Layout>) -> Policy {
    let expected = (scenario.expect)(input);
    // A request that is accepted without a fault may also be refused,
    // and then leaves the state that it found.
    let before = (expected.actions != 0)
        .then(|| (scenario.before)(input))
        .flatten();
    Policy {
        state: layout.zip(expected.state).map(|(layout, state)| Watch {
            layout,
            state,
            before,
        }),
        ..(scenario.policy)(input)
    }
}

/// What the fault-free runs of a victim give the campaign.
struct FaultFree {
    /// The trace of each of the attacker's inputs.
    traces: Vec<Vec<cpu::Site>>,
    /// Where the victim keeps its state.
    layout: Option<Layout>,
    /// The number of steps of the longest run, on any input.
    longest: usize,
}

/// Fault-free behaviour of a victim on every input of its scenario: the
/// honest ones (the protected action is reachable) and the attacker's
/// (it is refused, nothing is "detected").
fn sanity(name: &str, role: Role, image: &Image, scenario: &Scenario) -> Result<FaultFree, String> {
    let layout = find_layout(name, role, image, scenario)?;
    let mut longest = 0;
    for input in scenario.legit {
        let policy = Policy::default();
        let trace = check_reference(name, image, scenario, input, policy, layout.as_ref())?;
        longest = longest.max(trace.len());
    }
    let traces: Result<Vec<_>, String> = scenario
        .cases
        .iter()
        .map(|case| {
            let policy = attack_policy(scenario, &case.input, layout);
            check_reference(name, image, scenario, &case.input, policy, layout.as_ref())
        })
        .collect();
    let traces = traces?;
    let longest = traces.iter().map(Vec::len).fold(longest, usize::max);
    Ok(FaultFree {
        traces,
        layout,
        longest,
    })
}

fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        100.0 * part as f64 / total as f64
    }
}

fn print_row(model: Model, victim: &str, c: &Combined) {
    let t = &c.total;
    println!(
        "{:<22} {:<20} {:>9}{} {:>8} ({:>6.2}%) {:>9} {:>9} {:>8} {:>8}",
        model.label(),
        victim,
        t.trials,
        if t.sampled { "*" } else { " " },
        c.successes(),
        percent(c.successes(), c.positions),
        t.detected,
        t.no_effect,
        t.crash,
        t.timeout,
    );
}

const REASONS: [&str; 10] = [
    "other",
    "SecVal",
    "Bool",
    "Branch",
    "Switch",
    "Step",
    "CallStack",
    "Arm",
    "FlowSig",
    "Ct",
];

/// Source locations of `addrs` (with inlined frames), through an external
/// LLVM tool when one is installed. Best effort.
fn symbolize(elf: &Path, addrs: &[u32]) -> BTreeMap<u32, Vec<String>> {
    let mut result = BTreeMap::new();
    if addrs.is_empty() {
        return result;
    }
    for tool in ["llvm-addr2line", "llvm-symbolizer"] {
        let mut command = Command::new(tool);
        if tool == "llvm-symbolizer" {
            command.arg("--output-style=GNU");
        }
        command.args(["-i", "-f", "-C", "-p", "-e"]).arg(elf);
        command.args(addrs.iter().map(|a| format!("{a:#x}")));
        let Ok(output) = command.stderr(Stdio::null()).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let mut index = 0;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let inlined = line.trim_start().starts_with("(inlined by)");
            if !inlined {
                index += 1;
            }
            if let Some(addr) = addrs.get(index - 1) {
                let entry: &mut Vec<String> = result.entry(*addr).or_default();
                entry.push(shorten_source(line.trim()));
            }
        }
        break;
    }
    result
}

/// `function at /long/path/src/file.rs:12` -> `function at src/file.rs:12`.
fn shorten_source(line: &str) -> String {
    let Some((head, location)) = line.rsplit_once(" at ") else {
        return line.to_string();
    };
    let parts: Vec<&str> = location.split('/').collect();
    let keep = parts.len().min(2);
    format!("{head} at {}", parts[parts.len() - keep..].join("/"))
}

fn describe_fault(arch: Arch, fault: Fault, site: cpu::Site) -> String {
    match fault {
        Fault::Skip => "skipped".to_string(),
        Fault::FlipInsn(bit) => {
            let mut machine_word = site.raw;
            if arch.insn_len(machine_word) == 4 || bit < 16 {
                machine_word ^= 1 << bit;
            }
            format!("bit {bit} -> {}", arch.disasm(machine_word, site.pc))
        }
        Fault::FlipReg { reg, bit } => format!("{} bit {bit}", arch.reg_name(reg)),
    }
}

/// List the successful attacks of one model, grouped by fault site.
///
/// For the two-fault models, a trial that contains a fault which already
/// succeeds alone says nothing new: only the trials that need both faults
/// are listed. `single_sites` holds the addresses of the instructions
/// whose skip succeeds alone.
fn print_hits(
    model: Model,
    combined: &Combined,
    single_sites: &BTreeSet<u32>,
    built: &Built,
    options: &Options,
) {
    if combined.total.hits.is_empty() {
        return;
    }
    let arch = built.image.arch;
    let two_faults = matches!(model, Model::Skip2 | Model::SkipPair);
    let mut groups: BTreeMap<(u32, u32), Vec<&Hit>> = BTreeMap::new();
    let mut needs_both = BTreeSet::new();
    for hit in &combined.total.hits {
        let reducible = two_faults
            && hit.sites[..hit.job.count as usize]
                .iter()
                .any(|site| single_sites.contains(&site.pc));
        if reducible {
            continue;
        }
        needs_both.insert(hit.job.key());
        let second = if hit.job.count == 2 {
            hit.sites[1].pc
        } else {
            0
        };
        groups
            .entry((hit.sites[0].pc, second))
            .or_default()
            .push(hit);
    }
    let distinct = |hits: &[&Hit]| {
        hits.iter()
            .map(|h| h.job.key())
            .collect::<BTreeSet<_>>()
            .len()
    };
    let mut ordered: Vec<_> = groups.into_iter().collect();
    ordered.sort_by_key(|(key, hits)| (std::cmp::Reverse(distinct(hits)), *key));
    print!(
        "\n  model {}: {} successful",
        model.label(),
        combined.successes()
    );
    if two_faults {
        print!(
            ", {} of them need BOTH faults (the others touch an instruction whose skip \
             succeeds alone)",
            needs_both.len()
        );
    }
    if model == Model::FlipReg && arch == Arch::Thumbv6m {
        // sub-model: the four flags of the APSR
        let is_flag = |hit: &&Hit| matches!(hit.job.inj[0].fault, Fault::FlipReg { reg, .. } if reg as usize == thumb::APSR);
        let flags: BTreeSet<_> = combined
            .total
            .hits
            .iter()
            .filter(is_flag)
            .map(|h| h.job.key())
            .collect();
        print!(", {} of them flip a flag of the APSR", flags.len());
    }
    print!("; {} distinct sites", ordered.len());
    if ordered.len() > options.list {
        print!(", the {} most frequent are listed", options.list);
    }
    println!();
    ordered.truncate(options.list);

    let mut addrs: Vec<u32> = ordered
        .iter()
        .flat_map(|((a, b), _)| [*a, *b])
        .filter(|a| *a != 0)
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    let sources = if options.symbolize {
        symbolize(&built.path, &addrs)
    } else {
        BTreeMap::new()
    };

    for (_, hits) in ordered {
        let first = hits[0];
        let goals: BTreeSet<Goal> = hits.iter().map(|hit| hit.goal).collect();
        let goals: Vec<&str> = goals.into_iter().map(Goal::label).collect();
        let inputs: BTreeSet<u8> = hits.iter().map(|hit| hit.case + 1).collect();
        let inputs: Vec<String> = inputs.iter().map(u8::to_string).collect();
        println!(
            "    x{}  -> {}  [input {}]",
            distinct(&hits),
            goals.join(" / "),
            inputs.join(", ")
        );
        for (index, injection) in first.job.injections().iter().enumerate() {
            let site = first.sites[index];
            println!(
                "      {:#010x}  {:<8}  {:<34} {}",
                site.pc,
                if arch.insn_len(site.raw) == 2 {
                    format!("{:04x}", site.raw)
                } else {
                    format!("{:08x}", site.raw)
                },
                arch.disasm(site.raw, site.pc),
                built.image.locate(site.pc),
            );
            for line in sources.get(&site.pc).into_iter().flatten() {
                println!("          {line}");
            }
            if injection.fault != Fault::Skip {
                let mut variants: Vec<String> = hits
                    .iter()
                    .map(|hit| describe_fault(arch, hit.job.inj[index].fault, hit.sites[index]))
                    .collect();
                variants.sort();
                variants.dedup();
                let shown = variants.len().min(8);
                println!(
                    "          faults: {}{}",
                    variants[..shown].join("; "),
                    if variants.len() > shown {
                        format!("; ... ({} in total)", variants.len())
                    } else {
                        String::new()
                    }
                );
            }
        }
    }
}

/// Where the successful single faults (models a + c) of one image are:
/// distinct faults per function of the ELF symbol table and per goal.
/// The symbol is the function that CONTAINS the instruction: library
/// code inlined into the firmware shows under the firmware function
/// (the listing above gives the inlining chain when a symbolizer is
/// installed).
fn print_by_function(name: &str, tallies: &[(Model, Combined)], image: &Image) {
    let mut sites: BTreeMap<(String, Goal), BTreeSet<(u8, campaign::Key)>> = BTreeMap::new();
    for (model, combined) in tallies {
        if !model.is_single_fault_gate() {
            continue;
        }
        for hit in &combined.total.hits {
            let location = image.locate(hit.sites[0].pc);
            let function = location
                .rsplit_once('+')
                .map_or(location.as_str(), |(f, _)| f);
            sites
                .entry((function.to_string(), hit.goal))
                .or_default()
                .insert((*model as u8, hit.job.key()));
        }
    }
    if sites.is_empty() {
        return;
    }
    let mut ordered: Vec<_> = sites.into_iter().collect();
    ordered.sort_by_key(|(key, faults)| (std::cmp::Reverse(faults.len()), key.clone()));
    println!("\n{name}: single faults (a + c) by function:");
    for ((function, goal), faults) in ordered {
        println!("  {:>5}  {function}  -> {}", faults.len(), goal.label());
    }
}

/// Results of one image in one build configuration.
struct VictimResult {
    name: &'static str,
    role: Role,
    /// Distinct successful faults per model, and whether it was sampled.
    rows: Vec<(u64, bool)>,
    /// Distinct successful single faults (models a + c).
    single: u64,
    /// What the structural checks found wrong: nothing is tolerated.
    structure: Vec<String>,
    /// What its fault-free runs cost.
    cost: ImageCost,
}

/// Results of one build configuration.
struct ConfigResult {
    config: Config,
    victims: Vec<VictimResult>,
}

fn selected(scenario: &Scenario, options: &Options) -> bool {
    options.only.is_empty()
        || scenario.victims.iter().any(|v| {
            options
                .only
                .iter()
                .any(|word| v.name.contains(word.as_str()))
        })
}

/// Index of `scenario` in [`SCENARIOS`].
fn scenario_index(scenario: &Scenario) -> usize {
    SCENARIOS
        .iter()
        .position(|s| s.title == scenario.title)
        .expect("a scenario of SCENARIOS")
}

fn run_scenario(
    scenario: &Scenario,
    built: &BTreeMap<String, Built>,
    options: &Options,
    results: &mut Vec<VictimResult>,
) -> Result<(), String> {
    let get = |name: &str| {
        built
            .get(name)
            .ok_or(format!("the firmware build did not produce '{name}'"))
    };
    println!("\n--- {} ---", scenario.title);
    println!("attack success: {}", scenario.goal);
    for (number, case) in scenario.cases.iter().enumerate() {
        println!(
            "  input {}: {} [{}]",
            number + 1,
            case.label,
            merkle::describe(&case.input)
        );
    }

    let index = scenario_index(scenario);
    let mut traces = Vec::new();
    let mut layouts = Vec::new();
    let mut windows = Vec::new();
    let mut limits = Vec::new();
    let mut costs = Vec::new();
    for victim in scenario.victims {
        let image = &get(victim.name)?.image;
        let FaultFree {
            traces: all,
            layout,
            longest,
        } = sanity(victim.name, victim.role, image, scenario)?;
        limits.push(campaign::step_limit(longest));
        costs.push(cost::measure(victim.name, victim.role, index, image)?);
        // The steps that are faulted.
        let mut victim_windows = Vec::new();
        let mut counts = Vec::new();
        for (case, trace) in scenario.cases.iter().zip(&all) {
            let steps = window::steps(image, case.input, scenario.start, REFERENCE_STEPS)
                .map_err(|e| format!("{}: {e}", victim.name))?;
            if steps.len() != trace.len() {
                return Err(format!(
                    "{}: the run has {} steps, and {} when it is run again",
                    victim.name,
                    trace.len(),
                    steps.len()
                ));
            }
            let inside: Vec<bool> = steps
                .iter()
                .map(|step| (options.setup_in || !step.setup) && (options.hash_in || !step.hash))
                .collect();
            let window = Window::new(&inside);
            counts.push(format!("{} of {}", window.len(), trace.len()));
            victim_windows.push(window);
        }
        println!(
            "{}: every fault-free run matches the model ({} honest inputs, and the {} that \
             are attacked); faulted instructions: {}",
            victim.name,
            scenario.legit.len(),
            scenario.cases.len(),
            counts.join(" / ")
        );
        traces.push(all);
        layouts.push(layout);
        windows.push(victim_windows);
    }
    // The structure of the generated code: panic paths, and decisions
    // that hang on one branch.
    let mut structure: Vec<Vec<String>> = Vec::new();
    for (v, victim) in scenario.victims.iter().enumerate() {
        let image = &get(victim.name)?.image;
        let mut wrong = Vec::new();
        let panics = structure::check_panics(image).unwrap_or_else(|e| {
            wrong.push(e.clone());
            e
        });
        let mut inversions = structure::Inversions::default();
        for (index, case) in scenario.cases.iter().enumerate() {
            let boot = image.boot(case.input, attack_policy(scenario, &case.input, layouts[v]));
            inversions.add(structure::invert_branches(
                image,
                &boot,
                &traces[v][index],
                &windows[v][index],
                limits[v],
            ));
        }
        let mut sites: Vec<cpu::Site> = inversions.successes.clone();
        sites.sort_by_key(|site| site.pc);
        sites.dedup();
        for site in &sites {
            wrong.push(format!(
                "a decision on one branch: {:#010x} {} in {}, inverted, reaches the goal",
                site.pc,
                image.arch.disasm(site.raw, site.pc),
                image.locate(site.pc)
            ));
        }
        println!(
            "{}: structure: {panics}; {} conditional branches inverted one at a time: {} reach \
             the goal, {} detected, {} no effect, {} crash",
            victim.name,
            inversions.trials,
            inversions.successes.len(),
            inversions.detected,
            inversions.no_effect,
            inversions.crash
        );
        structure.push(wrong);
    }

    println!(
        "faults are injected {} {}, {}",
        if options.setup_in {
            "from reset, the setup included, not only from"
        } else {
            "from the first instruction of"
        },
        scenario.start,
        if options.hash_in {
            "the hash included"
        } else {
            "outside the hash"
        }
    );

    println!(
        "\n{:<22} {:<20} {:>10} {:>18} {:>9} {:>9} {:>8} {:>8}",
        "fault model",
        "firmware",
        "trials",
        "SUCCESSFUL FAULTS",
        "detected",
        "no effect",
        "crash",
        "timeout"
    );
    let count = scenario.victims.len();
    let mut tallies: Vec<Vec<(Model, Combined)>> = vec![Vec::new(); count];
    for model in Model::ALL {
        let budget = match model {
            Model::FlipReg => options.reg_samples,
            Model::SkipPair => options.pair_samples,
            _ => u64::MAX,
        };
        for (v, victim) in scenario.victims.iter().enumerate() {
            let mut combined = Combined::default();
            for (index, case) in scenario.cases.iter().enumerate() {
                let input = case.input;
                let image = &get(victim.name)?.image;
                combined.add(campaign(
                    image,
                    &image.boot(input, attack_policy(scenario, &input, layouts[v])),
                    &traces[v][index],
                    &windows[v][index],
                    limits[v],
                    model,
                    budget,
                    options.seed,
                    options.threads,
                ));
            }
            print_row(model, victim.name, &combined);
            tallies[v].push((model, combined));
        }
    }

    let mut structure = structure.into_iter();
    for (v, (victim, cost)) in scenario.victims.iter().zip(costs).enumerate() {
        let single = tallies[v]
            .iter()
            .filter(|(model, _)| model.is_single_fault_gate())
            .map(|(_, combined)| combined.successes())
            .sum();
        results.push(VictimResult {
            name: victim.name,
            role: victim.role,
            rows: tallies[v]
                .iter()
                .map(|(_, c)| (c.successes(), c.total.sampled))
                .collect(),
            single,
            structure: structure.next().unwrap_or_default(),
            cost,
        });
        if victim.role == Role::Unprotected {
            if single == 0 {
                println!(
                    "\nnote: no single fault succeeds on {} in this configuration: here the \
                     scenario does not tell a protected image from an unprotected one",
                    victim.name
                );
            }
            continue;
        }
        let mut reasons = [0u64; 10];
        for (_, combined) in &tallies[v] {
            for (total, count) in reasons.iter_mut().zip(combined.total.reasons) {
                *total += count;
            }
        }
        let fired: Vec<String> = REASONS
            .iter()
            .zip(reasons)
            .filter(|(_, count)| *count > 0)
            .map(|(name, count)| format!("{name} {count}"))
            .collect();
        let name = victim.name;
        println!("\n{name}: what fired the handler: {}", fired.join(", "));
        if tallies[v].iter().all(|(_, c)| c.successes() == 0) {
            println!("{name}: no simulated fault succeeded.");
            continue;
        }
        println!("{name}: SUCCESSFUL FAULTS (address, word, instruction, function):");
        let single_sites: BTreeSet<u32> = tallies[v]
            .iter()
            .filter(|(model, _)| *model == Model::Skip1)
            .flat_map(|(_, c)| c.total.hits.iter().map(|hit| hit.sites[0].pc))
            .collect();
        for (model, combined) in &tallies[v] {
            print_hits(*model, combined, &single_sites, get(name)?, options);
        }
        print_by_function(name, &tallies[v], &get(name)?.image);
    }
    Ok(())
}

fn run_config(config: &Config, arch: Arch, options: &Options) -> Result<ConfigResult, String> {
    let started = Instant::now();
    let built = build_firmware(options, config, arch)?;

    println!(
        "\n=== {} =====================================================",
        config.label()
    );
    let selftest_image = built
        .get("selftest")
        .ok_or("the firmware build did not produce 'selftest'")?;
    let steps = selftest(&selftest_image.image)
        .map_err(|e| format!("simulator self-test FAILED ({}): {e}", config.label()))?;
    println!("simulator self-test: ok ({steps} instructions match the native run)");

    let mut victims = Vec::new();
    for scenario in SCENARIOS.iter().filter(|s| selected(s, options)) {
        run_scenario(scenario, &built, options, &mut victims)
            .map_err(|e| format!("{}: {e}", config.label()))?;
    }
    println!("\n(* sampled; every other campaign is exhaustive)");
    println!(
        "[{} done in {:.1}s]",
        config.label(),
        started.elapsed().as_secs_f64()
    );
    Ok(ConfigResult {
        config: config.clone(),
        victims,
    })
}

/// Key of a baseline line.
fn baseline_key(image: &str, config: &Config) -> String {
    format!("{image} {}", config.key())
}

/// Baseline file: `<image> <configuration> = <count>` lines, `#`
/// comments.
fn read_baseline(path: &Path, arch: Arch) -> Result<BTreeMap<String, u64>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The numbers depend on the code the compiler generates.
    let current = rustc_version();
    let header = text
        .lines()
        .find_map(|line| line.strip_prefix("# Measured with "));
    let measured = header.and_then(|rest| rest.split(" for ").next());
    // The numbers of one instruction set say nothing about the other.
    let target = header
        .and_then(|rest| rest.split(" for ").nth(1))
        .map(|target| target.trim_end_matches('.'));
    if let Some(target) = target
        && target != arch.target()
    {
        return Err(format!(
            "{}: this baseline was measured for {target}, not for {}",
            path.display(),
            arch.target()
        ));
    }
    if let Some(measured) = measured
        && measured != current
    {
        eprintln!(
            "note: the baseline was measured with {measured}, this is {current}; \
             if the gate fails without a library change, review the listed faults \
             and refresh the baseline with --write-baseline"
        );
    }
    let mut baseline = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let entry = line.split_once('=').and_then(|(key, count)| {
            let words: Vec<&str> = key.split_whitespace().collect();
            let [image, config] = words[..] else {
                return None;
            };
            let config = Config::parse(config).ok()?;
            Some((baseline_key(image, &config), count.trim().parse().ok()?))
        });
        let Some((key, count)) = entry else {
            return Err(format!(
                "{}: cannot parse '{line}' (expected '<image> <configuration> = <count>')",
                path.display()
            ));
        };
        baseline.insert(key, count);
    }
    Ok(baseline)
}

fn write_baseline(path: &Path, arch: Arch, results: &[ConfigResult]) -> Result<(), String> {
    let target = arch.target();
    let mut text = format!(
        "# vanadium-rs campaign baseline.\n\
         # Distinct successful SINGLE faults (model a, one skipped instruction, plus\n\
         # model c, one flipped instruction bit; a fault that succeeds on several\n\
         # inputs counts once) per gated firmware image and build configuration:\n\
         #   <image> <configuration> = <count>\n\
         # The gate fails when a line is exceeded. A missing line means 0.\n\
         # The goal is to bring every line to 0.\n\
         # Measured with {} for {target}.\n",
        rustc_version()
    );
    for image in scenario::gated() {
        text.push('\n');
        for result in results {
            for victim in result.victims.iter().filter(|v| v.name == image) {
                text.push_str(&format!(
                    "{} = {}\n",
                    baseline_key(image, &result.config),
                    victim.single
                ));
            }
        }
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// One table of the summary: a row per image, a column per configuration.
fn print_table(title: &str, results: &[ConfigResult], cell: impl Fn(&VictimResult) -> String) {
    println!("\n{title}");
    print!("| {:<20} |", "image");
    for result in results {
        print!(" {:>8} |", result.config.key());
    }
    println!();
    print!("|{}|", "-".repeat(22));
    for _ in results {
        print!("{}:|", "-".repeat(9));
    }
    println!();
    for (row, victim) in results[0].victims.iter().enumerate() {
        print!("| {:<20} |", victim.name);
        for result in results {
            print!(" {:>8} |", cell(&result.victims[row]));
        }
        println!();
    }
}

/// `--trace-fault`: `PC:skip` or `PC:BIT`, with `:N` for the Nth time.
fn parse_trace_fault(text: &str) -> Result<(u32, Fault, u64), String> {
    let bad = || format!("--trace-fault: '{text}' is not PC:skip or PC:BIT, with an optional :N");
    let mut parts = text.split(':');
    let pc = parts.next().and_then(|pc| u32::from_str_radix(pc, 16).ok());
    let what = match parts.next() {
        Some("skip") => Some(Fault::Skip),
        Some(bit) => bit
            .parse()
            .ok()
            .filter(|bit| *bit < 32)
            .map(Fault::FlipInsn),
        None => None,
    };
    let nth = parts.next().map_or(Some(1), |nth| nth.parse().ok());
    match (pc, what, nth, parts.next()) {
        (Some(pc), Some(what), Some(nth), None) if nth > 0 => Ok((pc, what, nth)),
        _ => Err(bad()),
    }
}

/// `--inputs`: the inputs of every scenario, as `--trace-input` takes them.
fn print_inputs() {
    for scenario in SCENARIOS.iter() {
        println!("{}", scenario.title);
        let attacks = scenario.cases.iter().map(|case| (case.label, &case.input));
        let honest = scenario.legit.iter().map(|input| ("honest", input));
        for (label, input) in attacks.chain(honest) {
            let used = input
                .iter()
                .rposition(|&byte| byte != 0)
                .map_or(0, |last| last + 1);
            let hex: String = input[..used]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            println!("  {label} [{}]\n    {hex}", merkle::describe(input));
        }
    }
}

/// `--trace`: the fault-free run of one image, one line per instruction.
fn trace(
    path: &Path,
    input: [u8; abi::INPUT_LEN],
    fault: Option<(u32, Fault, u64)>,
) -> Result<(), String> {
    use std::io::Write;
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image = Image::parse(&data).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut machine = image.boot(input, Policy::default());
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut unused = cpu::Site::default();
    let registers = match image.arch {
        Arch::Riscv32 => 1..32,
        Arch::Thumbv6m => 0..17,
    };
    let mut reached = 0;
    let stop = loop {
        if machine.steps >= 50_000_000 {
            break "timeout".to_string();
        }
        let raw = machine.fetch(&image.flash).unwrap_or(0);
        let mut line = format!("{:08x} {raw:08x}", machine.pc);
        for reg in registers.clone().filter(|reg| *reg != 15) {
            line.push_str(&format!(" {:08x}", machine.x[reg]));
        }
        let mut now = None;
        if let Some((pc, what, nth)) = fault
            && pc == machine.pc
        {
            reached += 1;
            if reached == nth {
                now = Some(what);
                line.push_str(" << fault");
            }
        }
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
        if let Err(stop) = machine.step(&image.flash, now, &mut unused) {
            break format!("{stop:?}");
        }
    };
    writeln!(out, "stop {stop} after {} instructions", machine.steps).map_err(|e| e.to_string())?;
    writeln!(out, "debug {:08x?}", machine.debug).map_err(|e| e.to_string())?;
    writeln!(out, "actions {:04x}", machine.actions).map_err(|e| e.to_string())?;
    // The bytes of the trusted state, if the image has one.
    let state = image
        .objects
        .iter()
        .find(|symbol| symbol.name == "STATE" || symbol.name.ends_with("::STATE"))
        .and_then(|symbol| {
            let start = symbol.addr.wrapping_sub(abi::RAM_BASE) as usize;
            machine.ram.get(start..start + symbol.size as usize)
        });
    if let Some(bytes) = state {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        writeln!(out, "state {hex}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// `--cost`: build every configuration and measure the fault-free runs
/// of every image. Returns the exit status and the measurements.
fn run_cost_arch(arch: Arch, options: &Options) -> (u8, Vec<ConfigCost>) {
    let target = arch.target();
    // As for the fault baselines: the file of the architecture that
    // runs, and with `--arch all` the Thumb one sits next to the RV32 one.
    let alone = options.archs.len() == 1;
    let file = |main: &Option<PathBuf>, thumb: &Option<PathBuf>| match arch {
        Arch::Riscv32 => main.clone(),
        Arch::Thumbv6m => thumb
            .clone()
            .or_else(|| main.clone().filter(|_| alone))
            .or_else(|| {
                let sibling = main.as_ref()?.parent()?;
                Some(sibling.join("cost-baseline-thumbv6m.txt"))
            }),
    };
    let baseline_path = file(&options.cost_baseline, &options.cost_baseline_thumb);
    let write_path = file(
        &options.write_cost_baseline,
        &options.write_cost_baseline_thumb,
    );
    let baseline = match baseline_path
        .as_deref()
        .map(|path| cost::read_baseline(path, arch))
    {
        Some(Ok(baseline)) => Some(baseline),
        Some(Err(message)) => {
            eprintln!("error: {message}");
            return (2, Vec::new());
        }
        None => None,
    };

    let started = Instant::now();
    println!("vanadium-rs cost measurement");
    println!(
        "{} | target {target} | fault-free runs, no fault is injected",
        rustc_version()
    );
    let mut configs = Vec::new();
    for config in &options.configs {
        let measured = (|| {
            let built = build_firmware(options, config, arch)?;
            let selftest_image = built
                .get("selftest")
                .ok_or("the firmware build did not produce 'selftest'")?;
            selftest(&selftest_image.image)
                .map_err(|e| format!("simulator self-test FAILED: {e}"))?;
            let mut images = Vec::new();
            for scenario in SCENARIOS.iter().filter(|s| selected(s, options)) {
                for victim in scenario.victims {
                    let image = &built
                        .get(victim.name)
                        .ok_or(format!(
                            "the firmware build did not produce '{}'",
                            victim.name
                        ))?
                        .image;
                    sanity(victim.name, victim.role, image, scenario)?;
                    images.push(cost::measure(
                        victim.name,
                        victim.role,
                        scenario_index(scenario),
                        image,
                    )?);
                }
            }
            Ok::<_, String>(images)
        })();
        match measured {
            Ok(images) => {
                cost::print_config(arch, config, &images, options.top);
                configs.push(ConfigCost {
                    config: config.clone(),
                    images,
                });
            }
            Err(message) => {
                eprintln!("error: {}: {message}", config.label());
                return (2, configs);
            }
        }
    }

    println!(
        "
=== cost summary: {target}, per image and configuration ==="
    );
    println!("(fault-free runs, worst input; xN: over the unprotected image of the scenario)");
    cost::print_summary(arch, &configs, true);
    if arch == Arch::Thumbv6m {
        cost::print_budget(&configs);
    }
    println!(
        "
[total: {:.1}s]",
        started.elapsed().as_secs_f64()
    );

    if let Some(path) = &write_path {
        if let Err(message) = cost::write_baseline(path, arch, &configs) {
            eprintln!("error: {message}");
            return (2, configs);
        }
        println!(
            "
COST GATE: baseline written to {}",
            path.display()
        );
        return (0, configs);
    }
    let status = match &baseline {
        Some(baseline) if !cost::gate(arch, &configs, baseline) => 1,
        _ => 0,
    };
    (status, configs)
}

/// The whole campaign for one instruction set. Returns the exit status
/// and what the fault-free runs cost.
fn run_arch(arch: Arch, options: &Options) -> (u8, Vec<ConfigCost>) {
    let (status, results) = run_campaign_arch(arch, options);
    let costs = results
        .into_iter()
        .map(|result| ConfigCost {
            config: result.config,
            images: result.victims.into_iter().map(|v| v.cost).collect(),
        })
        .collect();
    (status, costs)
}

fn run_campaign_arch(arch: Arch, options: &Options) -> (u8, Vec<ConfigResult>) {
    let target = arch.target();
    // `--baseline` is the file of the architecture that runs; with
    // `--arch all` it is the RV32 one and the Thumb one sits next to it.
    let alone = options.archs.len() == 1;
    let (baseline_path, write_path) = match arch {
        Arch::Riscv32 => (options.baseline.clone(), options.write_baseline.clone()),
        Arch::Thumbv6m => (
            options
                .baseline_thumb
                .clone()
                .or_else(|| options.baseline.clone().filter(|_| alone))
                .or_else(|| {
                    let sibling = options.baseline.as_ref()?.parent()?;
                    Some(sibling.join("baseline-thumbv6m.txt"))
                }),
            options
                .write_baseline_thumb
                .clone()
                .or_else(|| options.write_baseline.clone().filter(|_| alone)),
        ),
    };
    let baseline = match baseline_path
        .as_deref()
        .map(|path| read_baseline(path, arch))
    {
        Some(Ok(baseline)) => Some(baseline),
        Some(Err(message)) => {
            eprintln!("error: {message}");
            return (2, Vec::new());
        }
        None => None,
    };

    let started = Instant::now();
    println!("vanadium-rs fault-injection campaign");
    println!(
        "{} | target {target} | {} mode | setup {}, hash {} | {} threads",
        rustc_version(),
        if options.quick { "quick" } else { "full" },
        if options.setup_in { "in" } else { "out" },
        if options.hash_in { "in" } else { "out" },
        options.threads
    );

    let mut results = Vec::new();
    for config in &options.configs {
        match run_config(config, arch, options) {
            Ok(result) => results.push(result),
            Err(message) => {
                eprintln!("error: {message}");
                return (2, results);
            }
        }
    }

    println!("\n=== summary: distinct successful faults per image and configuration ===");
    println!("(a fault that succeeds on several inputs counts once; * sampled)");
    print_table(
        "single faults (a + c): what the gate looks at",
        &results,
        |victim| victim.single.to_string(),
    );
    for (row, model) in Model::ALL.iter().enumerate() {
        print_table(&format!("model {}", model.label()), &results, |victim| {
            let (successes, sampled) = victim.rows[row];
            format!("{successes}{}", if sampled { "*" } else { "" })
        });
    }
    println!("\n=== cost of the fault-free runs (worst input; the details: --cost) ===");
    println!("(xN: over the unprotected image of the scenario)");
    let costs: Vec<ConfigCost> = results
        .iter()
        .map(|result| ConfigCost {
            config: result.config.clone(),
            images: result.victims.iter().map(|v| v.cost.clone()).collect(),
        })
        .collect();
    cost::print_summary(arch, &costs, true);
    println!("\n[total: {:.1}s]", started.elapsed().as_secs_f64());

    if let Some(path) = &write_path {
        if let Err(message) = write_baseline(path, arch, &results) {
            eprintln!("error: {message}");
            return (2, results);
        }
        println!("\nGATE: baseline written to {}", path.display());
        return (0, results);
    }

    println!("\nGATE: distinct successful single faults (models a + c) on the gated images");
    let mut failed = false;
    let mut lower = false;
    for result in &results {
        for victim in result.victims.iter().filter(|v| v.role == Role::Protected) {
            let allowed = baseline.as_ref().map_or(0, |b| {
                b.get(&baseline_key(victim.name, &result.config))
                    .copied()
                    .unwrap_or(0)
            });
            let verdict = if victim.single > allowed {
                failed = true;
                "FAIL"
            } else if victim.single < allowed {
                lower = true;
                "ok, better than the baseline"
            } else {
                "ok"
            };
            println!(
                "  {:<20} {:<6} {:>4}   (tolerated: {allowed})   {verdict}",
                victim.name,
                result.config.key(),
                victim.single
            );
        }
    }
    if baseline.is_none() {
        println!("  (strict mode: no --baseline given, nothing is tolerated)");
    }
    // The structural checks have no baseline.
    for result in &results {
        for victim in result
            .victims
            .iter()
            .filter(|v| v.role != Role::Unprotected)
        {
            for wrong in &victim.structure {
                failed = true;
                println!(
                    "  {:<20} {:<6} structure: {wrong}   FAIL",
                    victim.name,
                    result.config.key()
                );
            }
        }
    }
    if lower {
        println!("  (better than the baseline: lower it with --write-baseline)");
    }
    if failed {
        println!("GATE: FAIL");
        (1, results)
    } else {
        println!("GATE: pass");
        (0, results)
    }
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if options.inputs {
        print_inputs();
        return ExitCode::SUCCESS;
    }
    if let Some(path) = &options.trace {
        return match trace(path, options.trace_input, options.trace_fault) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::from(2)
            }
        };
    }
    if !SCENARIOS.iter().any(|s| selected(s, &options)) || options.configs.is_empty() {
        eprintln!("error: nothing to run (--only matches no image, or --configs is empty)");
        return ExitCode::from(2);
    }
    let writes = options.write_baseline.is_some() || options.write_baseline_thumb.is_some();
    if writes && (options.quick || !options.only.is_empty()) {
        eprintln!("error: --write-baseline records a full run: no --quick, no --only");
        return ExitCode::from(2);
    }
    let cost_writes =
        options.write_cost_baseline.is_some() || options.write_cost_baseline_thumb.is_some();
    if (writes || cost_writes) && options.firmware_features.is_some() {
        eprintln!("error: a baseline is the one of the firmware without any feature");
        return ExitCode::from(2);
    }
    if writes && (options.hash_in || options.setup_in) {
        eprintln!(
            "error: --write-baseline records the default fault space: no --hash in, no --setup in"
        );
        return ExitCode::from(2);
    }
    let writes =
        options.write_cost_baseline.is_some() || options.write_cost_baseline_thumb.is_some();
    if writes && (options.quick || !options.only.is_empty()) {
        eprintln!("error: --write-cost-baseline records a full run: no --quick, no --only");
        return ExitCode::from(2);
    }
    if options.cost
        && (options.baseline.is_some()
            || options.baseline_thumb.is_some()
            || options.write_baseline.is_some()
            || options.write_baseline_thumb.is_some())
    {
        eprintln!(
            "error: --cost injects no fault: the fault baselines (--baseline, \
             --write-baseline) belong to a run without it"
        );
        return ExitCode::from(2);
    }

    let mut costs = Vec::new();
    let mut status = 0;
    for (index, arch) in options.archs.iter().enumerate() {
        // The RV32 target is not looked for: without it the firmware
        // build fails and says so, as it always did.
        if *arch == Arch::Thumbv6m && !target_installed(arch.target()) {
            let target = arch.target();
            if options.all_archs {
                println!(
                    "\nNOTICE: {} SKIPPED: the {target} target is not installed \
                     (rustup target add {target})",
                    arch.name()
                );
                continue;
            }
            eprintln!(
                "error: the {target} target is not installed: --arch {} needs it \
                 (rustup target add {target})",
                arch.name()
            );
            return ExitCode::from(2);
        }
        if index > 0 {
            println!(
                "\n################ architecture: {} ################\n",
                arch.name()
            );
        }
        let (code, measured) = if options.cost {
            run_cost_arch(*arch, &options)
        } else {
            run_arch(*arch, &options)
        };
        if code == 2 {
            return ExitCode::from(2);
        }
        status = status.max(code);
        costs.push((*arch, measured));
    }
    if let Some(path) = &options.cost_json {
        if let Err(e) = std::fs::write(path, cost::json(&costs)) {
            eprintln!("error: {}: {e}", path.display());
            return ExitCode::from(2);
        }
        println!("\ncost report written to {}", path.display());
    }
    ExitCode::from(status)
}

#[cfg(test)]
mod trace_fault_tests {
    use super::{Fault, parse_trace_fault};

    #[test]
    fn reads_a_place_a_fault_and_an_occurrence() {
        assert_eq!(
            parse_trace_fault("20000152:skip"),
            Ok((0x2000_0152, Fault::Skip, 1))
        );
        assert_eq!(
            parse_trace_fault("200000f4:29:3"),
            Ok((0x2000_00f4, Fault::FlipInsn(29), 3))
        );
    }

    #[test]
    fn refuses_what_is_not_a_fault() {
        for text in [
            "",
            "20000152",
            "xyz:skip",
            "20000152:32",
            "20000152:skip:0",
            "1:2:3:4",
        ] {
            assert!(parse_trace_fault(text).is_err(), "{text}");
        }
    }
}
