// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/tests/quick.rs: the firmware is built in the test's own directory; the gated image is one of this campaign; the last test (the gate sees a weakened image) is new
//! Runs the quick campaign end to end: firmware build, simulator
//! self-test, every fault model, and the regression gate against the
//! recorded baseline; then the cost measurement and its gate. Needs the
//! `riscv32imc-unknown-none-elf` target; the ARMv6-M runs are skipped when
//! `thumbv6m-none-eabi` is not installed.

use std::process::Command;
use std::sync::Mutex;

/// One campaign at a time: they share the firmware build directory.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Where the firmware is built: in the build directory of the runner.
const FIRMWARE_TARGET: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/firmware");

fn quick(arch: &str, baseline: &str) -> (bool, String, String) {
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let output = Command::new(env!("CARGO_BIN_EXE_vanadium-campaign"))
        .args(["--quick", "--no-symbolize", "--arch", arch])
        .args(["--target-dir", FIRMWARE_TARGET])
        .args(["--baseline", baseline])
        .output()
        .expect("cannot run the campaign");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn quick_campaign_does_not_regress() {
    let baseline = concat!(env!("CARGO_MANIFEST_DIR"), "/../baseline.txt");
    let (success, stdout, stderr) = quick("riscv32", baseline);
    assert!(success, "campaign failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("target riscv32imc-unknown-none-elf"));
    assert!(stdout.contains("simulator self-test: ok"));
    assert!(stdout.contains("GATE: pass"));
}

#[test]
fn quick_campaign_thumbv6m_does_not_regress() {
    let baseline = concat!(env!("CARGO_MANIFEST_DIR"), "/../baseline-thumbv6m.txt");
    let (success, stdout, stderr) = quick("thumbv6m", baseline);
    if !success && stderr.contains("target is not installed") {
        eprintln!("skipped: the thumbv6m-none-eabi target is not installed");
        return;
    }
    assert!(success, "campaign failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("target thumbv6m-none-eabi"));
    assert!(stdout.contains("simulator self-test: ok"));
    assert!(stdout.contains("GATE: pass"));
}

/// `--cost --quick` for one architecture: exit status, stdout, stderr.
fn cost(arch: &str, baseline: &str) -> (Option<i32>, String, String) {
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let output = Command::new(env!("CARGO_BIN_EXE_vanadium-campaign"))
        .args(["--cost", "--quick", "--arch", arch])
        .args(["--target-dir", FIRMWARE_TARGET])
        .args(["--cost-baseline", baseline])
        .output()
        .expect("cannot run the cost measurement");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

const COST_BASELINE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../cost-baseline.txt");
const COST_BASELINE_THUMB: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../cost-baseline-thumbv6m.txt");

#[test]
fn cost_does_not_regress() {
    let (status, stdout, stderr) = cost("riscv32", COST_BASELINE);
    assert_eq!(status, Some(0), "cost gate failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("target riscv32imc-unknown-none-elf"));
    assert!(stdout.contains("COST GATE: pass"));
    assert!(!stdout.contains("M0 cycles"), "no cycle model for RV32");
}

#[test]
fn cost_thumbv6m_does_not_regress() {
    let (status, stdout, stderr) = cost("thumbv6m", COST_BASELINE_THUMB);
    if status == Some(2) && stderr.contains("target is not installed") {
        eprintln!("skipped: the thumbv6m-none-eabi target is not installed");
        return;
    }
    assert_eq!(status, Some(0), "cost gate failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("target thumbv6m-none-eabi"));
    assert!(stdout.contains("M0 cycles"));
    assert!(stdout.contains("budget view"));
    assert!(stdout.contains("COST GATE: pass"));
}

/// The gate must fail on a regression: against a baseline that says the
/// images used to be cheaper, the same images are one.
#[test]
fn cost_gate_fails_on_a_regression() {
    let recorded = std::fs::read_to_string(COST_BASELINE).expect("cost baseline");
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));

    // 10 % fewer instructions recorded for one image in one configuration
    let line = recorded
        .lines()
        .find(|line| line.starts_with("verify_protected s insns = "))
        .expect("a line for verify_protected s insns");
    let value: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
    let cheaper = recorded.replace(
        line,
        &format!("verify_protected s insns = {}", value - value / 10),
    );
    let path = dir.join("cost-baseline-cheaper.txt");
    std::fs::write(&path, cheaper).unwrap();
    let (status, stdout, stderr) = cost("riscv32", path.to_str().unwrap());
    assert_eq!(status, Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("COST GATE: FAIL"));
    assert_eq!(stdout.matches("   FAIL").count(), 1, "{stdout}");

    // a recorded cost that is higher is an improvement: a notice, no failure
    let dearer = recorded.replace(
        line,
        &format!("verify_protected s insns = {}", value + value / 10),
    );
    let path = dir.join("cost-baseline-dearer.txt");
    std::fs::write(&path, dearer).unwrap();
    let (status, stdout, stderr) = cost("riscv32", path.to_str().unwrap());
    assert_eq!(status, Some(0), "{stdout}\n{stderr}");
    assert!(stdout.contains("better than the baseline"));
    assert!(stdout.contains("COST GATE: pass"));

    // the baseline of the other instruction set is refused
    let (status, _, stderr) = cost("riscv32", COST_BASELINE_THUMB);
    assert_eq!(status, Some(2), "{stderr}");
    assert!(stderr.contains("measured for thumbv6m-none-eabi"));
}

/// The fault gate must fail on a regression too: the firmware built with
/// its `weakened` feature has a caller that takes the answer of the tree
/// as a `bool`, and that is a single-fault success more than the
/// baseline has.
#[test]
fn gate_fails_on_a_weakened_image() {
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let run = |features: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_vanadium-campaign"))
            .args(["--quick", "--no-symbolize", "--only", "verify"])
            .args(["--target-dir", FIRMWARE_TARGET])
            .args(features)
            .args([
                "--baseline",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../baseline.txt"),
            ])
            .output()
            .expect("cannot run the campaign");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let (status, stdout, stderr) = run(&["--firmware-features", "weakened"]);
    assert_eq!(status, Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("GATE: FAIL"));
    let failed: Vec<&str> = stdout.lines().filter(|l| l.ends_with("   FAIL")).collect();
    assert!(!failed.is_empty(), "{stdout}");
    assert!(
        failed.iter().all(|l| l.contains("verify_protected ")),
        "only the weakened image fails: {failed:?}"
    );
}
