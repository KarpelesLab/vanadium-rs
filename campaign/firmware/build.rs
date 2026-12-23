// From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/build.rs: unchanged
// Passes the linker script of the target architecture to the bare-metal
// link, wherever cargo is invoked from.
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let script = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("arm") => "link-thumb.x",
        _ => "link.x",
    };
    println!("cargo::rerun-if-changed=link.x");
    println!("cargo::rerun-if-changed=link-thumb.x");
    println!("cargo::rustc-link-arg-bins=-T{dir}/{script}");
}
