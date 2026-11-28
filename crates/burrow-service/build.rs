//! Generates a gRPC *client* for the patched VPN daemon's management
//! interface from the pinned upstream schema in
//! `third_party/mullvadvpn-app` (pure-Rust `protox`, no system `protoc`).
//!
//! Only the client is generated: burrow-service is a client of the daemon.
//! The Burrow-specific mesh-integration RPCs (added by the patch series) are
//! called through hand-written prost messages in `src/mullvad/mesh_ext.rs`
//! so this crate does not depend on the exact patch state of the submodule.

use std::error::Error;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_dir = manifest
        .join("..")
        .join("..")
        .join("third_party")
        .join("mullvadvpn-app")
        .join("mullvad-management-interface")
        .join("proto");
    let proto = proto_dir.join("management_interface.proto");
    println!("cargo:rerun-if-changed={}", proto.display());
    if !proto.exists() {
        return Err(format!(
            "missing {}: initialise the pinned submodule (git submodule update --init third_party/mullvadvpn-app)",
            proto.display()
        )
        .into());
    }
    let fds = protox::compile([&proto], [&proto_dir])?;
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_fds(fds)?;

    // prost maps the wrapper types (BoolValue, UInt32Value, ...) to Rust
    // primitives, but the tonic client generator prefixes them with
    // `super::`. Strip that prefix for primitives only.
    let out =
        PathBuf::from(std::env::var("OUT_DIR")?).join("mullvad_daemon.management_interface.rs");
    let mut code = std::fs::read_to_string(&out)?;
    for prim in ["bool", "u32", "i32", "u64", "i64", "f32", "f64"] {
        for (from, to) in [
            (format!("super::{prim}>"), format!("{prim}>")),
            (format!("super::{prim},"), format!("{prim},")),
        ] {
            code = code.replace(&from, &to);
        }
    }
    std::fs::write(&out, code)?;
    Ok(())
}
