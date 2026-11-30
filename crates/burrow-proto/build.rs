//! Compiles `proto/burrow.proto` with the pure-Rust `protox` compiler, so no
//! system `protoc` is required, then generates prost + tonic code.

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    const PROTO: &str = "proto/burrow.proto";
    println!("cargo:rerun-if-changed={PROTO}");
    println!("cargo:rerun-if-changed=proto");

    let fds = protox::compile([PROTO], ["proto"])?;
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        // These carry secrets: `src/lib.rs` implements a redacted `Debug`.
        .skip_debug([
            ".burrow.v1.LoginAccountRequest",
            ".burrow.v1.TailnetUpRequest",
            ".burrow.v1.ExportDeviceShareResponse",
            ".burrow.v1.ImportDeviceShareRequest",
        ])
        .compile_fds(fds)?;
    Ok(())
}
