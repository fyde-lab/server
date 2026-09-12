use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")?;
    let proto_dir = Path::new(&manifest_dir).join("../api-protos");

    tonic_prost_build::compile_protos(proto_dir.join("documents.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("users.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("changelog.proto"))?;

    println!("cargo:rerun-if-changed={}", proto_dir.display());

    Ok(())
}
