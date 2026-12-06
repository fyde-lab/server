use std::path::Path;

/// The protos this server implements, kept in-tree under `protos/` (and
/// published from there to the BSR as `buf.build/fyde-lab/api` by CI, for
/// the other clients — see `.github/workflows/ci.yml`).
const PROTO_DIR: &str = "protos";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_dir = Path::new(PROTO_DIR);
    println!("cargo:rerun-if-changed={PROTO_DIR}");

    tonic_prost_build::compile_protos(proto_dir.join("users/v1/users.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("changelog/v1/changelog.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("scripts/v1/scripts.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("admin/v1/admin.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("clients/v1/clients.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("usage/v1/usage.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("attributes/v1/attributes.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("icons/v1/icons.proto"))?;
    tonic_prost_build::compile_protos(proto_dir.join("reports/v1/reports.proto"))?;
    tonic_prost_build::compile_protos(
        proto_dir.join("account_deletion/v1/account_deletion.proto"),
    )?;

    Ok(())
}
