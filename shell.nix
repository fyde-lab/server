{ pkgs ? import <nixpkgs> {
    overlays = [
      (import (builtins.fetchTarball
        "https://github.com/oxalica/rust-overlay/archive/master.tar.gz"))
    ];
  }
}:

let
  # dev-dependency on ../sdk (see Cargo.toml) pulls in wreq, which requires rustc >=1.98.
  rustToolchain = pkgs.rust-bin.stable."1.98.1".default.override {
    extensions = [ "rust-src" "clippy" "rustfmt" "rust-analyzer" ];
  };
in
pkgs.mkShell {
  packages = with pkgs; [
    rustToolchain

    # required by build.rs to compile ../api-protos/*.proto via tonic-prost-build
    protobuf

    # ../sdk is a dev-dependency (used by tests/), and its wreq dependency vendors a
    # patched BoringSSL (btls-sys) that needs these to build — see ../sdk/shell.nix.
    cmake
    perl
    go
    # Sets up LIBCLANG_PATH/BINDGEN_EXTRA_CLANG_ARGS correctly for bindgen.
    rustPlatform.bindgenHook
  ];
}
