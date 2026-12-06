# nixpkgs and rust-overlay are pinned to fixed commits (with their hashes), so
# dev shells and CI build with the same tools until someone bumps them here.
# To bump one: take the new commit of NixOS/nixpkgs' nixos-26.11 branch (or of
# oxalica/rust-overlay's master) and its hash from
# `nix-prefetch-url --unpack <archive url>`.
{ pkgs ? import (builtins.fetchTarball {
    # nixos-26.11, 2026-12-06
    url = "https://github.com/NixOS/nixpkgs/archive/dd3cfcafd3168dacca0c76edcb40f60247041ade.tar.gz";
    sha256 = "10nsp2fbam3imvd36mb2h47ma0ysj963z0ipgvyv0k18pl3r9hjg";
  }) {
    overlays = [
      (import (builtins.fetchTarball {
        # oxalica/rust-overlay master, 2026-12-06
        url = "https://github.com/oxalica/rust-overlay/archive/3c1261f35bbe790053bfd44c4878ff968f70842e.tar.gz";
        sha256 = "0dz202cssacnafc9jfsf72awwr355qk25ypac7c753bgkgyr5li0";
      }))
    ];
  }
}:

let
  # The version comes from rust-toolchain.toml (shared with CI and the
  # Dockerfile); the shell adds the editor components on top.
  rustToolchain = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
    extensions = [ "rust-src" "clippy" "rustfmt" "rust-analyzer" ];
  };
in
pkgs.mkShell {
  packages = with pkgs; [
    rustToolchain
    sccache

    # required by build.rs to compile protos/*.proto via tonic-prost-build
    protobuf
    # lints protos/ (`buf lint`), and fetches ../sdk's protos from the BSR in
    # its build.rs
    buf

    # ../sdk is a dev-dependency (used by tests/), and its wreq dependency vendors a
    # patched BoringSSL (btls-sys) that needs these to build — see ../sdk/shell.nix.
    cmake
    perl
    go
    clang
    # Sets up LIBCLANG_PATH/BINDGEN_EXTRA_CLANG_ARGS correctly for bindgen.
    rustPlatform.bindgenHook

    # required (via pkg-config) to build wry/tao, the real embedded webview
    # behind ../sdk's fyde.browser — see ../sdk/shell.nix's matching comment.
    # webkitgtk_4_1/gtk3 are wry's WebKitGTK backend on Linux; dbus is tao's
    # optional single-instance/app-id support, pulled in by its "dbus"
    # feature.
    pkg-config
    webkitgtk_4_1
    gtk3
    dbus

    # See ../sdk/shell.nix's matching comment: without this, webkitgtk's
    # HTTPS support (GIO's TLS backend) is missing, and every HTTPS
    # navigation inside the webview fails outright.
    glib-networking
  ];

  # direnv (`use nix`) caches the env from the nix-shell invocation that computed it,
  # including the ephemeral TMPDIR nix-shell creates and deletes on exit. Later shells
  # reusing that cached env point sccache at a TMPDIR that's already gone - pin it.
  shellHook = ''
    export TMPDIR="/tmp"

    export RUSTC_WRAPPER=${pkgs.sccache}/bin/sccache
    export SCCACHE_DIR="$HOME/.cache/sccache"
    export CC="${pkgs.sccache}/bin/sccache ${pkgs.clang}/bin/clang"
    export CXX="${pkgs.sccache}/bin/sccache ${pkgs.clang}/bin/clang++"

    # See ../sdk/shell.nix's matching comment - GIO only looks for TLS/proxy
    # backend modules on this path, which nixpkgs never adds to a plain
    # shell's environment on its own.
    export GIO_EXTRA_MODULES="${pkgs.glib-networking}/lib/gio/modules''${GIO_EXTRA_MODULES:+:$GIO_EXTRA_MODULES}"
  '';
}
