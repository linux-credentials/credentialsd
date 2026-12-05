# Nix derivation for credentialsd, kept in-tree so that `nix build` and
# `nix develop` work without an external packaging repository.
#
# The derivation builds the unmodified source tree; distribution specific
# runtime paths (portal binary location, public suffix list) are handled by
# downstream packaging, not here.
{
  lib,
  stdenv,
  rustPlatform,
  cargo,
  rustc,
  meson,
  ninja,
  pkg-config,
  python3,
  zip,
  wrapGAppsHook4,
  glib,
  gtk4,
  libadwaita,
  dbus,
  libnfc,
  pcsclite,
  openssl,
  systemd,
  gettext,
  blueprint-compiler,
  glib-networking,
  appstream,
  desktop-file-utils,
  libxml2,
  src ? ../.,
}: let
  python = python3.withPackages (ps: [ps.dbus-next]);
in
  stdenv.mkDerivation (finalAttrs: {
    pname = "credentialsd";
    # Keep in sync with project() in meson.build.
    version = "0.4.0";

    inherit src;

    cargoDeps = rustPlatform.fetchCargoVendor {
      inherit (finalAttrs) pname version src;
      hash = "sha256-hZzFXHUZ5D9geNyBZSvBUoIFhdfhSVzhtTFBayndGu8=";
    };

    postPatch = ''
      patchShebangs credentialsd-ui/data/resources/icons/copy-icons.py
    '';

    nativeBuildInputs = [
      meson
      ninja
      pkg-config
      rustPlatform.cargoSetupHook
      cargo
      rustc
      python
      zip
      wrapGAppsHook4
      gettext
      blueprint-compiler
      glib
      appstream
      desktop-file-utils
      libxml2
      rustPlatform.bindgenHook
    ];

    buildInputs = [
      glib
      gtk4
      libadwaita
      dbus
      libnfc
      pcsclite
      openssl
      systemd
      glib-networking
    ];

    # `profile=release` is what upstream's release builds use; the default
    # meson profile implies a debug cargo build.
    mesonFlags = [
      "-Dprofile=release"
      "-Dcargo_locked=true"
      "-Dcargo_offline=true"
      "-Dfeature_demo_client=disabled"
    ];

    preConfigure = ''
      export CARGO_HOME="$TMPDIR/cargo-home"
    '';

    postInstall = ''
      patchShebangs "$out/bin/credentialsd-firefox-helper"
    '';

    meta = {
      description = "WebAuthn credential portal backend for Linux";
      homepage = "https://github.com/linux-credentials/credentialsd";
      license = lib.licenses.lgpl3Only;
      platforms = lib.platforms.linux;
      mainProgram = "credentialsd";
    };
  })
