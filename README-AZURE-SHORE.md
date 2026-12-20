# Rustyfiles — Azure Shore custom source edition

This is a separate copy of the user's supplied Rustyfiles 1.2.1 source.
The upstream/original directory has not been changed.

## Built-in default
- Azure Shore is the fresh-profile and reset-to-default icon theme.
- The 62 SVG assets are embedded at compile time using include_bytes!; no
  per-user installation, network, Windhawk, DLL redirection, or system icon
  replacement is needed.
- Azure Shore is listed in the existing Settings > Appearance > Icon theme
  menu. Native (Windows) and external freedesktop packs remain available.
- Existing explicit saved icon selections are respected. To use Azure Shore
  in an existing profile, select it once after rebuilding. A new profile
  selects it automatically. Existing light/dark/system appearance and layout
  defaults are not changed.
- File association-specific native icons and thumbnails may still use their
  existing artwork. The embedded assets cover every existing prewarm name.

## Build
In a Windows Rust/MSVC development environment, from this source directory:
    cargo build --release -p rf-app --bin filemanager

The resulting binary is target/release/filemanager.exe. Full application tests
and packaging may require the project's documented toolchain and prerequisites.

## Validate in a disposable configuration
In PowerShell, from the extracted folder:
    $env:RUSTYFILES_CONFIG_DIR = Join-Path $PWD 'azure-shore-test-profile'
    $env:RUSTYFILES_MULTI_INSTANCE = '1'
    cargo test -p rf-app icon_theme
    cargo test -p rf-app icon_theme_choice_and_pack_roundtrip
    cargo run -p rf-app --bin filemanager -- $PWD

The test profile has its own settings. Do not enable Explorer replacement or
other system integrations as part of this validation.

## Verification status
Static verification: all 62 SVGs parse as XML, all include_bytes! paths exist,
all 61 prewarm names are included. Rust tests were added for the embedded
artwork rasterizer and default/native settings. The Rust compiler is not
available in the agent's session, so compilation, unit tests and interactive
Windows UI verification remain pending. This source is NOT a built installer.
The experimental Rattle pilot remains a separate research artifact.
