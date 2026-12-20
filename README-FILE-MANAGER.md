# File Manager

Custom edition of Rustyfiles 1.2.1 for Tishan RK, with the original MIT license and upstream attribution retained.

- Display name: File Manager
- Main Windows program: filemanager.exe
- Windows MSIX default identity and macOS bundle ID: com.tishanrk.filemanager
- Velopack installer package ID: com.tishanrk.filemanager (release template requires independent signing/publishing setup)
- Navigation: **This PC** is a separate sidebar destination, showing Windows drives and attached shell devices; Home remains separate.
- Tags: redesigned colour swatches, live assignment counts, a sidebar management shortcut and a refreshed Settings page.
- Context menus: rounded slate/light panels, blue selection, roomier rows, quick-action tiles and compact keycaps; existing commands and the classic Windows menu are preserved.
- Default icon theme: Azure Shore, the embedded macOS-inspired blue folder icon set. Native icons and third-party packs remain optional.
- Application artwork: the supplied original File Manager logo, retained as crates/rf-app/assets/filemanager-original.png. App ICO/PNG/SVG, About wordmark, splash and MSIX artwork are generated from it.
- Configuration uses a new FileManager directory with a separate main application instance; upstream helper/protocol names, localized strings and attributions are retained where applicable. Do not assume the two versions are safe to use simultaneously as Windows Explorer or Open/Save replacements.
- Upstream automatic updates are disabled for this fork. GitHub publishing/signing workflows are retained as disabled templates rather than using the upstream project's infrastructure.

## Build on Windows
Install the Rust toolchain and the prerequisites in the upstream README, including MSVC C++ build tools and Windows SDK. In a PowerShell terminal in the extracted directory:
    cargo build --release -p rf-app --bin filemanager
    cargo test -p rf-app -p rf-win -p rf-core

The main program appears at target/release/filemanager.exe. For existing release/companion features, follow the upstream full workspace build directions.

Test with an isolated configuration:
    $env:RUSTYFILES_CONFIG_DIR = Join-Path $PWD 'file-manager-test-profile'
    $env:RUSTYFILES_MULTI_INSTANCE = '1'
    cargo run -p rf-app --bin filemanager -- $PWD

Do not enable Explorer, shell or Open/Save replacements in the test. The MSIX pack script defaults to com.tishanrk.filemanager and CN=Tishan RK; the certificate's actual subject must match the Publisher, and Microsoft Store deployment requires your own Partner Center identity. The macOS build needs a Mac. No package has been signed or compiled here.

The original source directory has not been modified. This edition uses the existing Rust architecture; it is not a complete Rattle language migration.

## File Manager encrypted vaults (Windows)
- Right-click an ordinary file/folder and select **Lock file or folder…**.
- Passwords require 12+ characters; two distinct recovery PINs each require 6–32 digits. Both PINs must be entered and verified together under the original Windows account before a reset.
- The encrypted .fmvault copy is verified before being published; the source is **never removed** automatically. Keep independent backups and test unlocking before manually deleting plaintext originals. Deleting ordinary files does not guarantee secure erasure.
- Right-click a .fmvault file to unlock into a new separate directory, or to reset its password. No existing plaintext is overwritten. The reset validates the data before replacing the selected encrypted container; older backup containers retain their old password.
- This version protects regular file contents and relative names within the container, not outer container names, file counts/sizes inferred from ciphertext, NTFS alternate streams, ACLs, attributes, hard-link identity or timestamps. It rejects symlinks, junctions and reparse points. Use a different backup tool if these metadata matter.
- Password-derived AES-256-GCM key wrapping and content encryption use Argon2id (64 MiB, three passes), random keys, authenticated frames and Windows user-scoped DPAPI recovery. PINs and passwords are not stored in plaintext. Two PINs are not true multi-factor authentication. Recovery may fail after Windows account/profile loss. Keep the original password safe.
- A compromised Windows account or machine can access plaintext while unlocked. This experimental vault format has not undergone independent security review; do not use it as the sole copy of important data.
