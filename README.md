# File Manager

<p align="center">
  <img src="crates/rf-app/assets/filemanager-original.png" alt="File Manager logo" width="144">
</p>

An open-source Windows file manager based on [Rustyfiles](https://github.com/gelenmedya/rustyfiles), customised with a new visual identity, folder icons, drive navigation, and experimental encrypted vaults.

**Status:** Development beta. Windows builds are unsigned. No independent security audit has been completed.

## Features

- Tabbed browsing, dual panes, file previews, and archive browsing inherited from Rustyfiles.
- **This PC** view for drives and devices, separate from Home.
- Azure Shore blue folder icons and refreshed context menus and tags.
- Light and dark appearance options.
- Encrypted file and folder copies with password unlock and two-PIN local recovery.

## Download for Windows (no build tools required)

**[Download File Manager for Windows x64 (53.7 MB ZIP)](https://github.com/Tishan-RK05/File-Manager/raw/refs/heads/main/downloads/FileManager-v1.0.0-beta-Windows-x64-Portable.zip)**

1. Extract the entire ZIP into a folder.
2. Open `filemanager.exe`. Keep the companion EXEs and DLL beside it.

No Rust, Cargo, Git or Visual Studio Build Tools are needed on the recipient's PC. This portable beta is unsigned and has not been tested on a clean Windows system.

[SHA-256 checksum](downloads/FileManager-v1.0.0-beta-Windows-x64-Portable.zip.sha256)

## Build and install from source (developers)

Prerequisites: the Rust toolchain, Visual Studio C++ Build Tools with the Windows SDK, and Git. See the [upstream build documentation](README-UPSTREAM.md) for further dependency details.

Clone the repository, then open PowerShell in its root:

```powershell
git clone https://github.com/Tishan-RK05/File-Manager.git
cd File-Manager
powershell -ExecutionPolicy Bypass -File .\Install-File-Manager.ps1
```

The installer builds a release with Cargo and installs a complete version into the current user's LocalAppData Programs directory. It updates the Start menu shortcut, keeps previous releases intact, and does not replace Windows Explorer by default.

To build without installing:

```powershell
cargo build --release --locked -p rf-app -p rf-dialog -p rf-shellguard -p rf-elevate
```

The main executable is `target/release/filemanager.exe`. Run it together with its companion binaries. The current custom edition is validated for Windows; other upstream platforms are not release-tested.

## Encrypted vaults

Right-click a regular file or folder and choose **Lock file or folder**. A verified encrypted copy with the `.fmvault` extension is created. The original is never removed automatically and remains unprotected.

- Password: at least 12 characters.
- Recovery: two distinct PINs, each at least six digits, verified together on the original Windows account.
- AES-256-GCM content encryption, Argon2id key derivation, and Windows DPAPI-backed recovery.

Right-click the encrypted container to unlock into a new directory or reset its password. Always test on disposable files first, keep backups, and verify your decrypted copy before removing any original. This is not a transparent filesystem lock, guaranteed secure erasure, or independent MFA. See [security notes](SECURITY.md) for limitations.

## Licence and attribution

File Manager is an independent custom edition of [Rustyfiles](https://github.com/gelenmedya/rustyfiles) by Özer Güzel (gelenmedya) and its contributors. The original MIT licence and copyright notices are retained in [LICENSE](LICENSE). Third-party components retain their respective licences. The upstream documentation is preserved in [README-UPSTREAM.md](README-UPSTREAM.md).

The customised application identifier is `com.tishanrk.filemanager`. This project is not an official Rustyfiles release.

