# Security policy

This is a development beta, and its vault implementation has not received independent security review. Do not use it as the only copy of valuable data. Builds are currently unsigned.

## Encrypted vault limitations

- Encrypts a copy, not the original. Original data remains readable until independently removed by the user. Ordinary deletion is not secure erasure.
- Passwords and PINs are not saved as plaintext credentials in the vault format. Recovery requires both distinct PINs and the original Windows account; losing the account/profile can prevent PIN recovery.
- Two PINs are knowledge factors, not two independent authentication factors.
- Extracted files are plaintext. An attacker controlling the unlocked Windows account or device may access them. Names of outer containers, sizes, and some metadata may be visible.
- NTFS alternate streams, ACLs, timestamps, attributes and link identity are not preserved. Reparse points/symlinks are rejected.
- Password reset affects the current container, not copies or old backups.
- No security guarantees are offered. Keep independent backups and test restoration.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature if available for this repository. Do not post secrets, passwords, encrypted personal files, or working exploit details in public issues. If private reporting is not yet enabled, ask the maintainer for a private reporting channel without disclosing sensitive details publicly.

The original upstream security policy is retained in SECURITY-UPSTREAM.md for reference.
