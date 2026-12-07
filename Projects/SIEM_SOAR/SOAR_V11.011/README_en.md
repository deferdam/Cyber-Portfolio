# v11 - Multi-user and MFA

> **History.** This page summarizes an old learning version. The project became **Kyberen**, a proprietary SIEM/SOAR whose source code is private. It does not describe the current product: see [the index](../README_en.md).

## What this version added

- Accounts (passwords hashed with argon2id) and sessions.
- TOTP and FIDO2/WebAuthn multi-factor authentication (hardware key).
- Two-person approval for sensitive admin actions.
- TLS.

Defensive scope, lab environment. No malicious binaries hosted.
