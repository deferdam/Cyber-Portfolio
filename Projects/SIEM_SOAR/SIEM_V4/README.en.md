# v4 - Persistence, privilege escalation, Linux

> **History.** This page summarizes an old learning version. The project became **Kyberen**, a proprietary SIEM/SOAR whose source code is private. It does not describe the current product: see [the index](../README_en.md).

## What this version added

- Sigma rules organized per domain, loaded from several files.
- Windows persistence: Run keys, WMI subscriptions, startup folder.
- Privilege escalation: admin group add, UAC bypass, credential theft.
- Suspicious Linux commands: setuid, cron, reverse shell.
- Extended MITRE ATT&CK coverage.

Defensive scope, lab environment. No malicious binaries hosted.
