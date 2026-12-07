# v5 - Full Linux pipeline

> **History.** This page summarizes an old learning version. The project became **Kyberen**, a proprietary SIEM/SOAR whose source code is private. It does not describe the current product: see [the index](../README_en.md).

## What this version added

- Kernel-level auditd events.
- Linux authentication: SSH, PAM, sudo; SSH brute force detected by temporal correlation.
- Offensive tool families (credential theft, tunneling, lateral movement), kernel exploits, container escape.
- Ransomware detection adapted to Linux.
- Detection modules loaded according to the operating system.

Defensive scope, lab environment. No malicious binaries hosted.
