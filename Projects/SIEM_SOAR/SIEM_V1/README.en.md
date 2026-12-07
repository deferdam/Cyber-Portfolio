# v1 - Sigma engine

> **History.** This page summarizes an old learning version. The project became **Kyberen**, a proprietary SIEM/SOAR whose source code is private. It does not describe the current product: see [the index](../README_en.md).

## What this version added

- First working version, written in Python.
- Detection of PowerShell Script Blocks (Event ID 4104) with Sigma rules.
- Behavioral ransomware scoring.
- Risk score from 0 to 100 and structured JSON output.
- Known limit: false positives on legitimate admin scripts.

Defensive scope, lab environment. No malicious binaries hosted.
