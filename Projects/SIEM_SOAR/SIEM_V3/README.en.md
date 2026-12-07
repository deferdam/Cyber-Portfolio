# v3 - Multi-format and living-off-the-land (LOTL) binaries

> **History.** This page summarizes an old learning version. The project became **Kyberen**, a proprietary SIEM/SOAR whose source code is private. It does not describe the current product: see [the index](../README_en.md).

## What this version added

- Multi-format syslog reading (RFC 3164/5424, CEF, NXLog, Winlogbeat).
- Process tree and suspicious parent-child pairs.
- Rules on abused system binaries (LOTL), with MITRE ATT&CK tagging.
- Three-layer engine (signature, behavior, correlation), with per-layer error isolation.
- Limits: no signal deduplication and no legitimacy baseline yet.

Defensive scope, lab environment. No malicious binaries hosted.
