# v13.4 - Desktop app and AI triage

> **History.** This page summarizes an old learning version. The project became **Kyberen**, a proprietary SIEM/SOAR whose source code is private. It does not describe the current product: see [the index](../README_en.md).

## What this version added

- Desktop application in addition to the web interface.
- True positive / false positive / benign triage that escalates to human review and never relabels by itself.
- Training corpus of 100+ cases mapped to MITRE ATT&CK.
- Tunable recall bias, and a safety net against high-confidence false negatives.
- 1,100+ automated tests.

Defensive scope, lab environment. No malicious binaries hosted.
