# Limitations

**Scope**
- Authorized, harmless simulations only. No malicious compromise was confirmed or simulated.
- One endpoint, one account, one evening. The selected records are 20 events, not all activity.
- The baseline includes earlier lab work. No production false-positive rate exists.
- **The baseline figure of 2,507 Sysmon process creations is unverified.** It was noted during the lab, but the export holds only the 31 PowerShell ones.

**Delivery**
- Raw event archiving was disabled, so delivery of the seven events without alerts is unverified.

**Detection**
- Live tests covered selected detections only. Full compatibility with the Wazuh ruleset is not established, and the deployed rules have a [known conflict](detection-engineering.md#finding-1-v1-hides-built-in-alerts).
- v2 and rule 100210 are offline proposals.
- The offline engine skips decoders, lists and manager settings. Its synthetic scripts do not represent real frequencies.
- Text patterns are not a PowerShell parser. Obfuscation, split Script Blocks and other APIs avoid them; comments and strings trigger them.

**Tooling**
- The original validation used fixed record IDs. The new tool reads them from a manifest, but the lab manifest still names them.
- Two event types are supported: Sysmon 1 and PowerShell 4104.
- An encoded command inside a quoted argument of another program is not decoded.
- Without a process GUID in event 4104, a Script Block link is an inference, and its strength is stated.

**Evidence**
- Hashes were recorded after collection and are not signed. They show that files did not change since then, not that they were complete.
- Published evidence is sanitized, so its hashes differ from the originals.
