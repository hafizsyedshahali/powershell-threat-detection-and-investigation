# MITRE ATT&CK coverage

Checked on 24 December 2026 against ATT&CK v20.2.

| Technique | Tactic | Observed behavior | Evidence | Rule | Status |
|---|---|---|---|---|---|
| T1059.001 PowerShell | Execution | PowerShell started from PowerShell | 7 alerts | 92027 | Live |
| T1059.001 PowerShell | Execution | `-EncodedCommand` | 242042, 243467 | 92057 | Live |
| T1059.001 PowerShell | Execution | `-enc` and other short forms | none | 100210 | Offline proposal |
| T1059.003 Windows Command Shell | Execution | `cmd.exe /c` started by PowerShell | 242278, 243615 | 92004 | Live |
| T1082 System Information Discovery | Discovery | CIM query for version and name of Windows | 2409 | 100200 | Live, before and after |
| T1057 Process Discovery | Discovery | CIM query for running processes | 2426 | 100201 | Live, after only |

Four techniques, each through one or two procedures. This is not coverage of the whole technique.

## What a mapping does not say

- **Not malicious by itself.** Inventory tools, monitoring agents and administrators run the same queries. In the baseline, the Wazuh agent started 27 of 31 PowerShell processes.
- **Level is not intent.** Level 12 on an encoded command reflects how attackers often use it. Both cases here printed a marker.
- **Context decides.** Discovery followed by credential access or lateral movement means more than any single alert.
