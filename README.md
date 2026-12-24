# PowerShell Threat Detection, ATT&CK Mapping & Automated Investigation

A home-lab project that detects PowerShell discovery activity with custom Wazuh rules, checks what those rules do to the existing ruleset, and rebuilds the investigation with Python.

**Author:** Hafiz Syed Shah Ali · [shahali.dev](https://shahali.dev) · 24 December 2026

## Summary

Wazuh's PowerShell rules recognize `Get-Process` and some `Get-WmiObject` queries, but not the CIM cmdlets that replaced them. I wrote two rules for `Get-CimInstance`, tested them live on a Windows 11 endpoint, and matched every alert to the endpoint's own record. A later offline audit showed that the same rules can hide a built-in high-severity alert, so I drafted a corrected version.

| Result | Value | Basis |
|---|---|---|
| Live validation scenarios with the expected outcome | 5 of 5 | Live lab |
| Wazuh alerts equal to their endpoint record | 13 of 13 | Live evidence |
| Endpoint records without an alert, delivery unverified | 7 of 20 | Live evidence |
| Original evidence files verified by SHA-256 | 20 of 20 | Private originals |
| Live alerts reproduced by the offline engine | 13 of 13 | Offline |
| Built-in alerts replaced by the deployed rules, in 6,000 synthetic scripts | 115, of which 14 with lower severity | Offline |
| The same, with the proposed rules | 0 | Offline |

> Authorized, harmless simulations on one lab endpoint. There was no attack and no compromise, and this is not production experience. See [limitations](docs/limitations.md).

![Alert outcome of all 20 endpoint records, by scenario](assets/charts/scenario-outcomes.svg)

## Architecture

```mermaid
flowchart LR
    subgraph H["MacBook Pro, VMware Fusion"]
        subgraph W["Windows 11 endpoint"]
            P["PowerShell 5.1"] --> S["Sysmon<br/>Event ID 1"]
            P --> B["Script Block Logging<br/>Event ID 4104"]
            S --> A["Wazuh agent"]
            B --> A
        end
        subgraph U["Ubuntu server"]
            M["Wazuh manager 4.14.11<br/>built-in and custom rules"]
        end
    end
    A --> M
    M -- "alerts, JSON Lines" --> T["psinvestigator"]
    W -- "event export, CSV" --> T
    T --> R["Reconciliation, timeline,<br/>ancestry, report"]
```

More diagrams are in [architecture](docs/architecture.md).

## Main finding: a new rule can hide an old one

> **Do not deploy the v1 rules.** They are kept as [historical evidence](detections/wazuh/README.md). The v2 rules and rule 100210 are offline-validated only.

Wazuh reports one rule per event. Sibling rules are tried from the highest level down (level 0 goes first), and the first match wins. The deployed rules have level 4, so they are tried before built-in siblings of level 3, including the parent of a level 12 rule.

| One script that contains | Built-in rules only | With deployed v1 | With proposed v2 |
|---|---|---|---|
| CIM query | no alert | 100200, level 4 | 100200, level 3 |
| CIM query and a new `Run` key autostart | **91844, level 12** | **100200, level 4** | **91844, level 12** |

The live tests passed because no test script combined the two. These results come from Wazuh's rule engine code, run offline. Method, numbers and limits are in [detection engineering](docs/detection-engineering.md).

The audit also found that built-in rule 92057 misses `-enc`, the common short form of `-EncodedCommand`. A [proposed rule](detections/wazuh/README.md) covers it.

## MITRE ATT&CK

| Technique | Observed behavior | Rules |
|---|---|---|
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell | PowerShell started by PowerShell, encoded command | 92027, 92057 |
| [T1059.003](https://attack.mitre.org/techniques/T1059/003/) Windows Command Shell | `cmd.exe` started by PowerShell | 92004 |
| [T1082](https://attack.mitre.org/techniques/T1082/) System Information Discovery | CIM query for `Win32_OperatingSystem` | 100200 |
| [T1057](https://attack.mitre.org/techniques/T1057/) Process Discovery | CIM query for `Win32_Process` | 100201 |

Administrators do all of this too. A mapping describes behavior, not intent. See the [coverage matrix](docs/mitre-attack.md).

## Run it

Python 3.11 or later, no dependencies, no lab:

```bash
git clone https://github.com/hafizsyedshahali/powershell-threat-detection-and-investigation.git
cd powershell-threat-detection-and-investigation
python3 -m venv .venv && . .venv/bin/activate
python -m pip install .

psinvestigator investigate --evidence-dir evidence/sanitized \
  --manifest config/validation-manifest.json --output-dir build/reports
psinvestigator decode "powershell.exe -enc RwBlAHQALQBEAGEAdABlAA=="
python -m unittest discover -s tests -t .
```

[Reproduction](docs/reproduction.md) covers Windows, the evidence checks and the lab itself.

## Repository

| Path | Content |
|---|---|
| [`detections/wazuh/`](detections/wazuh/README.md) | Historical rules (do not deploy) and proposed improvements |
| `src/psinvestigator/` | Investigation package |
| `config/` | Validation manifest: inputs, scenarios and checks |
| [`evidence/`](evidence/README.md) | Sanitized evidence, provenance and hashes |
| [`reports/`](reports/investigation-report.md) | Generated report, reconciliation and offline audit results |
| `original/` | The lab scripts and their 21 tests, unmodified |
| `tests/` | Unit, end-to-end, evidence and privacy tests |
| `docs/` | [Architecture](docs/architecture.md), [detection](docs/detection-engineering.md), [validation](docs/testing-and-validation.md), [investigation](docs/investigation.md), [deployment](docs/deployment.md), [limitations](docs/limitations.md) |

## Skills shown

SOC investigation, detection engineering, Windows telemetry, ATT&CK mapping, Python automation, evidence handling, CI security and technical writing, all in a home lab.

## Next steps

1. Test v1 and v2 live with a script that combines discovery and a `Run` key.
2. Enable raw event archiving for a short window to verify delivery of events without alerts.
3. Measure alert volume on an endpoint with normal administrative use.

## License

[MIT](LICENSE) for this repository's code, rules and documentation. Wazuh and its ruleset are GPLv2 and are not included.
