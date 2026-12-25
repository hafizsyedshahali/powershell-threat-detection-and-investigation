# Evidence

```mermaid
flowchart LR
    C["Lab export"] --> H["SHA-256 manifests"]
    H --> V{"20 of 20<br/>verified"}
    V --> O["Private originals<br/>never modified"]
    O --> S["Sanitize copies"]
    S --> L{"Leak scan"}
    L --> P["Public files<br/>and provenance map"]
    P --> I["CI: hashes, tests,<br/>secret scan"]
```

| Class | Where |
|---|---|
| Byte-identical original | Files marked so in the [provenance map](provenance/provenance-map.csv) |
| Sanitized derivative | `sanitized/`, `original/reports/` |
| Aggregated counts | [`derived/baseline-summary.json`](derived/baseline-summary.json) |
| Synthetic | `tests/fixtures/`, `reports/offline-rule-audit.json` (its live replay section uses real events) |
| Generated | Other files in `reports/` |

## Pseudonyms

| Original | Published as |
|---|---|
| Endpoint and server names | `lab-win-01`, `lab-siem-01` |
| Endpoint address | `192.0.2.10` |
| Windows user | `labuser` |
| Wazuh agent ID | `windows-agent` |
| Machine part of every process GUID | `1ab00001` |
| Logon GUID and logon ID | fixed placeholders |

Replacement is consistent, so all correlations still work. Record IDs, process IDs, times, hashes of Windows binaries and command lines are unchanged.

## Withheld

- Both baseline exports: unrelated workstation activity, including script text.
- The captured built-in Wazuh rules: third-party GPLv2 content, available [upstream](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0915-win-powershell_rules.xml).
- The evidence archive and its manifests, which only repeat the above.

The private evidence ZIP has SHA-256 `35ed1576c0cc7a03240eaa89af0d86d29be65253af363710606f0378a914216f`.
