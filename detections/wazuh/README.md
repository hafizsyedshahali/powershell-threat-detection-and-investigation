# Wazuh rules

| File | Status |
|---|---|
| [`deployed/100200-100201-cim-discovery-v1.xml`](deployed/100200-100201-cim-discovery-v1.xml) | Byte-identical to the rules tested live. **Known regression:** can hide built-in alerts up to level 12. Kept as evidence |
| [`proposed/100200-100203-cim-discovery-v2.xml`](proposed/100200-100203-cim-discovery-v2.xml) | Replaces v1. Offline tests only |
| [`proposed/100210-encoded-command-abbreviations.xml`](proposed/100210-encoded-command-abbreviations.xml) | Covers `-enc` and other forms that built-in rule 92057 misses. Offline tests only |

Load v1 or v2, never both, because they share rule IDs. Reasons and test results are in [detection engineering](../../docs/detection-engineering.md); installation and rollback are in [deployment](../../docs/deployment.md).
