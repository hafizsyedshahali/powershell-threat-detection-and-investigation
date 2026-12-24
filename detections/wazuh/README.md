# Wazuh rules

| File | Status |
|---|---|
| [`historical/DO-NOT-DEPLOY-100200-100201-v1.xml`](historical/DO-NOT-DEPLOY-100200-100201-v1.xml) | **Unsafe, do not deploy.** Can hide built-in alerts up to level 12. Byte-identical to the rules tested live and kept only as evidence, so the warning is in the file name and not in the file |
| [`proposed/100200-100203-cim-discovery-v2.xml`](proposed/100200-100203-cim-discovery-v2.xml) | Replaces v1. **Offline-validated only**, never run on a live manager |
| [`proposed/100210-encoded-command-abbreviations.xml`](proposed/100210-encoded-command-abbreviations.xml) | Covers `-enc` and other forms that built-in rule 92057 misses. **Offline-validated only**, never run on a live manager |

Load v1 or v2, never both, because they share rule IDs. Reasons and test results are in [detection engineering](../../docs/detection-engineering.md); installation and rollback are in [deployment](../../docs/deployment.md).
