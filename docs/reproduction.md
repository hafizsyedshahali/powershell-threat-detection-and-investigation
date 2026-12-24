# Reproduction

## Analysis (no lab)

After the [installation](../README.md#run-it):

```bash
psinvestigator verify evidence/provenance/PUBLIC-SHA256SUMS.txt --root .
python scripts/verify_evidence.py
psinvestigator investigate --evidence-dir evidence/sanitized \
  --manifest config/validation-manifest.json --output-dir reports
python scripts/make_charts.py
git diff --exit-code reports assets
```

The last command shows no change, because the output depends only on the input. On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` and put each command on one line.

Exit codes: `0` all checks passed, `1` a check or record failed, `2` unusable input.

## Your own evidence

Export alerts as JSON Lines and events as CSV with `TimeCreated`, `Id`, `RecordId` and `Message`, then write a manifest like [`validation-manifest.json`](../config/validation-manifest.json). The CSV parser expects English messages and US date format.

## Lab

Two virtual machines are enough: a Wazuh server and a Windows 11 endpoint with the agent, Sysmon and Script Block Logging. Use the scenarios in [testing and validation](testing-and-validation.md#simulations) and give each run its own marker. The original simulation scripts were not kept, but their exact commands are in the process evidence.
