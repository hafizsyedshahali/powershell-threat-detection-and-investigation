# Contributing

1. Install the tools: `python -m pip install . ruff==0.17.8 mypy==2.5.0`
2. Run `ruff check .`, `ruff format --check .`, `mypy`, `python -m unittest discover -s tests -t .` and `python scripts/check_docs.py`.
3. Never add real hostnames, addresses, user names or raw exports. Use synthetic fixtures and label them.
4. Do not edit files under `original/`, `evidence/` or `detections/wazuh/historical/`.
5. Label every rule change as live or offline tested, and test what it does to the existing rules.
