# Security

Please report vulnerabilities, or sensitive data that should not be here, through GitHub's private vulnerability reporting or the contact details at [shahali.dev](https://shahali.dev), not in a public issue.

- The tool treats evidence as untrusted. It never executes decoded commands, opens no network connections and refuses to write inside the evidence directory.
- Reports escape Markdown, control and bidirectional characters.
- Do not deploy the v1 rules. See [deployment](docs/deployment.md).
- Run simulations only on systems you own or are authorized to test.
