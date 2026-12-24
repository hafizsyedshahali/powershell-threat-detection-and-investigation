# Deployment and rollback

Do not deploy v1: it can hide built-in alerts. The proposed rules have only been tested offline, so use a test manager first.

## Requirements

- Sysmon with process creation events
- Script Block Logging enabled by policy
- The agent collects `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-PowerShell/Operational`

## Install

```bash
sudo install -o wazuh -g wazuh -m 660 100200-100203-cim-discovery-v2.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

`wazuh-analysisd -t` checks that the rules load. It does not show that they leave other rules alone.

## Validate

Run each line in a new PowerShell process and record the result before and after deployment:

| Test | Expected with v2 |
|---|---|
| `Get-CimInstance Win32_OperatingSystem` | 100200, level 3 |
| `gcim Win32_Process` | 100201, level 3 |
| `Get-Date` | no custom alert |
| `$x = 'Get-CimInstance Win32_OperatingSystem New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'` | 91844, level 12, as without the custom rules |

The last line only assigns a string. It changes nothing, but its text triggers both patterns.

## Roll back

Delete the rule file, run `wazuh-analysisd -t`, restart the manager, and confirm that the built-in detections still fire.
