# Detection engineering

All engine results below are **offline**: Wazuh v4.14.11 rule engine code (commit `8305693956b88042917970c8d22b1277d41865cf`) compiled in a small test program, loaded with the stock rules. It reproduces all 13 live alerts with the same rule and level. It does not cover the decoders, threat-intelligence lists or the manager's configuration. The program links GPLv2 Wazuh code and is not published here; its results are in [`offline-rule-audit.json`](../reports/offline-rule-audit.json).

## Rules in this project

| Rule | Origin | Level | Alerts | What it really matches |
|---|---|---:|---:|---|
| 92027 | Built-in | 4 | 7 | `powershell.exe` started by `powershell.exe`. Not PowerShell activity in general |
| 92057 | Built-in | 12 | 2 | PowerShell started by PowerShell with some spellings of `-EncodedCommand` |
| 92004 | Built-in | 4 | 2 | Command line containing `\cmd.exe`, parent `powershell.exe` |
| 100200 | Custom v1 | 4 | 1 | `Get-CimInstance [-ClassName] Win32_OperatingSystem` in a Script Block |
| 100201 | Custom v1 | 4 | 1 | `Get-CimInstance [-ClassName] Win32_Process` in a Script Block |

The captured built-in PowerShell rules are identical to `0915-win-powershell_rules.xml` in v4.14.11 (same SHA-256). The Sysmon rules were read from `0800-sysmon_id_1.xml` of that release.

## How Wazuh picks a rule

- `rules_list.c`: siblings are sorted by level, highest first. Equal levels keep load order, and custom rules load last. Level 0 is stored as 9900 while loading (`rules.c`), so **level 0 rules are tried first**.
- `rules.c`: the first matching sibling wins. If one of its children matches, the child is reported.
- `decoder.c`: field names are compared without case. Rule 91802 asks for `ScriptBlockId` while events carry `scriptBlockId`, and it works.
- Values are case-sensitive unless the pattern says `(?i)`.

## Finding 1: v1 hides built-in alerts

A level 4 rule under 91802 comes before every sibling of level 3. If one Script Block matches both, the built-in alert is lost.

| Built-in rule | Meaning | Alone | With v1 |
|---|---|---:|---:|
| 91844 | New item in a `Run` key | **12** | 4 |
| 91805 | `Get-ADComputer` | 3 | 4 |
| 91806 | `Get-NetUser` | 3 | 4 |
| 91833 | Listing a system folder | 3 | 4 |
| 91836 | Uninstall registry key | 3 | 4 |
| 91843 | `New-ItemProperty -Path` | 3 | 4 |

91844 suffers because it is a child of 91843, which is never reached. For the others the level rises, but the alert names the wrong behavior and technique.

The reverse also happens. The level 0 rules 91807 (`Get-ItemProperty`) and 91812 (`Remove-Item -Path`) are tried before v1. If one of them matches, evaluation stops there, and the CIM query in the same script raises nothing.

## Finding 2: v1 misses common spellings

| Command | v1 | v2 |
|---|---|---|
| `Get-CimInstance Win32_OperatingSystem`, any case | yes | yes |
| Same, inside a multi-line script | yes | yes |
| `gcim`, `Get-WmiObject` | no | yes |
| Quoted class, `-Class`, another parameter first, WQL query | no | yes |
| Tab inside the line, backtick continuation | no | yes |
| Class name built at run time | no | no |
| Text split across two Script Block events | no | no |
| In a comment or quoted string only (false positive) | alerts | alerts |
| Class named in a later statement on a new line (false positive) | no alert | alerts |

## Finding 3: built-in rule 92057 misses `-enc`

Its list has `-e`, `-ec`, `-en`, `-enco`, `-encode` and `-encodedcommand`, but not `-enc`, `-encod`, `-encoded` or the `/` prefix. Those raise only 92027 at level 4. If the parent is not PowerShell, for example `explorer.exe`, neither rule applies. Proposed rule 100210 closes the first gap, not the second.

## Proposed v2 (offline-validated only)

- **Level 3**, so every built-in sibling of level 3 and above is tried first.
- **Two pairs of rules.** 100200 and 100201 attach to 91802. 100202 and 100203 attach below the level 0 rules 91807 and 91812, after their built-in children, to cover the scripts that stop there.
- **Wider pattern**, limited to 200 characters without `|`, `;`, `{` or `}`.

| 6,000 synthetic scripts, 5,256 of which alert with stock rules | v1 | v2 |
|---|---:|---:|
| Built-in alerts replaced | 115 | 0 |
| Of these, with lower severity | 14 | 0 |
| New alerts on the 744 otherwise silent scripts | 231 | 744 |

### How the audit worked

1. Load the 4.14.11 stock rules alone, with v1, and with the proposed rules.
2. Replay the 13 live alerts. All 13 agree with the live result, which supports using the program for the rest.
3. Combine a CIM query with text that triggers each built-in rule under 91802, one at a time.
4. Generate 6,000 scripts with a fixed seed (20261224). Each joins one CIM or WMI query and one to five random fragments with `;`, `|` or a line break.
5. Compare each script's result with the stock result. "Replaced" means that the stock rules raise an alert and the added rules change its rule or level.

### Limits of the audit

- The fragments are keywords, not real scripts. The counts show that the conflict exists and that v2 avoids it in these cases, not how often it happens in practice.
- Zero replacements in 6,000 scripts is a test result, not a proof for every script.
- Decoding is simulated from the source code. Decoders, lists, other custom rules and the running manager are not covered.
- Rule 100210 replaces 92027 on purpose, to raise its level. The 6,000 scripts are Script Block events, so they do not test it; it was checked with 17 synthetic command lines.
- The test program is not published, so readers can check the results file but not rerun it from here.

## Severity and alert volume

Level 3 suits a single discovery command: it is worth keeping for context, not for waking anyone. Replaying the 256 baseline Script Blocks offline gave no match for v1 or v2, but that baseline is lab activity and says nothing about production. Inventory and monitoring tools query both classes routinely. Tune by allowing known script paths or accounts, not by dropping the rule.

## Sources

- [Wazuh v4.14.11](https://github.com/wazuh/wazuh/tree/v4.14.11): `src/analysisd/rules_list.c`, `rules.c`, `decoders/decoder.c`, `decoders/winevtchannel.c`, `src/logcollector/logcollector.c`, `ruleset/rules/`
