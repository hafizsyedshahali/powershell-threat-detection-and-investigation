# Architecture

The [lab diagram](../README.md#architecture) is in the README. Hostnames, addresses and the user name in this repository are pseudonyms.

## Telemetry flow

```mermaid
sequenceDiagram
    participant PS as PowerShell 5.1
    participant EL as Windows event log
    participant AG as Wazuh agent
    participant MG as Wazuh manager
    PS->>EL: Sysmon 1: process, parent, GUIDs, command line
    PS->>EL: 4104: script text, Script Block ID, process ID
    EL->>AG: Event XML
    Note over AG: Line breaks become spaces
    AG->>MG: JSON message
    Note over MG: Event data stays JSON-escaped,<br/>so \ arrives as \\ and a tab as \t
    MG->>MG: First matching rule per event
    MG-->>MG: alerts.json (raw archive was disabled)
```

The two notes come from the Wazuh 4.14.11 source and matter for rule patterns. The doubled backslashes are visible in the alerts. No multi-line script was captured, so the line break behavior is known from source only.

## Detection pipeline

```mermaid
flowchart TD
    E["Event"] --> C{"Channel"}
    C -- "PowerShell/Operational" --> G["91801, 91802<br/>level 0 groups"]
    G --> Z["Built-in level 0 parents 91807, 91812<br/>and their children, then v2 100202, 100203"]
    Z --> H["Built-in siblings, level 14 to 4"]
    H --> V["v1: 100200, 100201<br/>level 4, after built-in level 4"]
    V --> L["Built-in siblings, level 3"]
    L --> N["v2: 100200, 100201<br/>level 3, after built-in level 3"]
    C -- "Sysmon/Operational" --> X["Process creation group"]
    X --> Y["92057 level 12, then<br/>92004 and 92027 level 4"]
```

v1 and v2 are alternatives and are shown together only to compare their position.

## Investigation tool

```mermaid
flowchart LR
    MF["Manifest"] --> RP["report: investigate"]
    AL["Alerts, JSONL"] --> EV["events<br/>parse, validate, deduplicate"]
    CS["Exports, CSV"] --> EV
    EN["encoded<br/>decode as text"] --> EV
    EV --> CO["correlation<br/>ancestry, Script Blocks, reconciliation"]
    CO --> RP
    MC["manifest<br/>checks"] --> RP
    RP --> O["JSON, CSV, Markdown"]
```

| Decision | Reason |
|---|---|
| Record IDs live in the manifest | The original script had them hardcoded |
| Bad records become issues with file and line | One bad line must not hide the rest, but it still fails the run |
| Same identity with other content is an error | It can mean a cleared log or altered evidence |
| No timestamps in the output | The same input gives the same bytes, which CI checks |
| Standard library only | Nothing to audit or update |
