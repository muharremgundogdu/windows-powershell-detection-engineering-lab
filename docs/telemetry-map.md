# Telemetry Map and Data Dependencies

## Purpose

This document defines the telemetry used by the detection, the fields required for the v1 rule, the contextual fields used during investigation, and the limitations introduced by the current Splunk ingestion model.

The goal is to distinguish between:

- telemetry required for the detection to function
- telemetry useful for analyst context
- Splunk metadata
- original endpoint identity
- assumptions that were actually validated
- telemetry that was not comprehensively validated


## Primary Telemetry Source

The primary research dataset contains Windows Sysmon Operational telemetry.

Splunk ingestion configuration:

```text
Index:
win_detection_lab

Sourcetype:
XmlWinEventLog

Source:
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

Observed event count:

```text
21,926
```

The dataset contains multiple Sysmon event types.

The v1 PowerShell HTTP + IEX detection specifically depends on:

```text
Sysmon Event ID 1 — Process Create
```

In the current Splunk environment, the Windows/Sysmon event identifier is searched using:

```text
EventCode=1
```


## Event Identifier Mapping

The underlying telemetry concept is:

```text
Sysmon Event ID 1
=
Process Create
```

In the current Splunk ingestion, this identifier is represented by the field:

```text
EventCode
```

Therefore:

```spl
EventCode=1
```

is used in the final Splunk detection.

This does not mean that Splunk creates the process event.

`EventCode` is the Splunk field containing the identifier of the underlying Windows/Sysmon event.


## Required Detection Fields

The final v1 detection depends on the following fields:

| Field | Purpose | Required |
|---|---|---|
| `EventCode` | Restricts the search to Sysmon Process Create events | Yes |
| `Image` | Identifies the executable image as Windows PowerShell | Yes |
| `CommandLine` | Provides the HTTP and IEX behavior indicators | Yes |

Final detection logic:

```spl
index=win_detection_lab
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
Image="*\\powershell.exe"
CommandLine="*http*"
CommandLine="*IEX*"
```

If any of the required fields are absent, incorrectly parsed, or unavailable, the detection may fail or lose coverage.


## Investigation and Correlation Fields

The following fields were used during research and validation but are not mandatory match conditions in the final v1 rule:

| Field | Investigation Purpose |
|---|---|
| `_time` | Event ordering and timeline analysis |
| `ParentImage` | Parent process context |
| `ParentCommandLine` | Parent execution context |
| `ProcessGuid` | Process-level correlation and event-set comparison |
| `User` | User context |
| `Computer` | Original Windows endpoint identity |
| `Image` | Process executable path |
| `CommandLine` | Behavior and implementation analysis |

These fields were used to answer questions such as:

- Which process launched PowerShell?
- Which user executed the process?
- Which endpoint generated the event?
- Which command-line behavior was present?
- Do two queries return the same process set?
- Are candidate tuning conditions associated with unacceptable coverage loss?


## Field Health Verified During Research

The following fields were observed and successfully used in the frozen dataset:

```text
EventCode
Image
ParentImage
CommandLine
ParentCommandLine
ProcessGuid
User
Computer
_time
```

Evidence from the project includes:

- exact PowerShell Process Create filtering
- command-line behavior analysis
- parent-process distribution analysis
- user and computer context inspection
- `ProcessGuid` comparison between original and Sigma-derived SPL
- chronological event inspection using `_time`

The project therefore has direct evidence that these fields were available for the investigated Process Create population.


## Endpoint Identity vs Splunk Host Metadata

The distinction between original endpoint identity and Splunk ingestion metadata is important.

The attack dataset was ingested with Splunk metadata configured as:

```text
host = splunklab
```

This value identifies the Splunk ingestion host configured for the dataset.

It must not be interpreted as the Windows endpoint that originally generated the Sysmon event.

The original Windows system identity is represented by the event field:

```text
Computer
```

Therefore, endpoint-level investigation in this project uses:

```text
Computer
```

rather than assuming that Splunk metadata field:

```text
host
```

represents the original endpoint.

This distinction is important for correct host correlation.


## Source and Sourcetype Dependency

The environment-specific Splunk implementation includes:

```text
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
```

This source value was verified in the frozen dataset.

The Sigma conversion pipeline instead generated:

```text
WinEventLog:Microsoft-Windows-Sysmon/Operational
```

The two values represent an environment-mapping difference.

The Sigma-generated source was not used blindly.

The final Splunk implementation was adapted to the source value actually present in the lab.

This means the current SPL is environment-specific.

A different Splunk deployment may use:

- another `source`
- another `sourcetype`
- different field mappings
- CIM-normalized fields
- vendor-specific process telemetry

The detection logic must therefore be validated against the target environment before deployment.


## Detection Data Contract

For the current v1 detection to work as validated, the following conditions must hold:

```text
Windows process creation occurs
        ↓
Process Create telemetry is generated
        ↓
Required event reaches the collection pipeline
        ↓
Event is parsed successfully
        ↓
EventCode is available
        ↓
Image is available
        ↓
CommandLine is available
        ↓
Detection query evaluates the event
```

The minimum data contract is therefore:

```text
Process creation telemetry
+
event identifier
+
process image
+
process command line
```

For the current Splunk implementation, this becomes:

```text
Sysmon Event ID 1
+
EventCode
+
Image
+
CommandLine
```


## Contextual Data Dependencies

The following fields are not mandatory for the v1 match condition but materially improve investigation quality:

```text
ParentImage
ParentCommandLine
ProcessGuid
User
Computer
_time
```

Without them, the basic rule may still match, but an analyst loses important context for:

- parent-child process reasoning
- attribution to an endpoint
- attribution to a user
- timeline reconstruction
- deduplication or correlation
- distinguishing separate process instances


## Live Validation Telemetry

Controlled validation used a separate Windows 11 system with Sysmon enabled.

The validation pipeline was:

```text
Windows Process
      ↓
Sysmon Event ID 1
      ↓
Microsoft-Windows-Sysmon/Operational
      ↓
Splunk Universal Forwarder
      ↓
TCP 9997
      ↓
Splunk Enterprise
      ↓
win_detection_validation
```

Universal Forwarder input:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = win_detection_validation
renderXml = true
current_only = 1
```

The live validation pipeline was independently verified using a unique process marker before detection testing.


## Telemetry Availability Is Separate From Detection Logic

A correct detection rule cannot evaluate telemetry that never reaches the SIEM.

This was directly observed during the controlled validation workflow.

During one CMD-launched HTTP + IEX attempt:

```text
Microsoft Defender Event ID 1116
→ detection observed

Microsoft Defender Event ID 1117
→ remediation observed
```

However, the expected PowerShell Sysmon Event ID 1 Process Create record was not observed in the investigated time window.

The supported conclusion is not that Sysmon failed universally.

The supported conclusion is:

> For that specific attempted activity, Defender detection/remediation telemetry was observed while the expected PowerShell Sysmon Process Create event was not observed in the investigated time window.

This demonstrates that different telemetry sources may observe different stages of activity.


## Parsing and Field-Loss Boundary

The project verified that the fields required for the v1 detection and investigation were available in the Process Create events used during research.

However, the project did not perform a complete null-rate or parsing-loss analysis across every field and every one of the 21,926 events.

Therefore, the project does not claim:

```text
zero parsing loss across the entire dataset
```

or:

```text
all Sysmon event types contain all investigated fields
```

Field availability is event-type dependent.

For example, fields such as:

```text
Image
CommandLine
ParentImage
ProcessGuid
```

are relevant to Process Create telemetry and should not be assumed to exist with the same semantics on every Sysmon event type.


## Network, File, and DNS Telemetry Boundary

The project scope allows network, file, and DNS context only when supported by the available telemetry.

The final v1 rule does not require separate:

- network connection events
- DNS events
- file creation events

Its primary dependency is Process Create telemetry and the command line recorded in that event.

The presence of an HTTP string in `CommandLine` is therefore evidence of an HTTP reference in the process command line.

It is not, by itself, proof that:

- a network connection succeeded
- content was downloaded successfully
- the remote server responded
- payload execution completed

Those conclusions would require appropriate supporting telemetry.


## Evidence vs Interpretation

### Directly Supported by Telemetry

The Process Create telemetry can directly support claims such as:

```text
PowerShell process creation was recorded.
The Image field contained powershell.exe.
The CommandLine contained an HTTP reference.
The CommandLine contained IEX.
A specific ParentImage was recorded.
A specific User was recorded.
A specific Computer value was recorded.
```

### Requires Additional Evidence

The Process Create event alone cannot prove:

```text
the remote connection succeeded
the content was retrieved successfully
IEX completed execution successfully
the activity was malicious
a payload achieved its intended objective
```

These conclusions require additional telemetry or investigation context.


## Current v1 Telemetry Dependencies

The final v1 detection has the following explicit dependencies:

1. Windows process creation telemetry must exist.
2. Sysmon Event ID 1 must be generated and collected.
3. The event identifier must be searchable as `EventCode`.
4. `Image` must be present and correctly parsed.
5. `CommandLine` must be present and correctly parsed.
6. The Splunk source and index must match the environment-specific query.
7. The process must match the validated `powershell.exe` host scope.
8. HTTP and IEX indicators must remain visible in the recorded command line.


## Analyst Context Dependencies

For stronger triage and correlation, the following are highly useful:

```text
_time
ParentImage
ParentCommandLine
ProcessGuid
User
Computer
```

These contextual fields should not be confused with mandatory detection conditions.


## Telemetry Limitations

The current telemetry model introduces several limitations:

- Missing Process Create telemetry creates a visibility gap.
- Missing or truncated command-line telemetry can reduce detection coverage.
- Incorrect field parsing can prevent matches.
- `source` and field mappings may differ across Splunk environments.
- Splunk `host` metadata does not necessarily represent the original Windows endpoint in this dataset.
- Process creation telemetry alone does not prove successful network retrieval or execution.
- Other PowerShell hosts such as `pwsh.exe` were not validated in v1.
- Other behavior families may require other telemetry or separate detection hypotheses.


## Summary

The v1 detection is primarily dependent on:

```text
Sysmon Event ID 1
+
Image
+
CommandLine
```

The investigation and validation workflow additionally relies on:

```text
_time
ParentImage
ParentCommandLine
ProcessGuid
User
Computer
```

The project treats telemetry availability, parsing, detection logic, and analyst interpretation as separate concerns.

A detection failure caused by missing telemetry is not automatically a detection-logic failure, and a detection match is not automatically proof of malicious activity.