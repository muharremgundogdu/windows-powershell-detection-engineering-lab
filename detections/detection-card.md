# Detection Card — PowerShell HTTP + IEX

## Detection Name

**PowerShell Remote Content Execution With IEX**

---

## Use Case

Identify Windows PowerShell Process Create activity where the same command line contains:

- an HTTP reference
- `IEX` / Invoke-Expression usage

The rule is intended to surface suspicious remote-content execution behavior for analyst investigation.

A match is not treated as proof of malicious activity.

---

## ATT&CK Mapping

```text
MITRE ATT&CK T1059.001 — PowerShell
```

This ATT&CK mapping represents the broader PowerShell execution technique.

The v1 detection covers only the narrower HTTP + IEX behavior validated in this project.

---

## Detection Hypothesis

> Windows PowerShell Process Create telemetry containing both an HTTP reference and IEX in the same command line provides a useful detection signal for remote-content execution behavior across multiple observed retrieval implementations.

---

## Required Telemetry

Primary telemetry:

```text
Sysmon Event ID 1 — Process Create
```

Required fields:

```text
EventCode
Image
CommandLine
```

Current Splunk environment:

```text
Index:
win_detection_lab

Source:
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational

Sourcetype:
XmlWinEventLog
```

---

## Final Splunk Detection

```spl
index=win_detection_lab
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
Image="*\\powershell.exe"
CommandLine="*http*"
CommandLine="*IEX*"
```

Implementation:

```text
detections/splunk/powershell_http_iex.spl
```

---

## Sigma Representation

```yaml
logsource:
  category: process_creation
  product: windows

detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains|all:
      - 'http'
      - 'IEX'
  condition: selection
```

Implementation:

```text
detections/sigma/powershell_http_iex.yml
```

---

## Rule Logic

The v1 rule requires all of the following:

```text
Process Create
AND
Image ends with \powershell.exe
AND
CommandLine contains http
AND
CommandLine contains IEX
```

The HTTP and IEX indicators must appear in the same Process Create event.

---

## Validation Status

Status:

```text
Validated in project lab
```

Known-positive dataset result:

```text
Defined HTTP + IEX known-positive set: 22
Detection matches:                     22
Observed project coverage:             22 / 22
```

This result applies only to the known-positive HTTP + IEX event population defined in the frozen dataset.

It is not a claim of complete PowerShell or T1059.001 coverage.

---

## Observed Retrieval Implementations

The 22 known-positive events included:

| Retrieval Implementation | Events |
|---|---:|
| `Net.WebClient.DownloadString` | 9 |
| `Net.WebClient.DownloadFile` | 4 |
| `MsXml2.ServerXmlHttp` | 3 |
| `System.Xml.XmlDocument.Load` | 3 |
| `WScript.Shell`-based indirect retrieval | 3 |
| **Total** | **22** |

The rule therefore does not depend on only one observed retrieval implementation such as `DownloadString`.

---

## Controlled Validation

### HTTP Without IEX

```text
HTTP = Yes
IEX  = No
```

Expected:

```text
No match
```

Observed controlled telemetry supported this negative condition.

---

### IEX Without HTTP

```text
HTTP = No
IEX  = Yes
```

Expected:

```text
No match
```

This was used as a second negative control.

---

### HTTP With IEX

```text
HTTP = Yes
IEX  = Yes
```

For a controlled case in which the required Process Create telemetry existed:

```text
Sysmon visibility = Yes
Splunk visibility = Yes
Detection match   = Yes
```

---

## Severity

Recommended project severity:

```text
Medium
```

Rationale:

- the behavior is suspicious
- remote content execution with IEX warrants investigation
- a match does not establish malicious intent
- legitimate administrative or automation workflows may reproduce the same high-level pattern

Severity should be reconsidered in a real environment using endpoint role, user context, destination reputation, prevalence, and surrounding telemetry.

---

## False-Positive Risk

Potential legitimate contexts may include:

- administrative PowerShell automation
- internal deployment tooling
- configuration-management workflows
- internally maintained scripts
- controlled security testing

The project does not contain a representative enterprise benign population.

Therefore, no production false-positive rate is claimed.

---

## Tuning Decisions

### ParentImage

Known-positive distribution:

```text
cmd.exe        = 12
powershell.exe = 10
```

`ParentImage=cmd.exe` was not made mandatory because it would remove 10 known-positive events.

Use:

```text
ParentImage
```

as analyst context rather than a hard v1 condition.

---

### Execution Policy Bypass

An execution-policy bypass indicator was present in:

```text
6 / 22
```

known-positive events.

It was not made mandatory because doing so would substantially reduce coverage.

---

### Lab-Specific Values

The following were not added as exclusions:

```text
127.0.0.1
local validation user
local validation paths
```

These values describe the controlled lab rather than demonstrated production false positives.

Adding them would overfit the rule.

---

## Analyst Triage Context

When the rule matches, review at least:

```text
_time
Computer
User
Image
CommandLine
ParentImage
ParentCommandLine
ProcessGuid
```

Then correlate with available:

- endpoint security telemetry
- additional PowerShell telemetry
- network telemetry
- DNS activity
- file activity
- authentication context
- surrounding process activity

---

## Suggested Triage Questions

1. Which endpoint generated the event?

Use:

```text
Computer
```

Do not assume Splunk metadata field `host` represents the original Windows endpoint in this dataset.

2. Which user launched the PowerShell process?

Review:

```text
User
```

3. What launched PowerShell?

Review:

```text
ParentImage
ParentCommandLine
```

4. What remote reference appears in the command line?

Review the complete:

```text
CommandLine
```

5. Which retrieval or execution implementation is being used?

Examples observed in the project include:

```text
DownloadString
DownloadFile
ServerXmlHttp
XmlDocument.Load
WScript.Shell
```

6. Does additional telemetry confirm successful network retrieval or execution?

Do not infer this solely from the Process Create command line.

7. Is the behavior expected for this user and endpoint role?

8. Does the same `ProcessGuid` correlate with other relevant telemetry?

---

## Investigation Outcome Guidance

A match should initially be treated as:

```text
Suspicious — requires investigation
```

Possible outcomes include:

```text
True Positive
Benign / Expected Administrative Activity
Authorized Security Testing
Insufficient Evidence
```

The rule match alone should not automatically be labeled malicious.

---

## Coverage Limitations

### HTTP Dependency

The rule may miss PowerShell behavior using:

- registry-based content
- local files
- raw TCP/socket communication
- SMB
- other non-HTTP channels

The frozen dataset contained five IEX events without HTTP:

```text
3 registry/Base64-related
2 TCP socket-related
```

These were treated as separate behavior families.

---

### IEX Dependency

HTTP retrieval that uses an execution mechanism other than `IEX` may not match.

The v1 rule specifically targets:

```text
HTTP + IEX
```

---

### PowerShell Host Dependency

Validated host:

```text
powershell.exe
```

Not validated in v1:

```text
pwsh.exe
```

Additional PowerShell hosts should not be assumed covered without validation.

---

### Telemetry Dependency

The rule requires usable Process Create telemetry.

Detection coverage can be lost if telemetry is:

- not generated
- not collected
- not forwarded
- incorrectly parsed
- missing `Image`
- missing or truncated `CommandLine`

---

## Endpoint Prevention Observation

During one separate CMD-launched HTTP + IEX attempt:

```text
Microsoft Defender Event ID 1116
→ detection observed

Microsoft Defender Event ID 1117
→ remediation observed
```

The expected PowerShell Sysmon Event ID 1 Process Create event was not observed in the investigated time window.

This supports the telemetry principle:

> Endpoint prevention telemetry and Process Create telemetry may observe different stages of attempted activity.

It does not establish the exact internal stage at which prevention occurred.

---

## Sigma Conversion Note

Sigma conversion produced:

```text
WinEventLog:Microsoft-Windows-Sysmon/Operational
```

while the actual lab ingestion source was:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

The generated SPL was therefore adapted to the real target environment before validation.

Portable detection logic should not be deployed without validating environment-specific field and source mappings.

---

## Event-Set Equivalence

Original SPL and Sigma-derived SPL were compared using `ProcessGuid`.

Result:

```text
Compared processes:        22
Original SPL matches:      22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

For the frozen dataset, both implementations matched the same validated process set.

---

## Production Deployment Requirements

Before deployment in another environment, validate:

```text
telemetry availability
Event ID / EventCode mapping
Image field mapping
CommandLine field mapping
source
sourcetype
index
PowerShell host population
expected benign activity
alert volume
triage workflow
```

Do not assume the project-specific Splunk metadata values are portable.

---

## Final Rule Position

The v1 detection should be understood as:

> A medium-severity behavioral investigation signal for Windows PowerShell Process Create events combining an HTTP reference with IEX usage.

It should not be understood as:

- proof of malicious activity
- complete PowerShell abuse detection
- complete T1059.001 coverage
- a production-tuned rule with measured enterprise false-positive performance