# Investigation and Validation Timeline

## Purpose

This document records the chronology of the detection research and controlled validation activities that materially affected the final PowerShell HTTP + IEX detection.

The timeline distinguishes between:

- frozen attack-dataset research
- controlled live validation
- endpoint prevention observations
- conclusions directly supported by the available telemetry

Timestamps are included only where they were directly verified during the investigation.

---

## Frozen Dataset Research Timeline

The frozen dataset represents attack-simulation telemetry associated with:

```text
MITRE ATT&CK T1059.001 — PowerShell
Splunk Attack Data
atomic_red_team
```

The dataset itself was kept unchanged throughout the project.

The research workflow progressed through the following stages:

```text
Frozen Sysmon dataset
        ↓
Sysmon Process Create scope
        ↓
Exact Windows PowerShell population
        ↓
CommandLine feature investigation
        ↓
HTTP and IEX relationship
        ↓
Implementation-family analysis
        ↓
Detection hypothesis
        ↓
Tuning analysis
        ↓
Coverage analysis
        ↓
Sigma conversion and equivalence validation
```

---

## Research Stage 1 — Process Create Scope

The investigation first scoped the available telemetry to:

```text
Sysmon Event ID 1 — Process Create
```

The exact Windows PowerShell executable path was then used to establish the initial research population:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

Observed population:

```text
118 events
```

This provided the baseline population for subsequent PowerShell command-line analysis.

---

## Research Stage 2 — Command-Line Feature Analysis

Within the 118-event PowerShell population, the following features were identified:

```text
HTTP reference       = 22
IEX                  = 27
DownloadString        = 9
DownloadFile          = 4
Invoke-Mimikatz       = 6
```

Intersection analysis then showed:

```text
HTTP + IEX            = 22
IEX without HTTP       = 5
HTTP without IEX       = 0
```

This established that every HTTP-containing Windows PowerShell event in the investigated dataset also contained IEX.

This was treated as a dataset-specific observation, not a universal PowerShell behavior.

---

## Research Stage 3 — HTTP + IEX Implementation Families

The 22 HTTP + IEX events were further analyzed by retrieval implementation.

Observed families:

```text
Net.WebClient.DownloadString       = 9
Net.WebClient.DownloadFile         = 4
MsXml2.ServerXmlHttp               = 3
System.Xml.XmlDocument.Load        = 3
WScript.Shell-based retrieval      = 3
--------------------------------------
Total                             = 22
```

The observed families did not overlap within this 22-event set.

This analysis supported moving from an implementation-specific hypothesis such as:

```text
DownloadString + IEX
```

to the higher-level:

```text
PowerShell + HTTP + IEX
```

behavior.

---

## Research Stage 4 — Scope Boundary Investigation

The five IEX events without HTTP were investigated separately.

Observed families:

```text
Registry/Base64-related execution = 3
TCP socket-related execution      = 2
```

These events demonstrated additional PowerShell abuse patterns but were outside the HTTP + IEX hypothesis.

They were treated as separate detection opportunities rather than false negatives for the current v1 detection.

---

## Research Stage 5 — Tuning Analysis

Candidate mandatory conditions were evaluated against the 22-event known-positive population.

### Parent Process

Observed distribution:

```text
cmd.exe        = 12
powershell.exe = 10
```

Requiring `cmd.exe` as the parent would therefore remove 10 known-positive events.

The parent process was retained as analyst context rather than a mandatory rule condition.

### Execution Policy Bypass

An execution-policy bypass indicator was present in:

```text
6 / 22
```

known-positive events.

This condition was also rejected as mandatory because it would substantially reduce known-positive coverage.

---

## Research Stage 6 — Candidate Detection

The resulting candidate behavior was:

```text
Windows PowerShell Process Create
+
HTTP reference
+
IEX usage
```

Environment-specific Splunk implementation:

```spl
index=win_detection_lab
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
Image="*\\powershell.exe"
CommandLine="*http*"
CommandLine="*IEX*"
```

Observed known-positive result:

```text
22 / 22
```

---

# Controlled Live Validation Timeline

Controlled validation was performed separately from the frozen attack dataset.

Live telemetry was stored in:

```text
win_detection_validation
```

The attack dataset remained in:

```text
win_detection_lab
```

This separation preserved data provenance.

---

## Telemetry Pipeline Establishment

Before detection validation, the live telemetry pipeline was established:

```text
Windows process
        ↓
Sysmon Event ID 1
        ↓
Windows Event Log
        ↓
Splunk Universal Forwarder
        ↓
TCP 9997
        ↓
Splunk Enterprise
        ↓
win_detection_validation
```

A unique process marker:

```text
PROJECT1_VALIDATION_001
```

was successfully observed in Splunk.

This established that the live telemetry pipeline was functioning before detection tests were interpreted.

---

## Universal Forwarder Collection Issue

During initial setup, the Universal Forwarder failed to read the Sysmon Operational event channel.

Observed error:

```text
Windows error code 5 — Access Denied
```

Service account:

```text
NT SERVICE\SplunkForwarder
```

The service account was added to:

```text
Event Log Readers
```

and the Universal Forwarder was restarted.

Sysmon telemetry then began reaching Splunk.

The service was not changed to `Local System`.

---

## Controlled Test Sequence

The controlled tests were designed to isolate the two primary detection conditions.

### HTTP Without IEX

A PowerShell process retrieved benign content from a local HTTP server without using IEX.

Verified Sysmon Process Create timestamp:

```text
21:37:13
```

Observed behavior:

```text
HTTP = Yes
IEX  = No
```

Expected detection result:

```text
No match
```

This established that HTTP alone did not satisfy the rule.

---

### IEX Without HTTP

A separate controlled PowerShell test used IEX on benign local content without an HTTP reference.

Observed behavior:

```text
HTTP = No
IEX  = Yes
```

Expected detection result:

```text
No match
```

This established that IEX alone did not satisfy the rule.

No exact timestamp is recorded here because the project evidence retained for this test does not support assigning one with sufficient confidence.

---

### HTTP With IEX — Observable Process Create Case

A controlled benign PowerShell test containing both:

```text
HTTP
+
IEX
```

was also performed.

For the test case in which the required Sysmon Process Create telemetry existed:

```text
Sysmon visibility = Yes
Splunk visibility = Yes
Detection match   = Yes
```

The observed parent process for this successfully visible case was PowerShell.

This established that the rule behaved as expected when all required telemetry was present.

---

# Defender Prevention Observation

A separate HTTP + IEX attempt was launched from CMD.

This test must not be conflated with the successfully observed PowerShell-parent validation event.

They were separate events.

---

## 21:35:55 — CMD Process Observed

During review of the local Sysmon Event ID 1 timeline, a `cmd.exe` process was observed at approximately:

```text
21:35:55
```

The process was associated with the surrounding controlled-test sequence.

This timestamp is retained as chronology context only.

It does not by itself establish that this process successfully created the later expected HTTP + IEX PowerShell child.

---

## 21:36:10 — Microsoft Defender Detection

Microsoft Defender Antivirus recorded:

```text
Event ID 1116
```

at approximately:

```text
21:36:10
```

Threat name:

```text
Trojan:Win32/PShellDlr.SA
```

The Defender record referenced the CMD-launched PowerShell HTTP + IEX command line.

This directly supports the conclusion that Microsoft Defender detected the attempted behavior.

---

## 21:36:30 — Microsoft Defender Remediation

Microsoft Defender later recorded:

```text
Event ID 1117
```

at approximately:

```text
21:36:30
```

The remediation action was reported as successful.

This supports the conclusion that Defender performed a remediation action against the detected activity.

---

## Sysmon Correlation of the Defender-Blocked Attempt

The Sysmon Event ID 1 timeline surrounding the Defender events was separately investigated.

The expected child process:

```text
cmd.exe
    ↓
powershell.exe with HTTP + IEX
```

was not observed in the relevant Sysmon Process Create records.

The project therefore does not claim that the expected PowerShell Process Create event occurred.

It also does not claim an exact internal prevention stage that is not directly visible in the available telemetry.

The supported conclusion is limited to:

> Microsoft Defender recorded detection and remediation telemetry for the CMD-launched HTTP + IEX attempt, while the expected PowerShell Sysmon Event ID 1 record was not observed in the investigated time window.

---

## 21:37:03 — Separate PowerShell Process Test

A later controlled CMD-to-PowerShell Process Create event was observed at approximately:

```text
21:37:03
```

This event belonged to the subsequent component-isolation testing sequence.

It must not be interpreted as the missing Process Create record for the earlier Defender-blocked HTTP + IEX attempt.

---

## 21:37:13 — HTTP-Only PowerShell Test

A CMD-launched PowerShell Process Create event was observed at:

```text
21:37:13
```

The command contained:

```text
DownloadString
+
HTTP
```

but did not contain:

```text
IEX
```

This was the controlled HTTP-without-IEX negative test.

The existence of this Process Create event demonstrated that CMD-to-PowerShell execution and HTTP retrieval were independently observable in Sysmon during the same test period.

---

# Component Isolation Findings

Following the Defender-blocked combined attempt, individual components were tested separately.

Observed outcomes:

```text
CMD → PowerShell → simple benign command
= successful / observable

CMD → PowerShell → HTTP DownloadString only
= successful / observable

CMD → PowerShell → IEX without HTTP
= successful

CMD → PowerShell → combined HTTP + IEX attempt
= Defender detection/remediation observed
```

These tests were used to isolate behavior components rather than to bypass or disable endpoint protection.

No Defender or AMSI bypass was used.

---

# Telemetry Interpretation

The controlled sequence demonstrated that:

```text
Defender detection telemetry
≠
Sysmon Process Create telemetry
```

and:

```text
absence of one telemetry source
≠
absence of all evidence
```

Different sensors can observe different stages of an attempted action.

For the v1 detection specifically:

```text
No required Process Create telemetry
→ no event for the Sysmon Event ID 1 rule to evaluate
```

This represents a telemetry dependency rather than automatically proving a defect in the SPL logic.

---

# Sigma Validation Timeline

After the SPL behavior was validated, the detection was represented in Sigma.

Core Sigma logic:

```yaml
Image|endswith: '\powershell.exe'
CommandLine|contains|all:
  - 'http'
  - 'IEX'
```

The rule successfully parsed and converted using `sigma-cli`.

Conversion produced a Splunk source value of:

```text
WinEventLog:Microsoft-Windows-Sysmon/Operational
```

The actual lab source was:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

The generated SPL was therefore adapted to the actual ingestion environment.

---

## Event-Set Equivalence Validation

The original SPL implementation and Sigma-derived implementation were compared using `ProcessGuid`.

Result:

```text
Compared processes:        22
Original matches:          22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

For the frozen dataset, the environment-adapted Sigma-derived implementation selected the same known-positive process set as the original implementation.

---

# Final Chronological Interpretation

The project evidence supports the following sequence:

```text
Frozen attack dataset established
        ↓
PowerShell Process Create population investigated
        ↓
HTTP and IEX relationship identified
        ↓
Implementation families quantified
        ↓
HTTP + IEX detection hypothesis formed
        ↓
Tuning candidates evaluated
        ↓
Known-positive dataset validation completed
        ↓
Live Sysmon/Splunk pipeline established
        ↓
Negative component tests performed
        ↓
Combined behavior validated when telemetry existed
        ↓
Separate Defender prevention case investigated
        ↓
Telemetry visibility limitation documented
        ↓
Sigma rule created
        ↓
Sigma conversion validated
        ↓
Event-set equivalence confirmed
```

---

## Evidence Boundary

This timeline intentionally does not assign timestamps to events where the retained project evidence does not establish the timestamp with sufficient confidence.

It also does not infer that separate events with similar command lines are the same process instance.

Event correlation requires supporting evidence such as:

```text
timestamp
ProcessGuid
ParentImage
ParentCommandLine
CommandLine
User
Computer
telemetry source
```

This requirement was especially important when distinguishing the Defender-blocked CMD attempt from the separately observed PowerShell-parent HTTP + IEX validation event.