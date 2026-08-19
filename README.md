# Windows PowerShell Detection Engineering & Validation Lab

A detection engineering project focused on researching, developing, validating, tuning, and documenting a behavior-based Windows PowerShell detection using **Sysmon**, **Splunk**, and **Sigma**.

The project is mapped to **MITRE ATT&CK T1059.001 — PowerShell** and combines a frozen attack dataset with controlled live Windows telemetry.

---

## Overview

The purpose of this project was not simply to write a Splunk query.

The project follows a practical detection engineering lifecycle:

1. Preserve a known attack dataset.
2. Understand the available telemetry.
3. Investigate PowerShell process creation behavior.
4. Develop a detection hypothesis.
5. Validate the detection against known-positive events.
6. Evaluate tuning candidates and coverage trade-offs.
7. Perform controlled live validation.
8. Identify detection and telemetry limitations.
9. Represent the detection in Sigma.
10. Validate Sigma-to-Splunk equivalence.

---

## Detection Scope

The final detection identifies Windows PowerShell process creation events where the same `CommandLine` contains:

- an HTTP reference
- `IEX` / Invoke-Expression usage

The detection depends on **Sysmon Event ID 1 — Process Create** telemetry.

A match is treated as an **investigation signal**, not proof of malicious intent. Legitimate administrative or automation activity can produce similar behavior.

The rule does not claim to detect all PowerShell abuse or all activity associated with MITRE ATT&CK T1059.001.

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

The Splunk implementation is stored in:

`detections/splunk/powershell_http_iex.spl`

---

## Sigma Detection

The portable Sigma representation is stored in:

`detections/sigma/powershell_http_iex.yml`

Core detection logic:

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

The Sigma rule was converted to Splunk SPL using `sigma-cli`, the Sysmon processing pipeline, and the Splunk Windows processing pipeline.

The generated query required environment-specific adaptation because the actual source used by the lab was:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

rather than the default source produced by the conversion pipeline.

---

## Dataset

The detection research used a frozen Splunk Attack Data dataset associated with:

- **MITRE ATT&CK:** T1059.001 — PowerShell
- **Environment:** `attack_range`
- **Dataset family:** `atomic_red_team`
- **Observed Sysmon events:** 21,926

Local artifact:

```text
dataset/windows-sysmon.log
```

File size:

```text
38,928,903 bytes
```

SHA256:

```text
8F71B2A0EF81892551CD6A9AD115B8EC5C42D9F2071547B064C496511898C4E9
```

The dataset remained frozen throughout detection development.

Controlled validation telemetry was sent to a separate Splunk index to prevent test activity from contaminating the attack dataset and to preserve data provenance.

See:

`docs/data-provenance.md`

---

## Detection Research

Initial investigation identified **118 Windows PowerShell Process Create events** using the exact Windows PowerShell executable path.

Observed command-line characteristics included:

| Behavior | Events |
|---|---:|
| HTTP reference | 22 |
| IEX | 27 |
| DownloadString | 9 |
| DownloadFile | 4 |
| Invoke-Mimikatz | 6 |
| HTTP + IEX | 22 |
| IEX without HTTP | 5 |
| HTTP without IEX | 0 |

The `HTTP + IEX` population was selected as the primary behavior for the final detection.

---

## Known-Positive Validation

The candidate detection matched all **22 known-positive HTTP + IEX events** identified in the frozen dataset.

```text
Known-positive events: 22
Detection matches:     22
Observed coverage:     22 / 22
```

The 22 events were distributed across multiple retrieval implementations:

| Retrieval implementation | Events |
|---|---:|
| Net.WebClient.DownloadString | 9 |
| Net.WebClient.DownloadFile | 4 |
| MsXml2.ServerXmlHttp | 3 |
| System.Xml.XmlDocument.Load | 3 |
| WScript.Shell-based indirect retrieval | 3 |
| **Total** | **22** |

This showed that the detection was not limited to a single implementation keyword such as `DownloadString`.

The result applies only to the defined HTTP + IEX known-positive set and must not be interpreted as 100% coverage of PowerShell abuse or T1059.001.

---

## Tuning Analysis

Several possible tuning conditions were evaluated before the v1 rule was finalized.

### Parent Process

Within the 22 known-positive events:

```text
cmd.exe        = 12
powershell.exe = 10
```

Requiring `cmd.exe` as the parent process would have excluded 10 known-positive events.

`ParentImage` was therefore retained as investigation context rather than used as a mandatory detection condition.

### Execution Policy Bypass

Only 6 of the 22 known-positive events contained an execution-policy bypass indicator such as `-exec bypass`.

Making this condition mandatory would have caused significant coverage loss.

It was therefore not included in the final rule.

### Lab-Specific Exclusions

Values specific to the validation environment, including:

- `127.0.0.1`
- the local validation user
- local test paths

were not added as exclusions.

Such exclusions would overfit the detection to the lab rather than improve its general detection quality.

---

## Controlled Live Validation

A separate Windows 11 system was used to generate controlled live Sysmon telemetry.

The validation pipeline was:

```text
Windows Process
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

The end-to-end telemetry path was independently verified using a unique process marker before detection testing began.

### Negative Control — HTTP Without IEX

PowerShell retrieved benign content over HTTP without using `IEX`.

Expected result:

```text
No detection match
```

### Negative Control — IEX Without HTTP

PowerShell used `IEX` on benign local content without HTTP retrieval.

Expected result:

```text
No detection match
```

### Combined Behavior — HTTP + IEX

Controlled HTTP + IEX behavior was generated.

For a test in which the required Process Create telemetry was produced:

```text
Sysmon visibility: Yes
Splunk visibility: Yes
Detection match:   Yes
```

Detailed validation evidence is available in:

`tests/results.md`

---

## Endpoint Prevention Observation

During an additional CMD-launched HTTP + IEX attempt, Microsoft Defender Antivirus detected the behavior as:

```text
Trojan:Win32/PShellDlr.SA
```

Defender Operational telemetry contained:

```text
Event ID 1116 → Detection
Event ID 1117 → Remediation
```

However, analysis of the corresponding time window did not identify the expected Sysmon Event ID 1 record for:

```text
cmd.exe
    ↓
powershell.exe + HTTP + IEX
```

This demonstrated an important telemetry principle:

> A detection rule can only evaluate telemetry that is actually generated, collected, parsed, and delivered to the detection platform.

Endpoint prevention telemetry and process creation telemetry may observe different stages of the same attempted activity.

---

## Sigma-to-Splunk Validation

The Sigma rule was converted using:

```powershell
sigma convert -t splunk -p sysmon -p splunk_windows .\detections\sigma\powershell_http_iex.yml
```

The generated query was then adapted to the actual Splunk source configuration used by the lab.

The original SPL and Sigma-derived SPL were compared using Sysmon `ProcessGuid` values rather than only comparing result counts.

Results:

```text
Compared processes:        22
Original SPL matches:      22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

For the frozen dataset, the Sigma conversion and environment adaptation preserved the same known-positive event set.

---

## Coverage and Limitations

The v1 rule intentionally has a narrow and documented scope.

### HTTP Dependency

PowerShell activity using non-HTTP retrieval or communication mechanisms may not match.

Examples include:

- registry-based content
- local files
- raw TCP/socket communication
- SMB
- other non-HTTP mechanisms

The dataset contained five `IEX` events without HTTP:

- 3 registry/Base64-related events
- 2 TCP socket-related events

These were treated as separate behavior families rather than false negatives for the HTTP + IEX detection.

### IEX Dependency

HTTP retrieval followed by another execution mechanism may not match.

The rule specifically targets the combination of HTTP and `IEX`.

### PowerShell Host Dependency

The v1 rule matches images ending in:

```text
\powershell.exe
```

`pwsh.exe` was not validated during this project and is therefore outside the validated v1 scope.

### Telemetry Dependency

The detection depends on process creation telemetry being:

- generated
- collected
- parsed correctly
- delivered to Splunk

Missing telemetry cannot be corrected by changing the SPL alone.

### False-Positive Risk

A detection match does not prove malicious intent.

Potentially relevant investigation context includes:

- user
- parent process
- endpoint role
- surrounding process activity
- additional endpoint telemetry

No production false-positive rate, precision, or recall is claimed because the project does not contain a representative enterprise benign population.

---

## Project Structure

```text
windows-endpoint-project/
├── .gitignore
├── CHANGELOG.md
├── README.md
│
├── dataset/
│   └── windows-sysmon.log
│
├── detections/
│   ├── detection-card.md
│   ├── sigma/
│   │   └── powershell_http_iex.yml
│   └── splunk/
│       └── powershell_http_iex.spl
│
├── docs/
│   ├── data-provenance.md
│   ├── reproduction.md
│   ├── research.md
│   ├── scope-and-question.md
│   ├── telemetry-map.md
│   └── timeline.md
│
├── findings/
│   ├── coverage-gaps.md
│   └── false-positives.md
│
└── tests/
    ├── results.md
    └── validation-matrix.md
```

---

## Documentation

- **Project scope and research question:** `docs/scope-and-question.md`
- **Dataset provenance, integrity, and profile:** `docs/data-provenance.md`
- **Telemetry map and data dependencies:** `docs/telemetry-map.md`
- **Detection research and hypothesis development:** `docs/research.md`
- **Investigation and validation timeline:** `docs/timeline.md`
- **Environment and reproduction guide:** `docs/reproduction.md`
- **Detection operational summary:** `detections/detection-card.md`
- **Detailed validation results:** `tests/results.md`
- **Validation matrix:** `tests/validation-matrix.md`
- **False-positive analysis:** `findings/false-positives.md`
- **Coverage gaps:** `findings/coverage-gaps.md`

---

## Key Engineering Takeaways

This project demonstrates several practical detection engineering principles:

- Detection logic should target behavior rather than depend only on specific tool names or indicators.
- Detection coverage and malicious intent are separate concepts.
- A rule match is an investigation signal, not automatically a malicious verdict.
- Tuning decisions should be evaluated against their coverage impact.
- Lab-specific exclusions can create overfitting.
- Detection logic and telemetry availability are separate failure domains.
- Attack data and controlled validation data should maintain clear provenance.
- Sigma conversion output should be validated against the actual target SIEM environment.
- Equal result counts do not guarantee equivalent event sets.
- Detection limitations should be explicitly documented rather than hidden.
