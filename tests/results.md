# PowerShell HTTP + IEX Detection Validation

## Detection Scope

This rule is designed to identify Windows PowerShell process creation events where the same `CommandLine` contains both:

- an HTTP reference
- `IEX` / Invoke-Expression usage

The detection depends on **Sysmon Event ID 1 — Process Create** telemetry.

A rule match does not by itself prove malicious activity. Legitimate administrative or automation activity may produce the same high-level behavior.

The detection does not claim to identify all PowerShell abuse or all activity associated with MITRE ATT&CK T1059.001.

The validated v1 scope is specifically:

```text
powershell.exe
+
HTTP reference
+
IEX usage
```

---

## Data Sources

Two separate data sources were used during the project.

### Frozen Attack Dataset

Detection research and known-positive validation were performed against a frozen attack dataset containing:

```text
21,926 Sysmon events
```

The dataset was ingested into Splunk using:

```text
Index:
win_detection_lab

Sourcetype:
XmlWinEventLog

Source:
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

The frozen dataset was used for:

- telemetry investigation
- field analysis
- detection hypothesis development
- known-positive validation
- tuning analysis
- coverage analysis

The dataset remained unchanged throughout the project.

### Controlled Live Validation Telemetry

A separate Windows 11 system was used to generate controlled live Sysmon telemetry.

The live telemetry was forwarded to:

```text
win_detection_validation
```

using Splunk Universal Forwarder.

The frozen attack dataset and controlled validation telemetry were deliberately kept in separate indexes to preserve data provenance and prevent locally generated test events from contaminating the attack dataset.

---

## Detection Research

The initial PowerShell investigation used Sysmon Process Create events.

Filtering on the exact Windows PowerShell executable path produced:

```text
118 PowerShell Process Create events
```

Several command-line characteristics were then investigated.

Observed counts included:

| Behavior | Events |
|---|---:|
| HTTP reference | 22 |
| IEX | 27 |
| DownloadString | 9 |
| DownloadFile | 4 |
| Invoke-Mimikatz | 6 |
| DownloadString + IEX | 9 |
| DownloadFile + IEX | 4 |
| HTTP + IEX | 22 |
| IEX without HTTP | 5 |
| HTTP without IEX | 0 |

The `HTTP + IEX` population was selected as the primary behavior for the v1 detection.

The intent was not to detect a specific PowerShell download implementation such as `DownloadString`, but to detect a higher-level combination of remote HTTP content reference and `IEX` usage.

---

## Known-Positive Validation

The frozen dataset contained:

```text
22 known-positive HTTP + IEX events
```

The candidate detection matched:

```text
22 / 22
```

of those events.

Validation result:

```text
Known-positive events: 22
Detection matches:     22
Observed coverage:     22 / 22
```

This coverage applies only to the defined HTTP + IEX known-positive set.

It must not be interpreted as 100% coverage of all PowerShell abuse or MITRE ATT&CK T1059.001.

---

## Retrieval Implementation Analysis

The 22 HTTP + IEX events used multiple retrieval implementations.

Observed implementation families were:

| Retrieval Implementation | Events |
|---|---:|
| Net.WebClient.DownloadString | 9 |
| Net.WebClient.DownloadFile | 4 |
| MsXml2.ServerXmlHttp | 3 |
| System.Xml.XmlDocument.Load | 3 |
| WScript.Shell-based indirect retrieval | 3 |
| **Total** | **22** |

A feature matrix was used to compare these implementation families.

Within the 22-event set:

- the five observed implementation families did not overlap
- their counts summed to 22
- no event was left without one of the identified implementation families

This demonstrated that the candidate detection was able to identify multiple implementations of the same higher-level HTTP + IEX behavior within the dataset.

A more specific rule based only on `DownloadString + IEX` would have matched:

```text
9 / 22
```

of the same HTTP + IEX population.

For this dataset, the higher-level HTTP + IEX abstraction therefore provided broader known-positive coverage than a rule tied to one retrieval implementation.

---

## Boundary Analysis

The dataset also contained:

```text
5 IEX events without HTTP
```

These events were manually investigated.

Observed behavior families included:

```text
3 registry/Base64-related executions
2 TCP socket-related executions
```

These events still represented PowerShell abuse behavior, but they did not belong to the defined HTTP + IEX detection scope.

They were therefore not treated as false negatives for the v1 rule.

Instead, they were treated as evidence that other PowerShell behavior families would require separate detection hypotheses.

This distinction prevents the scope of one detection from being incorrectly expanded to represent all PowerShell abuse.

---

## Controlled Validation

Controlled live tests were performed to evaluate the detection conditions separately and in combination.

The purpose was to determine whether the rule behaved as expected on live telemetry rather than relying only on the frozen attack dataset.

---

### Test A — HTTP Without IEX

PowerShell retrieved benign content from a local HTTP server using `DownloadString`.

`IEX` was not used.

Behavior:

```text
HTTP: Yes
IEX:  No
```

Expected detection result:

```text
No match
```

This test verified that HTTP retrieval alone was insufficient to satisfy the detection logic.

---

### Test B — IEX Without HTTP

PowerShell executed benign local content using `IEX`.

No HTTP retrieval was used.

Behavior:

```text
HTTP: No
IEX:  Yes
```

Expected detection result:

```text
No match
```

This test verified that `IEX` usage alone was insufficient to satisfy the detection logic.

---

### Test C — HTTP With IEX

A controlled benign PowerShell behavior containing both HTTP retrieval and `IEX` was generated.

For a test where the required Process Create telemetry was produced:

```text
HTTP:               Yes
IEX:                Yes
Sysmon visibility:  Yes
Splunk visibility:  Yes
Detection match:    Yes
```

This demonstrated that the combined detection conditions were observable on live telemetry when the required Sysmon Process Create event existed.

---

## Endpoint Prevention Observation

An additional HTTP + IEX attempt was launched from CMD.

Microsoft Defender Antivirus detected the behavior as:

```text
Trojan:Win32/PShellDlr.SA
```

Microsoft Defender Operational telemetry contained:

```text
Event ID 1116 → Detection
Event ID 1117 → Remediation
```

The relevant Sysmon Event ID 1 time window was then investigated separately.

The expected process relationship:

```text
cmd.exe
    ↓
powershell.exe + HTTP + IEX
```

was not found in the Sysmon Process Create telemetry for the Defender-blocked attempt.

The project therefore does not claim that the corresponding PowerShell Process Create event existed.

The supported conclusion is:

> Microsoft Defender recorded and remediated the attempted behavior, while the expected PowerShell Sysmon Event ID 1 record was not observed in the investigated time window.

This demonstrates that endpoint prevention telemetry and process creation telemetry may provide visibility into different stages of the same attempted activity.

It also demonstrates an important telemetry limitation:

> A Sysmon Event ID 1 detection cannot evaluate a process creation event that is not generated, collected, or delivered to the SIEM.

---

## Telemetry Pipeline Validation

Before controlled detection testing, the complete live telemetry path was validated independently.

A process containing a unique marker was generated:

```powershell
Start-Process "$env:SystemRoot\System32\cmd.exe" `
  -ArgumentList '/c "echo PROJECT1_VALIDATION_001 > NUL"' `
  -Wait
```

The resulting event was found in Splunk using:

```spl
index=win_detection_validation EventCode=1 CommandLine="*PROJECT1_VALIDATION_001*"
| table _time Image CommandLine ParentImage ParentCommandLine ProcessGuid User
```

This verified the end-to-end path:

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

This validation was important because detection testing would not be meaningful until the telemetry pipeline itself had been proven to work.

---

## Universal Forwarder Permission Issue

During initial live telemetry collection, Splunk Universal Forwarder failed to subscribe to:

```text
Microsoft-Windows-Sysmon/Operational
```

The Splunk log reported Windows error code:

```text
5 — Access Denied
```

The Universal Forwarder service account was:

```text
NT SERVICE\SplunkForwarder
```

The Sysmon Operational channel granted read access to the built-in:

```text
Event Log Readers
```

group.

Instead of changing the Universal Forwarder service to `Local System`, the existing service account was added to the `Event Log Readers` group.

After restarting the Universal Forwarder, Sysmon telemetry began reaching Splunk.

This preserved a least-privilege configuration while resolving the collection failure.

---

## Tuning Decisions

Potential tuning conditions were evaluated against known-positive coverage before being added to the rule.

The goal was not simply to reduce possible alert volume, but to avoid introducing exclusions or mandatory conditions that would unnecessarily reduce detection coverage.

---

### ParentImage

Within the 22 known-positive HTTP + IEX events, the parent process distribution was:

```text
cmd.exe        = 12
powershell.exe = 10
```

Making:

```text
ParentImage = cmd.exe
```

a mandatory condition would have excluded 10 of the 22 known-positive events.

For this reason, `ParentImage` was not used as a hard detection condition.

It remains useful as:

- analyst context
- investigation context
- possible risk enrichment

but not as a mandatory v1 match requirement.

---

### Execution Policy Bypass

An execution-policy bypass indicator such as:

```text
-exec bypass
```

was present in:

```text
6 / 22
```

known-positive HTTP + IEX events.

Making this indicator mandatory would therefore have caused substantial known-positive coverage loss.

It was not included as a required v1 condition.

---

### Lab-Specific Exclusions

The controlled validation environment introduced values such as:

```text
127.0.0.1
local validation user
local validation paths
```

These values were not added as exclusions.

Excluding them would not represent evidence-based production tuning.

Instead, it would overfit the rule to the controlled lab environment.

---

### Final Tuning Decision

A representative enterprise benign population was not available.

For that reason, the detection was not aggressively tuned using exclusions derived from the lab.

The v1 rule was retained with the following core logic:

```text
powershell.exe
AND
HTTP
AND
IEX
```

Potential legitimate administrative or automation use remains documented as a false-positive risk.

The project does not claim production-quality:

- false-positive rate
- precision
- recall

because those metrics cannot be established from the available data.

---

## Coverage and Limitations

The v1 detection intentionally has a narrow and documented scope.

---

### HTTP Dependency

The rule requires an HTTP reference in the PowerShell `CommandLine`.

PowerShell abuse using other retrieval or communication mechanisms may not match.

Examples include:

- registry-based content
- local files
- raw TCP/socket communication
- SMB
- other non-HTTP mechanisms

The five `IEX` events without HTTP observed in the frozen dataset provide direct evidence that PowerShell abuse can occur outside the HTTP-based scope.

This is treated as a scope limitation rather than a defect in the HTTP + IEX rule.

---

### IEX Dependency

The rule requires `IEX`.

An attacker or script could retrieve content over HTTP but use another execution mechanism.

Examples at the behavior level include:

- retrieving content and saving it to disk
- executing the retrieved content in a later step
- using an execution mechanism other than `IEX`

Such behavior would fall outside the current v1 scope.

---

### PowerShell Host Dependency

The Sigma and Splunk v1 implementations match executable images ending in:

```text
\powershell.exe
```

Other PowerShell hosts are not part of the validated v1 scope.

In particular:

```text
pwsh.exe
```

was not validated during this project.

Support for additional PowerShell hosts is therefore treated as a future improvement candidate rather than assumed coverage.

---

### Telemetry Dependency

The detection depends on Process Create telemetry being:

- generated
- collected
- parsed correctly
- forwarded
- indexed
- searchable

A failure at any of these stages can remove the visibility required by the rule.

This is a telemetry architecture limitation rather than a problem that can always be solved by changing the SPL logic.

---

### Malicious Intent Limitation

A detection match does not prove malicious intent.

The following context may be necessary during investigation:

- user
- parent process
- endpoint role
- surrounding process activity
- additional PowerShell telemetry
- endpoint security telemetry
- network activity
- related authentication activity

The rule should therefore be treated as an investigation signal rather than a final malicious verdict.

---

## Final Splunk Detection

The finalized environment-specific Splunk implementation is:

```spl
index=win_detection_lab
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
Image="*\\powershell.exe"
CommandLine="*http*"
CommandLine="*IEX*"
```

The implementation is stored in:

```text
detections/splunk/powershell_http_iex.spl
```

---

## Sigma Representation

The portable detection representation is stored in:

```text
detections/sigma/powershell_http_iex.yml
```

Core Sigma logic:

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

The Sigma representation intentionally does not contain the lab-specific Splunk index.

The log source is represented abstractly as Windows process creation telemetry.

---

## Sigma Conversion Validation

The Sigma rule was converted to Splunk SPL using:

```powershell
sigma convert -t splunk -p sysmon -p splunk_windows .\detections\sigma\powershell_http_iex.yml
```

The conversion produced:

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe" CommandLine="*http*" CommandLine="*IEX*"
```

The conversion correctly preserved the core detection semantics:

```text
Process Create
AND
Image ends with \powershell.exe
AND
CommandLine contains HTTP
AND
CommandLine contains IEX
```

However, the generated Splunk source did not match the actual source used in the project environment.

The actual frozen dataset source was verified as:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

The converted query was therefore adapted to the actual environment.

This demonstrates why Sigma conversion output should be validated against the target SIEM schema and ingestion configuration rather than deployed without review.

---

## Sigma-to-Splunk Event-Set Equivalence

Matching result counts alone were not considered sufficient evidence of equivalence.

The original SPL and Sigma-derived detection were therefore compared using Sysmon `ProcessGuid` values.

Validation results:

```text
Compared processes:        22
Original SPL matches:      22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

The zero mismatch result demonstrates that, on the frozen dataset:

> The original SPL and Sigma-derived implementation matched the same 22 PowerShell processes.

This provides stronger evidence than simply observing that both queries returned a count of 22.

---

## Validation Summary

The v1 detection completed the following validation steps:

```text
Known-positive HTTP + IEX set
→ 22 / 22 matched

Multiple retrieval implementations
→ covered within the defined known-positive set

ParentImage tuning candidate
→ rejected as mandatory condition due to coverage loss

Execution-policy bypass condition
→ rejected as mandatory condition due to coverage loss

Controlled HTTP-only test
→ expected negative

Controlled IEX-only test
→ expected negative

Controlled HTTP + IEX behavior
→ observable and matched when Process Create telemetry existed

Defender-blocked HTTP + IEX attempt
→ Defender detection/remediation observed
→ expected PowerShell Sysmon Event ID 1 not observed

Sigma conversion
→ completed

Environment adaptation
→ completed

Original vs Sigma-derived event-set comparison
→ 22 vs 22
→ 0 ProcessGuid mismatches
```

---

## Final Assessment

The v1 rule is considered validated for the specific project scope:

```text
Windows PowerShell Process Create
+
HTTP reference
+
IEX usage
```

The project provides evidence that:

- the detection matches the defined known-positive set
- the rule is not dependent on only one observed retrieval implementation
- tuning candidates were evaluated against coverage impact
- controlled positive and negative behaviors were tested
- telemetry limitations were explicitly investigated
- Sigma conversion preserved the known-positive event set after environment adaptation
- the detection's limitations are explicitly documented

The rule should not be interpreted as comprehensive detection coverage for all PowerShell abuse or all MITRE ATT&CK T1059.001 activity.