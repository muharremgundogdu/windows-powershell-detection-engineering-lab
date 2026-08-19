# Detection Research

## Purpose

This document records the investigation that led to the final PowerShell HTTP + IEX detection.

The goal is to preserve the research path from raw Process Create telemetry to a specific detection hypothesis without presenting dataset-specific observations as universal PowerShell behavior.

The research was performed against the frozen dataset stored at:

```text
dataset/windows-sysmon.log
```

Splunk index:

```text
win_detection_lab
```

Primary telemetry:

```text
Sysmon Event ID 1 — Process Create
```

---

## Starting Point

The project was scoped to PowerShell abuse associated with MITRE ATT&CK:

```text
T1059.001 — PowerShell
```

The first investigation question was:

> What PowerShell process creation activity exists in the available Sysmon telemetry, and which fields provide useful detection evidence?

The investigation therefore began with Process Create telemetry rather than searching the entire dataset for arbitrary suspicious strings.

---

## PowerShell Process Population

The initial search focused on the exact Windows PowerShell executable:

```spl
index=win_detection_lab
EventCode=1
Image="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
```

Observed result:

```text
118 events
```

An earlier broader search using a wildcard PowerShell image pattern returned additional unrelated processes such as:

```text
splunk-powershell.exe
```

The exact Windows PowerShell path was therefore used during the initial research phase to establish a cleaner PowerShell process population.

The final Sigma rule later used an `endswith` condition for portability, and its event-set equivalence was validated separately.

---

## Fields Investigated

The primary fields reviewed during PowerShell Process Create analysis were:

```text
_time
Image
ParentImage
CommandLine
ParentCommandLine
ProcessGuid
User
Computer
```

A typical investigation view used:

```spl
index=win_detection_lab
EventCode=1
Image="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
| table _time Image ParentImage CommandLine ParentCommandLine ProcessGuid User Computer
| sort +_time
```

The purpose of this step was to understand:

- what PowerShell was executing
- how it was launched
- which user and endpoint were involved
- which command-line behaviors appeared repeatedly
- which fields could support later correlation and validation

---

## Command-Line Feature Investigation

Several command-line characteristics were observed and counted within the exact Windows PowerShell Process Create population.

Observed counts:

| Feature | Events |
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

These values describe this specific frozen dataset.

They are not intended as general prevalence statistics for PowerShell activity.

---

## HTTP Investigation

HTTP references were investigated with:

```spl
index=win_detection_lab
EventCode=1
Image="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CommandLine="*http*"
| table _time Image ParentImage CommandLine ParentCommandLine ProcessGuid User Computer
| sort +_time
```

Observed result:

```text
22 events
```

All 22 HTTP events also contained `IEX` in this dataset:

```text
HTTP + IEX     = 22
HTTP without IEX = 0
```

This observation motivated deeper investigation of the HTTP + IEX combination.

It does not imply that HTTP-based PowerShell activity universally uses `IEX`.

---

## IEX Investigation

`IEX` / Invoke-Expression activity was investigated separately.

Observed:

```text
IEX = 27 events
```

Intersection analysis showed:

```text
HTTP + IEX       = 22
IEX without HTTP = 5
```

The five IEX events without HTTP were not ignored.

They were investigated separately to determine whether they represented missed variants of the same behavior or distinct behavior families.

---

## IEX Without HTTP Boundary

The five IEX-without-HTTP events were manually reviewed.

Observed families:

```text
3 registry/Base64-related executions
2 TCP socket-related executions
```

Examples of the higher-level behavior included:

- retrieving or reconstructing content from registry-related data and executing it with IEX
- receiving command content through a TCP socket and evaluating it with IEX

These events demonstrated that:

```text
PowerShell abuse
≠
HTTP + IEX only
```

However, they did not satisfy the specific HTTP + IEX hypothesis.

They were therefore treated as separate detection opportunities rather than false negatives for the v1 HTTP + IEX rule.

---

## Retrieval Implementation Analysis

The 22 HTTP + IEX events used multiple retrieval implementations.

Observed families:

| Implementation | Events |
|---|---:|
| `Net.WebClient.DownloadString` | 9 |
| `Net.WebClient.DownloadFile` | 4 |
| `MsXml2.ServerXmlHttp` | 3 |
| `System.Xml.XmlDocument.Load` | 3 |
| `WScript.Shell`-based indirect retrieval | 3 |
| **Total** | **22** |

A feature matrix was used to quantify the implementation families:

```spl
| eval DownloadString=if(match(CommandLine,"(?i)DownloadString"),1,0)
| eval DownloadFile=if(match(CommandLine,"(?i)DownloadFile"),1,0)
| eval ServerXmlHttp=if(match(CommandLine,"(?i)ServerXmlHttp"),1,0)
| eval XmlDocument=if(match(CommandLine,"(?i)XmlDocument"),1,0)
| eval WScriptShell=if(match(CommandLine,"(?i)WScript\.Shell"),1,0)
| stats count by DownloadString DownloadFile ServerXmlHttp XmlDocument WScriptShell
```

Within the 22-event HTTP + IEX population:

```text
DownloadString     9
DownloadFile       4
ServerXmlHttp      3
XmlDocument.Load   3
WScript.Shell      3
--------------------
Total             22
```

The observed families did not overlap in this dataset and together accounted for the entire 22-event set.

---

## Why the Rule Was Not Based Only on DownloadString

A detection requiring:

```text
DownloadString
AND
IEX
```

would have matched:

```text
9 / 22
```

of the known HTTP + IEX population.

Likewise, `DownloadFile + IEX` represented only:

```text
4 / 22
```

The implementation-specific keywords therefore provided useful investigation context but lower coverage for the higher-level behavior being studied.

The research question shifted from:

> Which specific PowerShell download method is used?

to:

> Is there a stable higher-level behavior shared across the observed implementations?

For the frozen dataset, the common behavior was:

```text
Windows PowerShell
+
HTTP reference
+
IEX
```

This became the candidate detection hypothesis.

---

## Detection Hypothesis

The resulting hypothesis was:

> Windows PowerShell Process Create telemetry containing both an HTTP reference and IEX in the same command line can provide a useful detection signal for remote-content execution behavior, independent of the specific retrieval implementation observed in the dataset.

The hypothesis intentionally describes a detection signal.

It does not state that every match is malicious.

It also does not claim to cover every PowerShell execution technique.

---

## Candidate Detection Logic

The initial environment-specific candidate was:

```spl
index=win_detection_lab
EventCode=1
Image="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CommandLine="*http*"
CommandLine="*IEX*"
```

The behavior conditions were:

```text
Process Create
AND
Windows PowerShell
AND
HTTP reference
AND
IEX
```

Observed known-positive population:

```text
22 events
```

---

## Parent Process Analysis

`ParentImage` was evaluated as a possible tuning or confidence feature.

Within the 22 HTTP + IEX events:

```text
cmd.exe        = 12
powershell.exe = 10
```

A mandatory condition such as:

```text
ParentImage = cmd.exe
```

would therefore retain:

```text
12 / 22
```

and exclude:

```text
10 / 22
```

known-positive events.

For this reason, parent process information was considered valuable investigation context but unsuitable as a mandatory v1 detection condition.

---

## Execution Policy Bypass Analysis

Execution-policy bypass indicators were also evaluated.

An indicator such as:

```text
-exec bypass
```

was present in:

```text
6 / 22
```

of the HTTP + IEX known-positive events.

Requiring this feature would substantially reduce known-positive coverage.

It was therefore not included as a mandatory condition.

---

## Tool-Specific Indicator Analysis

The dataset also contained:

```text
Invoke-Mimikatz = 6 events
```

Tool-specific indicators can provide strong context when present, but a detection tied directly to one tool name would be narrower and easier to avoid than the higher-level behavior under investigation.

`Invoke-Mimikatz` was therefore treated as supporting context rather than the core detection condition.

---

## Tuning Principle

Candidate tuning conditions were evaluated using the question:

> If this condition becomes mandatory, how many known-positive events are lost?

This prevented the detection from being narrowed simply because a feature appeared suspicious.

Examples:

```text
ParentImage=cmd.exe
→ loses 10 / 22 known-positive events

-exec bypass
→ present in only 6 / 22 known-positive events
```

Neither condition was promoted to a mandatory v1 requirement.

---

## Lab-Specific Exclusions

Controlled validation later introduced values such as:

```text
127.0.0.1
local validation user
local validation paths
```

These values were not used as production-style exclusions.

They describe the validation environment rather than a demonstrated benign enterprise pattern.

Adding such exclusions would overfit the rule to the lab.

---

## False-Positive Reasoning

The HTTP + IEX pattern is suspicious but does not uniquely imply malicious activity.

Possible legitimate contexts may include:

- administrative automation
- internally maintained PowerShell tooling
- deployment or configuration workflows
- controlled security testing

The project did not contain a representative enterprise benign population.

Therefore, the research does not claim a measured production:

```text
false-positive rate
precision
recall
```

The correct conclusion is that false-positive risk exists and requires environment-specific validation.

---

## Coverage Reasoning

The v1 detection intentionally covers only the investigated behavior:

```text
powershell.exe
+
HTTP
+
IEX
```

Observed limitations include:

### Non-HTTP Behavior

The dataset itself contained IEX-based PowerShell abuse using:

```text
registry/Base64
TCP sockets
```

These behaviors fall outside the HTTP condition.

### Non-IEX Execution

HTTP retrieval may occur without `IEX`, or content may be executed through another mechanism.

Such behavior falls outside the IEX condition.

### Other PowerShell Hosts

The v1 rule was validated against:

```text
powershell.exe
```

`pwsh.exe` was not validated and is therefore not included in the validated v1 scope.

### Telemetry Availability

The detection depends on Process Create telemetry and command-line visibility.

If the required event is not generated, collected, parsed, or delivered to Splunk, the detection cannot evaluate it.

---

## Sigma Abstraction

The final portable Sigma logic was:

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

The use of:

```text
Image|endswith: '\powershell.exe'
```

avoids hard-coding the complete Windows PowerShell path in the portable rule.

This abstraction was not accepted solely on assumption.

It was later compared against the original exact-path SPL using the actual frozen dataset.

---

## Sigma-to-Splunk Research Finding

Conversion with:

```powershell
sigma convert -t splunk -p sysmon -p splunk_windows .\detections\sigma\powershell_http_iex.yml
```

produced:

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe" CommandLine="*http*" CommandLine="*IEX*"
```

The behavior logic was preserved, but the generated `source` differed from the actual lab ingestion.

Actual lab source:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

This demonstrated that portable detection conversion still requires validation against the target environment.

---

## Event-Set Equivalence

The original exact-path logic and the Sigma-derived `endswith` behavior were compared using `ProcessGuid`.

Result:

```text
Compared processes:        22
Original matches:          22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

For this frozen dataset, both implementations therefore selected the same 22 PowerShell processes.

This is stronger evidence of equivalence than simply comparing two aggregate counts.

---

## Final Research Conclusion

The frozen dataset supports a defensible v1 detection hypothesis for:

```text
Windows PowerShell Process Create
+
HTTP reference
+
IEX usage
```

The evidence supporting this decision includes:

- 118 exact Windows PowerShell Process Create events investigated
- 22 HTTP + IEX events identified
- five distinct observed retrieval implementation families within those 22 events
- implementation-specific conditions shown to provide narrower coverage
- parent-process and execution-policy tuning candidates evaluated quantitatively
- five IEX-without-HTTP events investigated as separate behavior families
- portable Sigma logic converted and validated against the actual Splunk environment
- zero `ProcessGuid` mismatches between the validated original and Sigma-derived event sets

The research does not support claims that:

- every HTTP + IEX match is malicious
- the rule detects all PowerShell abuse
- the rule provides complete T1059.001 coverage
- production false-positive rates are known
- missing telemetry can be solved by query logic alone

Those boundaries are retained as explicit limitations of the project.