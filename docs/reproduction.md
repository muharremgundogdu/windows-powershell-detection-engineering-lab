# Reproduction Guide

## Requirements

This project contains two separate workflows:

1. Detection research and validation against a frozen attack dataset
2. Controlled live validation on a Windows system

The minimum requirements for running the detection against the frozen attack dataset are:

- Splunk Enterprise
- The frozen `dataset/windows-sysmon.log` dataset
- A dedicated Splunk index for the dataset
- An ingestion configuration capable of parsing the `XmlWinEventLog` Sysmon event structure

For Sigma-to-Splunk conversion, the following are additionally required:

- Python 3
- `sigma-cli`
- Sigma Splunk backend
- Sigma Sysmon processing pipeline

Splunk Universal Forwarder and a live Windows Sysmon installation are not required to analyze the frozen dataset. They are only required for the controlled live validation workflow.


## Frozen Dataset Ingestion

The frozen dataset used for detection research is stored at:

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

The dataset was ingested into Splunk using the following configuration:

- Index: `win_detection_lab`
- Sourcetype: `XmlWinEventLog`
- Source: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

The resulting `win_detection_lab` index contained:

```text
21,926 events
```

The lab used the following Splunk monitor input:

```ini
[monitor:///opt/splunk/var/spool/attack_data/windows-sysmon.log]
index = win_detection_lab
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

The dataset was kept frozen throughout detection research and validation.

Controlled live validation events were not sent to this index.


## Detection Execution

The final Splunk detection is stored at:

```text
detections/splunk/powershell_http_iex.spl
```

Detection logic:

```spl
index=win_detection_lab
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
Image="*\\powershell.exe"
CommandLine="*http*"
CommandLine="*IEX*"
```

The detection identifies Windows PowerShell Process Create events where the same `CommandLine` contains:

- an HTTP reference
- `IEX` / Invoke-Expression usage

The frozen dataset contains 22 known-positive events matching the defined HTTP + IEX behavior.

This `22/22` result applies only to the known-positive set defined within this project. It does not represent complete coverage of PowerShell abuse or MITRE ATT&CK T1059.001.


## Sigma Conversion

The portable Sigma representation of the detection is stored at:

```text
detections/sigma/powershell_http_iex.yml
```

The Sigma toolchain used in this project included:

- `sigma-cli`
- Splunk backend
- Sysmon processing pipeline

The required plugins were installed with:

```powershell
sigma plugin install splunk
sigma plugin install sysmon
```

The Sigma rule was converted to Splunk SPL with:

```powershell
sigma convert -t splunk -p sysmon -p splunk_windows .\detections\sigma\powershell_http_iex.yml
```

The conversion produced:

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe" CommandLine="*http*" CommandLine="*IEX*"
```

The generated source condition did not match the actual source used by the lab.

The real Splunk source was verified as:

```text
XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
```

The generated query was therefore adapted to the actual environment before validation.

The original SPL and Sigma-derived SPL were compared using Sysmon `ProcessGuid` values rather than relying only on result counts.

Validation results:

```text
Compared processes:        22
Original SPL matches:      22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

For the frozen dataset, the Sigma conversion and environment adaptation preserved the same known-positive process set.


## Controlled Validation Pipeline

A separate Windows 11 test system was used for controlled live validation.

Sysmon was configured to produce Process Create telemetry using Event ID 1.

The minimal validation configuration used during the project was:

```xml
<Sysmon schemaversion="4.91">
  <HashAlgorithms>SHA256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
  </EventFiltering>
</Sysmon>
```

Live Sysmon telemetry was collected by Splunk Universal Forwarder running on the Windows system.

The Universal Forwarder input was:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = win_detection_validation
renderXml = true
current_only = 1
```

Controlled validation telemetry was stored in:

```text
win_detection_validation
```

The frozen attack dataset and live validation telemetry were deliberately kept in separate Splunk indexes.

This preserved data provenance and prevented locally generated validation activity from contaminating the attack dataset.


## Universal Forwarder and Splunk Connectivity

Splunk Enterprise was hosted inside an Ubuntu virtual machine.

The Splunk receiving port used for Universal Forwarder traffic was:

```text
9997/TCP
```

The Windows Universal Forwarder was configured to forward events to:

```text
127.0.0.1:9997
```

Because the lab used VirtualBox NAT networking, TCP port forwarding was configured between the Windows host and the Ubuntu VM.

Connectivity was verified from Windows using:

```powershell
Test-NetConnection 127.0.0.1 -Port 9997
```

A successful test returned:

```text
TcpTestSucceeded : True
```

The Universal Forwarder destination was also verified with:

```powershell
splunk.exe list forward-server
```

The following destination appeared as an active forward:

```text
127.0.0.1:9997
```


## Sysmon Collection Permission

During the initial Universal Forwarder configuration, subscription to the Sysmon Operational channel failed with Windows error code 5:

```text
Access Denied
```

The Universal Forwarder service was running as:

```text
NT SERVICE\SplunkForwarder
```

The Sysmon Operational channel allowed read access to the built-in `Event Log Readers` group.

Instead of changing the Universal Forwarder service to `Local System`, the service account was added to the `Event Log Readers` group.

This preserved a least-privilege configuration while allowing the forwarder to read Sysmon telemetry.

After the service was restarted, Sysmon events began reaching Splunk.


## End-to-End Pipeline Validation

Before testing the detection itself, the complete telemetry pipeline was validated using a deterministic process marker.

The following command created a process containing a unique marker:

```powershell
Start-Process "$env:SystemRoot\System32\cmd.exe" `
  -ArgumentList '/c "echo PROJECT1_VALIDATION_001 > NUL"' `
  -Wait
```

The marker was then searched in Splunk:

```spl
index=win_detection_validation EventCode=1 CommandLine="*PROJECT1_VALIDATION_001*"
| table _time Image CommandLine ParentImage ParentCommandLine ProcessGuid User
```

The matching Sysmon Process Create event was successfully identified.

This verified the complete telemetry path:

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


## Controlled Detection Validation

Controlled tests were used to evaluate the individual conditions of the detection and their combined behavior.


### HTTP Without IEX

PowerShell retrieved benign content over HTTP without using `IEX`.

Expected result:

```text
No detection match
```

This test verified that HTTP retrieval by itself was insufficient to satisfy the detection logic.


### IEX Without HTTP

PowerShell executed benign local content using `IEX` without retrieving content over HTTP.

Expected result:

```text
No detection match
```

This test verified that `IEX` by itself was insufficient to satisfy the detection logic.


### HTTP With IEX

A controlled benign HTTP + IEX behavior was generated.

For a test in which the required Sysmon Process Create telemetry was produced:

```text
Sysmon visibility: Yes
Splunk visibility: Yes
Detection match:   Yes
```

This demonstrated that the combined conditions were observable by the detection when the required process creation telemetry existed.


## Endpoint Prevention Observation

During an additional test launched from CMD, the same HTTP + IEX behavior was detected by Microsoft Defender Antivirus as:

```text
Trojan:Win32/PShellDlr.SA
```

Microsoft Defender Operational telemetry contained:

```text
Event ID 1116 → Detection
Event ID 1117 → Remediation
```

The corresponding Sysmon Event ID 1 time window was then investigated.

The expected process relationship:

```text
cmd.exe
    ↓
powershell.exe + HTTP + IEX
```

was not found in the Sysmon Process Create telemetry.

The project therefore does not claim that the corresponding PowerShell Process Create event was generated.

This observation demonstrates that endpoint prevention telemetry and process creation telemetry can provide visibility into different stages of the same attempted activity.

It also demonstrates that a Sysmon Event ID 1 detection depends on the required process creation telemetry actually being generated and collected.


## Important Environment Assumptions

The detection depends on the following assumptions:

- Windows process creation telemetry is available.
- Required Sysmon Event ID 1 events are successfully collected.
- Required telemetry is delivered to the SIEM.
- `Image`, `CommandLine`, and `EventCode` fields are parsed correctly.
- Splunk `index`, `source`, and field mappings are validated for the target environment.
- The v1 detection only covers executable images ending in `\powershell.exe`.
- `pwsh.exe` was not validated during this project.
- Non-HTTP retrieval or communication methods may fall outside the detection scope.
- HTTP activity that does not use `IEX` may fall outside the detection scope.
- A detection match does not prove malicious intent.
- A representative enterprise benign population was not available.

Because no representative enterprise benign population was used, the project does not claim production-quality:

- false-positive rate
- precision
- recall

Before deploying this detection in another environment, the following should be independently validated:

- telemetry availability
- field mappings
- index configuration
- source configuration
- expected benign behavior
- coverage requirements