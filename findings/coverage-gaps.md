# Coverage Gaps

## Scope

The validated v1 detection targets:

Windows PowerShell Process Create + HTTP reference + IEX usage

The rule intentionally does not claim complete coverage of PowerShell abuse or MITRE ATT&CK T1059.001.

## Non-HTTP PowerShell Abuse

The frozen dataset contained 5 IEX events without HTTP.

Observed behavior families were:

- 3 registry/Base64-related
- 2 TCP socket-related

These events demonstrate that PowerShell abuse can occur outside the HTTP-based v1 scope.

They are treated as separate detection opportunities rather than false negatives for the defined HTTP + IEX rule.

## Non-IEX Execution

The rule requires `IEX`.

HTTP retrieval followed by another execution mechanism may therefore fall outside the v1 scope.

Broader remote-content execution coverage would require a separate or complementary detection hypothesis.

## PowerShell Host Coverage

The validated v1 rule covers executable images ending in:

`\powershell.exe`

`pwsh.exe` was not validated during this project.

Coverage for additional PowerShell hosts must therefore not be assumed.

## Telemetry Dependency

The rule depends on usable Process Create telemetry.

Coverage may be lost when telemetry is:

- not generated
- not collected
- not forwarded
- incorrectly parsed
- missing `Image`
- missing or truncated `CommandLine`

The controlled Defender prevention case demonstrated that endpoint prevention telemetry may exist even when the expected PowerShell Sysmon Event ID 1 record is not observed.

## SIEM Mapping Dependency

The Sigma conversion produced:

`WinEventLog:Microsoft-Windows-Sysmon/Operational`

while the actual lab source was:

`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

This demonstrates that portable detection logic still requires validation against the target SIEM environment.

Field mappings, source values, sourcetypes, and indexes must be verified before deployment.

## Future Coverage Candidates

Potential future work includes evaluating:

- `pwsh.exe`
- non-HTTP PowerShell retrieval
- HTTP execution without IEX
- additional PowerShell telemetry
- network and DNS correlation
- complementary endpoint telemetry

These are documented coverage opportunities, not capabilities claimed by the current v1 rule.