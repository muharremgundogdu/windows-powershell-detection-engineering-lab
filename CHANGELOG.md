# Changelog

## v1.0 — 2026-08-20

Initial validated project release.

### Detection Research

- Established a frozen Windows Sysmon attack dataset.
- Investigated 118 Windows PowerShell Process Create events.
- Identified 22 HTTP + IEX known-positive events.
- Analyzed five observed retrieval implementation families.
- Investigated five IEX-without-HTTP events as separate behavior families.

### Detection Design

- Selected PowerShell + HTTP + IEX as the v1 behavioral detection hypothesis.
- Rejected `ParentImage=cmd.exe` as a mandatory condition because it would reduce known-positive coverage.
- Rejected execution-policy bypass indicators as mandatory conditions because they appeared in only 6 of 22 known-positive events.
- Avoided lab-specific exclusions that would overfit the detection.

### Validation

- Validated 22 of 22 defined HTTP + IEX known-positive events.
- Performed controlled HTTP-only, IEX-only, and HTTP + IEX tests.
- Validated the Sysmon → Splunk Universal Forwarder → Splunk Enterprise telemetry pipeline.
- Documented a separate Microsoft Defender prevention case and its Sysmon telemetry visibility limitation.

### Sigma

- Created a portable Sigma representation of the detection.
- Converted the Sigma rule to Splunk SPL using `sigma-cli`.
- Adapted the generated source mapping to the actual Splunk ingestion environment.
- Compared original and Sigma-derived event sets using `ProcessGuid`.
- Confirmed 22 original matches, 22 Sigma-derived matches, and 0 `ProcessGuid` mismatches.

### Documentation

- Documented dataset provenance and integrity.
- Documented telemetry requirements and data dependencies.
- Documented detection research, validation, tuning decisions, coverage gaps, and false-positive limitations.
- Added reproduction guidance for the frozen dataset and controlled live validation environment.