# Scope and Research Question

## Project Objective

This project demonstrates a practical detection engineering lifecycle for suspicious Windows PowerShell behavior using Sysmon telemetry, Splunk, and Sigma.

The objective is not simply to create a query that matches known attack events.

The project evaluates whether the available telemetry supports a defensible detection hypothesis, whether that hypothesis can be validated against known-positive and controlled test activity, and which coverage and telemetry limitations remain after validation and tuning.


## Primary Research Question

> Does the selected labeled Windows Sysmon telemetry support a reproducible and defensible detection for suspicious PowerShell behavior, what evidence strengthens that conclusion, and what data, coverage, and false-positive limitations remain?


## Selected Detection Problem

The project focuses on PowerShell Process Create activity where the same command line contains:

```text
powershell.exe
+
HTTP reference
+
IEX / Invoke-Expression
```

This behavior was selected after investigation of the frozen dataset rather than being treated as a universal definition of malicious PowerShell activity.

The v1 rule is therefore intentionally scoped to the combination of:

- Windows PowerShell process creation
- an HTTP reference in `CommandLine`
- `IEX` / Invoke-Expression usage


## ATT&CK Mapping

The project is associated with:

**MITRE ATT&CK T1059.001 — PowerShell**

This mapping describes the broader PowerShell execution technique.

The detection itself covers only the narrower HTTP + IEX behavior investigated and validated in this project.


## Primary Data Source

The primary research dataset is:

```text
Splunk Attack Data
T1059.001
atomic_red_team
windows-sysmon.log
```

The dataset contains Windows Sysmon Operational telemetry produced in a controlled attack-simulation environment.

The dataset is treated as labeled attack data, but this does not imply that every individual event in the file is malicious.


## In Scope

The following areas are included in the project:

- dataset provenance and integrity verification
- Splunk ingestion and parsing validation
- Sysmon Process Create telemetry
- process image analysis
- parent process analysis
- PowerShell command-line analysis
- dataset-specific behavior investigation
- detection hypothesis development
- SPL implementation
- Sigma representation
- known-positive validation
- controlled positive and negative validation
- tuning analysis
- coverage analysis
- telemetry dependency analysis
- ATT&CK mapping
- Sigma-to-Splunk conversion validation
- reproducibility documentation


## Out of Scope

The following are outside the validated v1 scope:

- detection of all PowerShell abuse
- complete coverage of MITRE ATT&CK T1059.001
- enterprise-scale SIEM architecture
- production deployment claims
- production false-positive rate claims
- precision or recall claims based on a representative enterprise population
- real malware execution on the validation host
- endpoint security bypass testing
- machine-learning or anomaly-detection claims
- public redistribution of the raw attack dataset


## Evidence Standard

Conclusions in this project distinguish between:

### Evidence

What the available telemetry directly shows.

Examples include:

- Sysmon Process Create fields
- PowerShell `CommandLine`
- `Image`
- `ParentImage`
- `ProcessGuid`
- observed event counts
- Defender Operational events

### Inference

An interpretation supported by the evidence but not directly proven by a single event.

### Unknown

A conclusion that cannot be established from the available telemetry.

For example, the absence of a Sysmon Process Create event does not by itself prove the exact internal stage at which endpoint prevention stopped an attempted activity.


## What the Dataset Can Support

The frozen dataset can support:

- investigation of observed Sysmon activity
- identification of PowerShell command-line behavior
- comparison of detection conditions
- known-positive testing for the defined HTTP + IEX event population
- analysis of coverage loss caused by candidate tuning conditions
- validation of event-set equivalence between SPL implementations


## What the Dataset Cannot Prove

The dataset alone cannot establish:

- production false-positive rates
- enterprise-wide prevalence of the detected behavior
- complete T1059.001 coverage
- malicious intent for every matching event
- behavior that is absent from the collected telemetry
- whether the same field mappings or detection query will work unchanged in another SIEM environment


## Success Criteria

The project is considered successful when:

1. The dataset source and integrity are documented.
2. Required telemetry and fields are understood.
3. A clear detection hypothesis is defined.
4. The detection runs against the frozen dataset.
5. Known-positive behavior is validated.
6. Controlled positive and negative tests are performed where feasible.
7. Tuning decisions are supported by evidence rather than lab-specific assumptions.
8. Coverage and telemetry limitations are explicitly documented.
9. The Sigma representation is actually converted and validated.
10. Another analyst can understand the detection logic, evidence, assumptions, and limitations from the repository.