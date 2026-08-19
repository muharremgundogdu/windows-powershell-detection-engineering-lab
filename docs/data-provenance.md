# Dataset Provenance and Integrity

## Source

The detection research used a dataset from **Splunk Attack Data** associated with:

- MITRE ATT&CK technique: **T1059.001 — PowerShell**
- Environment: `attack_range`
- Dataset family: `atomic_red_team`
- Dataset path: `/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log`
- Attack-data test date: `2021-03-01`

The dataset contains Windows Sysmon telemetry used as the fixed attack-data source for this project.


## Local Artifact

The dataset is stored locally as:

`dataset/windows-sysmon.log`

File size:

`38,928,903 bytes`


## Integrity Verification

The SHA256 hash of the local dataset is:

```text
8F71B2A0EF81892551CD6A9AD115B8EC5C42D9F2071547B064C496511898C4E9
```

The hash was verified again after detection development and matched the original baseline value.

This confirms that the frozen dataset used during the project remained unchanged.


## Splunk Ingestion

The frozen dataset was ingested into Splunk using the following configuration:

- Index: `win_detection_lab`
- Sourcetype: `XmlWinEventLog`
- Source: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

Observed events in `win_detection_lab`:

`21,926`


## Dataset Handling

The attack dataset was kept frozen so that detection research, validation results, and coverage comparisons could be performed against a stable and reproducible baseline.

Controlled validation telemetry generated on the Windows test system was sent to a separate Splunk index:

`win_detection_validation`

This prevented locally generated validation events from being mixed with the original attack dataset and preserved clear data provenance between external attack data and controlled live test telemetry.


## Licensing and Redistribution

The upstream `splunk/attack_data` repository is licensed under the Apache License 2.0.

The raw `windows-sysmon.log` dataset is intentionally excluded from this project's Git repository.

This repository documents the upstream source, dataset path, integrity hash, and reproduction procedure instead of redistributing the raw dataset.

Users should obtain the dataset from the upstream Splunk Attack Data project and review the current upstream licensing terms before reuse or redistribution.

## Dataset Profile

The frozen dataset was profiled in Splunk after ingestion.

Observed time range, as displayed by Splunk in the lab environment:

```text
Earliest: 2021-03-01 22:52:47.382490
Latest:   2021-03-05 20:03:48.539331
```

Distinct Windows endpoint identities observed in the `Computer` field:

```text
3
```

Observed endpoint values:

- `win-dc-228.attackrange.local`
- `win-dc-725.attackrange.local`
- `win-dc-974.attackrange.local`

Distinct values observed in the `User` field:

```text
5
```

Observed values:

- `-`
- `ATTACKRANGE\Administrator`
- `NT AUTHORITY\LOCAL SERVICE`
- `NT AUTHORITY\NETWORK SERVICE`
- `NT AUTHORITY\SYSTEM`

The literal `-` value is recorded as observed and is not interpreted further without additional evidence.