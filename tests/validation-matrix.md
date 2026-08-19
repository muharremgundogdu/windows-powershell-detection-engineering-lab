# Detection Validation Matrix

## Purpose

This matrix summarizes the validation cases used for the PowerShell HTTP + IEX detection.

The v1 detection requires all of the following conditions in the same Process Create event:

```text
Sysmon Event ID 1
AND
powershell.exe
AND
HTTP reference in CommandLine
AND
IEX in CommandLine
```

The purpose of the matrix is to distinguish:

- known-positive dataset validation
- individual condition tests
- combined-condition validation
- telemetry-availability behavior
- endpoint prevention observations

---

## Validation Matrix

| ID | Validation Case | HTTP | IEX | Required Process Create Telemetry | Expected Rule Behavior | Evidence / Observation | Result |
|---|---|---:|---:|---|---|---|---|
| V-01 | Frozen dataset known-positive set | Yes | Yes | Yes | Match | 22 defined HTTP + IEX events matched | Pass |
| V-02 | HTTP without IEX | Yes | No | Yes | No match | Sysmon Process Create event contained HTTP retrieval but no IEX | Pass |
| V-03 | IEX without HTTP | No | Yes | Yes | No match | Controlled PowerShell event contained IEX but no HTTP reference | Pass |
| V-04 | Controlled HTTP + IEX | Yes | Yes | Yes | Match | Sysmon event reached Splunk and the detection matched | Pass |
| V-05 | Defender-blocked CMD-launched HTTP + IEX attempt | Yes | Yes | Expected PowerShell Event ID 1 not observed | Rule cannot evaluate missing Process Create telemetry | Defender Event IDs 1116 and 1117 observed; expected PowerShell Sysmon Event ID 1 not observed in investigated time window | Telemetry limitation observed |
| V-06 | Original SPL vs Sigma-derived SPL | Yes | Yes | Yes | Same event set | 22 original matches, 22 Sigma-derived matches, 0 ProcessGuid mismatches | Pass |

---

# Detailed Cases

## V-01 — Frozen Dataset Known-Positive Validation

### Objective

Determine whether the candidate rule matches the defined HTTP + IEX population discovered during dataset research.

### Input Population

```text
22 known-positive HTTP + IEX PowerShell Process Create events
```

### Expected

```text
22 matches
```

### Observed

```text
Known-positive events: 22
Detection matches:     22
Observed coverage:     22 / 22
```

### Result

```text
PASS
```

### Boundary

This result applies only to the project's defined HTTP + IEX known-positive population.

It does not represent:

- complete PowerShell abuse coverage
- complete T1059.001 coverage
- production recall

---

## V-02 — HTTP Without IEX

### Objective

Verify that HTTP-related PowerShell activity alone does not satisfy the complete detection condition.

### Controlled Behavior

```text
PowerShell
+
HTTP DownloadString
+
No IEX
```

A Sysmon Process Create event was observed for this controlled behavior.

Verified timestamp:

```text
21:37:13
```

### Conditions

```text
PowerShell = Yes
HTTP       = Yes
IEX        = No
```

### Expected Rule Behavior

```text
No match
```

### Reason

The rule requires:

```text
HTTP
AND
IEX
```

in the same Process Create event.

This event did not contain the required IEX condition.

### Result

```text
PASS
```

This validates the rule boundary for an HTTP-only Process Create event.

---

## V-03 — IEX Without HTTP

### Objective

Verify that IEX usage alone does not satisfy the complete detection condition.

### Controlled Behavior

```text
PowerShell
+
IEX on benign local content
+
No HTTP reference
```

### Conditions

```text
PowerShell = Yes
HTTP       = No
IEX        = Yes
```

### Expected Rule Behavior

```text
No match
```

### Reason

The rule requires both:

```text
HTTP
AND
IEX
```

in the same event.

The controlled event did not contain the required HTTP condition.

### Result

```text
PASS
```

No exact timestamp is assigned in this document because the retained project evidence does not support one with sufficient confidence.

---

## V-04 — Controlled HTTP + IEX

### Objective

Verify that the combined behavior matches when the required Process Create telemetry exists.

### Controlled Behavior

```text
PowerShell
+
HTTP retrieval
+
IEX
```

### Conditions

```text
PowerShell        = Yes
HTTP              = Yes
IEX               = Yes
Sysmon visibility = Yes
Splunk visibility = Yes
```

### Expected Rule Behavior

```text
Match
```

### Observed

```text
Detection match = Yes
```

### Result

```text
PASS
```

This demonstrates that the rule can identify the intended combined behavior on controlled live telemetry when the required Process Create event is generated and delivered to Splunk.

---

## V-05 — Defender-Blocked CMD-Launched HTTP + IEX Attempt

### Objective

Evaluate what happens when endpoint prevention observes the attempted behavior but the Process Create telemetry required by the rule is not observed.

### Attempted Behavior

```text
cmd.exe
    ↓
powershell.exe
    ↓
HTTP + IEX
```

### Microsoft Defender Evidence

Observed:

```text
Event ID 1116
→ Detection

Event ID 1117
→ Remediation
```

Threat name:

```text
Trojan:Win32/PShellDlr.SA
```

### Sysmon Evidence

Within the investigated time window, the expected:

```text
powershell.exe + HTTP + IEX
```

Sysmon Event ID 1 record was not observed.

### Expected Rule Behavior

A Sysmon Event ID 1 detection cannot evaluate a Process Create event that is not present in the telemetry available to Splunk.

### Result

```text
TELEMETRY LIMITATION OBSERVED
```

This is not classified as a normal rule false negative because the required Process Create telemetry was not observed.

The evidence supports only the following conclusion:

> Defender detection and remediation telemetry was observed, while the expected PowerShell Sysmon Process Create event was not observed in the investigated time window.

The project does not claim the exact internal prevention stage.

---

## V-06 — Sigma-to-Splunk Event-Set Equivalence

### Objective

Determine whether the Sigma-derived implementation selects the same known-positive processes as the original SPL implementation.

### Comparison Key

```text
ProcessGuid
```

### Results

```text
Compared processes:        22
Original SPL matches:      22
Sigma-derived matches:     22
Mismatched ProcessGuids:    0
```

### Result

```text
PASS
```

For the frozen dataset, the original implementation and the environment-adapted Sigma-derived implementation matched the same 22 PowerShell process instances.

This provides stronger evidence than comparing aggregate counts alone.

---

# Validation Interpretation

The validation evidence supports the following rule behavior:

```text
HTTP only
→ insufficient

IEX only
→ insufficient

HTTP + IEX with required Process Create telemetry
→ match

Required Process Create telemetry absent
→ rule has no event to evaluate
```

This distinction is important because:

```text
detection logic failure
```

and:

```text
telemetry visibility failure
```

are separate failure modes.

---

# Validation Status Summary

```text
Known-positive validation        PASS
HTTP-only condition isolation    PASS
IEX-only condition isolation     PASS
Controlled HTTP + IEX            PASS
Telemetry dependency             OBSERVED
Sigma event-set equivalence      PASS
```

The v1 detection is therefore considered validated for the project's defined scope:

```text
Windows PowerShell Process Create
+
HTTP reference
+
IEX usage
```

This validation does not establish production false-positive performance or comprehensive PowerShell abuse coverage.