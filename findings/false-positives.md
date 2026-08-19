# False-Positive Analysis

## Potential Benign Contexts

The PowerShell HTTP + IEX pattern is suspicious but is not inherently malicious.

Potential legitimate contexts may include administrative automation, internal deployment tooling, configuration-management workflows, internally maintained PowerShell scripts, and authorized security testing.

## Evidence Boundary

This project does not contain a representative enterprise benign population.

Therefore, the project does not claim a measured production false-positive rate, precision, or recall.

The controlled localhost validation demonstrated that benign content can reproduce the same high-level HTTP + IEX pattern. However, this controlled lab activity is not treated as representative enterprise false-positive evidence.

## Tuning Decisions

No exclusions were added for lab-specific values such as:

- `127.0.0.1`
- the local validation user
- local validation paths

These values describe the validation environment rather than demonstrated production false positives. Excluding them would overfit the detection to the lab.

`ParentImage` was also not made mandatory because the known-positive population contained:

```text
cmd.exe        = 12
powershell.exe = 10