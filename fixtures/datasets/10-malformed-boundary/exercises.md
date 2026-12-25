# Dataset 10 — Malformed/boundary CSV. Feeds C03 parser-robustness exercises.

Format: csv. Fictional company: Meridian & Vale Consulting. All names, hosts, domains
(*.invalid reserved TLD) and IPs (RFC 5737 documentation ranges) are
synthetic; nothing here describes real people or systems.

## Exercises

### Q1

How many physical lines does the file contain?

### Q2

How many rows pass structural validation (exactly 6 columns, non-empty user, result in success/failure)? Note: the duplicate rows are structurally valid, so they count here.

### Q3

How many rows fail structural validation (empty user, extra column, truncated tail)?

### Q4

How many duplicate rows were injected beyond the first occurrence? (Identical after field parsing; their line endings differ, which is part of the exercise.)

### Q5

Name the two byte-level encoding quirks a robust parser must survive in this file.
