# Dataset 06 — Classic BSD-syslog auth.log. Teaches missing-year timestamp handling.

Format: auth. Fictional company: Meridian & Vale Consulting. All names, hosts, domains
(*.invalid reserved TLD) and IPs (RFC 5737 documentation ranges) are
synthetic; nothing here describes real people or systems.

## Exercises

### Q1

How many lines does the file contain?

### Q2

How many lines report a failed password?

### Q3

Which invalid users were targeted (sorted, comma-separated)?

### Q4

Which host emits the most lines (ties: alphabetical)?

### Q5

Classic syslog timestamps carry no year. Per docs/plan.md, which year must an importer assume for this fixture, and why?
