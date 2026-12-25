# Dataset 05 — RFC 5424 syslog. Teaches PRI decoding and structured timestamp handling.

Format: syslog. Fictional company: Meridian & Vale Consulting. All names, hosts, domains
(*.invalid reserved TLD) and IPs (RFC 5737 documentation ranges) are
synthetic; nothing here describes real people or systems.

## Exercises

### Q1

How many syslog lines does the file contain?

### Q2

How many lines carry severity 3 (err; sev = PRI mod 8)?

### Q3

Which applications appear (sorted, comma-separated)?

### Q4

How many lines have msgid FAILED_AUTH?

### Q5

Decode the PRI of the first line: what facility and severity?
