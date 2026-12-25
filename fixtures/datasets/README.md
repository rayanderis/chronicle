# fixtures/datasets — C09 synthetic training datasets

Ten fictional datasets for training the Chronicle evidence-timeline app. Generated deterministically by
`scripts/gen_c09_fixtures.py` (seed 20261218); verify with `python3 scripts/verify_c09.py`.

Every dataset directory contains: the data file(s), `exercises.md` (questions) and
`answer-key.json` (answers + machine-checkable facts). All names, hosts, domains
(*.invalid, RFC 6761 reserved) and IPs (RFC 5737 documentation ranges) are synthetic.

| Dataset | Format | Records | Purpose |
|---|---|---|---|
| 01-vpn-login-csv | csv | 120 | VPN login events, CSV. Teaches basic tabular filtering and counting. |
| 02-auth-events-jsonl | jsonl | 100 | Authentication events, JSON Lines. Teaches per-line JSON parsing. |
| 03-endpoint-events-json | json | 90 | Endpoint security events, nested JSON document. Teaches JSONPath-style queries. |
| 04-siem-export-xml | xml | 80 | SIEM export, XML. Teaches element/attribute parsing and escaping awareness. |
| 05-syslog-rfc5424 | syslog | 70 | RFC 5424 syslog. Teaches PRI decoding and structured timestamp handling. |
| 06-authlog-classic | auth | 80 | Classic BSD-syslog auth.log. Teaches missing-year timestamp handling. |
| 07-firewall-kernel-log | firewall | 75 | UFW-style kernel firewall log. Teaches key=value field extraction. |
| 08-web-access-combined | web | 85 | Apache combined log format. Teaches quoted-field parsing. |
| 09-tz-offset-mixed | jsonl | 60 | Mixed UTC offsets, JSON Lines. Feeds C04 normalisation exercises. |
| 10-malformed-boundary | csv | 47 | Malformed/boundary CSV. Feeds C03 parser-robustness exercises. |

Importer format coverage (plan.md section 5): csv (01, 10), jsonl (02, 09), json (03),
xml (04), syslog (05), auth (06), firewall (07), web (08).
