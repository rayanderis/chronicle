# Verifying Chronicle

Run from the repository root on Linux. The audit needs Bash or sh, curl, Python 3 and GNU coreutils. It starts temporary loopback servers and keeps local evidence under `docs/evidence/` and a temporary directory printed at exit.

```sh
make fmt-check vet build
python3 scripts/verify_c09.py
scripts/smoke.sh
scripts/audit.sh
scripts/package_standalone.sh
scripts/standalone_smoke.sh
make test
make test-race
```

Run the performance tests on an idle machine. The short Go suite skips the timed correlation test. Use `make bench` separately for the large workload.

## Interpreting the original benchmarks

During development two runs missed targets. Search p95 reached 123.1 ms against a 100 ms target, and correlating 100,000 events took 31.107 seconds against a 30 second target. Two subsequent runs on an idle host passed all ten checks. Peak import memory was about 1,470–1,476 MiB against a 1,536 MiB budget. These historical measurements apply to the original development environment. Repeat them on your own hardware before planning a large import.
