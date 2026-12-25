# Chronicle

**Reconstruct a security incident from log files on your own machine.** Chronicle combines events from different systems into a searchable UTC timeline. Follow a user or IP address across sources, record what you find, and export a case report with the evidence behind each finding.

[Try a guided investigation](docs/training-guide.md) · [View a sample PDF](docs/example-report/example-report.pdf) · [Browse the ten practice datasets](fixtures/datasets/README.md)

![Chronicle timeline showing synthetic authentication events and filters for actor, outcome and date](docs/images/timeline.png)

## Run locally

On Linux, use Go 1.22 or newer, GCC, Make and SQLite with FTS5. With Go already installed, these commands install the remaining build tools on Ubuntu or Debian and start Chronicle.

```sh
sudo apt-get install build-essential libsqlite3-dev
git clone https://github.com/rayanderis/chronicle.git
cd chronicle
make build
mkdir -p "$HOME/.local/share/chronicle"
./dist/chronicle -db "$HOME/.local/share/chronicle/chronicle.db"
```

Open [127.0.0.1:8765](http://127.0.0.1:8765). The Go server embeds the browser interface and links to system SQLite. Once the build tools are installed and the source is on disk, you can build and investigate offline.

## Your first case

1. In **Cases**, create a case called **VPN sign-ins**.
2. Open **Import**, select the case and enter the local path to [vpn-login.csv](fixtures/datasets/01-vpn-login-csv/vpn-login.csv). Run `realpath fixtures/datasets/01-vpn-login-csv/vpn-login.csv` from the project directory to get the full path.
3. In **Timeline**, filter the outcome to `failure`. Which account had the most failures? Check whether successful logins followed them before drawing a conclusion.
4. Add a case note and compare your results with the [answer key](fixtures/datasets/01-vpn-login-csv/answer-key.json). The sample has 120 sign-ins, including 18 failures.

## What you can investigate

| Stage | Capabilities |
| --- | --- |
| Import | CSV, JSON Lines, JSON, XML, syslog, authentication logs, firewall logs and web access logs. Preserve original files, detect duplicates and quarantine malformed input. |
| Explore | Search event text with SQLite FTS5, filter by time and actor, and inspect extracted entities and charts. |
| Assess | Recompute case correlations and review their supporting events, confidence and possible benign explanations. |
| Report | Export HTML, JSON, CSV or PDF. Review redactions and limitations before sharing. |

![Charts showing outcomes and activity by actor across synthetic datasets](docs/images/charts.png)

## Handling evidence

Use a trusted workstation. Chronicle listens on loopback and imports files by path with the server user's permissions. Keep it off public networks. Protect the database and the adjacent `evidence/` folder together. Redaction runs on export and can miss sensitive content. Review each report yourself.

## Development

Run `make fmt-check vet test` and `make test-race`. See [verification instructions](docs/final-verification.md) for the end-to-end audit, standalone package and performance checks. The [training guide](docs/training-guide.md) includes API examples and optional Airlock checksum verification.

[MIT license](LICENSE) · Copyright 2026 rayanderis
