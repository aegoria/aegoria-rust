<div align="center">

# aegoria-rust

**the telemetry engine of [aegoria](https://github.com/aegoria)**

raw system logs in, a structured, scored security report out.

![rust](https://img.shields.io/badge/rust-2024%20edition-141412?style=flat-square&labelColor=0b0b0a)
![axum](https://img.shields.io/badge/api-axum%20%2F%20tokio-141412?style=flat-square&labelColor=0b0b0a)
![speed](https://img.shields.io/badge/10k%20events-~3%20ms-e0623a?style=flat-square&labelColor=0b0b0a)
![port](https://img.shields.io/badge/port-3000-141412?style=flat-square&labelColor=0b0b0a)

</div>

---

## what it does

instead of digging through thousands of log lines by hand, the engine collects them, turns each line into a typed event, looks for attack patterns across events and writes one report that says what happened, how risky it is and what to do next.

```mermaid
flowchart LR
    a[(syslog<br/>auth.log)] --> b[collector] --> c[parser] --> d[telemetry<br/>events]
    d --> e[threat intel] --> f[behavior<br/>engine] --> g[correlation] --> h[risk score]
    h --> i[report builder]
    i --> j{{api :3000}}
    i --> k{{cli / json}}
```

| stage | what happens |
| :-- | :-- |
| **collect** | reads syslog and auth logs, live or from a directory |
| **parse** | normalizes every line into one `TelemetryEvent` shape, never panics on odd input |
| **enrich** | tags known bad source addresses |
| **detect** | failed login bursts, privilege escalation, offensive tools (`nmap`, `hydra`, `hashcat`...), abnormal network use |
| **correlate** | links events into stories, like failed logins followed by an escalation for the same user |
| **score** | weighted 0 to 100 risk score with a level from low to critical |
| **report** | timeline, threats, event mix, top sources and recommendations as json |

---

## quick start

```bash
git clone https://github.com/aegoria/aegoria-rust.git
cd aegoria-rust
cargo build
cargo run            # api on http://127.0.0.1:3000
cargo run -- demo    # one shot report over the bundled dataset, json on stdout
cargo run -- ./logs  # one shot report over any directory of log files
```

in cli mode the banner, progress and logs go to stderr and stdout carries only the report json, so it pipes cleanly:

```bash
cargo run -q -- demo > report.json
```

---

## api

| method | path | returns |
| :-: | :-- | :-- |
| `get` | `/health` | status, service name, version, runtime |
| `get` | `/docs` | this table as json |
| `post` | `/scan` | runs the full pipeline over the configured logs |
| `get` | `/report` | the latest security report |
| `get` | `/timeline` | the latest attack timeline |
| `post` | `/stream/start` | starts tailing the logs in real time |
| `post` | `/stream/stop` | stops tailing |

```bash
curl -s -X POST http://127.0.0.1:3000/scan
curl -s http://127.0.0.1:3000/report | jq '.risk_score, .risk_level'
```

---

## configuration

every setting has a default; override any of them with an environment variable.

| variable | default | meaning |
| :-- | :-- | :-- |
| `AEGORIA_SYSLOG_PATH` | `/var/log/syslog` | system log to read |
| `AEGORIA_AUTHLOG_PATH` | `/var/log/auth.log` | auth log to read |
| `AEGORIA_HOST` | `127.0.0.1` | bind address. loopback on purpose: the engine reads local logs |
| `AEGORIA_PORT` | `3000` | api port |
| `AEGORIA_MAX_SCAN_LINES` | `1000` | most lines read per file in one scan |

---

## the report

<details>
<summary>shape of <code>/report</code> and <code>demo</code> output</summary>

```json
{
  "timestamp": "2026-12-03T18:31:57Z",
  "system_health": { "...": "..." },
  "risk_score": 100,
  "risk_level": "critical",
  "events_processed": 717,
  "detected_threats": {
    "failed_login_bursts": 3,
    "privilege_escalations": 4,
    "suspicious_processes": ["hashcat.exe", "hydra", "nmap"],
    "network_anomalies": []
  },
  "attack_timeline": { "events": [{ "timestamp": "...", "event_type": "authentication", "severity": "high", "hostname": "web-prod-01" }] },
  "correlation_findings": ["possible account compromise: failed logins then escalation by jdoe"],
  "event_distribution": { "authentication": 250 },
  "threat_tags_summary": ["brute_force", "privilege_escalation"],
  "recommendations": ["3 login burst(s) detected. consider ip-based rate limiting or firewall rules."],
  "pipeline_metrics": { "events_per_second": 210000, "pipeline_latency_ms": 3 }
}
```

</details>

---

## synthetic dataset

`testdata/` holds a deterministic dataset in the formats the parsers read, so the demo and the dataset tests need no live logs.

| folder | files | lines | contains |
| :-- | :-- | --: | :-- |
| `linux/` | `auth.log`, `syslog` | 324 | ssh brute force, sudo escalation, recon tools |
| `macos/` | `secure.log`, `system.log` | 200 | login bursts, admin escalation, normal operations |
| `windows/` | `security.log`, `system.log` | 193 | password spraying, privilege logons, offensive tooling |

regenerate it with `python scripts/generate_testdata.py` (fixed seed, same output every time).

---

## develop

```bash
cargo test                                   # unit, pipeline and dataset tests
cargo test --test dataset_pipeline_test      # dataset tests only
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt
cargo bench                                  # criterion benchmarks
```

| benchmark | time |
| :-- | --: |
| full pipeline, 10k events | ~3 ms |
| analysis only | ~0.28 ms |
| threat enrichment | ~1.6 ms |

---

## layout

```
src/
  core/          telemetry event, log source and risk types
  collector/     syslog and auth log readers
  parser/        line parsers
  analyzer/      behavior engine, anomaly patterns, correlation, timeline
  threat_intel/  ip reputation and enrichment
  risk/          scoring engine
  reports/       report builder and recommendations
  streaming/     live log tailing
  api/           axum routes and server
  utils/         config and time helpers
  cli.rs         demo and directory scan commands
tests/           pipeline and dataset tests
benches/         criterion benchmarks
testdata/        synthetic logs
scripts/         dataset generator
```

---

## where it fits

the [ai-model](https://github.com/aegoria/ai-model) orchestrator calls `/scan` and `/report`, or runs `aegoria-rust demo` directly when the api is not up, then sends the report on for ai analysis and into the [dashboard](https://github.com/aegoria/aegoria-monitoring-dashboard).
