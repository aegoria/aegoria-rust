# aegoria-rust

the log analysis engine for [aegoria](https://github.com/aegoria). it reads syslog and auth logs, turns each line into a structured event, looks for patterns across those events, and writes a json report with a risk score, an attack timeline and some recommendations.

it can run as a small http api or as a one off command line tool.

## what it looks for

- repeated failed logins from the same source (brute force, password spraying)
- privilege escalation, such as sudo to root or special privilege logons
- known offensive tools showing up in process names (`nmap`, `hydra`, `hashcat`, `nc` and a few others)
- unusual network behaviour
- combinations of the above, for example failed logins followed by an escalation for the same user

source addresses are checked against a small built in reputation list. the risk score is a weighted sum of what was found, capped at 100.

## getting started

you need a recent stable rust toolchain (the crate uses the 2024 edition).

```bash
git clone https://github.com/aegoria/aegoria-rust.git
cd aegoria-rust
cargo build
```

start the api:

```bash
cargo run
```

or produce a report from the sample logs without starting a server:

```bash
cargo run -- demo > report.json
```

you can also point it at any folder of log files with `cargo run -- path/to/logs`. in these command line modes, progress and log messages go to stderr, so stdout only contains the report.

## api

the server listens on `127.0.0.1:3000` by default.

| method | path | description |
| :-- | :-- | :-- |
| get | `/health` | basic service info |
| get | `/docs` | list of endpoints |
| post | `/scan` | read the configured logs and build a new report |
| get | `/report` | the most recent report |
| get | `/timeline` | the timeline from the most recent report |
| post | `/stream/start` | start following the logs as they grow |
| post | `/stream/stop` | stop following |

```bash
curl -X POST http://127.0.0.1:3000/scan
curl http://127.0.0.1:3000/report
```

## configuration

everything has a default, and each setting can be changed with an environment variable:

| variable | default |
| :-- | :-- |
| `AEGORIA_SYSLOG_PATH` | `/var/log/syslog` |
| `AEGORIA_AUTHLOG_PATH` | `/var/log/auth.log` |
| `AEGORIA_HOST` | `127.0.0.1` |
| `AEGORIA_PORT` | `3000` |
| `AEGORIA_MAX_SCAN_LINES` | `1000` |

the host defaults to loopback because the engine reads local system logs. only change it if you know who can reach the port.

## sample data

`testdata/` contains generated logs for linux, macos and windows, around 700 lines in total, with a few attack scenarios mixed into normal activity. the demo command and the dataset tests both use it. to regenerate it:

```bash
python scripts/generate_testdata.py
```

the generator uses a fixed seed, so the output is the same every time.

## tests and benchmarks

```bash
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo bench
```

on our machines the full pipeline handles 10,000 events in about 3 ms. treat that as a rough number, it depends heavily on the hardware.

## project layout

```
src/
  collector/     reads the log files
  parser/        turns lines into events
  analyzer/      pattern detection, correlation, timeline
  threat_intel/  ip reputation
  risk/          scoring
  reports/       report and recommendations
  streaming/     following logs live
  api/           http routes
  cli.rs         demo and folder scan commands
tests/           integration tests
benches/         benchmarks
testdata/        sample logs
scripts/         sample log generator
```

## limitations

the parsers only understand the log formats in `testdata/`. real systems vary a lot, so expect some lines to be skipped. the reputation list is static, and the engine has not been tested against large, long running log files.
