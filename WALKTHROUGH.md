created, written and tested by **Anshuman Krishna YADAV** and **Orlando KODJO**.

## aegoria-rust walkthrough

the engine of aegoria: it reads log files and finds attacks in them. this is a short tour of how it works and where to look.

## 1. run it

```bash
cargo run -- demo --summary            # the bundled sample logs, a short summary
cargo run -- scan /var/log/auth.log    # your own files or folders
cargo run -- scan old.log --year 2014  # an old log without years in its lines
cargo run -- scan access.log --host web-01   # a log that does not say which machine it is from
journalctl -o json | cargo run -- scan -     # what another program writes
cargo run                              # the api on http://127.0.0.1:3000
cargo test                             # the tests
```

to run it together with the ai model and the dashboard, use `./aegoria up` from the [organization repo](https://github.com/aegoria/.github).

## 2. what it does, in one sentence

it turns log lines into **events**, finds suspicious behaviour in them with **rules**, and groups what belongs together into **incidents**, each one a whole attack.

```mermaid
flowchart LR
    lines[log lines] --> parser[parser]
    parser --> events[events]
    events --> rules[rules]
    rules --> findings[findings]
    findings --> group[grouping]
    group --> incidents[incidents]
    incidents --> report[report as json]
    intel[(list of bad addresses)] --> rules
```

## 3. one line, all the way through

take this line from `/var/log/auth.log`:

```
Mar 10 10:00:05 web-prod-01 sshd[501]: Accepted password for backup from 203.0.113.66 port 2222 ssh2
```

| step | file | what happens |
| :-- | :-- | :-- |
| read | `src/parser/log_parser.rs`, `header.rs` | the date, host and program are cut off the front. three date formats are understood |
| understand | `src/parser/auth_parser.rs` | "accepted password" means a login that worked, by `backup`, from `203.0.113.66` |
| event | `src/core/telemetry_event.rs` | all of that becomes one event with an id made from its content |
| rules | `src/detect/auth.rs` | that address failed 24 times just before. rule: **login after a brute force** |
| finding | `src/detect/finding.rs` | a finding: critical, att&ck T1078 valid accounts, with the login as proof |
| incident | `src/detect/incident.rs` | joined with the port scan and what came after into **host takeover on web-prod-01** |
| score | `src/risk/scoring_engine.rs` | the incident and the report get a score from 0 to 100 |
| report | `src/reports/report_builder.rs` | everything goes out as json, to the terminal or the api |

other logs look different but end as the same kind of event:

- a line of a web server goes through `src/parser/access.rs`. it does not say which machine wrote it, so `src/collector/hosts.rs` takes the name from the logs beside it.
- journald knows who wrote an entry, whatever name is on it. `src/parser/journal.rs` only lets a login, an account, a command or an address count when it comes from whoever can know it. for the logins of sshd that is root.
- auditd writes several lines for every program that was started. `src/parser/audit.rs` puts them together by their number, also when they arrive mixed or some are missing.

## 4. the rules

all rules live in `src/detect/`. each one has a name, a severity, an att&ck stage and technique, and advice on what to do.

| file | finds |
| :-- | :-- |
| `auth.rs` | brute force, password spraying, slow guessing, probing for account names, a login that works after an attack, a login from a listed address, risky sudo, a web server becoming another user, log entries in a false name |
| `web.rs` | scans of a website, attacks on known holes and whether the server answered, web shells, what the account of the web server runs |
| `commands.rs` | reverse shells, downloads run straight away, deleted logs and history, reading password hashes, new accounts, admin group changes, ssh keys, cron changes, a firewall turned off |
| `command_line.rs` | finds nothing itself. it takes a line apart into the programs it starts, also behind `sudo`, `sh -c`, pipes, loops and quotes, for the files around it |
| `tools.rs` | scanners, password crackers, exploit kits, raw network pipes |
| `network.rs` | port scans and traffic on ports that shells like to use, from firewall lines |
| `mitre.rs` | the names and stages of every att&ck technique used, following att&ck 20 |

**order matters.** rules see events in time order. someone who logs in and then mistypes a password is not an intruder. guessing *before* a login that works is.

**looking is not changing.** auditd logs every program, and most of them only look at the files these rules are about: `ls`, `stat`, the checks in cron. so `commands.rs` knows which programs show a file and which can change it, and that packages clean up rotated logs. its tests have an ordinary day of an administrator next to the commands of an attacker.

## 5. how findings become incidents

two findings belong to the same incident when they happen close together and share a host, or a source address.

one exception, learned from real logs: a server on the internet is guessed at by hundreds of strangers a day. when three or more strangers **only guessed** on the same host and day, they become one **background** incident instead of hundreds of attacks. it is at most medium and never scores above 30. one or two strangers stay incidents of their own, but they are at most medium too, since nobody got in. if one of them gets in, that becomes a real incident. strangers who only tried things on a website are treated the same way, and there a single one with fewer than five strange requests is background too.

| without this | with this |
| :-- | :-- |
| a real 2014 server log: 670 incidents | 34 incidents, 28 of them background |

## 6. the score

each finding closes part of the distance to 100, depending on how serious it is. the same rule firing again counts half as much each time. one critical finding is enough for a high score, but only several different ones reach the top.

## 7. ids that never change

every event, finding and incident gets an id computed from its content. so:

- scanning the same log twice gives the same ids
- an incident keeps its id while the attack is still growing
- the dashboard can tell what it already has, and never shows anything twice

the start of an attack is part of its id. in live mode a flood pushes that start out of the memory at some point, and every new line would make a new attack of the rest. so what was found earlier is handed on from one look to the next (`carry_on` in `src/detect/finding.rs`): the same activity that goes on is the same finding, only longer.

## 8. live mode

```bash
cargo run                                          # terminal 1
curl -X POST http://127.0.0.1:3000/stream/start    # terminal 2: follow the logs
python3 scripts/simulate_attack.py live            # writes a made up attack into a file
```

the stream follows the files as they grow, survives log rotation, and keeps the whole session in mind, so a slow attack is still seen from its first step.

## 9. the api

| method | path | gives |
| :-- | :-- | :-- |
| get | `/health` | whether it runs |
| post | `/scan` | a new report from the configured logs |
| get | `/report` | the latest report |
| get | `/incidents`, `/findings`, `/timeline` | parts of it |
| post | `/stream/start`, `/stream/stop` | follow the logs live |

only programs on the same machine get an answer. when the engine runs somewhere else, it and everyone who calls it share a secret, `AEGORIA_SERVICE_TOKEN`.

## 10. explaining it in one minute

1. logs are long and messy. an attack is a few lines spread over hours.
2. the parser turns every line into the same clean shape: an event.
3. rules, written for known attack patterns, look at the events in order and raise findings with proof.
4. findings that belong together become one incident, so a person reads one story, not forty alerts.
5. every step carries its att&ck technique, so anyone in security understands it.
6. it is rust because logs are big: 655,000 lines take about a second and a half.

## 11. files worth knowing

```
src/
  main.rs, cli.rs     the commands: demo, scan, serve
  engine.rs           ties it all together, and fixes years of old logs
  parser/             log lines to events
  core/               the event type and the risk score
  detect/             the rules, findings, incidents and att&ck names
  risk/               the score
  reports/            the json report and the advice
  api/                the http api
  streaming/          live mode
  threat_intel/       the list of known bad addresses
tests/dataset.rs      the sample logs, checked end to end
```
