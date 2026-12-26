## aegoria-rust

the detection engine of [aegoria](https://github.com/aegoria). it reads system logs, spots attacks in them, and groups what belongs together into incidents: who got in, from where, what they did next, and what to do about it.

new here? [WALKTHROUGH.md](WALKTHROUGH.md) explains it step by step, starting with how to run it. [list-of-features.md](list-of-features.md) lists everything it can do.

it runs as a small http api, follows logs live, or works as a one off command line tool.

```
$ aegoria-rust demo --summary
risk 100/100 (critical), 1290 events

[critical] host takeover on shop-01 from 203.0.113.50 (score 99)
  Dec 01 10:02 to 10:41 utc
  stages: reconnaissance > initial access > execution > persistence > privilege escalation > stealth > credential access
  - 10:02:01 web scan from 203.0.113.50 (T1595.003)
  - 10:02:25 web attacks from 203.0.113.50 were refused (T1595.002)
  - 10:16:44 web shell at /uploads/avatars/me.php on shop-01 (T1505.003)
  - 10:17:12 www-data ran commands on shop-01 (T1059.004)
  - 10:24:12 reverse shell on shop-01 by www-data (T1059.004)
  - 10:31:30 www-data became root on shop-01 (T1078.003)
  - 10:33:31 password hash access on shop-01 by root (T1003.008)
  - 10:35:30 new local account on shop-01 (T1136.001)
  - 10:35:31 new local account on shop-01 by root (T1136.001)
  - 10:38:10 support logged in on shop-01 from a listed address (T1078)
  - 10:41:52 log entries in the name of sshd on shop-01 (T1036)
  next: take the script off the server but keep a copy, and find out how it got there before the site goes back online
```

## getting started

you need a recent stable rust toolchain (the crate uses the 2024 edition).

```bash
cargo run -- demo --summary     # analyze the bundled sample logs
cargo run -- scan /var/log      # analyze your own files or folders, - for standard input
cargo run                       # start the api on 127.0.0.1:3000
```

without `--summary` the commands print the full report as json on stdout. everything else goes to stderr, also which three logs are the busiest and about how many events a day they bring. look at that before you follow a new one. the report has the numbers of every log under `logs`, in live mode for the last day.

## how it works

```mermaid
flowchart LR
    lines[log lines] --> events[events]
    events --> findings[findings]
    findings --> incidents[incidents]
    incidents --> report[report]
    intel[(reputation list)] --> events
```

an **event** is one parsed log line. a **finding** is one suspicious behaviour, mapped to a mitre att&ck technique, with the events that prove it. an **incident** is a set of findings that share a host or a source address and happened close together.

ids are derived from content, so scanning the same log twice gives the same ids, and an incident keeps its id while the attack is still growing.

### what it detects

| area | rules |
| :-- | :-- |
| logins | brute force, password spraying, slow brute force that stays under the radar, probing for account names |
| break ins | a login that succeeds after an attack, a login from a listed address |
| websites | scans, attacks on known holes and whether they got an answer, web shells, commands of the web server's account |
| privileges | sudo from a suspicious session, sudo by an account under attack, refused sudo, a web server that becomes another user |
| commands | reverse shells, downloads piped into a shell, log and history removal, password hash access, new accounts, admin group changes, ssh keys, cron changes, disabled firewalls |
| tools | scanners, password crackers, exploitation frameworks, raw network pipes |
| network | port scans and traffic on common shell ports, from firewall log lines |
| logs | entries that somebody made up in the name of another program, from journald |

order matters everywhere. a user who logs in and *then* mistypes a password is not an intruder, and ordinary sudo use is not a finding.

commands are read the way a shell reads them. what counts is which program is started and what it is told, not that a word stands somewhere in the line. `cat /etc/crontab`, `sudo usermod -aG docker bob` and a cleanup of rotated logs are an ordinary day.

### attacks on websites

every public website is asked for `/.env` and `/wp-login.php` all day, so asking alone is background. what counts is what came back:

- an answer says nothing when the page always answers that way, or when it is the page that the site shows for everything it does not know. redirects and empty answers do not count either.
- a script among the uploads, or a page that takes commands such as `?cmd=id`, is a **web shell** when it answers and nobody else uses it.
- with auditd, the engine also sees what the account of the web server runs. a shop makes small pictures out of big ones, it does not ask `whoami`. when such a command starts within three seconds of a strange request, the finding names the address that sent it.

what that means for the public logs of two real sites: 111 days of [secrepo.com](https://www.secrepo.com) (195,862 requests) are 52 incidents of background and 31 of medium severity, one day of [an online shop](https://doi.org/10.5281/zenodo.18895701) (178,939 requests) is a single one of background, and none of them says that something got through.

### the risk score

each finding closes part of the distance to 100, depending on its severity. repeats of the same rule count half as much each time. one critical finding is enough for a high score, but only several different ones push it to the top.

### log formats

classic syslog (`Mar 10 10:00:00 host proc[1]: ...`), iso timestamps (current debian, ubuntu and `journalctl -o short-iso`), and rfc 5424. rsyslog's `message repeated n times` is unfolded.

an entry that is in several logs counts once, so three typos stay three.

**journald**, as `journalctl -o json` prints it. debian 12, fedora and others have no `/var/log/syslog` any more, there it is the only place for logins and sudo:

```bash
journalctl -o json --since yesterday | aegoria-rust scan - --summary
```

it is the better source on other systems too. a syslog file cannot tell who wrote a line, and with `logger -t sshd` anybody on the machine can make up a login or blame an address. journald notes the user behind every entry, and nobody can choose that. so a login, a new account or an address only counts when root wrote it, sudo and su only when the program is in a folder of the system, and the kernel only when it was the kernel. an entry with a false name is shown as what it is, and its copy in a syslog file does not count either.

for sudo and su this is weaker. whoever may open a namespace of their own, which many systems allow everybody, can put a program of theirs into that folder and write any name into the text. so the line of an entry that is not root's shows the number of its user, to compare.

**auditd**, as `/var/log/audit/audit.log` or sent to syslog. it is read for one thing, the programs that were started, because what somebody types into a shell is in no other log. logins and sudo are left to the logs of sshd and sudo, so nothing counts twice. the kernel only notes programs when a rule asks for it, for example in `/etc/audit/rules.d/programs.rules`:

```
-a always,exit -F arch=b64 -S execve -k programs
```

**access logs** of nginx and apache, in the common and the combined format, as a file or sent to syslog. a request is read the way the server understood it, so `%2e%2e/` is `../`. two things they do not say:

- **the machine.** a file that names none belongs to the one machine that the logs in the same folder name, or those in the next folder up. when they name several, it is this one. `AEGORIA_LOG_HOST`, or `--host` on the command line, settles it.
- **who is behind a proxy.** the address is the one that connected. behind a load balancer that is always the same, until the web server is told to trust it (`real_ip` in nginx, `mod_remoteip` in apache).

## api

| method | path | description |
| :-- | :-- | :-- |
| get | `/health` | service and stream status |
| get | `/docs` | list of endpoints |
| post | `/scan` | read the configured logs and build a new report |
| get | `/report` | the latest report |
| get | `/incidents`, `/findings`, `/timeline` | parts of the latest report |
| post | `/stream/start`, `/stream/stop` | follow the logs as they grow |
| get | `/stream/status` | whether a stream is running |

`GET /report?after=<version>&wait=25` waits until there is a report newer than the one you have, and answers 204 if there is none in time. the version is in the `x-report-version` header.

a scan that cannot read any log answers 503. an empty report would look like an all clear. when only some are missing, they are listed under `unreadable` in the answer.

## live mode

```bash
export AEGORIA_SYSLOG_PATH=live/syslog AEGORIA_AUTHLOG_PATH=live/auth.log
cargo run                                              # terminal 1
curl -X POST http://127.0.0.1:3000/stream/start        # terminal 2
python3 scripts/simulate_attack.py live
curl -s http://127.0.0.1:3000/incidents
```

the simulator only writes text to the two files, it does not attack anything. the stream survives log rotation and looks at the whole session at once, so a slow attack is still seen from its first step.

on a busy machine the session is the last 20,000 events of each kind of log that could matter, and 5,000 of the routine around them. an attack that is bigger than that stays one incident with its beginning and its id. only its numbers are then a minimum, because nobody can say any more which of the old attempts were counted already.

## configuration

| variable | default | |
| :-- | :-- | :-- |
| `AEGORIA_SYSLOG_PATH` | `/var/log/syslog` | |
| `AEGORIA_AUTHLOG_PATH` | `/var/log/auth.log` | |
| `AEGORIA_EXTRA_LOGS` | none | more files, with commas between them, such as `/var/log/nginx/access.log,/var/log/audit/audit.log` |
| `AEGORIA_LOG_HOST` | worked out | the machine of logs that name none, see [log formats](#log-formats) |
| `AEGORIA_HOST` | `127.0.0.1` | |
| `AEGORIA_PORT` | `3000` | |
| `AEGORIA_MAX_SCAN_LINES` | `20000` | newest lines read per file, 0 for all |
| `AEGORIA_INTEL_FILE` | none | list of bad addresses, see [intel.example.txt](intel.example.txt) |
| `AEGORIA_SERVICE_TOKEN` | none | what callers have to send, at least 16 characters |

### who can call it

out of the box, only programs on the same machine. a web page in that machine's browser does not count as one: requests that carry a foreign `Origin` or `Host` are refused.

to let other machines or containers in, set `AEGORIA_SERVICE_TOKEN` to a long random value, the same one for the engine, the ai service and the dashboard. from then on everything but `/health` needs it:

```bash
curl -H "Authorization: Bearer $AEGORIA_SERVICE_TOKEN" http://127.0.0.1:3000/incidents
```

without a token the engine refuses to listen on anything but localhost, and says why.

only documentation ranges are listed out of the box, because the sample logs use them. for real use, point `AEGORIA_INTEL_FILE` at a blocklist you trust. most public ones load without changes.

## development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo bench
```

on an apple silicon laptop, 100,000 log lines take about a quarter of a second from text to report.

```
src/
  parser/        log lines to events
  threat_intel/  address reputation
  detect/        the rules, findings and incidents
  analyzer/      overview counts and the timeline
  core/          shared types and the risk score
  reports/       the report
  engine.rs      ties the steps together, used by everything below
  streaming/     following logs live
  api/           http routes
  cli.rs         commands
testdata/        sample logs, made by scripts/generate_testdata.py
```

to add a rule, define a `Rule` in the matching file under `src/detect/`, return findings from its `detect` function, and add the technique to `mitre.rs` if it is new.

## limitations

- only text logs are read. windows event logs have to be forwarded as syslog.
- timestamps without a timezone are taken as utc.
- rules look for known patterns. an attacker who avoids them, or who edits the logs first, will not be seen.
- access logs do not hold what is sent in a form. attacks in there, and guessing at the login page of a website, are not noticed.
