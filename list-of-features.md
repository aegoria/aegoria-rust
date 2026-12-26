## list of features

everything the detection engine does, grouped by topic. for how it works step by step, see [WALKTHROUGH.md](WALKTHROUGH.md).

## reading logs

- reads syslog and auth logs, from files or whole folders
- understands three timestamp styles: classic syslog (`Mar 10 10:00:00`), iso (current debian, ubuntu and `journalctl -o short-iso`) and rfc 5424
- unfolds rsyslog's "message repeated n times" lines, so repeats still count
- reads access logs of nginx and apache, with the names of virtual hosts in front or without, as files or through syslog
- undoes the encodings in web addresses, so a request reads the way the server understood it
- reads which programs were started, by whom and with which arguments, from auditd
- reads journald's json, and notices entries in the name of sshd or sudo that somebody else wrote
- an entry that is in several logs counts once
- works out which machine a log is from when its lines do not say it, or takes the name you give with `--host`
- `--year` sets the year for old logs whose lines do not say it
- reads the newest 20,000 lines of each file by default, or all of them if you ask
- when a report has to be cut short, successful logins are always kept, because they are the lines an investigation needs most
- about a quarter of a second for 100,000 lines on a recent laptop

## the 30 rules

### logins

- brute force: many failed passwords from one address
- password spraying: a few tries each on many accounts
- slow brute force: guessing spread out to stay under the usual limits
- account enumeration: probing which account names exist
- a login that worked right after a brute force
- a login from an address on your blocklist
- a web server account turning into another user or getting a shell through sudo, which usually means a web shell

### websites

- scans: an address that asks for twenty pages it cannot have, or a tool that says its name
- attacks on known holes, such as path traversal, sql and command injection, and the search for secrets
- the same when the server gave something away, which is compared with what the page always answers
- web shells: a script among the uploads or a page that takes commands, used by one address only
- commands and shells of the web server's account, from auditd, with the address that asked for them

### privileges

- sudo used from a session that started suspiciously
- sudo used by an account that is under attack
- refused sudo attempts

### commands

- reverse shells
- downloading something and running it straight away, on linux and in powershell
- removing logs or shell history
- reading password hash files
- new accounts, and accounts added to an admin group
- new ssh keys
- cron changes
- turning off the firewall
- looking at these files, or cleaning up old logs, is not a finding

### tools

- scanners such as nmap, masscan and rustscan
- web attack tools such as nikto, gobuster, ffuf and sqlmap
- password crackers such as hydra, john and hashcat
- exploitation frameworks such as metasploit
- raw network pipes and tunnels such as netcat, socat and chisel

### network

- port scans, from firewall log lines
- traffic on ports that shells often use

### logs

- entries that somebody made up in the name of sshd, sudo or the kernel, from journald

order matters in every rule. someone who logs in and then mistypes a password is not an intruder, and ordinary sudo use is not a finding.

## from findings to incidents

- every finding has a severity, a [mitre att&ck](https://attack.mitre.org) technique and the exact log lines that prove it
- findings that share a host or an address and happen close together become one incident
- each incident gets a readable title, like "host takeover on web-prod-01 from 203.0.113.66"
- it lists the stages the attack reached, the hosts, addresses and accounts involved, and advice on what to do first
- strangers who only guessed are never more than medium. three or more of them on the same host and day become one background incident that never scores above 30
- if one of those strangers does get in, that becomes a real incident of its own

## the risk score

- every report gets a score out of 100
- each finding closes part of the gap to 100, depending on how serious it is
- repeats of the same rule count less each time, so one noisy rule cannot max out the score
- one critical finding gives a high score, but only several different ones reach the top

## same input, same result

- events, findings and incidents get ids worked out from their content
- reading the same log twice gives exactly the same ids
- an incident keeps its id while the attack is still growing, so the dashboard updates it instead of adding a new one

## ways to run it

### command line

- `aegoria-rust demo --summary` analyzes the bundled sample logs
- `aegoria-rust scan /var/log` analyzes your own files or folders
- `journalctl -o json | aegoria-rust scan -` analyzes what another program writes
- without `--summary` you get the full report as json, ready for other tools

### http api

- `POST /scan` builds a new report, and `GET /report` returns the latest one
- `GET /incidents`, `/findings` and `/timeline` return parts of it
- `GET /report?after=<version>&wait=25` waits for a newer report, so clients do not have to poll
- a scan that cannot read any log answers with an error instead of an empty report that would look like an all clear, and one that misses some of them says which

### live mode

- `POST /stream/start` follows the logs as they grow
- it keeps going when log files are rotated
- it looks at the whole session at once, so a slow attack is still seen from its first step
- an attack that is bigger than the memory of the session stays one incident
- every report says how many lines and events each log brought and about how many events a day that is, so one that floods the others can be found
- `scripts/simulate_attack.py` writes a harmless fake attack into the log files to try it out

## threat intelligence

- `AEGORIA_INTEL_FILE` loads a list of bad addresses
- most public blocklists load without any changes
- out of the box it only lists documentation addresses, the ones the sample logs use

## safety

- the api only answers this machine, and not the web pages open in its browser. with `AEGORIA_SERVICE_TOKEN` it answers whoever sends the token, and it refuses to listen to other machines without one
- a setting that makes no sense stops the engine at the start and is named, instead of being replaced by a default
- the simulator only writes text, it never attacks anything
- log lines are written by strangers, so the engine does not trust them: terminal codes and invisible characters are written out instead of passed on, lines are cut at 64 kb, and a forged repeat count cannot hide an attack
- somebody flooding a log with made up names or long lines neither slows the engine down nor makes the report too big for the dashboard. the most severe findings are kept, and the report says how many were left out

## development

- unit tests, api tests, and an end to end test on the sample logs that checks every planted attack is found and nothing else, run on every pull request
- clippy with warnings treated as errors, and rustfmt
- benchmarks with `cargo bench`
- adding a rule means one `Rule` in `src/detect/`, a `detect` function, and a technique in `mitre.rs` if it is new
