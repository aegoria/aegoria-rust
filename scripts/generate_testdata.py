#!/usr/bin/env python3
"""generate the synthetic syslog dataset used by `cargo run -- demo` and the dataset tests.

every line follows "mon dd hh:mm:ss host process[pid]: message", the format both rust
parsers accept. each os folder mixes quiet background noise with one attack story so the
pipeline has something real to find. output is deterministic (fixed seed).

usage: python scripts/generate_testdata.py
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "testdata"
rng = random.Random(1337)

# documentation ranges (rfc 5737). they belong to nobody and the engine lists them by default
BAD = ["203.0.113.66", "198.51.100.23", "203.0.113.42", "192.0.2.100", "198.51.100.77"]
LAN = [f"10.0.{a}.{b}" for a in (4, 8, 12) for b in (11, 23, 37, 54, 76)]


def stamp(t: datetime) -> str:
    # syslog pads single digit days with a space, which is what %e would do
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S}"


class Log:
    def __init__(self, start: datetime) -> None:
        self.t = start
        self.lines: list[str] = []

    def tick(self, lo: int = 4, hi: int = 90) -> None:
        self.t += timedelta(seconds=rng.randint(lo, hi))

    def add(self, host: str, proc: str, msg: str, lo: int = 4, hi: int = 90) -> None:
        self.tick(lo, hi)
        pid = rng.randint(300, 32000)
        self.lines.append(f"{stamp(self.t)} {host} {proc}[{pid}]: {msg}")

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.lines) + "\n", encoding="ascii", newline="\n")


def linux() -> None:
    auth = Log(datetime(2026, 11, 28, 6, 0, 0))
    sys_ = Log(datetime(2026, 11, 28, 6, 0, 0))
    hosts = ["web-prod-01", "db-prod-02"]

    for _ in range(60):
        h = rng.choice(hosts)
        ip = rng.choice(LAN)
        auth.add(h, "sshd", f"Accepted publickey for deploy from {ip} port {rng.randint(40000, 60000)} ssh2")
        auth.add(h, "sshd", "pam_unix(sshd:session): session opened for user deploy by (uid=0)", 1, 3)
        sys_.add(h, "CRON", "(root) CMD (/usr/lib/php/sessionclean)")
        sys_.add(h, "systemd", rng.choice([
            "Started Daily apt download activities.",
            "Started Rotate log files.",
            "Finished Cleanup of Temporary Directories.",
        ]))

    # brute force burst from a listed address, then a foothold on the backup account
    for _ in range(24):
        user = rng.choice(["root", "admin", "backup", "postgres"])
        auth.add("web-prod-01", "sshd", f"Failed password for {user} from {BAD[0]} port {rng.randint(30000, 65000)} ssh2", 2, 9)
    for user in ["oracle", "test", "ubuntu", "git"]:
        auth.add("web-prod-01", "sshd", f"Invalid user {user} from {BAD[1]} port {rng.randint(30000, 65000)}", 3, 12)
    auth.add("web-prod-01", "sshd", f"Accepted password for backup from {BAD[0]} port 51122 ssh2", 20, 40)
    auth.add("web-prod-01", "sudo", "backup : TTY=pts/1 ; PWD=/home/backup ; USER=root ; COMMAND=/bin/bash", 30, 60)
    auth.add("web-prod-01", "sudo", "backup : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/apt install nmap", 20, 40)
    sys_.t = auth.t
    sys_.add("web-prod-01", "nmap", "Starting Nmap 7.94 scan of 10.0.8.0/24", 20, 40)
    sys_.add("web-prod-01", "hydra", "hydra v9.5 started against 10.0.8.23 ssh", 30, 90)
    sys_.add("web-prod-01", "kernel", "segfault in libc.so.6 error 4", 30, 90)

    for _ in range(25):
        h = rng.choice(hosts)
        sys_.add(h, "systemd", "Started Session of user deploy.")
        auth.add(h, "sshd", f"Accepted publickey for deploy from {rng.choice(LAN)} port {rng.randint(40000, 60000)} ssh2")

    auth.write(ROOT / "linux" / "auth.log")
    sys_.write(ROOT / "linux" / "syslog")


def macos() -> None:
    sec = Log(datetime(2026, 11, 29, 8, 30, 0))
    sys_ = Log(datetime(2026, 11, 29, 8, 30, 0))
    hosts = ["mbp-design-04", "mbp-eng-11"]

    for _ in range(55):
        h = rng.choice(hosts)
        sys_.add(h, "com.apple.xpc.launchd", "Service started: com.apple.mdworker.shared")
        sys_.add(h, "configd", "network changed: v4(en0:10.0.12.37) dns proxy", 2, 20)
        sec.add(h, "sshd", f"Accepted publickey for maya from {rng.choice(LAN)} port {rng.randint(40000, 60000)} ssh2")

    for _ in range(12):
        sec.add("mbp-eng-11", "sshd", f"Failed password for maya from {BAD[3]} port {rng.randint(30000, 65000)} ssh2", 3, 15)
    sec.add("mbp-eng-11", "sudo", "maya : TTY=ttys002 ; PWD=/Users/maya ; USER=root ; COMMAND=/usr/bin/dscl . -list /Users", 40, 90)
    sys_.t = sec.t
    sys_.add("mbp-eng-11", "john", "Loaded 14 hashes, crack session started", 30, 60)
    sys_.add("mbp-eng-11", "nc", "listening started on 0.0.0.0 4444", 30, 60)

    for _ in range(20):
        sys_.add(rng.choice(hosts), "softwareupdated", "Scan completed, no updates available")

    sec.write(ROOT / "macos" / "secure.log")
    sys_.write(ROOT / "macos" / "system.log")


def windows() -> None:
    # windows events forwarded to syslog (nxlog style) plus the windows openssh server
    sec = Log(datetime(2026, 11, 30, 9, 0, 0))
    sys_ = Log(datetime(2026, 11, 30, 9, 0, 0))
    hosts = ["WIN-DC01", "WIN-WS07", "WIN-WS12"]

    for _ in range(50):
        h = rng.choice(hosts)
        sec.add(h, "sshd", f"Accepted password for svc_backup from {rng.choice(LAN)} port {rng.randint(40000, 60000)} ssh2")
        sys_.add(h, "Service_Control_Manager", "The Windows Update service entered the running state.")
        sys_.add(h, "Microsoft-Windows-Winlogon", "User logon notification for customer experience program", 2, 20)

    for _ in range(18):
        user = rng.choice(["administrator", "svc_sql", "jdoe"])
        sec.add("WIN-DC01", "sshd", f"Failed password for {user} from {BAD[2]} port {rng.randint(30000, 65000)} ssh2", 2, 8)
    sec.add("WIN-DC01", "sshd", f"Failed password for jdoe from {BAD[4]} port 50331 ssh2", 5, 15)
    sec.add("WIN-DC01", "sudo", "jdoe : TTY=console ; PWD=C:/Users/jdoe ; USER=SYSTEM ; COMMAND=net localgroup administrators jdoe /add", 30, 60)
    sys_.t = sec.t
    sys_.add("WIN-WS07", "hashcat.exe", "Session started, cracking ntlm hashes from dump.txt", 40, 80)
    sys_.add("WIN-WS07", "powershell.exe", "Script block exec: IEX (New-Object Net.WebClient).DownloadString", 20, 40)
    sys_.add("WIN-WS12", "masscan.exe", "Starting masscan 1.3 scan of 10.0.0.0/16", 20, 40)

    for _ in range(20):
        sys_.add(rng.choice(hosts), "Microsoft-Windows-Kernel-General", "The system time was synchronized.")

    sec.write(ROOT / "windows" / "security.log")
    sys_.write(ROOT / "windows" / "system.log")


if __name__ == "__main__":
    linux()
    macos()
    windows()
    total = sum(len(p.read_text().splitlines()) for p in ROOT.rglob("*") if p.is_file())
    print(f"wrote {total} lines into {ROOT}")
