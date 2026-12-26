// the att&ck techniques our rules map to, as of att&ck 20. tactics are listed in kill chain order

pub const TACTICS: &[&str] = &[
    "reconnaissance",
    "resource development",
    "initial access",
    "execution",
    "persistence",
    "privilege escalation",
    "stealth",
    "defense impairment",
    "credential access",
    "discovery",
    "lateral movement",
    "collection",
    "command and control",
    "exfiltration",
    "impact",
];

const TECHNIQUES: &[(&str, &str)] = &[
    ("T1003.008", "/etc/passwd and /etc/shadow"),
    ("T1036", "masquerading"),
    ("T1046", "network service discovery"),
    ("T1053.003", "scheduled task: cron"),
    ("T1059", "command and scripting interpreter"),
    ("T1059.001", "powershell"),
    ("T1059.004", "unix shell"),
    ("T1070.003", "clear command history"),
    ("T1078", "valid accounts"),
    ("T1078.003", "local accounts"),
    ("T1098", "account manipulation"),
    ("T1098.004", "ssh authorized keys"),
    ("T1105", "ingress tool transfer"),
    ("T1110", "brute force"),
    ("T1110.001", "password guessing"),
    ("T1110.002", "password cracking"),
    ("T1110.003", "password spraying"),
    ("T1136.001", "create local account"),
    ("T1190", "exploit public facing application"),
    ("T1505.003", "web shell"),
    ("T1548.003", "sudo and sudo caching"),
    ("T1571", "non standard port"),
    ("T1589", "gather victim identity information"),
    ("T1595", "active scanning"),
    ("T1595.002", "vulnerability scanning"),
    ("T1595.003", "wordlist scanning"),
    ("T1685.006", "clear linux or mac system logs"),
    ("T1686", "disable or modify system firewall"),
];

pub fn technique_name(id: &str) -> &'static str {
    TECHNIQUES.iter().find(|(known, _)| *known == id).map_or("unknown technique", |(_, name)| name)
}

pub fn tactic_rank(tactic: &str) -> usize {
    TACTICS.iter().position(|t| *t == tactic).unwrap_or(TACTICS.len())
}
