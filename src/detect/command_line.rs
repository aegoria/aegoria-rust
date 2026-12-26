// which programs a command line starts, and what each of them is told

use crate::core::log_source::LogSource;
use crate::core::telemetry_event::TelemetryEvent;

pub const SHELLS: &[&str] = &["sh", "bash", "dash", "ash", "zsh", "ksh"];

// they only start what comes after their own options, and so do some words of the shell
const STARTERS: &[&str] = &[
    "sudo", "doas", "env", "exec", "nohup", "nice", "ionice", "setsid", "time", "timeout", "xargs",
    "busybox", "if", "then", "elif", "else", "while", "until", "do", "!", "{",
];
const QUOTES: [char; 2] = ['"', '\''];
// "sh -c 'bash -c ..'" can go on for ever
const MAX_DEPTH: u8 = 4;

pub struct Step<'a> {
    pub program: &'a str,
    pub command: &'a str,
    // the command and what names its files: all of "find /srv -type f | xargs rm" for the rm
    pub context: &'a str,
    // whether it gets what the one before it puts out
    pub is_fed: bool,
}

impl<'a> Step<'a> {
    // "<" and ">" need no spaces around them
    pub fn arguments(&self) -> impl Iterator<Item = &'a str> {
        let is_border = |c: char| c.is_whitespace() || c == '<' || c == '>';
        let program_ends = self.context.find(is_border).unwrap_or(self.context.len());
        let words = self.context[program_ends..].split(is_border);
        words.map(|word| word.trim_matches(QUOTES)).filter(|word| !word.is_empty())
    }
}

pub fn steps(event: &TelemetryEvent) -> Vec<Step<'_>> {
    // cron hands its line to a shell. sudo and auditd show a program that was started already, and a "|" in
    // there is only something it was given
    let is_started =
        event.source == LogSource::Audit || event.process_name.as_deref() == Some("sudo");
    read(event.command.as_deref().unwrap_or_default(), !is_started)
}

fn read(line: &str, is_script: bool) -> Vec<Step<'_>> {
    let mut steps = Vec::new();
    if is_script {
        read_script(line, MAX_DEPTH, &mut steps);
    } else {
        read_command(line.trim(), line, false, MAX_DEPTH, &mut steps);
    }
    steps
}

fn read_script<'a>(script: &'a str, depth: u8, steps: &mut Vec<Step<'a>>) {
    let (mut start, mut before) = (0, 0);
    let mut is_fed = false;
    let mut brackets = Vec::new();
    for cut in cuts(script).unwrap_or_else(|| cuts_everywhere(script)) {
        let end = match cut {
            Cut::Brackets(from, to) => {
                brackets.push(&script[from..to]);
                continue;
            }
            Cut::End(end) => end,
        };
        let part = script[start..end].trim();
        // in the order in which they put something out: "curl $(cat x)" does after its brackets
        let is_group = part.starts_with('(');
        if is_group {
            read_command(part, part, is_fed, depth, steps);
        }
        for inside in brackets.drain(..).filter(|_| depth > 0) {
            read_script(inside, depth - 1, steps);
        }
        if !is_group && !part.is_empty() {
            read_command(part, script[before..end].trim(), is_fed, depth, steps);
        }
        if !part.is_empty() {
            (before, is_fed) = (start, false);
        }
        let (left, right) = script.split_at(end);
        is_fed |= right.starts_with('|') && !right.starts_with("||") && !left.ends_with('|');
        start = end + 1;
    }
}

fn read_command<'a>(
    part: &'a str,
    with_the_one_before: &'a str,
    is_fed: bool,
    depth: u8,
    steps: &mut Vec<Step<'a>>,
) {
    let (command, is_script) = started(part);
    if is_script && depth > 0 {
        return read_script(unquoted(command), depth - 1, steps);
    }
    if command.is_empty() {
        return;
    }
    let mut starters = part[..part.len() - command.len()].split_whitespace();
    let takes_names = starters.any(|word| word == "do" || program(word) == "xargs");
    let context = if takes_names { with_the_one_before } else { command };
    steps.push(Step { program: program(command), command, context, is_fed });
    // find /srv -name x -exec rm {}
    if let Some((_, inner)) = command.split_once(" -exec ") {
        let inner = started(inner).0;
        steps.push(Step { program: program(inner), command: inner, context: command, is_fed });
    }
}

enum Cut {
    // a command is over
    End(usize),
    // it has a script of its own in it, from here to there
    Brackets(usize, usize),
}

// quotes and brackets keep a command together. none when they do not close, as in a line that was cut off
fn cuts(script: &str) -> Option<Vec<Cut>> {
    let mut cuts = Vec::new();
    // the quote we are in, and the ones around the brackets we are in
    let (mut quote, mut outer) = (None, Vec::new());
    let (mut opened_at, mut in_ticks) = (0, false);
    let mut previous = ' ';
    for (at, c) in script.char_indices() {
        let is_escaped = previous == '\\' && quote != Some('\'');
        let last = std::mem::replace(&mut previous, if is_escaped { ' ' } else { c });
        if is_escaped || quote == Some('\'') && c != '\'' {
            continue;
        }
        let opens = c == '(' && (quote.is_none() || last == '$') || c == '`' && !in_ticks;
        let closes = c == ')' && quote.is_none() && !outer.is_empty() || c == '`' && in_ticks;
        if opens {
            if outer.is_empty() {
                opened_at = at + 1;
            }
            outer.push(quote.take());
        } else if closes {
            quote = outer.pop().flatten();
            if outer.is_empty() {
                cuts.push(Cut::Brackets(opened_at, at));
            }
        } else if QUOTES.contains(&c) {
            match quote {
                None => quote = Some(c),
                Some(open) if open == c => quote = None,
                Some(_) => {}
            }
        } else if quote.is_none() && outer.is_empty() && ends_a_command(script, at) {
            cuts.push(Cut::End(at));
        }
        in_ticks ^= c == '`';
    }
    cuts.push(Cut::End(script.len()));
    (quote.is_none() && outer.is_empty()).then_some(cuts)
}

fn cuts_everywhere(script: &str) -> Vec<Cut> {
    let is_cut = |(at, c): &(usize, char)| "()`".contains(*c) || ends_a_command(script, *at);
    let ends = script.char_indices().filter(is_cut).map(|(at, _)| at);
    ends.chain([script.len()]).map(Cut::End).collect()
}

fn ends_a_command(script: &str, at: usize) -> bool {
    let (left, right) = script.split_at(at);
    // "2>&1" and "&> file" are no end
    let is_redirect = right.starts_with("&>") || right.starts_with('&') && left.ends_with('>');
    right.starts_with([';', '|', '&', ')', '\n']) && !is_redirect
}

// without its folder
pub fn file_name(command: &str) -> &str {
    let is_end = |c: char| c.is_whitespace() || c == '<' || c == '>';
    let word = command.split(is_end).next().unwrap_or_default().trim_matches(QUOTES);
    word.rsplit(['/', '\\']).next().unwrap_or(word)
}

// and without an ending: "/usr/bin/python3.11" is python3, "ping.exe" is ping
pub fn program(command: &str) -> &str {
    // what is in brackets is read on its own
    if command.starts_with('(') {
        return "(";
    }
    let file = file_name(command);
    file.split('.').next().unwrap_or(file)
}

// "sudo -u bob nice ls /x" is "ls /x", and "sudo sh -c 'cd /x; ls'" is a script
fn started(mut command: &str) -> (&str, bool) {
    loop {
        command = command.trim_start();
        let Some((_, arguments)) = command.split_once(' ') else { return (command, false) };
        let name = program(command);
        let script = match name {
            "su" | "runuser" => arguments.split_once("-c ").map_or("", |(_, script)| script),
            _ if SHELLS.contains(&name) => after_c(arguments),
            _ => "",
        };
        if !script.is_empty() {
            return (script.trim_start(), true);
        }
        let inner = if STARTERS.contains(&name) { after_options(arguments) } else { "" };
        // "sudo -l" starts nothing else
        if inner.is_empty() || inner.starts_with('-') {
            return (command, false);
        }
        command = inner;
    }
}

// what comes after "-c", "-lc" or "-o pipefail -c"
fn after_c(mut arguments: &str) -> &str {
    let mut has_value = false;
    while let Some((word, rest)) = arguments.trim_start().split_once(' ') {
        let is_option = word.starts_with('-');
        if is_option && word.ends_with('c') && !word.starts_with("--") {
            return rest;
        }
        if !is_option && !has_value {
            break;
        }
        has_value = is_option && word.ends_with('o');
        arguments = rest;
    }
    ""
}

// "-u bob LANG=C 10 ls" is ls
fn after_options(mut arguments: &str) -> &str {
    while let Some((word, rest)) = arguments.trim_start().split_once(' ') {
        let is_option = word.starts_with('-')
            || word.contains('=')
            || word == "{}"
            || word.starts_with(|c: char| c.is_ascii_digit());
        arguments = match rest.trim_start().split_once(' ') {
            Some((_name, rest)) if ["-u", "-g"].contains(&word) => rest,
            _ if is_option => rest,
            _ => break,
        };
    }
    arguments.trim_start()
}

fn unquoted(text: &str) -> &str {
    let inside = QUOTES.iter().find_map(|q| text.strip_prefix(*q)?.strip_suffix(*q));
    inside.unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commands(line: &str, is_script: bool) -> Vec<&str> {
        read(line, is_script).into_iter().map(|step| step.command).collect()
    }

    #[test]
    fn a_program_that_was_started_is_one_step() {
        for (line, command) in [
            ("/bin/ls -la /root", "/bin/ls -la /root"),
            ("sudo -u bob nice -n 10 env LANG=C ls /x", "ls /x"),
            ("egrep -v ^(#|$) /etc/crontab", "egrep -v ^(#|$) /etc/crontab"),
            ("sudo -l", "sudo -l"),
            ("bash -i", "bash -i"),
            ("bash --norc /srv/x.sh", "bash --norc /srv/x.sh"),
            ("sudo", "sudo"),
        ] {
            assert_eq!(commands(line, false), [command], "{line}");
        }
        assert!(commands(" ", false).is_empty());
    }

    #[test]
    fn a_script_can_have_many() {
        for (line, found) in [
            ("sh -c id; uname -a", vec!["id", "uname -a"]),
            ("su bob -s /bin/sh -c id;pwd", vec!["id", "pwd"]),
            ("bash -o pipefail -lc cd /x&&ls | wc -l", vec!["cd /x", "ls", "wc -l"]),
            ("sh -c bash -c \"id; pwd\" ; ls", vec!["id", "pwd", "ls"]),
            ("sh -c if [ -f x ]; then ls; fi", vec!["[ -f x ]", "ls", "fi"]),
            ("sh -c x > y 2>&1 && z &> y", vec!["x > y 2>&1", "z &> y"]),
            // quotes keep things together, and brackets are read twice
            ("sh -c mysql -e 'a; b' x; ls", vec!["mysql -e 'a; b' x", "ls"]),
            ("sh -c echo \"$(id; pwd) ; x\"", vec!["id", "pwd", "echo \"$(id; pwd) ; x\""]),
            ("sh -c (id; `pwd`) > /x; ls", vec!["(id; `pwd`) > /x", "id", "pwd", "`pwd`", "ls"]),
            ("sh -c echo it\\'s; ls", vec!["echo it\\'s", "ls"]),
            // the end is missing
            ("sh -c echo 'a; ls", vec!["echo 'a", "ls"]),
            ("sh -c echo $(id; ls", vec!["echo $", "id", "ls"]),
            ("sh -c ; ;", vec![]),
        ] {
            assert_eq!(commands(line, false), found, "{line}");
        }
        assert_eq!(commands("cd / && ls", true), ["cd /", "ls"]);
    }

    #[test]
    fn a_step_knows_what_it_works_on() {
        for (line, command, context) in [
            ("cd /; find /x -exec ls {} +", "ls {} +", "find /x -exec ls {} +"),
            ("cd /; find /x | xargs -0 -I {} ls {}", "ls {}", "find /x | xargs -0 -I {} ls {}"),
            ("for f in /x/*; do ls $f; done", "ls $f", "for f in /x/*; do ls $f"),
            ("cd /x; ls", "ls", "ls"),
        ] {
            let steps = read(line, true);
            let step = steps.iter().find(|step| step.program == "ls").unwrap();
            assert_eq!((step.command, step.context), (command, context), "{line}");
        }
        let fed = |line| read(line, true).iter().map(|step| step.is_fed).collect::<Vec<_>>();
        assert_eq!(fed("ls | wc || id"), [false, true, false]);
        assert_eq!(fed("(ls) |\n wc; id |& sort"), [false, false, true, false, true]);
        let step = &read("cat</x \"/y z\" >>/w", true)[0];
        assert_eq!(step.program, "cat");
        assert_eq!(step.arguments().collect::<Vec<_>>(), ["/x", "/y", "z", "/w"]);
    }

    #[test]
    fn programs_have_one_name() {
        for (command, name) in [
            ("/usr/bin/python3.11 -c x", "python3"),
            ("C:\\Windows\\System32\\ping.exe x", "ping"),
            ("\"ls\"", "ls"),
            ("(cd /x; ls)", "("),
            ("> /x", ""),
            ("", ""),
        ] {
            assert_eq!(program(command), name, "{command}");
        }
    }

    #[test]
    fn endless_lines_take_no_time() {
        for piece in ["sh -c ", "sudo ", "a|xargs ", "$(", "$(a) ", "\"$(", "do ", "`", "-exec "] {
            let line = piece.repeat(64_000 / piece.len());
            let begin = std::time::Instant::now();
            for is_script in [true, false] {
                let total: usize = read(&line, is_script).iter().map(|s| s.context.len()).sum();
                assert!(total <= 10 * line.len(), "{piece}: {total}");
            }
            assert!(begin.elapsed().as_secs() < 2, "{piece}: {:?}", begin.elapsed());
        }
    }
}
