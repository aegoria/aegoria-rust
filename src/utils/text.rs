// text that came out of a log line, on its way to terminals, web pages and files

use std::borrow::Cow;

// true for characters that act on the reader instead of being read: terminal codes, and the
// invisible ones that reorder text or make two names look the same
fn is_hidden(c: char) -> bool {
    match c {
        '\t' => false,
        c if c.is_control() => true,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}' => true,
        '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' => true,
        '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}' => true,
        _ => false,
    }
}

// hidden characters are written out, the way cat -v does it, so they can be seen and do nothing
pub fn printable(text: &str) -> Cow<'_, str> {
    if !text.contains(is_hidden) {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match u32::from(c) {
            _ if !is_hidden(c) => out.push(c),
            code @ ..=0xff => out.push_str(&format!("\\x{code:02x}")),
            code => out.push_str(&format!("\\u{code:04x}")),
        }
    }
    out.into()
}

// at most this many characters, whole ones
pub fn cut(text: &str, chars: usize) -> &str {
    text.char_indices().nth(chars).map_or(text, |(at, _)| &text[..at])
}

// an address or host name as programs log it. anything else was made up by whoever wrote the line
pub fn address(text: &str) -> Option<String> {
    let valid = |b: u8| b.is_ascii_alphanumeric() || b".:-_%".contains(&b);
    (!text.is_empty() && text.len() <= 253 && text.bytes().all(valid)).then(|| text.to_string())
}

// the byte that two hex digits stand for
pub fn hex(high: u8, low: u8) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    u8::try_from(digit(high)? * 16 + digit(low)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_become_visible() {
        for (text, shown) in [
            (
                "plain text\twith a tab, h\u{e9} \u{1f525}",
                "plain text\twith a tab, h\u{e9} \u{1f525}",
            ),
            ("\u{1b}[31mred", "\\x1b[31mred"),
            ("\u{9b}31m", "\\x9b31m"),
            ("ro\u{200b}ot", "ro\\u200bot"),
            ("\u{202e}gpj.exe", "\\u202egpj.exe"),
            ("a\r\nb\0", "a\\x0d\\x0ab\\x00"),
        ] {
            assert_eq!(printable(text), shown);
        }
    }

    #[test]
    fn cuts_between_characters() {
        assert_eq!(cut("h\u{e9}llo", 2), "h\u{e9}");
        assert_eq!(cut("short", 10), "short");
    }

    #[test]
    fn only_addresses_are_addresses() {
        for good in ["9.9.9.9", "2001:db8::7", "fe80::1%eth0", "host-1.example.org"] {
            assert_eq!(address(good).as_deref(), Some(good));
        }
        for bad in ["", "<img/src=x>", "](http://evil.example)", "a|b", "x\u{e9}"] {
            assert!(address(bad).is_none(), "{bad}");
        }
    }
}
