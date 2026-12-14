//! ArcSight Common Event Format:
//!
//! ```text
//! CEF:0|Vendor|Product|Version|Event class ID|Name|Severity|key=value key=value
//! ```
//!
//! `|` and `\` are escaped in the header; `=` and `\` in the extension. Extension
//! values are unquoted and may contain spaces, so a value only ends where the
//! next ` key=` begins.
//!
//! Security note: that makes CEF inherently ambiguous. If a device copies a
//! client-chosen string into a value without escaping `=`, the client can add
//! fields of its own. When a key repeats, the first one is kept, so injected text
//! cannot replace a field the device already wrote. It can still add one the
//! device left out, which is why `raw` is always stored.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cef {
    pub vendor: String,
    pub product: String,
    pub device_version: String,
    pub class_id: String,
    pub name: String,
    /// 0..=10, or None if it was missing or invalid.
    pub severity: Option<u8>,
    pub extension: Vec<(String, String)>,
    /// The header was one field short and we worked around it.
    pub repaired: bool,
}

/// Parses a string that starts with `CEF:`.
pub fn parse(input: &str) -> Option<Cef> {
    let body = input.strip_prefix("CEF:")?;
    // `tails[i]` is the unsplit remainder after the (i+1)-th separator.
    let mut fields = Vec::with_capacity(7);
    let mut tails = Vec::with_capacity(7);
    let mut rest = body;
    while fields.len() < 7 {
        let Some(i) = find_unescaped(rest, '|') else { break };
        fields.push(rest.get(..i)?);
        rest = rest.get(i + 1..)?;
        tails.push(rest);
    }
    let version = fields.first()?.trim();
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let field = |i: usize| fields.get(i).copied();

    // Well-formed: seven separators and a valid severity in the last field.
    if let (Some(name), Some(sev), Some(ext)) = (field(5), field(6), tails.get(6))
        && let Some(severity) = severity(sev)
    {
        return Some(Cef {
            vendor: unescape(field(1)?),
            product: unescape(field(2)?),
            device_version: unescape(field(3)?),
            class_id: unescape(field(4)?),
            name: unescape(name),
            severity: Some(severity),
            extension: extension(ext),
            repaired: false,
        });
    }

    // UniFi OS leaves out one field, which shifts the rest to the left:
    //   CEF:0|Ubiquiti|UniFi OS|4.3.6|admins|1|msg=...
    // Recognisable by the severity sitting where the name should be.
    if let (Some(class_id), Some(sev), Some(ext)) = (field(4), field(5), tails.get(5))
        && let Some(severity) = severity(sev)
    {
        return Some(Cef {
            vendor: unescape(field(1)?),
            product: unescape(field(2)?),
            device_version: unescape(field(3)?),
            class_id: unescape(class_id),
            name: String::new(),
            severity: Some(severity),
            extension: extension(ext),
            repaired: true,
        });
    }

    // The severity is nonsense but the header is complete: keep what we have.
    Some(Cef {
        vendor: unescape(field(1)?),
        product: unescape(field(2)?),
        device_version: unescape(field(3)?),
        class_id: unescape(field(4)?),
        name: unescape(field(5)?),
        severity: None,
        extension: extension(tails.get(6)?),
        repaired: true,
    })
}

fn severity(text: &str) -> Option<u8> {
    match text.trim().to_ascii_lowercase().as_str() {
        "unknown" | "low" => Some(2),
        "medium" => Some(5),
        "high" => Some(8),
        "very-high" => Some(10),
        number => number.parse().ok().filter(|n| *n <= 10),
    }
}

/// Byte index of the first `target` not preceded by an (unescaped) backslash.
fn find_unescaped(text: &str, target: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == target {
            return Some(i);
        }
    }
    None
}

fn extension(text: &str) -> Vec<(String, String)> {
    // Pass 1: find every `key=`, as (key start, key end).
    let mut keys: Vec<(usize, usize)> = Vec::new();
    let mut escaped = false;
    let mut word_start = 0;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            c if c.is_whitespace() => word_start = i + c.len_utf8(),
            '=' => {
                let is_key = text.get(word_start..i).is_some_and(|word| {
                    !word.is_empty()
                        && word.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                });
                if is_key {
                    keys.push((word_start, i));
                    // A second '=' in the same word belongs to the value.
                    word_start = text.len();
                }
            }
            _ => {}
        }
    }
    // Pass 2: each value runs until the next key starts.
    let mut pairs = Vec::with_capacity(keys.len());
    let ends = keys.iter().skip(1).map(|(start, _)| *start).chain([text.len()]);
    for ((start, eq), end) in keys.iter().zip(ends) {
        if let (Some(key), Some(value)) = (text.get(*start..*eq), text.get(eq + 1..end)) {
            pairs.push((key.to_owned(), unescape(value.trim())));
        }
    }
    pairs
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(c @ ('\\' | '|' | '=')) => out.push(c),
            // Not a CEF escape (a Windows path, say): keep it as written.
            Some(c) => out.extend(['\\', c]),
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn get<'a>(cef: &'a Cef, key: &str) -> Option<&'a str> {
        cef.extension.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn values_may_contain_spaces_and_colons() {
        let cef = parse(
            "CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|\
             UNIFIhost=Office UDM Pro UNIFIadmin=Craig src=105.5.138.59 msg=Craig accessed. Source IP: 1.2.3.4",
        )
        .unwrap();
        assert_eq!(cef.name, "Admin Accessed UniFi Network");
        assert_eq!(cef.severity, Some(1));
        assert!(!cef.repaired);
        assert_eq!(get(&cef, "UNIFIhost"), Some("Office UDM Pro"));
        assert_eq!(get(&cef, "msg"), Some("Craig accessed. Source IP: 1.2.3.4"));
    }

    #[test]
    fn repairs_the_unifi_os_header() {
        let cef = parse("CEF:0|Ubiquiti|UniFi OS|4.3.6|admins|1|msg=bob logged in | from=home").unwrap();
        assert!(cef.repaired);
        assert_eq!((cef.class_id.as_str(), cef.name.as_str()), ("admins", ""));
        assert_eq!(cef.severity, Some(1));
        assert_eq!(get(&cef, "msg"), Some("bob logged in |"));
    }

    #[test]
    fn handles_escapes() {
        let cef = parse(r"CEF:0|a\|b|c\\|1|id|n|High|msg=x\=y\nz path=C:\dir url=http://h/?a=b&c=d").unwrap();
        assert_eq!((cef.vendor.as_str(), cef.product.as_str()), ("a|b", r"c\"));
        assert_eq!(cef.severity, Some(8));
        assert_eq!(get(&cef, "msg"), Some("x=y\nz"));
        assert_eq!(get(&cef, "path"), Some(r"C:\dir"));
        assert_eq!(get(&cef, "url"), Some("http://h/?a=b&c=d"));
    }

    #[test]
    fn rejects_things_that_are_not_cef() {
        for line in ["", "CEF:", "CEF:0", "CEF:x|a|b|c|d|e|1|", "CEF:0|a|b", "cef:0|a|b|c|d|e|1|"] {
            assert_eq!(parse(line), None, "{line}");
        }
    }

    #[test]
    fn empty_extension_is_fine() {
        assert!(parse("CEF:0|a|b|c|d|e|10|").unwrap().extension.is_empty());
    }
}
