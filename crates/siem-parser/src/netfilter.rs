//! Linux firewall (iptables/nftables `LOG`) lines, with UniFi's prefix:
//!
//! ```text
//! [WAN_LOCAL-D-2147483647] DESCR="Block all" IN=eth8 OUT= MAC=... SRC=1.2.3.4
//!     DST=5.6.7.8 LEN=40 TTL=243 PROTO=TCP SPT=40000 DPT=23 SYN
//! ```

use std::net::IpAddr;

use siem_schema::Action;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Netfilter<'a> {
    /// The bracketed text in front, which on UniFi identifies chain and rule.
    pub rule: Option<&'a str>,
    pub description: Option<&'a str>,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// Every `KEY=value` pair with a non-empty value.
    pub fields: Vec<(&'a str, &'a str)>,
}

pub fn parse(message: &str) -> Option<Netfilter<'_>> {
    let mut rest = message.trim_start();
    // The kernel may add its uptime, "[12345.678901] ", before the prefix.
    if let Some((inner, after)) = bracketed(rest)
        && inner.trim().parse::<f64>().is_ok()
    {
        rest = after.trim_start();
    }
    let mut rule = None;
    if let Some((inner, after)) = bracketed(rest) {
        rule = Some(inner);
        rest = after.trim_start();
    }
    let mut description = None;
    if let Some(after) = rest.strip_prefix("DESCR=\"") {
        let (text, after) = after.split_once('"')?;
        description = Some(text);
        rest = after.trim_start();
    }
    // Anchored: IN= must come right here. Searching the whole line for it would
    // let any program that logs user input forge firewall events.
    if !rest.starts_with("IN=") {
        return None;
    }

    let mut fields: Vec<(&str, &str)> = Vec::new();
    for word in rest.split_ascii_whitespace() {
        // ICMP errors quote the offending packet in brackets, with its own SRC
        // and DST. Those describe a different packet, so stop there.
        if word.starts_with('[') {
            break;
        }
        if let Some((key, value)) = word.split_once('=')
            && !value.is_empty()
            && !fields.iter().any(|(k, _)| *k == key)
        {
            fields.push((key, value));
        }
    }
    let get = |key: &str| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    Some(Netfilter {
        rule,
        description,
        src: get("SRC")?.parse().ok()?,
        dst: get("DST")?.parse().ok()?,
        src_port: get("SPT").and_then(|p| p.parse().ok()),
        dst_port: get("DPT").and_then(|p| p.parse().ok()),
        fields,
    })
}

fn bracketed(text: &str) -> Option<(&str, &str)> {
    text.strip_prefix('[')?.split_once(']')
}

/// UniFi encodes the verdict in the rule name: `WAN_LOCAL-D-2147483647`,
/// `LAN_IN-2025-A`, `WAN_LOCAL-default-D`. A = accept, D = drop, R = reject and
/// RET = return to the calling chain, which is how UniFi writes "allow".
pub fn verdict(rule: &str) -> Action {
    rule.rsplit('-')
        .find_map(|part| match part {
            "A" | "RET" => Some(Action::Allowed),
            "D" | "R" => Some(Action::Blocked),
            _ => None,
        })
        .unwrap_or(Action::None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_udm_and_usg_styles() {
        let udm = parse(
            "[LAN_LOCAL-RET-2147483647] DESCR=\"no rule description\" IN=br148 OUT= \
             MAC=60:22:32:28:41:e5:d0:21:f9:96:fa:d8:08:00 SRC=10.148.153.76 DST=10.148.0.1 \
             LEN=1500 PROTO=TCP SPT=33725 DPT=7550 WINDOW=913 ACK URGP=0",
        )
        .unwrap();
        assert_eq!(udm.description, Some("no rule description"));
        assert_eq!((udm.src_port, udm.dst_port), (Some(33725), Some(7550)));
        assert!(!udm.fields.iter().any(|(k, _)| *k == "OUT"));

        // No space after the bracket, no ports (IGMP).
        let usg = parse("[WAN_LOCAL-default-D]IN=eth0 OUT= SRC=192.168.0.1 DST=224.0.0.1 PROTO=2").unwrap();
        assert_eq!(usg.rule, Some("WAN_LOCAL-default-D"));
        assert_eq!(usg.dst_port, None);
    }

    #[test]
    fn skips_kernel_uptime() {
        let log = parse("[ 1234.567890] [WAN_IN-D-1] IN=a OUT=b SRC=1.1.1.1 DST=2.2.2.2").unwrap();
        assert_eq!(log.rule, Some("WAN_IN-D-1"));
    }

    #[test]
    fn ignores_the_packet_quoted_in_icmp_errors() {
        let log = parse(
            "IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=ICMP TYPE=3 \
             [SRC=9.9.9.9 DST=8.8.8.8 PROTO=UDP SPT=1 DPT=53 ]",
        )
        .unwrap();
        assert_eq!(log.src, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(log.dst_port, None);
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict("WAN_LOCAL-D-2147483647"), Action::Blocked);
        assert_eq!(verdict("WAN_LOCAL-default-D"), Action::Blocked);
        assert_eq!(verdict("LAN_IN-2025-A"), Action::Allowed);
        assert_eq!(verdict("LAN_LOCAL-RET-2147483647"), Action::Allowed);
        assert_eq!(verdict("CUSTOM"), Action::None);
    }

    #[test]
    fn requires_the_pattern_at_the_start() {
        assert_eq!(parse("login for IN=x SRC=1.1.1.1 DST=2.2.2.2"), None);
        assert_eq!(parse("IN=eth0 SRC=notanip DST=2.2.2.2"), None);
    }
}
