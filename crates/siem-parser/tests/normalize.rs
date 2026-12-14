//! End-to-end parser tests: raw line in, normalised event out.
//!
//! `samples/unifi.log` holds formats published by Ubiquiti and by other UniFi
//! users (dates adjusted). They have NOT been checked against our own gateway;
//! add lines from it here once it is connected.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use chrono::{DateTime, Utc};
use proptest::prelude::*;
use siem_parser::{ParseContext, parse};
use siem_schema::{Action, Category, Event, Outcome, ParseStatus, Severity, Transport};

fn utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().to_utc()
}

fn ctx() -> ParseContext {
    ParseContext {
        received_at: utc("2026-12-14T12:00:00Z"),
        sender_ip: "192.168.1.1".parse().unwrap(),
        transport: Transport::Udp,
        default_zone: chrono_tz::Europe::Oslo, // UTC+1 in December
    }
}

fn parse_line(line: &str) -> Event {
    parse(line.as_bytes(), &ctx())
}

fn samples() -> Vec<Event> {
    include_str!("samples/unifi.log").lines().map(parse_line).collect()
}

#[test]
fn every_sample_is_attributed_to_unifi() {
    for event in samples() {
        assert_eq!(event.source_type, "unifi", "{}", event.raw);
        assert_ne!(event.parse_status, ParseStatus::Unparsed, "{}", event.raw);
        assert!(event.tags.iter().all(|t| t == "cef_repaired"), "{:?}", event.tags);
    }
}

#[test]
fn admin_login() {
    let e = &samples()[0];
    assert_eq!(e.event_category, Category::Authentication);
    assert_eq!(e.event_type, "admin_accessed_unifi_network");
    assert_eq!((e.user.as_str(), e.outcome), ("Craig", Outcome::Success));
    assert_eq!(e.src_ip, Some("105.5.138.59".parse().unwrap()));
    assert_eq!(e.attributes["UNIFIaccessMethod"], "web");
    // No syslog header, so the host falls back to the sender's address.
    assert_eq!(e.host, "192.168.1.1");
}

#[test]
fn wifi_client() {
    let e = &samples()[1];
    assert_eq!((e.event_category, e.severity), (Category::Wireless, Severity::Low));
    assert_eq!(e.src_ip, Some("192.168.10.178".parse().unwrap()));
    assert_eq!(e.attributes["UNIFIclientAlias"], "Apple Watch 0d:87");
}

#[test]
fn ips_alert_uses_the_explicit_utc_time() {
    let e = &samples()[2];
    assert_eq!(e.event_category, Category::IntrusionDetection);
    assert_eq!((e.action, e.severity), (Action::Blocked, Severity::High));
    assert_eq!(e.host, "pandora");
    assert_eq!((e.src_port, e.dst_port), (Some(54321), Some(443)));
    assert_eq!(e.attributes["UNIFIipsSignature"], "ET DROP Dshield Block Listed Source group 1");
    assert_eq!(e.timestamp, utc("2026-12-14T11:59:57.250Z"));
}

#[test]
fn unifi_os_event_with_broken_header() {
    let e = &samples()[3];
    assert_eq!(e.parse_status, ParseStatus::Parsed);
    assert_eq!(e.event_category, Category::Authentication);
    assert!(e.message.starts_with("mindthelog accessed"));
    assert_eq!(e.tags, ["cef_repaired"]);
    // UniFi OS writes local time: 12:59:58 in Oslo is 11:59:58 UTC.
    assert_eq!(e.timestamp, utc("2026-12-14T11:59:58Z"));
}

#[test]
fn old_unifi_network_writes_syslog_time_in_utc() {
    let line = |v: &str| format!("Dec 14 11:30:00 gw CEF:0|Ubiquiti|UniFi Network|{v}|1|X|1|msg=x");
    assert_eq!(parse_line(&line("9.3.45")).timestamp, utc("2026-12-14T11:30:00Z"));
    assert_eq!(parse_line(&line("9.4.17")).timestamp, utc("2026-12-14T10:30:00Z"));
    assert_eq!(parse_line(&line("10.0.1")).timestamp, utc("2026-12-14T10:30:00Z"));
}

#[test]
fn firewall_lines() {
    let all = samples();
    let allowed = &all[4];
    assert_eq!((allowed.action, allowed.event_category), (Action::Allowed, Category::Network));
    assert_eq!((allowed.host.as_str(), allowed.dst_port), ("Houston-Office-DM-Pro", Some(7550)));
    assert_eq!(allowed.attributes["nf.proto"], "TCP");
    let blocked = &all[5];
    assert_eq!((blocked.action, blocked.event_type.as_str()), (Action::Blocked, "firewall_blocked"));
}

#[test]
fn access_point_daemon_line() {
    let e = &samples()[6];
    assert_eq!((e.host.as_str(), e.process.as_str()), ("APSomewhere", "dnsmasq"));
    assert_eq!(e.message, "forwarded www.example.org to 10.10.10.10");
    assert_eq!(e.attributes["device.mac"], "f091234518f6");
    assert_eq!(e.parse_status, ParseStatus::Partial);
}

#[test]
fn host_names_with_spaces() {
    let e = parse_line("Dec 14 12:59:58 Office UDM Pro CEF:0|Ubiquiti|UniFi Network|9.4.19|1|X|1|msg=x");
    assert_eq!((e.host.as_str(), e.source_type.as_str()), ("Office UDM Pro", "unifi"));
}

#[test]
fn host_without_a_timestamp() {
    for line in [
        "gw CEF:0|Ubiquiti|UniFi Network|9.4.19|1|X|1|src=1.2.3.4",
        "<4>gw [WAN_LOCAL-D-1] DESCR=\"x\" IN=eth8 OUT= SRC=1.2.3.4 DST=5.6.7.8",
    ] {
        let e = parse_line(line);
        assert_eq!((e.host.as_str(), e.source_type.as_str()), ("gw", "unifi"), "{line}");
        assert_eq!(e.src_ip, Some("1.2.3.4".parse().unwrap()));
    }
}

/// An attacker who controls part of a message must not be able to forge an event
/// from another source.
#[test]
fn embedded_formats_are_not_trusted() {
    let cef = "CEF:0|Ubiquiti|UniFi Network|9.4.19|201|Threat Detected|10|src=6.6.6.6";
    let netfilter = "[WAN-A-1] IN=eth0 OUT= SRC=6.6.6.6 DST=7.7.7.7";
    for payload in [cef, netfilter] {
        for line in [
            format!("<38>Dec 14 12:59:58 web sshd[1]: Invalid user {payload} from 10.0.0.1 port 22"),
            format!("<38>Dec 14 12:59:58 web sshd[1]: {netfilter}"),
            format!("<38>1 2026-12-14T11:59:58Z web sshd 1 - - Invalid user {payload}"),
            format!("free text {payload}"),
            format!("user={payload}"),
            format!("sshd[1]: {netfilter}"),
        ] {
            let e = parse_line(&line);
            assert_ne!(e.source_type, "unifi", "{line}");
            assert_eq!(e.src_ip, None, "{line}");
        }
    }
}

#[test]
fn unknown_lines_are_kept_and_flagged() {
    let e = parse_line("complete nonsense \u{1F980}\r\n");
    assert_eq!(e.parse_status, ParseStatus::Unparsed);
    assert_eq!(e.raw, "complete nonsense \u{1F980}");
    assert_eq!(e.timestamp, ctx().received_at);

    let e = parse(b"<13>Dec 14 12:59:58 h app: caf\xe9", &ctx());
    assert_eq!(e.tags, ["invalid_utf8"]);
    assert_eq!(e.parse_status, ParseStatus::Partial);
}

#[test]
fn absurd_timestamps_are_replaced_but_recorded() {
    let e = parse_line("<13>1 1999-01-01T00:00:00Z h app - - - hello");
    assert_eq!(e.timestamp, ctx().received_at);
    assert_eq!(e.tags, ["timestamp_adjusted"]);
    assert_eq!(e.attributes["original_timestamp"], "1999-01-01T00:00:00+00:00");
}

/// Builds inputs out of pieces that mean something to the parsers. Purely random
/// bytes almost never get past the first character check.
fn hostile_line() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        prop::sample::select(vec![
            "<13>",
            "<191>",
            "1 ",
            "- ",
            "Dec 14 12:59:58 ",
            "Feb 29 00:00:00 ",
            "2026-12-14T10:00:00Z ",
            "CEF:0|",
            "|",
            "\\",
            "\\|",
            "=",
            "[",
            "]",
            "\"",
            "[a b=\"",
            "DESCR=\"",
            "IN= ",
            "SRC=1.1.1.1 ",
            "DST=::1 ",
            "SPT=99999 ",
            "UNIFIutcTime=",
            "Ubiquiti|UniFi Network|9.4|",
            "\u{feff}",
            "é",
            "\u{1F980}",
            "f091234518f6,X: ",
            "kernel: ",
            "\0",
            " ",
        ])
        .prop_map(str::to_owned),
        ".{0,6}",
    ];
    prop::collection::vec(piece, 0..24).prop_map(|p| p.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn never_panics_on_bytes(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        parse(&raw, &ctx());
    }

    #[test]
    fn never_panics_and_keeps_invariants(line in hostile_line()) {
        let e = parse_line(&line);
        prop_assert_eq!(&e.raw, line.trim_end_matches(['\r', '\n', '\0', ' ']));
        let age = e.ingested_at - e.timestamp;
        prop_assert!(age <= siem_parser::time::MAX_AGE && age >= -siem_parser::time::MAX_FUTURE);
        prop_assert!(serde_json::to_string(&e).is_ok());
    }
}
