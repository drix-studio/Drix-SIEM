//! Timestamp handling. Syslog's classic format has neither a year nor a time
//! zone, so both have to be worked out from context.

use chrono::{DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

/// Events claiming to be older than this, relative to arrival, are not believed.
pub const MAX_AGE: Duration = Duration::days(7);
/// Allowance for source clocks that run ahead.
pub const MAX_FUTURE: Duration = Duration::hours(1);

/// A syslog timestamp before a time zone has been applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogTime {
    /// RFC 3339: unambiguous.
    Absolute(DateTime<Utc>),
    /// RFC 3164 `Dec 14 13:20:24`: no year, no zone.
    Partial { month: u32, day: u32, time: NaiveTime },
}

impl SyslogTime {
    /// Resolves to UTC. `zone` is the sender's time zone and `near` is when we
    /// received the line. The missing year is chosen so the result lands as
    /// close to `near` as possible, which gets New Year's Eve right both ways.
    pub fn resolve(self, zone: Tz, near: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let (month, day, time) = match self {
            SyslogTime::Absolute(t) => return Some(t),
            SyslogTime::Partial { month, day, time } => (month, day, time),
        };
        let year = near.year();
        [year.checked_sub(1)?, year, year.checked_add(1)?]
            .into_iter()
            // from_ymd_opt is None for Feb 29 in a non-leap year.
            .filter_map(|y| NaiveDate::from_ymd_opt(y, month, day))
            .filter_map(|date| local_to_utc(date.and_time(time), zone, near))
            .min_by_key(|t| t.signed_duration_since(near).abs())
    }
}

fn local_to_utc(local: NaiveDateTime, zone: Tz, near: DateTime<Utc>) -> Option<DateTime<Utc>> {
    match zone.from_local_datetime(&local) {
        LocalResult::Single(t) => Some(t.to_utc()),
        // Clocks went back, so this local time happened twice. Take the nearer.
        LocalResult::Ambiguous(a, b) => {
            [a.to_utc(), b.to_utc()].into_iter().min_by_key(|t| t.signed_duration_since(near).abs())
        }
        // Clocks went forward: this local time never existed.
        LocalResult::None => None,
    }
}

/// Whether a claimed event time is close enough to arrival to be believed.
///
/// This protects storage, not just correctness: the table is partitioned by day,
/// so accepting arbitrary dates would let one sender create unlimited partitions,
/// and a date beyond the retention window would be deleted on arrival.
pub fn is_plausible(claimed: DateTime<Utc>, received: DateTime<Utc>) -> bool {
    let age = received.signed_duration_since(claimed);
    age <= MAX_AGE && age >= -MAX_FUTURE
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().to_utc()
    }
    fn partial(month: u32, day: u32, h: u32, m: u32) -> SyslogTime {
        SyslogTime::Partial { month, day, time: NaiveTime::from_hms_opt(h, m, 0).unwrap() }
    }

    #[test]
    fn applies_the_sender_time_zone() {
        let got = partial(7, 1, 14, 0).resolve(chrono_tz::Europe::Oslo, utc("2026-07-01T12:00:05Z"));
        assert_eq!(got, Some(utc("2026-07-01T12:00:00Z")));
    }

    #[test]
    fn infers_the_year_across_new_year_in_both_directions() {
        let late = partial(12, 31, 23, 59).resolve(Tz::UTC, utc("2027-01-01T00:00:10Z"));
        assert_eq!(late, Some(utc("2026-12-31T23:59:00Z")));
        let early = partial(1, 1, 0, 1).resolve(Tz::UTC, utc("2026-12-31T23:59:50Z"));
        assert_eq!(early, Some(utc("2027-01-01T00:01:00Z")));
    }

    #[test]
    fn repeated_hour_picks_the_occurrence_nearest_arrival() {
        // Oslo, 2026-10-25: 02:30 happens at 00:30Z and again at 01:30Z.
        let zone = chrono_tz::Europe::Oslo;
        let first = partial(10, 25, 2, 30).resolve(zone, utc("2026-10-25T00:30:02Z"));
        assert_eq!(first, Some(utc("2026-10-25T00:30:00Z")));
        let second = partial(10, 25, 2, 30).resolve(zone, utc("2026-10-25T01:30:02Z"));
        assert_eq!(second, Some(utc("2026-10-25T01:30:00Z")));
    }

    #[test]
    fn skipped_hour_and_leap_day_do_not_break() {
        let zone = chrono_tz::Europe::Oslo;
        // 02:30 on 2026-03-29 does not exist; another year's is returned and
        // then rejected by the plausibility check.
        let now = utc("2026-03-29T01:00:00Z");
        let gap = partial(3, 29, 2, 30).resolve(zone, now);
        assert!(gap.is_none_or(|t| !is_plausible(t, now)));
        assert_eq!(partial(2, 29, 1, 0).resolve(zone, utc("2026-02-28T00:00:00Z")), None);
    }

    #[test]
    fn rejects_implausible_times() {
        let now = utc("2026-12-14T12:00:00Z");
        assert!(is_plausible(utc("2026-12-14T11:59:00Z"), now));
        assert!(is_plausible(utc("2026-12-14T12:30:00Z"), now));
        assert!(!is_plausible(utc("1970-01-01T00:00:00Z"), now));
        assert!(!is_plausible(utc("2099-01-01T00:00:00Z"), now));
    }
}
