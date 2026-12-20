//! Formatting shared by the account pages: timestamps (a machine-readable ISO 8601 form for
//! `<time datetime>` and a short human form, both in UTC and labelled so) and a readable device
//! summary of a session's user agent ("Firefox on Linux", U-M16), and the relative time a page
//! shows next to the absolute one ("5 minutes ago", [`ago`]).

use time::{Duration, OffsetDateTime, UtcOffset};

/// `YYYY-MM-DDTHH:MM:SSZ` in UTC.
pub(crate) fn iso(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// `YYYY-MM-DD HH:MM UTC`.
pub(crate) fn human(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    )
}

/// `YYYY-MM-DD` in UTC (the date a relative time falls back to after a week).
pub(crate) fn date(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day())
}

/// How long ago `t` was, in the bucket a page shows (computed on the server with the injected
/// clock, so the page needs no script).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ago {
    /// Under a minute (also a `t` slightly in the future, from clock skew).
    JustNow,
    /// Whole minutes, 1 to 59.
    Minutes(i64),
    /// Whole hours, 1 to 23.
    Hours(i64),
    /// Whole days, 1 to 6.
    Days(i64),
    /// A week or more: the UTC date ([`date`]).
    On(String),
}

impl Ago {
    /// The Fluent message key and its `$count` (`None` for [`Ago::On`], whose text is the date).
    pub(crate) fn key(&self) -> Option<(&'static str, i64)> {
        match self {
            Self::JustNow => Some(("time.just_now", 0)),
            Self::Minutes(n) => Some(("time.minutes_ago", *n)),
            Self::Hours(n) => Some(("time.hours_ago", *n)),
            Self::Days(n) => Some(("time.days_ago", *n)),
            Self::On(_) => None,
        }
    }
}

/// The [`Ago`] bucket of `t` seen at `now`: under 60 s just now, under 60 min minutes, under
/// 24 h hours, under 7 days days, else the date.
pub(crate) fn ago(now: OffsetDateTime, t: OffsetDateTime) -> Ago {
    let d = now - t;
    if d < Duration::minutes(1) {
        Ago::JustNow
    } else if d < Duration::hours(1) {
        Ago::Minutes(d.whole_minutes())
    } else if d < Duration::days(1) {
        Ago::Hours(d.whole_hours())
    } else if d < Duration::days(7) {
        Ago::Days(d.whole_days())
    } else {
        Ago::On(date(t))
    }
}

/// The browser and operating system families a user agent names, from a small allowlist (no
/// version, no device model: the raw string is never shown). `None` where it names none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Device {
    pub(crate) browser: Option<&'static str>,
    pub(crate) os: Option<&'static str>,
}

/// Maps a user agent to [`Device`]. The order matters: Edge and Opera also say "Chrome", Chrome
/// also says "Safari", and iOS also says "Mac OS X", Android also says "Linux".
pub(crate) fn device(user_agent: &str) -> Device {
    let ua = user_agent;
    let has = |needle: &str| ua.contains(needle);
    let browser = if has("Edg/") || has("EdgA/") || has("EdgiOS/") || has("Edge/") {
        Some("Edge")
    } else if has("OPR/") || has("Opera") {
        Some("Opera")
    } else if has("Firefox/") || has("FxiOS/") {
        Some("Firefox")
    } else if has("Chrome/") || has("CriOS/") || has("Chromium/") {
        Some("Chrome")
    } else if has("Safari/") && (has("Version/") || has("iPhone") || has("iPad")) {
        Some("Safari")
    } else {
        None
    };
    let os = if has("iPhone") || has("iPad") || has("iPod") {
        Some("iOS")
    } else if has("Android") {
        Some("Android")
    } else if has("Windows") {
        Some("Windows")
    } else if has("Macintosh") || has("Mac OS X") {
        Some("macOS")
    } else if has("Linux") || has("X11") || has("CrOS") {
        Some("Linux")
    } else {
        None
    };
    Device { browser, os }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{datetime, offset};

    #[test]
    fn user_agents_map_to_browser_and_os_families() {
        for (ua, browser, os) in [
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                Some("Firefox"),
                Some("Linux"),
            ),
            (
                "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36",
                Some("Chrome"),
                Some("Android"),
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
                Some("Safari"),
                Some("iOS"),
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0",
                Some("Edge"),
                Some("Windows"),
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 OPR/120.0.0.0",
                Some("Opera"),
                Some("macOS"),
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
                Some("Safari"),
                Some("macOS"),
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/142.0 Mobile/15E148 Safari/604.1",
                Some("Chrome"),
                Some("iOS"),
            ),
            ("curl/8.11.0", None, None),
            ("<script>alert(1)</script>", None, None),
            ("", None, None),
            (
                "Mozilla/5.0 (X11; Linux x86_64) Unknown/1.0",
                None,
                Some("Linux"),
            ),
        ] {
            assert_eq!(device(ua), Device { browser, os }, "{ua}");
        }
    }

    #[test]
    fn timestamps_are_formatted_in_utc() {
        let t = datetime!(2026-11-25 12:03:04 UTC);
        assert_eq!(iso(t), "2026-11-25T12:03:04Z");
        assert_eq!(human(t), "2026-11-25 12:03 UTC");
    }

    #[test]
    fn ago_buckets_relative_times() {
        let now = datetime!(2026-12-20 12:00:00 UTC);
        let before = |d: Duration| ago(now, now - d);
        assert_eq!(before(Duration::ZERO), Ago::JustNow);
        assert_eq!(before(Duration::seconds(30)), Ago::JustNow);
        assert_eq!(before(Duration::seconds(59)), Ago::JustNow);
        assert_eq!(before(Duration::seconds(-90)), Ago::JustNow, "clock skew");
        assert_eq!(before(Duration::seconds(60)), Ago::Minutes(1));
        assert_eq!(before(Duration::minutes(5)), Ago::Minutes(5));
        assert_eq!(before(Duration::seconds(3599)), Ago::Minutes(59));
        assert_eq!(before(Duration::hours(1)), Ago::Hours(1));
        assert_eq!(before(Duration::hours(3)), Ago::Hours(3));
        assert_eq!(before(Duration::minutes(24 * 60 - 1)), Ago::Hours(23));
        assert_eq!(before(Duration::days(1)), Ago::Days(1));
        assert_eq!(before(Duration::days(2)), Ago::Days(2));
        assert_eq!(
            before(Duration::days(7) - Duration::seconds(1)),
            Ago::Days(6)
        );
        assert_eq!(before(Duration::days(7)), Ago::On("2026-12-13".into()));
        assert_eq!(before(Duration::days(10)), Ago::On("2026-12-10".into()));
        assert_eq!(Ago::Minutes(5).key(), Some(("time.minutes_ago", 5)));
        assert_eq!(Ago::On("2026-12-10".into()).key(), None);
    }

    #[test]
    fn relative_time_messages_use_plural_rules() {
        let catalogs = crate::i18n::Catalogs::load(None).expect("catalogs");
        let text = |lang: &str, a: Ago| {
            let loc = crate::i18n::Locale::new(lang);
            let (key, count) = a.key().expect("key");
            catalogs.text(&loc, key, &[("count", count.into())])
        };
        assert_eq!(text("en", Ago::JustNow), "just now");
        assert_eq!(text("en", Ago::Minutes(1)), "1 minute ago");
        assert_eq!(text("en", Ago::Minutes(5)), "5 minutes ago");
        assert_eq!(text("en", Ago::Hours(1)), "1 hour ago");
        assert_eq!(text("en", Ago::Hours(3)), "3 hours ago");
        assert_eq!(text("en", Ago::Days(1)), "yesterday");
        assert_eq!(text("en", Ago::Days(2)), "2 days ago");
        assert_eq!(text("de", Ago::JustNow), "gerade eben");
        assert_eq!(text("de", Ago::Minutes(1)), "vor 1 Minute");
        assert_eq!(text("de", Ago::Minutes(5)), "vor 5 Minuten");
        assert_eq!(text("de", Ago::Hours(1)), "vor 1 Stunde");
        assert_eq!(text("de", Ago::Hours(3)), "vor 3 Stunden");
        assert_eq!(text("de", Ago::Days(1)), "gestern");
        assert_eq!(text("de", Ago::Days(2)), "vor 2 Tagen");
    }

    #[test]
    fn non_utc_offsets_are_converted() {
        let t = datetime!(2026-11-25 14:03:04 UTC).to_offset(offset!(+2));
        assert_eq!(iso(t), "2026-11-25T14:03:04Z");
        assert_eq!(human(t), "2026-11-25 14:03 UTC");
    }
}
