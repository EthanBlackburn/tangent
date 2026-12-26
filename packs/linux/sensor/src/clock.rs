//! When an event happened, as a line says it.
//!
//! The kernel stamps an event in nanoseconds since boot. A line's `time` is
//! the wall clock's, as eslogger writes one: UTC, nine digits of a second.

/// Nanoseconds of `clock` now.
fn now(clock: libc::clockid_t) -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a timespec of this frame, which the call fills.
    unsafe { libc::clock_gettime(clock, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

pub struct Clock {
    /// The wall clock at boot, in nanoseconds since 1970.
    boot: u64,
    /// A tick of the clock /proc counts a process's start in.
    tick: u64,
}

impl Clock {
    pub fn new() -> Self {
        // SAFETY: sysconf reads a constant of the system.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        Clock {
            boot: now(libc::CLOCK_REALTIME).saturating_sub(now(libc::CLOCK_BOOTTIME)),
            tick: 1_000_000_000 / hz,
        }
    }

    /// The wall clock now.
    pub fn now(&self) -> String {
        iso(now(libc::CLOCK_REALTIME))
    }

    /// The wall clock at `since_boot` nanoseconds.
    pub fn at(&self, since_boot: u64) -> String {
        iso(self.boot + since_boot)
    }

    /// When a process started, from the kernel's own nanoseconds: to the
    /// tick, which is as fine as /proc says it, so that a process known
    /// from an event and the same one read from /proc have one start.
    pub fn started(&self, since_boot: u64) -> String {
        self.at(since_boot / self.tick * self.tick)
    }

    /// When a process started, from /proc's ticks.
    pub fn started_ticks(&self, ticks: u64) -> String {
        self.at(ticks * self.tick)
    }
}

/// Nanoseconds since 1970 as `2026-03-02T09:30:00.000000000Z`.
pub fn iso(ns: u64) -> String {
    let (secs, nanos) = (ns / 1_000_000_000, ns % 1_000_000_000);
    let (days, of_day) = (secs / 86_400, secs % 86_400);
    // days since 1970 to a date (Howard Hinnant's civil_from_days)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_eslogger_writes_one() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            iso(1_772_443_800_000_000_123),
            "2026-03-02T09:30:00.000000123Z"
        );
        // the last day of a leap February, and the day after
        assert_eq!(
            iso(1_709_251_199_000_000_000),
            "2024-02-29T23:59:59.000000000Z"
        );
        assert_eq!(
            iso(1_709_251_200_000_000_000),
            "2024-03-01T00:00:00.000000000Z"
        );
    }

    /// A start the kernel gives in nanoseconds and /proc in ticks is one
    /// start.
    #[test]
    fn a_start_is_the_same_from_an_event_and_from_proc() {
        let clock = Clock {
            boot: 1_772_443_800_000_000_000,
            tick: 10_000_000,
        };
        assert_eq!(clock.started(12_349_999_999), clock.started_ticks(1234));
        assert_eq!(clock.started_ticks(1234), "2026-03-02T09:30:12.340000000Z");
    }
}
