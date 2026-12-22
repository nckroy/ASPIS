// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Date`]: its range, on both sides of each limit, and its conversions.

use aspis_interfaces::aspis::time::{control, date, v1 as time};
use aspis_time::{Date, NotADate};

/// The first second after 9999.
const YEAR_10000: i64 = 253_402_300_800;
/// The last second that a 32-bit count of seconds holds, in 2106.
const LAST_U32: i64 = 4_294_967_295;

#[test]
fn a_date_is_from_1970_to_9999() {
    for (seconds, nanos, want) in [
        (0, 0, Ok(())),
        (-1, 999_999_999, Err(NotADate::Range)),
        (i64::MIN, 0, Err(NotADate::Range)),
        (LAST_U32, 0, Ok(())),
        (LAST_U32 + 1, 0, Ok(())),
        (YEAR_10000 - 1, 999_999_999, Ok(())),
        (YEAR_10000, 0, Err(NotADate::Range)),
        (i64::MAX, 0, Err(NotADate::Range)),
        (0, 999_999_999, Ok(())),
        (0, 1_000_000_000, Err(NotADate::Nanos)),
        (1, u32::MAX, Err(NotADate::Nanos)),
    ] {
        let got = Date::new(seconds, nanos);
        assert_eq!(got.map(|_| ()), want, "{seconds}.{nanos:09}");
        // Every interface's copy of the type goes through the same check.
        let copies = [
            date::v1::types::Date { seconds, nanos }.try_into(),
            time::types::u1::Date { seconds, nanos }.try_into(),
            control::v1::types::u1::Date { seconds, nanos }.try_into(),
        ];
        assert_eq!(copies, [got; 3]);
        if let Ok(d) = got {
            assert_eq!((d.seconds(), d.nanos()), (seconds, nanos));
            assert_eq!(Date::from_nanos(d.as_nanos()), Ok(d));
            let back = date::v1::types::Date::from(d);
            assert_eq!((back.seconds, back.nanos), (seconds, nanos));
            let back = time::types::u1::Date::from(d);
            assert_eq!((back.seconds, back.nanos), (seconds, nanos));
            let back = control::v1::types::u1::Date::from(d);
            assert_eq!((back.seconds, back.nanos), (seconds, nanos));
        }
    }
    assert_eq!(Date::new(0, 0), Ok(Date::MIN));
    assert_eq!(Date::new(YEAR_10000 - 1, 999_999_999), Ok(Date::MAX));
    assert_eq!(Date::from_seconds(0), Date::MIN);
    assert_eq!(
        Date::from_seconds(u32::MAX),
        Date::new(LAST_U32, 0).unwrap()
    );
}

#[test]
fn nanoseconds_make_a_date() {
    let last = Date::MAX.as_nanos();
    for (nanos, want) in [
        (0, Ok(Date::MIN)),
        (-1, Err(NotADate::Range)),
        (-1_000_000_000, Err(NotADate::Range)),
        (999_999_999, Date::new(0, 999_999_999)),
        (1_000_000_000, Date::new(1, 0)),
        (last, Ok(Date::MAX)),
        (last + 1, Err(NotADate::Range)),
        (i128::MAX, Err(NotADate::Range)),
        (i128::MIN, Err(NotADate::Range)),
    ] {
        assert_eq!(Date::from_nanos(nanos), want, "{nanos}");
    }
}

#[test]
fn a_date_moves_on() {
    let d = Date::new(9, 999_999_999).unwrap();
    assert_eq!(d.plus(0), Ok(d));
    assert_eq!(d.plus(1), Date::new(10, 0));
    // 584 years are within the range, and what passes its end isn't.
    assert!(Date::MIN.plus(u64::MAX).is_ok());
    assert_eq!(Date::MAX.plus(0), Ok(Date::MAX));
    assert_eq!(Date::MAX.plus(1), Err(NotADate::Range));
    assert_eq!(Date::MAX.plus(u64::MAX), Err(NotADate::Range));
    // Later dates are greater, by the second and then by the nanosecond.
    assert!(d < d.plus(1).unwrap());
    assert!(Date::new(1, 0).unwrap() > Date::new(0, 999_999_999).unwrap());
}
