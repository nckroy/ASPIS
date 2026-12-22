// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The settings' check.

use aspis_memory::settings::*;

fn with(change: impl Fn(&mut Wanted)) -> Result<Settings, BadSetting> {
    let mut w = DEFAULTS;
    change(&mut w);
    Settings::new(w)
}

#[test]
fn the_defaults_pass() {
    let s = Settings::new(DEFAULTS).unwrap();
    assert_eq!(s.low_watermark(), 4_096);
    assert_eq!(s.batch(), 64);
    assert_eq!(s.reclaim_within_ms(), 1_000);
    assert_eq!(s.pressure_wait_ms(), 100);
    assert_eq!(s.pager_within_ms(), 5_000);
}

/// Below 3,072 pages, 32 floors of 64 pages and the 1,024 that stay free
/// don't fit.
#[test]
fn a_low_watermark_below_the_floors_is_refused() {
    assert_eq!(MIN_LOW_WATERMARK_PAGES, 3_072);
    let low = |pages| with(|w| w.low_watermark_pages = pages);
    for pages in [0, 1_024, 3_071] {
        assert_eq!(low(pages), Err(BadSetting::LowWatermark), "{pages}");
    }
    assert!(low(3_072).is_ok());
    assert!(low(u32::MAX).is_ok());
}

#[test]
fn each_other_setting_has_its_range() {
    let reclaim = |ms| with(|w| (w.reclaim_within_ms, w.pressure_wait_ms) = (ms, 1));
    assert_eq!(reclaim(9), Err(BadSetting::ReclaimWithin));
    assert!(reclaim(10).is_ok());

    let pressure = |ms| with(|w| w.pressure_wait_ms = ms);
    assert_eq!(pressure(0), Err(BadSetting::PressureWait));
    assert!(pressure(1).is_ok());
    assert!(pressure(1_000).is_ok());
    assert_eq!(pressure(1_001), Err(BadSetting::PressureWait));

    let pager = |ms| with(|w| w.pager_within_ms = ms);
    assert_eq!(pager(9), Err(BadSetting::PagerWithin));
    assert!(pager(10).is_ok());

    let batch = |pages| with(|w| w.lending_batch_pages = pages);
    assert_eq!(batch(0), Err(BadSetting::LendingBatch));
    assert!(batch(1).is_ok());
    assert!(batch(1_024).is_ok());
    assert_eq!(batch(1_025), Err(BadSetting::LendingBatch));
}
