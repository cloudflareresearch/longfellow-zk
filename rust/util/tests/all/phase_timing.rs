// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use util::phase_timing::{label, phase, records, reset};
use util::{phase_guard, phase_label};

#[cfg(feature = "phase-timing")]
#[test]
fn test_repeated_calls_aggregate_by_name_and_count() {
    reset();
    {
        let _p = phase("loop");
    }
    let after_one = records();
    assert_eq!(after_one.len(), 1);
    assert_eq!(after_one[0].name, "loop");
    assert_eq!(after_one[0].calls, 1);
    let total_after_one = after_one[0].total;

    for _ in 0..4 {
        let _p = phase("loop");
    }
    let after_five = records();
    assert_eq!(after_five.len(), 1);
    assert_eq!(after_five[0].name, "loop");
    assert_eq!(after_five[0].calls, 5);
    assert!(after_five[0].total >= total_after_one);
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_nested_labels_compose_full_name() {
    reset();
    {
        let _outer = label("a/");
        {
            let _inner = label("b/");
            let _p = phase("x");
        }
        let _p = phase("y");
    }
    let recs = records();
    let names: Vec<&str> = recs.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["a/b/x", "a/y"]);
    assert_eq!(recs[0].calls, 1);
    assert_eq!(recs[1].calls, 1);

    reset();
    {
        let _p = phase("z");
    }
    assert_eq!(records()[0].name, "z");
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_out_of_order_label_drop_preserves_inner_label() {
    reset();
    let outer = label("outer/");
    let inner = label("inner/");
    drop(outer);
    {
        let _p = phase("x");
    }
    drop(inner);
    {
        let _p = phase("y");
    }
    let names: Vec<String> = records().into_iter().map(|record| record.name).collect();
    assert_eq!(names, vec!["inner/x", "y"]);
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_enabled_macros_record_phase_and_label() {
    reset();
    {
        let _label = phase_label!("hash/");
        let _phase = phase_guard!("sha256");
    }
    let recs = records();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].name, "hash/sha256");
    assert_eq!(recs[0].calls, 1);
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_reset_clears_records() {
    reset();
    {
        let _p = phase("p");
    }
    assert_eq!(records().len(), 1);

    reset();
    assert!(records().is_empty());

    {
        let _p = phase("p");
    }
    assert_eq!(records()[0].calls, 1);
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_records_are_sorted_by_name_not_creation_order() {
    reset();
    {
        let _p = phase("zeta");
    }
    {
        let _p = phase("alpha");
    }
    {
        let _p = phase("mid");
    }
    let recs = records();
    let names: Vec<&str> = recs.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["alpha", "mid", "zeta"]);
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_phase_records_at_least_the_sleep_duration() {
    use std::time::Duration;

    reset();
    let sleep_for = Duration::from_millis(20);
    {
        let _p = phase("sleepy");
        std::thread::sleep(sleep_for);
    }
    let recs = records();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].calls, 1);
    // `thread::sleep` never returns early, so this lower bound is not flaky.
    assert!(recs[0].total >= sleep_for);
}

// Guard drops must tolerate thread-local teardown ordering.
#[cfg(feature = "phase-timing")]
#[test]
fn test_phase_guard_drop_after_thread_local_teardown_does_not_panic() {
    use std::cell::RefCell;

    use util::phase_timing::PhaseGuard;

    std::thread_local! {
        static HOLDER: RefCell<Option<PhaseGuard>> = const { RefCell::new(None) };
    }
    let handle = std::thread::spawn(|| {
        HOLDER.with(|_| {});
        let guard = phase("teardown");
        HOLDER.with(|h| *h.borrow_mut() = Some(guard));
    });
    assert!(handle.join().is_ok());
}

#[cfg(feature = "phase-timing")]
#[test]
fn test_label_guard_drop_after_thread_local_teardown_does_not_panic() {
    use std::cell::RefCell;

    use util::phase_timing::LabelGuard;

    std::thread_local! {
        static HOLDER: RefCell<Option<LabelGuard>> = const { RefCell::new(None) };
    }
    let handle = std::thread::spawn(|| {
        HOLDER.with(|_| {});
        let guard = label("teardown/");
        HOLDER.with(|h| *h.borrow_mut() = Some(guard));
    });
    assert!(handle.join().is_ok());
}

#[cfg(not(feature = "phase-timing"))]
#[test]
fn test_disabled_phase_and_label_are_noop() {
    reset();
    {
        let _l = label("hash/");
        let _p = phase("sha256");
    }
    assert!(records().is_empty());
    reset(); // Must not panic even though there is nothing to reset.
}

#[cfg(not(feature = "phase-timing"))]
#[test]
fn test_disabled_guards_are_zero_sized() {
    use util::phase_timing::{LabelGuard, PhaseGuard};

    assert_eq!(std::mem::size_of::<PhaseGuard>(), 0);
    assert_eq!(std::mem::size_of::<LabelGuard>(), 0);
}

#[cfg(not(feature = "phase-timing"))]
#[test]
fn test_disabled_macros_do_not_evaluate_arguments() {
    let evaluated = std::cell::Cell::new(false);
    let _label = phase_label!({
        evaluated.set(true);
        "hash/"
    });
    let _phase = phase_guard!({
        evaluated.set(true);
        "sha256"
    });
    assert!(!evaluated.get());
}
