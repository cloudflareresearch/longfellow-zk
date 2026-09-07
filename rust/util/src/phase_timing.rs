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

//! Feature-gated phase timing for prover/verifier cost analysis.
//!
//! With the `phase-timing` feature disabled (the default), `phase` and `label` return
//! zero-sized guards and do not access a clock or storage. Instrumented call sites should use
//! [`phase_guard!`] and [`phase_label!`], which also erase argument evaluation when disabled.
//!
//! Records accumulate per thread, aggregated by name. A phase's recorded name is the
//! concatenation of the currently active label prefixes (outermost first) and its own local
//! name, so nested labels compose into hierarchical names such as `"hash/sha256"` without
//! either function inserting a separator itself.
//!
//! ```
//! use util::phase_timing::{records, reset};
//! use util::{phase_guard, phase_label};
//!
//! reset();
//! {
//!     let _l = phase_label!("hash/");
//!     let _p = phase_guard!("sha256");
//!     // ... timed work ...
//! }
//! for r in records() {
//!     println!("{}: {} call(s), {:?}", r.name, r.calls, r.total);
//! }
//! ```

use std::time::Duration;

/// One aggregated phase timing entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseRecord {
    /// Concatenation of enclosing label prefixes and the phase's local name.
    pub name: String,
    /// Number of `phase(..)` guards started under this name.
    pub calls: u64,
    /// Sum of elapsed time across all calls.
    pub total: Duration,
}

/// Creates a phase guard, or a zero-sized no-op without evaluating the name when disabled.
#[cfg(feature = "phase-timing")]
#[macro_export]
macro_rules! phase_guard {
    ($name:expr) => {
        $crate::phase_timing::phase($name)
    };
}

/// Creates a phase guard, or a zero-sized no-op without evaluating the name when disabled.
#[cfg(not(feature = "phase-timing"))]
#[macro_export]
macro_rules! phase_guard {
    ($name:expr) => {
        $crate::phase_timing::PhaseGuard
    };
}

/// Creates a label guard, or a zero-sized no-op without evaluating the prefix when disabled.
#[cfg(feature = "phase-timing")]
#[macro_export]
macro_rules! phase_label {
    ($prefix:expr) => {
        $crate::phase_timing::label($prefix)
    };
}

/// Creates a label guard, or a zero-sized no-op without evaluating the prefix when disabled.
#[cfg(not(feature = "phase-timing"))]
#[macro_export]
macro_rules! phase_label {
    ($prefix:expr) => {
        $crate::phase_timing::LabelGuard
    };
}

#[cfg(feature = "phase-timing")]
mod enabled {
    use std::{
        cell::RefCell,
        collections::BTreeMap,
        marker::PhantomData,
        time::{Duration, Instant},
    };

    use super::PhaseRecord;

    #[derive(Default)]
    struct Agg {
        calls: u64,
        total: Duration,
    }

    #[derive(Default)]
    struct TimingState {
        next_label_token: u64,
        labels: Vec<LabelEntry>,
        records: BTreeMap<String, Agg>,
    }

    struct LabelEntry {
        token: u64,
        prefix: String,
    }

    struct PhaseRecording {
        name: String,
        start: Instant,
    }

    thread_local! {
        static STATE: RefCell<TimingState> = RefCell::new(TimingState::default());
    }

    /// RAII guard returned by [`phase`]. Records the elapsed time under the phase's full name
    /// when dropped.
    #[must_use = "the phase ends when this guard is dropped"]
    pub struct PhaseGuard {
        recording: Option<PhaseRecording>,
        // A guard must be dropped on the thread whose timing state it updates.
        _not_send: PhantomData<*const ()>,
    }

    impl Drop for PhaseGuard {
        fn drop(&mut self) {
            let Some(recording) = self.recording.take() else {
                return;
            };
            let elapsed = recording.start.elapsed();
            let _ = STATE.try_with(|cell| {
                let mut state = cell.borrow_mut();
                let agg = state.records.entry(recording.name).or_default();
                agg.calls += 1;
                agg.total += elapsed;
            });
        }
    }

    /// RAII guard returned by [`label`]. Pops the label back off the active stack when dropped.
    #[must_use = "the label applies until this guard is dropped"]
    pub struct LabelGuard {
        token: Option<u64>,
        _not_send: PhantomData<*const ()>,
    }

    impl Drop for LabelGuard {
        fn drop(&mut self) {
            let Some(token) = self.token.take() else {
                return;
            };
            let _ = STATE.try_with(|cell| {
                let mut state = cell.borrow_mut();
                if let Some(index) = state.labels.iter().position(|label| label.token == token) {
                    state.labels.remove(index);
                }
            });
        }
    }

    /// Starts timing a phase named by the concatenation of active label prefixes and `name`.
    /// The elapsed time is recorded under that name when the returned guard is dropped.
    pub fn phase(name: &str) -> PhaseGuard {
        let recording = STATE
            .try_with(|cell| {
                let state = cell.borrow();
                let mut full = String::with_capacity(
                    state
                        .labels
                        .iter()
                        .map(|label| label.prefix.len())
                        .sum::<usize>()
                        + name.len(),
                );
                for label in &state.labels {
                    full.push_str(&label.prefix);
                }
                full.push_str(name);
                PhaseRecording {
                    name: full,
                    start: Instant::now(),
                }
            })
            .ok();
        PhaseGuard {
            recording,
            _not_send: PhantomData,
        }
    }

    /// Pushes `prefix` onto the active label stack for the current thread. Phases and nested
    /// labels started before the returned guard is dropped have `prefix` prepended to their
    /// name.
    pub fn label(prefix: &str) -> LabelGuard {
        let token = STATE
            .try_with(|cell| {
                let mut state = cell.borrow_mut();
                let token = state.next_label_token;
                state.next_label_token = state.next_label_token.wrapping_add(1);
                state.labels.push(LabelEntry {
                    token,
                    prefix: prefix.to_string(),
                });
                token
            })
            .ok();
        LabelGuard {
            token,
            _not_send: PhantomData,
        }
    }

    /// Clears all recorded phases for the current thread. The active label stack, if any, is
    /// left as-is.
    pub fn reset() {
        let _ = STATE.try_with(|cell| cell.borrow_mut().records.clear());
    }

    /// Returns a snapshot of every phase recorded so far on the current thread, aggregated by
    /// name and sorted by name.
    pub fn records() -> Vec<PhaseRecord> {
        STATE
            .try_with(|cell| {
                cell.borrow()
                    .records
                    .iter()
                    .map(|(name, agg)| PhaseRecord {
                        name: name.clone(),
                        calls: agg.calls,
                        total: agg.total,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}
#[cfg(feature = "phase-timing")]
pub use enabled::{label, phase, records, reset, LabelGuard, PhaseGuard};

#[cfg(not(feature = "phase-timing"))]
mod disabled {
    use super::PhaseRecord;

    /// No-op stand-in for the `phase-timing` guard. Carries no state.
    #[must_use = "the phase ends when this guard is dropped"]
    pub struct PhaseGuard;

    /// No-op stand-in for the `phase-timing` guard. Carries no state.
    #[must_use = "the label applies until this guard is dropped"]
    pub struct LabelGuard;

    /// No-op: the `phase-timing` feature is disabled.
    pub fn phase(_name: &str) -> PhaseGuard {
        PhaseGuard
    }

    /// No-op: the `phase-timing` feature is disabled.
    pub fn label(_prefix: &str) -> LabelGuard {
        LabelGuard
    }

    /// No-op: the `phase-timing` feature is disabled.
    pub fn reset() {}

    /// Always empty: the `phase-timing` feature is disabled.
    pub fn records() -> Vec<PhaseRecord> {
        Vec::new()
    }
}
#[cfg(not(feature = "phase-timing"))]
pub use disabled::{label, phase, records, reset, LabelGuard, PhaseGuard};
