// =============================================================================
//    Copyright (c) 2026 Haixing Hu.
//
//    SPDX-License-Identifier: Apache-2.0
//
//    Licensed under the Apache License, Version 2.0.
// =============================================================================
//! Process-local identities for independently published transactions.

#[cfg(test)]
use std::cell::Cell;

use qubit_atomic::atomic::primitive::AtomicU64;

// Per-test-thread observation of identity allocation without interference
// from concurrently executing tests.
#[cfg(test)]
thread_local! {
    static CURRENT_THREAD_ISSUED_IDS: Cell<usize> = const { Cell::new(0) };
}

/// Process-local source for transaction identities.
static NEXT_TRANSACTION_ID: AtomicU64 = AtomicU64::const_new(1);

/// Allocates a process-local transaction identity using a wrapping counter.
///
/// # Returns
///
/// The next process-local identifier. The counter wraps after exhausting
/// `u64`; identities are not persistent or globally unique identifiers.
#[inline]
pub(super) fn next_transaction_id() -> u64 {
    #[cfg(test)]
    CURRENT_THREAD_ISSUED_IDS.set(CURRENT_THREAD_ISSUED_IDS.get().saturating_add(1));
    NEXT_TRANSACTION_ID.relaxed().fetch_inc()
}

#[cfg(test)]
mod tests {
    use qubit_atomic::atomic::primitive::AtomicU64;

    use super::CURRENT_THREAD_ISSUED_IDS;
    use crate::Redactor;

    /// One-shot text publication does not allocate a batch-only transaction
    /// identity, while explicitly starting a batch allocates exactly one.
    #[test]
    fn test_one_shot_redaction_does_not_allocate_batch_identity() {
        let before = CURRENT_THREAD_ISSUED_IDS.get();
        let redactor = Redactor::standard();

        let _ = redactor.redact_field("password", "raw-secret");
        assert_eq!(CURRENT_THREAD_ISSUED_IDS.get(), before);

        let _batch = redactor.diagnostic_batch();
        assert_eq!(CURRENT_THREAD_ISSUED_IDS.get(), before.saturating_add(1));
    }

    #[test]
    fn test_wrapping_counter_returns_previous_value() {
        let counter = AtomicU64::const_new(u64::MAX);

        assert_eq!(counter.relaxed().fetch_inc(), u64::MAX);
        assert_eq!(counter.relaxed().fetch_inc(), 0);
    }
}
