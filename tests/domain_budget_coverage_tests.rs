// =============================================================================
//    Copyright (c) 2026 Haixing Hu.
//
//    SPDX-License-Identifier: Apache-2.0
//
//    Licensed under the Apache License, Version 2.0.
// =============================================================================
//! Boundary coverage for domain writer modes and shared budgets.

#![cfg(feature = "json")]

use std::collections::BTreeMap;
use std::fmt;

use qubit_redact::Redact;
use qubit_redact::RedactionCompletion;
use qubit_redact::RedactionPolicy;
use qubit_redact::RedactionReason;
use qubit_redact::RedactionWriter;
use qubit_redact::Redactor;
use qubit_redact::Sensitivity;

/// Debug value that emits multiple fragments so bounded writers can stop it
/// before later fragments are evaluated.
struct FragmentedDebug;

impl fmt::Debug for FragmentedDebug {
    /// Emits two independently bounded fragments.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("first-fragment")?;
        formatter.write_str("raw-secret")
    }
}

/// Small nested value shared by all writer scopes.
struct NestedValue;

impl Redact for NestedValue {
    /// Writes a stable safe marker.
    fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
        writer.literal("nested-safe");
    }
}

/// Exercises every public domain-writer scope and field mode.
struct CompleteWriterSurface;

impl Redact for CompleteWriterSurface {
    /// Writes records, tuples, transparent fields, sequences, maps, variants,
    /// JSON, nested values, skipped fields, and trusted values.
    fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
        let sensitive_map = BTreeMap::from([
            (String::from("password"), String::from("raw-map-secret")),
            (String::from("public"), String::from("visible")),
        ]);
        let explicit_map = BTreeMap::from([(String::from("raw-key-secret"), String::from("raw-value-secret"))]);
        let json = serde_json::json!({"password": "raw-json-secret", "public": "visible"});

        writer.unredacted(&"trusted").unmarked(&"trusted-alias");
        writer.record("Surface", |fields| {
            fields
                .unredacted("public", || "visible")
                .sensitive_at_least(Sensitivity::Low, "low", || FragmentedDebug)
                .sensitive_at_least(Sensitivity::Secret, "secret", || "must-not-run")
                .sensitive_value_exact(Sensitivity::Medium, "medium", &String::from("raw-medium"))
                .json("json_text", r#"{"password":"raw-json-text-secret"}"#)
                .json_value("json_value", &json)
                .nested("nested", &NestedValue)
                .map_value("classified_map", &sensitive_map)
                .map_level_values(
                    "explicit_map",
                    &explicit_map,
                    Sensitivity::Secret,
                    Some(Sensitivity::Secret),
                )
                .keyed_value("keyed", "password", &String::from("raw-keyed-secret"))
                .skipped("skipped", || "raw-skipped-secret");
        });
        writer.tuple("Tuple", |fields| {
            fields.unredacted("", || "visible").nested("", &NestedValue);
        });
        writer.transparent(|fields| {
            fields.unredacted("", || "transparent");
        });
        writer.sequence(|items| {
            items
                .unredacted_item(|| "visible")
                .sensitive_item(Sensitivity::Low, || FragmentedDebug)
                .sensitive_item(Sensitivity::Secret, || "must-not-run")
                .json_value_item(&json)
                .nested_item(&NestedValue);
        });
        writer.map(|entries| {
            entries
                .unredacted_entry("public", || "visible")
                .sensitive_entry_at_least(Sensitivity::Low, "low", || FragmentedDebug)
                .sensitive_entry_at_least(Sensitivity::Secret, "secret", || "must-not-run")
                .nested_entry("nested", &NestedValue);
        });
        writer.variant("Example", "Variant", |fields| {
            fields.unredacted("public", || "visible");
        });
    }
}

/// Structure that begins exactly one requested domain scope.
enum SingleScope {
    Record,
    Sequence,
    Map,
}

impl Redact for SingleScope {
    /// Begins the selected scope so depth rejection paths are independently
    /// observable.
    fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
        match self {
            Self::Record => writer.record("Record", |fields| {
                fields.unredacted("value", || "visible");
            }),
            Self::Sequence => writer.sequence(|items| {
                items.unredacted_item(|| "visible");
            }),
            Self::Map => writer.map(|entries| {
                entries.unredacted_entry("value", || "visible");
            }),
        }
    }
}

/// Verifies render, inspection, and disabled modes traverse the same writer
/// surface without leaking enabled-mode sensitive inputs.
#[test]
fn test_domain_writer_surface_covers_render_inspection_and_disabled_modes() {
    let standard = Redactor::standard();
    let rendered = standard.redact_text(&CompleteWriterSurface);
    let inspected = standard
        .inspect(&CompleteWriterSurface)
        .expect("inspection should complete");
    let disabled = Redactor::new(RedactionPolicy::disabled()).redact_text(&CompleteWriterSurface);

    assert!(!rendered.text().as_str().contains("raw-"));
    assert_eq!(inspected.max_sensitivity(), Some(Sensitivity::Secret));
    assert!(disabled.text().as_str().contains("raw-map-secret"));
    assert!(disabled.text().as_str().contains("raw-skipped-secret"));
}

/// Verifies record, sequence, and map scope admission each fail closed when no
/// domain depth is available.
#[test]
fn test_domain_writer_scope_types_fail_closed_at_zero_depth() {
    let policy = RedactionPolicy::builder()
        .limits(|limits| {
            limits.max_depth(0);
        })
        .expect("limits")
        .build()
        .expect("policy");
    let redactor = Redactor::new(policy);

    for value in [SingleScope::Record, SingleScope::Sequence, SingleScope::Map] {
        let output = redactor.redact_text(&value);
        assert_eq!(output.summary().completion(), RedactionCompletion::Truncated);
        assert!(!output.text().as_str().contains("visible"));
    }
}

/// Verifies collection and output exhaustion stop later accessors and report a
/// truthful truncated result.
#[test]
fn test_domain_writer_stops_accessors_at_collection_and_output_limits() {
    let collection_policy = RedactionPolicy::builder()
        .limits(|limits| {
            limits.max_collection_items(0);
        })
        .expect("limits")
        .build()
        .expect("policy");
    let output_policy = RedactionPolicy::builder()
        .limits(|limits| {
            limits.max_output_bytes(8);
        })
        .expect("limits")
        .build()
        .expect("policy");

    let collection_output = Redactor::new(collection_policy).redact_text(&CompleteWriterSurface);
    let output_limited = Redactor::new(output_policy).redact_text(&CompleteWriterSurface);

    assert_eq!(collection_output.summary().completion(), RedactionCompletion::Truncated);
    assert_eq!(output_limited.summary().completion(), RedactionCompletion::Exhausted);
    assert!(output_limited.text().as_str().len() <= 8);
    assert!(!output_limited.text().as_str().contains("raw-secret"));
}

/// Verifies invalid and input-rejected JSON fields publish only safe bounded
/// diagnostics through the enclosing domain transaction.
#[test]
fn test_domain_json_fields_fail_closed_for_invalid_and_input_limited_values() {
    struct JsonFields;

    impl Redact for JsonFields {
        /// Writes invalid text and a parsed value through the domain writer.
        fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
            writer.record("JsonFields", |fields| {
                fields
                    .json("invalid", "{raw-secret")
                    .json_value("parsed", &serde_json::json!({"password": "raw-secret"}));
            });
        }
    }

    let policy = RedactionPolicy::builder()
        .limits(|limits| {
            limits.max_input_bytes(0);
            limits.max_json_nodes(0);
        })
        .expect("limits")
        .build()
        .expect("policy");
    let output = Redactor::new(policy).redact_text(&JsonFields);

    assert_eq!(output.summary().completion(), RedactionCompletion::Truncated);
    assert!(!output.text().as_str().contains("raw-secret"));
}

/// Variant prefixes are emitted only after structural admission succeeds.
#[test]
fn test_variant_prefix_waits_for_admission() {
    struct Variant;

    impl Redact for Variant {
        fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
            writer.variant("Enum", "Case", |fields| {
                fields.unredacted("value", || "visible");
            });
        }
    }

    for policy in [
        RedactionPolicy::builder()
            .limits(|limits| {
                limits.max_depth(0);
            })
            .expect("limits")
            .build()
            .expect("policy"),
        RedactionPolicy::builder()
            .limits(|limits| {
                limits.max_nodes(0);
            })
            .expect("limits")
            .build()
            .expect("policy"),
    ] {
        let output = Redactor::new(policy).redact_text(&Variant);
        assert!(!output.text().as_str().contains("Enum::"));
        assert!(!output.summary().reasons().contains(RedactionReason::OutputLimitReached));
    }

    for maximum in 0..13 {
        let policy = RedactionPolicy::builder()
            .limits(|limits| {
                limits.max_output_bytes(maximum);
            })
            .expect("limits")
            .build()
            .expect("policy");
        let output = Redactor::new(policy).redact_text(&Variant);
        assert!(!output.text().as_str().contains("Enum::"), "budget {maximum}");
        assert!(
            output.summary().reasons().contains(RedactionReason::OutputLimitReached),
            "budget {maximum}"
        );
    }
}

/// JSON output exhaustion closes its domain frame and enclosing transactions.
#[test]
fn test_domain_json_output_limit_closes_following_access() {
    use std::cell::Cell;

    struct JsonThenField<'a>(&'a Cell<usize>);
    impl Redact for JsonThenField<'_> {
        fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
            writer.record("JsonThenField", |fields| {
                fields.json("payload", r#"{"secret":"long-value"}"#);
                fields.unredacted("later", || {
                    self.0.set(self.0.get() + 1);
                    "later-value"
                });
            });
        }
    }

    struct InvalidJsonThenField<'a>(&'a Cell<usize>);
    impl Redact for InvalidJsonThenField<'_> {
        fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
            writer.record("InvalidJsonThenField", |fields| {
                fields.json("payload", "{invalid-json");
                fields.unredacted("later", || {
                    self.0.set(self.0.get() + 1);
                    "later-value"
                });
            });
        }
    }

    struct Visited<'a>(&'a Cell<usize>);
    impl Redact for Visited<'_> {
        fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
            self.0.set(self.0.get() + 1);
            writer.literal("visited");
        }
    }

    let mut direct_exercised = false;
    let mut invalid_exercised = false;
    let mut composer_exercised = false;
    let mut batch_exercised = false;
    for maximum in 12..48 {
        let policy = RedactionPolicy::builder()
            .limits(|limits| {
                limits.max_output_bytes(maximum);
            })
            .expect("limits")
            .build()
            .expect("policy");

        let later_calls = Cell::new(0);
        let output = Redactor::new(policy.clone()).redact_text(&JsonThenField(&later_calls));
        if output.summary().reasons().contains(RedactionReason::OutputLimitReached) {
            assert_eq!(later_calls.get(), 0, "domain field, budget {maximum}");
            assert!(!output.text().as_str().contains("later-value"));
            direct_exercised = true;
        }

        let invalid_calls = Cell::new(0);
        let invalid = Redactor::new(policy.clone()).redact_text(&InvalidJsonThenField(&invalid_calls));
        if invalid
            .summary()
            .reasons()
            .contains(RedactionReason::OutputLimitReached)
        {
            assert_eq!(invalid_calls.get(), 0, "invalid JSON field, budget {maximum}");
            invalid_exercised = true;
        }

        let composer_calls = Cell::new(0);
        let composer_output = Redactor::new(policy.clone())
            .text_composer()
            .value(&JsonThenField(&Cell::new(0)))
            .field("after", &CountedDisplay(&composer_calls))
            .finish();
        if composer_output
            .summary()
            .reasons()
            .contains(RedactionReason::OutputLimitReached)
        {
            assert_eq!(composer_calls.get(), 0, "composer field, budget {maximum}");
            composer_exercised = true;
        }

        let batch_calls = Cell::new(0);
        let mut batch = Redactor::new(policy).diagnostic_batch();
        let _first = batch.redact_value(&JsonThenField(&Cell::new(0)));
        let _second = batch.redact_value(&Visited(&batch_calls));
        let batch_output = batch.finish();
        if batch_output
            .summary()
            .reasons()
            .contains(RedactionReason::OutputLimitReached)
        {
            assert_eq!(batch_calls.get(), 0, "batch record, budget {maximum}");
            batch_exercised = true;
        }
    }
    assert!(direct_exercised, "a bounded JSON render must hit output exhaustion");
    assert!(
        invalid_exercised,
        "an invalid JSON render must close after output exhaustion"
    );
    assert!(
        composer_exercised,
        "composer transaction must close after JSON exhaustion"
    );
    assert!(batch_exercised, "batch transaction must close after JSON exhaustion");
}

struct CountedDisplay<'a>(&'a std::cell::Cell<usize>);
impl fmt::Display for CountedDisplay<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.set(self.0.get() + 1);
        formatter.write_str("counted")
    }
}
