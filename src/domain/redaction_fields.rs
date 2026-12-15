// =============================================================================
//    Copyright (c) 2026 Haixing Hu.
//
//    SPDX-License-Identifier: Apache-2.0
//
//    Licensed under the Apache License, Version 2.0.
// =============================================================================
//! Field scope for structured domain redaction.

use std::fmt::Debug;

#[cfg(feature = "json")]
use serde_json::Value;

use crate::Sensitivity;
use crate::domain::Redact;
use crate::domain::RedactLevelValue;
use crate::domain::RedactionWriter;
use crate::domain::internal::resolve_keyed_field;
use crate::policy::ResolvedField;

/// Provides bounded redaction operations for named domain fields.
///
/// The scope is supplied by [`RedactionWriter::record`], `tuple`, or
/// `transparent`; it borrows the writer and shares its session limits.
///
/// # Type Parameters
///
/// * `'writer` - Temporary borrow of the domain writer for this scope.
/// * `'session` - Lifetime of the session borrowed by that writer.
///
/// # Examples
///
/// ```
/// use qubit_redact::{Redact, RedactionWriter, Redactor, Sensitivity};
///
/// struct Credentials;
///
/// impl Redact for Credentials {
///     fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
///         writer.record("Credentials", |fields| {
///             fields.sensitive_at_least(Sensitivity::Secret, "token", || "raw-secret");
///         });
///     }
/// }
///
/// let output = Redactor::standard().redact_text(&Credentials);
/// assert!(!output.text().as_str().contains("raw-secret"));
/// ```
///
/// A display name labels a nested payload; use `keyed_nested` when a business
/// key should classify the entire payload:
///
/// ```
/// use qubit_redact::{Redact, RedactionPolicy, RedactionWriter, Redactor};
///
/// #[derive(Debug)]
/// struct Payload;
///
/// impl Redact for Payload {
///     fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
///         writer.record("Payload", |fields| {
///             fields.unredacted("value", || "visible");
///         });
///     }
/// }
///
/// struct ByLabel(Payload);
/// impl Redact for ByLabel {
///     fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
///         writer.record("ByLabel", |fields| {
///             fields.nested("password", &self.0);
///         });
///     }
/// }
///
/// struct ByBusinessKey(Payload);
/// impl Redact for ByBusinessKey {
///     fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
///         writer.record("ByBusinessKey", |fields| {
///             fields.keyed_nested("payload", "password", &self.0);
///         });
///     }
/// }
///
/// let policy = RedactionPolicy::builder()
///     .fields(|fields| { fields.secret_sensitive("password"); })
///     .expect("valid field rule")
///     .build()
///     .expect("valid policy");
/// let redactor = Redactor::new(policy);
/// let labeled = redactor.redact_text(&ByLabel(Payload));
/// assert!(labeled.text().as_str().contains("visible"));
/// let keyed = redactor.redact_text(&ByBusinessKey(Payload));
/// assert!(!keyed.text().as_str().contains("visible"));
/// ```
///
/// With the `json` feature, the display label also does not classify the
/// complete JSON value; its object keys are classified recursively:
///
/// ```
/// #[cfg(feature = "json")]
/// fn json_example() {
/// use qubit_redact::{Redact, RedactionPolicy, RedactionWriter, Redactor};
///
/// struct JsonPayload(serde_json::Value);
/// impl Redact for JsonPayload {
///     fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
///         writer.record("JsonPayload", |fields| {
///             fields.json_value("password", &self.0);
///         });
///     }
/// }
///
/// let policy = RedactionPolicy::builder()
///     .fields(|fields| { fields.secret_sensitive("password"); })
///     .expect("valid field rule")
///     .build()
///     .expect("valid policy");
/// let value = serde_json::json!({"visible": "data"});
/// let output = Redactor::new(policy).redact_text(&JsonPayload(value));
/// assert!(output.text().as_str().contains("data"));
/// }
/// #[cfg(feature = "json")]
/// json_example();
/// ```
pub struct RedactionFields<'writer, 'session> {
    /// Domain writer receiving field output.
    pub(super) writer: &'writer mut RedactionWriter<'session>,
    /// Whether field names are emitted before values.
    pub(super) named: bool,
}

impl<'writer, 'session> RedactionFields<'writer, 'session> {
    /// Writes a field that the implementer has explicitly classified as safe
    /// to expose without redaction.
    ///
    /// # Warning
    ///
    /// This method is an explicit trust-boundary bypass: it does not consult
    /// runtime field policy, even when that policy is strict, and it executes
    /// `access`. Use it only for values independently reviewed as safe to
    /// expose. Never pass credentials, user-controlled diagnostic data, or a
    /// value whose classification depends on runtime policy. Every field
    /// requiring redaction must use [`Self::sensitive_at_least`] or another
    /// redaction-aware writer method instead.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Debug value produced by the accessor.
    /// * `F` - One-shot lazy accessor for the source value.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `access` - Lazy source accessor, evaluated only when this operation
    ///   needs the value.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    ///
    /// # Panics
    ///
    /// Propagates accessor or formatter panics when rendering needs the value.
    pub fn unredacted<T, F>(&mut self, name: &str, access: F) -> &mut Self
    where
        T: Debug,
        F: FnOnce() -> T,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        self.write_admitted_unredacted(name, access)
    }

    /// Writes a field that has no explicit redaction mode.
    ///
    /// # Warning
    ///
    /// This is the derive-facing semantic alias for [`Self::unredacted`] and
    /// carries the same trust-boundary requirements.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Debug value produced by the accessor.
    /// * `F` - One-shot lazy accessor for the source value.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `access` - Lazy source accessor, evaluated only when this operation
    ///   needs the value.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    ///
    /// # Panics
    ///
    /// Propagates accessor or formatter panics when rendering needs the value.
    #[inline]
    pub fn unmarked<T, F>(&mut self, name: &str, access: F) -> &mut Self
    where
        T: Debug,
        F: FnOnce() -> T,
    {
        self.unredacted(name, access)
    }

    /// Writes a field with an explicit minimum sensitivity.
    ///
    /// The effective sensitivity is the stronger of `level` and the active
    /// policy's classification for `name`. A policy may therefore raise this
    /// field's protection, but can never lower the implementer's explicit
    /// minimum. When that effective level is [`Sensitivity::High`] or
    /// [`Sensitivity::Secret`], `access` is not evaluated while redaction is
    /// enabled.
    ///
    /// This deliberate minimum-level composition lets an implementation mark
    /// a field conservatively while still allowing a deployment policy to
    /// raise protection for a shared name. The policy is consulted only for
    /// that final effective level; it does not replace the explicit marker.
    ///
    /// `access` must nevertheless be a valid lazy accessor for the actual
    /// field value. In particular, callers must not replace it with a panic or
    /// an unrelated sentinel merely because `level` is
    /// [`Sensitivity::Secret`]: a disabled policy restores source values and
    /// therefore evaluates the closure. Lower effective sensitivity levels
    /// may also require the raw value to produce a partial mask.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Debug value produced by the accessor.
    /// * `F` - One-shot lazy accessor for the source value.
    ///
    /// # Parameters
    ///
    /// * `level` - Minimum sensitivity enforced for the field.
    /// * `name` - Diagnostic field name used for policy classification.
    /// * `access` - Lazy accessor that returns the actual field value whenever
    ///   the selected policy needs it.
    ///
    /// # Returns
    ///
    /// This field writer for continued chained output.
    ///
    /// # Panics
    ///
    /// Propagates a panic from `access` when the selected policy evaluates the
    /// closure, including when redaction is disabled.
    pub fn sensitive_at_least<T, F>(&mut self, level: Sensitivity, name: &str, access: F) -> &mut Self
    where
        T: Debug,
        F: FnOnce() -> T,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        if self.writer.session.policy().is_disabled() {
            if self.writer.session.is_inspection() {
                return self;
            }
            self.write_prefix(name);
            if !self.writer.can_write() {
                return self;
            }
            self.writer.write_level_scalar(level, &access());
            self.writer.write_fragment(", ");
            return self;
        }
        let effective_level = self
            .writer
            .session
            .policy()
            .sensitivity_for(name)
            .map_or(level, |policy_level| policy_level.max(level));
        if self.writer.session.is_inspection() {
            self.writer.session.observe_sensitivity(effective_level);
            return self;
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        if matches!(effective_level, Sensitivity::High | Sensitivity::Secret) {
            let value = self
                .writer
                .session
                .policy()
                .masking()
                .mask_opaque_bounded(effective_level, self.writer.remaining_output_bytes());
            self.writer.write_debug(&value);
        } else {
            self.writer.write_masked_debug(effective_level, &access());
        }
        self.writer.write_fragment(", ");
        self
    }

    /// Writes a sealed level-capable value while preserving its recursive
    /// container shape and masking every scalar leaf independently.
    ///
    /// The explicit `level` is final: field rules, floors, and strict unknown
    /// handling do not raise or lower it. Disabled policy still restores
    /// values. This is the sealed-value contract used by derive expansion:
    /// callers choose the exact level for every scalar leaf, and policy rules
    /// classify surrounding named fields without changing those leaf levels.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Supported scalar or recursive container with level-aware
    ///   redaction.
    ///
    /// # Parameters
    ///
    /// * `level` - Exact sensitivity applied to each scalar leaf.
    /// * `name` - Display label and field-admission name.
    /// * `value` - Borrowed source value to write through this scope.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[doc(hidden)]
    pub fn sensitive_value_exact<T>(&mut self, level: Sensitivity, name: &str, value: &T) -> &mut Self
    where
        T: RedactLevelValue + ?Sized,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        if self.writer.session.is_inspection() {
            if !self.writer.session.policy().is_disabled() {
                self.writer.session.observe_sensitivity(level);
            }
            return self;
        }
        self.write_prefix(name);
        if self.writer.can_write() {
            value.write_redacted_level(self.writer, level);
            self.writer.write_fragment(", ");
        }
        self
    }

    /// Redacts JSON text for a named field through this shared transaction.
    ///
    /// `name` is a display label and participates in field admission; it does
    /// not classify the whole JSON value. Object keys inside the JSON are
    /// classified recursively. Use [`Self::keyed_nested`] when a business key
    /// should classify the entire payload.
    ///
    /// Returns this field writer for continued chained output. If field
    /// admission fails, a safe replacement is written within the current
    /// transaction budget.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - JSON text to parse and redact.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[cfg(feature = "json")]
    pub fn json(&mut self, name: &str, value: &str) -> &mut Self {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        if self.writer.session.policy().is_disabled() {
            if !self.writer.session.admit_input(value.len()) {
                if !self.writer.session.is_inspection() {
                    self.write_prefix(name);
                    self.writer.truncate_without_output_limit();
                }
                return self;
            }
            return self.write_admitted_unredacted(name, || value);
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        self.writer.write_json_text(value);
        self.writer.write_fragment(", ");
        self
    }

    /// Writes a borrowed parsed JSON value without cloning or modifying it.
    ///
    /// `name` is a display label and participates in field admission; it does
    /// not classify the whole JSON value. Object keys inside the value are
    /// classified recursively. Use [`Self::keyed_nested`] when a business key
    /// should classify the entire payload.
    ///
    /// Returns this field writer for continued chained output. If field
    /// admission fails, a safe replacement is written within the current
    /// transaction budget.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - Parsed JSON value to redact.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[cfg(feature = "json")]
    pub fn json_value(&mut self, name: &str, value: &Value) -> &mut Self {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        self.write_prefix(name);
        if self.writer.can_write() {
            self.writer.write_json_value(value);
            self.writer.write_fragment(", ");
        }
        self
    }

    /// Writes a supported JSON string variant through its sealed capability.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Supported JSON string representation.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - Borrowed source value to write through this scope.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[doc(hidden)]
    #[cfg(feature = "json")]
    #[inline]
    pub fn json_text_value<T>(&mut self, name: &str, value: &T) -> &mut Self
    where
        T: super::RedactJsonValue + ?Sized,
    {
        value.write_redacted_json(self, name);
        self
    }

    /// Writes a nested domain value through the current session.
    ///
    /// `name` is a display label and participates in field admission; it does
    /// not classify the whole child value. The child's [`Redact`]
    /// implementation applies its own rules. Use [`Self::keyed_nested`]
    /// when a business key should classify the entire payload.
    ///
    /// Returns this field writer for continued chained output. If field
    /// admission fails, a safe replacement is written within the current
    /// transaction budget. Nested output shares this transaction's budget.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Domain value implementing recursive redaction.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - Nested domain value to redact.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    pub fn nested<T>(&mut self, name: &str, value: &T) -> &mut Self
    where
        T: Redact + ?Sized,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        value.write_redacted(self.writer);
        self.writer.write_fragment(", ");
        self
    }

    /// Writes a supported map with an explicit key sensitivity.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Supported map with level-aware key and value redaction.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - Borrowed source value to write through this scope.
    /// * `key_level` - Sensitivity applied to each map key.
    /// * `value_level` - `Some(level)` applies that exact value level; `None`
    ///   leaves values unmarked.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[doc(hidden)]
    #[inline]
    pub fn map_level_values<T>(
        &mut self,
        name: &str,
        value: &T,
        key_level: Sensitivity,
        value_level: Option<Sensitivity>,
    ) -> &mut Self
    where
        T: super::RedactMapKeyValue + ?Sized,
    {
        value.write_redacted_map_levels(self, name, key_level, value_level);
        self
    }

    /// Writes a supported map field through its sealed capability.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Supported map exposing its sealed redaction capability.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - Borrowed source value to write through this scope.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[inline]
    pub fn map<T>(&mut self, name: &str, value: &T) -> &mut Self
    where
        T: super::RedactMapValue,
    {
        value.write_redacted_map(self, name);
        self
    }

    /// Writes a supported map field through its sealed capability.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Supported map exposing its sealed redaction capability.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `value` - Borrowed source value to write through this scope.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[doc(hidden)]
    #[inline]
    pub fn map_value<T>(&mut self, name: &str, value: &T) -> &mut Self
    where
        T: super::RedactMapValue,
    {
        self.map(name, value)
    }

    /// Writes a value whose sensitivity is selected by a sibling policy key.
    ///
    /// The output field name remains `name`, while `key` is the runtime text
    /// used for policy lookup. This matches map-entry classification semantics:
    /// pass-through keys preserve the value, and sensitive keys redact it at
    /// the policy-selected level.
    ///
    /// # Type Parameters
    ///
    /// * `K` - Possibly unsized key exposing policy lookup text.
    /// * `T` - Possibly unsized debug value with level-aware redaction.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `key` - Business key used for policy classification.
    /// * `value` - Borrowed source value to write through this scope.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    #[doc(hidden)]
    pub fn keyed_value<K, T>(&mut self, name: &str, key: &K, value: &T) -> &mut Self
    where
        K: AsRef<str> + ?Sized,
        T: RedactLevelValue + Debug + ?Sized,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        let key = key.as_ref();
        if !self.writer.session.admit_domain_key(key) {
            self.write_field_truncated();
            return self;
        }
        let policy = self.writer.session.policy();
        let resolved = (!policy.is_disabled()).then(|| resolve_keyed_field(policy, key));
        if self.writer.session.is_inspection() {
            if let Some(ResolvedField::Sensitive { sensitivity }) = resolved {
                self.writer.session.observe_sensitivity(sensitivity);
            }
            return self;
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        match resolved {
            Some(ResolvedField::Sensitive { sensitivity }) => {
                value.write_redacted_level(self.writer, sensitivity);
            }
            Some(ResolvedField::PassThrough) | None => self.writer.write_debug(&value),
        }
        self.writer.write_fragment(", ");
        self
    }

    /// Writes a lazy debug value classified by a business key.
    ///
    /// `name` is only the displayed field label; `key` selects the complete
    /// runtime policy, including floors and unknown-field handling. High and
    /// secret rules avoid evaluating `access`. Pass-through and disabled policy
    /// preserve the value. Inspection never evaluates the accessor.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Debug value produced by the accessor.
    /// * `F` - One-shot lazy accessor for the source value.
    ///
    /// # Parameters
    ///
    /// * `name` - Field label used in the diagnostic representation.
    /// * `key` - Business key used for policy classification.
    /// * `access` - Source accessor, invoked only after admission when needed.
    ///
    /// # Returns
    /// This scope for further field operations.
    ///
    /// # Panics
    /// Propagates accessor or formatter panics when rendering needs the value.
    pub fn keyed<T, F>(&mut self, name: &str, key: &str, access: F) -> &mut Self
    where
        T: Debug,
        F: FnOnce() -> T,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        if !self.writer.session.admit_domain_key(key) {
            self.write_field_truncated();
            return self;
        }
        let policy = self.writer.session.policy();
        let resolved = if policy.is_disabled() {
            ResolvedField::PassThrough
        } else {
            resolve_keyed_field(policy, key)
        };
        match resolved {
            ResolvedField::PassThrough => self.write_admitted_unredacted(name, access),
            ResolvedField::Sensitive { sensitivity } => {
                if self.writer.session.is_inspection() {
                    self.writer.session.observe_sensitivity(sensitivity);
                    return self;
                }
                self.write_prefix(name);
                if !self.writer.can_write() {
                    return self;
                }
                if matches!(sensitivity, Sensitivity::High | Sensitivity::Secret) {
                    let masked = self
                        .writer
                        .session
                        .policy()
                        .masking()
                        .mask_opaque_bounded(sensitivity, self.writer.remaining_output_bytes());
                    self.writer.write_debug(&masked);
                } else {
                    self.writer.write_masked_debug(sensitivity, &access());
                }
                self.writer.write_fragment(", ");
                self
            }
        }
    }

    /// Writes a structured value classified by a sibling business key.
    ///
    /// A pass-through outer key does not turn the child into an unclassified
    /// `Debug` value: the child is written through [`Redact`] and can still
    /// apply rules to its own fields.  A sensitive outer key masks the whole
    /// payload, which is the only safe treatment when the business key
    /// classifies the payload itself.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Possibly unsized domain value supporting redaction and debug
    ///   output.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `key` - Business key used for policy classification.
    /// * `value` - Borrowed source value to write through this scope.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    pub fn keyed_nested<T>(&mut self, name: &str, key: &str, value: &T) -> &mut Self
    where
        T: Redact + Debug + ?Sized,
    {
        if !self.admit_field(name) || !self.writer.session.admit_domain_key(key) {
            self.write_field_truncated();
            return self;
        }
        let policy = self.writer.session.policy();
        let resolved = (!policy.is_disabled()).then(|| resolve_keyed_field(policy, key));
        if self.writer.session.is_inspection() {
            match resolved {
                Some(ResolvedField::Sensitive { sensitivity }) => {
                    self.writer.session.observe_sensitivity(sensitivity);
                }
                Some(ResolvedField::PassThrough) | None => value.write_redacted(self.writer),
            }
            return self;
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        match resolved {
            Some(ResolvedField::Sensitive { sensitivity }) => {
                self.writer.write_masked_debug(sensitivity, value);
            }
            Some(ResolvedField::PassThrough) | None => value.write_redacted(self.writer),
        }
        self.writer.write_fragment(", ");
        self
    }

    /// Omits a field while redaction is enabled and restores it when disabled.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Debug value produced by the accessor.
    /// * `F` - One-shot lazy accessor for the source value.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `access` - Lazy source accessor, evaluated only when this operation
    ///   needs the value.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    ///
    /// # Panics
    ///
    /// Propagates accessor or formatter panics when rendering needs the value.
    pub fn skipped<T, F>(&mut self, name: &str, access: F) -> &mut Self
    where
        T: Debug,
        F: FnOnce() -> T,
    {
        if self.writer.session.policy().is_disabled() {
            self.unredacted(name, access)
        } else {
            self
        }
    }

    /// Writes admitted entries from a supported text-keyed map.
    ///
    /// Budget preflight precedes iterator advancement; yielded entries and
    /// keys are then admitted before rendering. Sensitive keys use
    /// the active runtime policy; keys not selected by that policy retain their
    /// debug representation.
    ///
    /// # Type Parameters
    ///
    /// * `I` - Consumed iterator source of owned or borrowed key/value pairs.
    /// * `K` - Debug key exposing text for policy lookup.
    /// * `V` - Debug value supporting level-aware redaction.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `entries` - Iterator source consumed as entries are admitted.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    pub(crate) fn map_entries<I, K, V>(&mut self, name: &str, entries: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str> + Debug,
        V: RedactLevelValue + Debug,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        if self.writer.session.policy().is_disabled() {
            self.write_prefix(name);
            if !self.writer.can_write() {
                return self;
            }
            self.writer.write_fragment("{");
            let mut entries = entries.into_iter();
            while entries.size_hint().1 != Some(0) {
                if !self.writer.can_write() || !self.writer.session.preflight_collection_item() {
                    self.write_field_truncated();
                    break;
                }
                let Some((key, value)) = entries.next() else {
                    break;
                };
                if !self.admit_item() {
                    self.write_field_truncated();
                    break;
                }
                if !self.writer.session.admit_domain_key(key.as_ref()) {
                    self.write_field_truncated();
                    break;
                }
                self.writer.write_debug(key.as_ref());
                self.writer.write_fragment(": ");
                if !self.writer.can_write() {
                    break;
                }
                self.writer.write_debug(&value);
                if entries.size_hint().1 != Some(0) {
                    self.writer.write_fragment(", ");
                }
            }
            self.writer.write_fragment("}");
            self.writer.write_fragment(", ");
            return self;
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        self.writer.write_fragment("{");
        let mut entries = entries.into_iter();
        loop {
            if entries.size_hint().1 == Some(0) {
                break;
            }
            if !self.writer.can_write() || !self.writer.session.preflight_collection_item() {
                self.write_field_truncated();
                break;
            }
            let Some((key, value)) = entries.next() else {
                break;
            };
            if !self.admit_item() {
                self.write_field_truncated();
                break;
            }
            let key = key.as_ref();
            if !self.writer.session.admit_domain_key(key) {
                self.write_field_truncated();
                break;
            }
            if self.writer.session.is_inspection() {
                if let ResolvedField::Sensitive { sensitivity } = self.writer.session.policy().resolve_field(key) {
                    self.writer.session.observe_sensitivity(sensitivity);
                }
                continue;
            }
            self.writer.write_debug(key);
            self.writer.write_fragment(": ");
            if !self.writer.can_write() {
                break;
            }
            match self.writer.session.policy().resolve_field(key) {
                ResolvedField::Sensitive { sensitivity } => {
                    value.write_redacted_level(self.writer, sensitivity);
                }
                ResolvedField::PassThrough => self.writer.write_debug(&value),
            }
            self.writer.write_fragment(", ");
            if !self.writer.can_write() {
                break;
            }
        }
        if self.writer.can_write() {
            self.writer.trim_trailing_separator();
            self.writer.write_fragment("}");
            self.writer.write_fragment(", ");
        }
        self
    }

    /// Writes map keys at a fixed level, optionally fixing the value level too.
    ///
    /// # Type Parameters
    ///
    /// * `'value` - Lifetime of the borrowed keys and values.
    /// * `I` - Consumed iterator source of borrowed key/value pairs.
    /// * `K` - Key supporting level-aware redaction.
    /// * `V` - Debug value supporting level-aware redaction.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `entries` - Iterator source consumed as entries are admitted.
    /// * `key_level` - Sensitivity applied to each map key.
    /// * `value_level` - `Some(level)` applies that exact value level; `None`
    ///   leaves values unmarked.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    pub(crate) fn map_key_level_entries<'value, I, K, V>(
        &mut self,
        name: &str,
        entries: I,
        key_level: Sensitivity,
        value_level: Option<Sensitivity>,
    ) -> &mut Self
    where
        I: IntoIterator<Item = (&'value K, &'value V)>,
        K: super::RedactLevelValue + 'value,
        V: super::RedactLevelValue + Debug + 'value,
    {
        if !self.admit_field(name) {
            self.write_field_truncated();
            return self;
        }
        self.write_prefix(name);
        self.writer.map(|output| {
            output.for_each(entries, |output, (key, value)| {
                output.key_level_entry(key, value, key_level, value_level);
            });
        });
        self.writer.write_fragment(", ");
        self
    }

    /// Writes an unredacted field after its structural node was admitted by
    /// the calling field operation.
    ///
    /// # Type Parameters
    ///
    /// * `T` - Debug value produced by the accessor.
    /// * `F` - One-shot lazy accessor for the source value.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    /// * `access` - Lazy source accessor, evaluated only when this operation
    ///   needs the value.
    ///
    /// # Returns
    ///
    /// This scope for continued chained field output.
    ///
    /// # Panics
    ///
    /// Propagates accessor or formatter panics when rendering needs the value.
    fn write_admitted_unredacted<T, F>(&mut self, name: &str, access: F) -> &mut Self
    where
        T: Debug,
        F: FnOnce() -> T,
    {
        if self.writer.session.is_inspection() {
            return self;
        }
        self.write_prefix(name);
        if !self.writer.can_write() {
            return self;
        }
        let value = access();
        self.writer.write_debug(&value);
        self.writer.write_fragment(", ");
        self
    }

    /// Returns whether the next field may be inspected.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    ///
    /// # Returns
    ///
    /// `true` if admission succeeded; `false` if the current limits reject the
    /// field or item.
    #[must_use]
    #[inline]
    fn admit_field(&mut self, name: &str) -> bool {
        if self.writer.session.domain_frame_is_truncated() || !self.writer.can_write() {
            return false;
        }
        self.writer.session.admit_domain_field() && self.writer.session.admit_domain_key(name)
    }

    /// Admits one map entry against the active collection limit.
    ///
    /// # Returns
    ///
    /// `true` if admission succeeded; `false` if the current limits reject the
    /// field or item.
    #[inline]
    fn admit_item(&mut self) -> bool {
        !self.writer.session.domain_frame_is_truncated() && self.writer.session.admit_domain_collection_item()
    }

    /// Writes the field-name prefix for named structures.
    ///
    /// # Parameters
    ///
    /// * `name` - Display label and field-admission name.
    fn write_prefix(&mut self, name: &str) {
        if self.named {
            self.writer.write_fragment(name);
            self.writer.write_fragment(": ");
        }
    }

    /// Publishes the structural truncation marker once.
    fn write_field_truncated(&mut self) {
        if !self.writer.session.domain_frame_is_truncated() {
            if self.named {
                self.writer.write_fragment("...: <truncated>");
            } else {
                self.writer.write_fragment("<truncated>");
            }
            self.writer.truncate_without_output_limit();
        }
    }
}
