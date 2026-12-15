// =============================================================================
//    Copyright (c) 2025 - 2026 Haixing Hu.
//
//    SPDX-License-Identifier: Apache-2.0
//
//    Licensed under the Apache License, Version 2.0.
// =============================================================================
use std::ffi::OsStr;

use qubit_redact::Redact;
#[cfg(feature = "json")]
use qubit_redact::RedactionCompletion;
use qubit_redact::RedactionPolicy;
use qubit_redact::RedactionWriter;
use qubit_redact::Redactor;
use qubit_redact::Sensitivity;

struct Example {
    secret: String,
    omitted: String,
}

#[cfg(all(feature = "json", feature = "derive"))]
#[derive(Redact)]
struct DisabledJsonString {
    #[redact(json)]
    payload: String,
}

#[cfg(feature = "json")]
struct DisabledJsonField(String);

#[cfg(feature = "json")]
impl Redact for DisabledJsonField {
    fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
        writer.record("DisabledJsonField", |fields| {
            fields.json("payload", &self.0);
        });
    }
}

/// Domain value that writes one field through the selected disabled-mode path.
enum SingleDisabledField {
    Unredacted,
    Sensitive,
    #[cfg(feature = "json")]
    JsonUnredacted,
    #[cfg(feature = "json")]
    Json,
}

impl Redact for SingleDisabledField {
    /// Writes exactly one record field so its structural charge is observable.
    fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
        writer.record("SingleDisabledField", |fields| match self {
            Self::Unredacted => {
                fields.unredacted("value", || "raw-secret");
            }
            Self::Sensitive => {
                fields.sensitive_at_least(Sensitivity::Secret, "value", || "raw-secret");
            }
            #[cfg(feature = "json")]
            Self::JsonUnredacted => {
                fields.unredacted("value", || r#"{"token":"raw-secret"}"#);
            }
            #[cfg(feature = "json")]
            Self::Json => {
                fields.json("value", r#"{"token":"raw-secret"}"#);
            }
        });
    }
}

/// Builds a disabled policy with an exact domain-node limit.
fn disabled_node_policy(maximum: usize) -> RedactionPolicy {
    let mut policy = RedactionPolicy::builder()
        .limits(|limits| {
            limits.max_nodes(maximum);
        })
        .expect("the domain-node limit should be valid")
        .build()
        .expect("the disabled regression policy should build");
    let _ = policy.set_disabled(true);
    policy
}

#[cfg(any(feature = "json", feature = "uri", feature = "http"))]
fn disabled_input_policy(maximum: usize) -> RedactionPolicy {
    let mut policy = RedactionPolicy::builder()
        .limits(|limits| {
            limits.max_input_bytes(maximum);
        })
        .expect("the input-byte limit should be valid")
        .build()
        .expect("the disabled regression policy should build");
    let _ = policy.set_disabled(true);
    policy
}

impl Redact for Example {
    fn write_redacted(&self, writer: &mut RedactionWriter<'_>) {
        writer.record("Example", |fields| {
            fields.sensitive_at_least(Sensitivity::Secret, "secret", || &self.secret);
            fields.skipped("omitted", || &self.omitted);
        });
    }
}

#[test]
fn test_disabled_policy_preserves_configuration_through_builder() {
    let mut policy = RedactionPolicy::standard();
    assert!(!policy.is_disabled());
    assert!(policy.set_disabled(true).is_disabled());
    assert!(RedactionPolicy::disabled().is_disabled());
    assert!(policy.to_builder().build().expect("policy is valid").is_disabled());
    assert!(!policy.set_disabled(false).is_disabled());
}

#[test]
fn test_disabled_policy_outputs_scalar_and_domain_values_without_redaction() {
    let output = Redactor::new(RedactionPolicy::disabled()).redact_field("password", "raw-secret");
    assert!(output.text().as_str().contains("raw-secret"));
    assert!(output.summary().is_redaction_disabled());

    let value = Example {
        secret: "raw-secret".into(),
        omitted: "restored".into(),
    };
    let output = Redactor::new(RedactionPolicy::disabled()).redact_text(&value);
    assert!(output.text().as_str().contains("raw-secret"));
    assert!(output.text().as_str().contains("restored"));
    assert!(output.summary().is_redaction_disabled());
}

/// A disabled sensitive field must consume the same structural budget as an
/// explicitly unredacted field.
#[test]
fn test_disabled_domain_field_sensitive_is_admitted_once() {
    for maximum in [1, 2] {
        let redactor = Redactor::new(disabled_node_policy(maximum));
        let baseline = redactor.redact_text(&SingleDisabledField::Unredacted);
        let sensitive = redactor.redact_text(&SingleDisabledField::Sensitive);

        assert_eq!(sensitive.text().as_str(), baseline.text().as_str());
        assert_eq!(
            sensitive.summary().usage().visited_nodes(),
            baseline.summary().usage().visited_nodes(),
        );
        assert_eq!(
            sensitive.summary().usage().presented_input_bytes(),
            if maximum == 1 { 0 } else { 12 },
        );
        if maximum == 2 {
            assert!(sensitive.text().as_str().contains("raw-secret"));
        }
    }
}

/// A disabled JSON field must not spend a second domain node while restoring
/// its original text.
#[cfg(feature = "json")]
#[test]
fn test_disabled_domain_field_json_is_admitted_once() {
    for maximum in [1, 2] {
        let redactor = Redactor::new(disabled_node_policy(maximum));
        let baseline = redactor.redact_text(&SingleDisabledField::JsonUnredacted);
        let output = redactor.redact_text(&SingleDisabledField::Json);

        assert_eq!(output.text().as_str(), baseline.text().as_str());
        assert_eq!(output.summary().completion(), baseline.summary().completion());
        assert_eq!(
            output.summary().usage().visited_nodes(),
            baseline.summary().usage().visited_nodes(),
        );
        assert_eq!(
            output.summary().usage().output_bytes(),
            baseline.summary().usage().output_bytes(),
        );
        if maximum == 2 {
            assert_eq!(output.summary().completion(), RedactionCompletion::Complete);
            assert_eq!(output.summary().usage().visited_nodes(), 2);
            assert_eq!(output.summary().usage().presented_input_bytes(), 22);
            assert_eq!(output.summary().usage().inspected_input_bytes(), 22);
            assert!(output.text().as_str().contains(r#"{\"token\":\"raw-secret\"}"#));
        }
    }
}

#[test]
fn test_disabled_inspection_is_explicit() {
    let inspection = Redactor::new(RedactionPolicy::disabled())
        .inspect_field("password", "raw-secret")
        .expect("disabled inspection remains conclusive");
    assert!(inspection.is_redaction_disabled());
}

#[test]
fn test_disabled_policy_restores_argv_env_and_process_values() {
    use qubit_redact::formats::argv::ArgvItem;

    let redactor = Redactor::new(RedactionPolicy::disabled());
    let argv = redactor.redact_heuristic_argv([
        ArgvItem::plain(OsStr::new("--password")),
        ArgvItem::sensitive(OsStr::new("argv-secret"), Sensitivity::Secret),
    ]);
    assert!(argv.text().as_str().contains("argv-secret"));

    let environment = redactor.redact_env("PASSWORD", "env-secret");
    assert!(environment.text().as_str().contains("env-secret"));

    let process = redactor.redact_process(
        OsStr::new("client"),
        [
            ArgvItem::plain(OsStr::new("--token")),
            ArgvItem::plain(OsStr::new("process-secret")),
        ],
        [(OsStr::new("API_KEY"), OsStr::new("process-env-secret"))],
    );
    assert!(process.text().as_str().contains("process-secret"));
    assert!(process.text().as_str().contains("process-env-secret"));
}

#[cfg(feature = "json")]
#[test]
fn test_disabled_policy_restores_json_text_without_validation() {
    let output = Redactor::new(RedactionPolicy::disabled()).redact_json("not valid JSON: raw-secret");
    assert_eq!(output.text().as_str(), "not valid JSON: raw-secret");
}

#[cfg(feature = "json")]
#[test]
fn test_disabled_domain_json_fields_obey_input_byte_limit() {
    let value = r#"{"token":"raw-secret"}"#;
    assert_disabled_json_input_limit(value, &DisabledJsonField(value.to_owned()));
}

#[cfg(all(feature = "json", feature = "derive"))]
#[test]
fn test_disabled_derive_json_string_obeys_input_byte_limit() {
    let value = r#"{"token":"raw-secret"}"#;
    let derived = DisabledJsonString {
        payload: value.to_owned(),
    };
    assert_disabled_json_input_limit(value, &derived);
}

#[cfg(feature = "json")]
fn assert_disabled_json_input_limit(value: &str, domain_value: &dyn Redact) {
    let output = Redactor::new(disabled_input_policy(value.len() - 1)).redact_text(domain_value);
    assert!(!output.text().as_str().contains("raw-secret"));
    assert!(output.text().as_str().contains("payload"));
    assert!(
        output
            .summary()
            .reasons()
            .contains(qubit_redact::RedactionReason::InputLimitReached)
    );
    assert_eq!(output.summary().completion(), RedactionCompletion::Truncated);
    assert_eq!(output.summary().usage().presented_input_bytes(), value.len());
    assert_eq!(output.summary().usage().inspected_input_bytes(), 0);

    let error = Redactor::new(disabled_input_policy(value.len() - 1))
        .inspect(domain_value)
        .expect_err("oversized JSON field must make inspection inconclusive");
    assert!(
        error
            .reasons()
            .contains(qubit_redact::RedactionReason::InputLimitReached)
    );
    assert_eq!(error.usage().presented_input_bytes(), value.len());
    assert_eq!(error.usage().inspected_input_bytes(), 0);
}

#[cfg(feature = "uri")]
#[test]
fn test_disabled_policy_restores_uri_components() {
    let input = "https://user:password@example.test/private/path?token=uri-secret#fragment-secret";
    let output = Redactor::new(RedactionPolicy::disabled()).redact_uri(input);
    assert_eq!(output.text().as_str(), input);
}

#[cfg(feature = "uri")]
#[test]
fn test_disabled_uri_inspection_short_circuits_after_admission() {
    use qubit_redact::RedactionReason;

    let input = "https://example.test/?token=%ZZ";
    let inspection = Redactor::new(RedactionPolicy::disabled())
        .inspect_uri(input)
        .expect("disabled URI inspection skips malformed component validation");
    assert!(inspection.is_redaction_disabled());
    assert_eq!(inspection.usage().presented_input_bytes(), input.len());
    assert_eq!(inspection.usage().inspected_input_bytes(), input.len());

    let error = Redactor::new(disabled_input_policy(input.len() - 1))
        .inspect_uri(input)
        .expect_err("URI input limit still applies while disabled");
    assert!(error.reasons().contains(RedactionReason::InputLimitReached));
    assert_eq!(error.usage().inspected_input_bytes(), 0);

    let mut policy = RedactionPolicy::disabled();
    policy = policy
        .to_builder()
        .limits(|limits| {
            limits.max_nodes(0);
        })
        .expect("node limit should be valid")
        .build()
        .expect("disabled policy should build");
    let error = Redactor::new(policy)
        .inspect_uri("not a URI")
        .expect_err("URI root node limit still applies while disabled");
    assert!(error.reasons().contains(RedactionReason::TraversalLimitReached));
}

#[cfg(feature = "http")]
#[test]
fn test_disabled_policy_restores_http_url_headers_and_body() {
    use http::HeaderMap;
    use http::HeaderValue;
    use qubit_redact::formats::http::BodyCapture;

    let redactor = Redactor::new(RedactionPolicy::disabled());
    let url = "https://example.test/private?token=http-secret#fragment-secret";
    assert_eq!(redactor.redact_http_url(url).text().as_str(), url);

    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("Bearer header-secret"));
    let header_output = redactor.redact_http_headers(&headers);
    assert!(header_output.text().as_str().contains("Bearer header-secret"));

    let body = br#"{"token":"body-secret"}"#;
    let body_output = redactor.redact_http_body(
        BodyCapture::complete(body),
        Some(&HeaderValue::from_static("application/json")),
    );
    assert!(body_output.text().as_str().contains("body-secret"));
}

#[cfg(feature = "http")]
#[test]
fn test_disabled_policy_restores_invalid_http_json_without_validation() {
    use http::HeaderValue;
    use qubit_redact::formats::http::BodyCapture;

    let body = b"not valid JSON: raw-secret";
    let output = Redactor::new(RedactionPolicy::disabled()).redact_http_body(
        BodyCapture::complete(body),
        Some(&HeaderValue::from_static("application/json")),
    );

    assert_eq!(output.text().as_str(), "not valid JSON: raw-secret");
    assert!(output.summary().is_redaction_disabled());
}

#[cfg(feature = "http")]
#[test]
fn test_disabled_http_inspection_short_circuits_after_admission() {
    use http::HeaderValue;
    use qubit_redact::RedactionReason;
    use qubit_redact::formats::http::BodyCapture;

    let redactor = Redactor::new(RedactionPolicy::disabled());
    let url = "not an absolute URL %ZZ";
    let inspection = redactor
        .inspect_http_url(url)
        .expect("disabled HTTP URL inspection skips parsing");
    assert!(inspection.is_redaction_disabled());
    assert_eq!(inspection.usage().presented_input_bytes(), url.len());

    let malformed_content_type = HeaderValue::from_bytes(b"\xff").expect("opaque header is accepted");
    let body = BodyCapture::complete(b"not JSON %ZZ");
    assert!(redactor.inspect_http_body(body, Some(&malformed_content_type)).is_ok());
    assert!(
        redactor
            .inspect_http_body_with_content_type_text(body, Some("multipart/form-data"))
            .is_ok()
    );

    let body_limit = disabled_input_policy(body.captured_len() - 1);
    let error = Redactor::new(body_limit)
        .inspect_http_body(body, None)
        .expect_err("disabled body inspection still enforces input limits");
    assert!(error.reasons().contains(RedactionReason::InputLimitReached));

    let mut node_policy = RedactionPolicy::disabled();
    node_policy = node_policy
        .to_builder()
        .limits(|limits| {
            limits.max_nodes(0);
        })
        .expect("node limit should be valid")
        .build()
        .expect("disabled policy should build");
    let error = Redactor::new(node_policy)
        .inspect_http_body(body, None)
        .expect_err("disabled body inspection still admits its root node");
    assert!(error.reasons().contains(RedactionReason::TraversalLimitReached));

    let truncated = BodyCapture::truncated(b"prefix", 12).expect("total length exceeds capture");
    let error = redactor
        .inspect_http_body(truncated, Some(&HeaderValue::from_static("bad/type;")))
        .expect_err("source truncation remains inconclusive after disabled short-circuit");
    assert!(error.reasons().contains(RedactionReason::SourceTruncated));
    assert!(!error.reasons().contains(RedactionReason::InvalidContentType));
    assert_eq!(error.usage().presented_input_bytes(), 12 + "bad/type;".len());
}

#[cfg(feature = "http")]
#[test]
fn test_disabled_policy_restores_other_invalid_structured_http_bodies() {
    use http::HeaderValue;
    use qubit_redact::formats::http::BodyCapture;

    let composer = Redactor::new(RedactionPolicy::disabled())
        .text_composer()
        .http(|http| {
            let _ = http.body_with_content_type_text(
                BodyCapture::complete(b"password=%ZZraw-secret"),
                Some("application/x-www-form-urlencoded"),
            );
        })
        .finish();
    assert_eq!(composer.text().as_str(), "password=%ZZraw-secret");
    assert!(composer.summary().is_redaction_disabled());

    let mut batch = Redactor::new(RedactionPolicy::disabled()).diagnostic_batch();
    let ndjson = batch.redact_http_body(
        BodyCapture::complete(b"not-json: raw-ndjson-secret"),
        Some(&HeaderValue::from_static("application/x-ndjson")),
    );
    let multipart = batch.redact_http_body(
        BodyCapture::complete(b"malformed multipart raw-secret"),
        Some(&HeaderValue::from_static("multipart/form-data")),
    );
    let output = batch.finish_with_marker("<redaction incomplete>");

    assert_eq!(output.text(ndjson).as_str(), "not-json: raw-ndjson-secret",);
    assert_eq!(output.text(multipart).as_str(), "malformed multipart raw-secret",);
    assert!(output.summary().is_redaction_disabled());
}
