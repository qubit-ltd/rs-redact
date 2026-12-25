# qubit-redact-derive

[![Rust CI](https://github.com/qubit-ltd/rs-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/qubit-ltd/rs-redact/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://qubit-ltd.github.io/rs-redact/coverage-badge.json)](https://qubit-ltd.github.io/rs-redact/coverage/)
[![Crates.io](https://img.shields.io/crates/v/qubit-redact-derive.svg?color=blue)](https://crates.io/crates/qubit-redact-derive)
[![Rust](https://img.shields.io/badge/rust-1.94+-blue.svg?logo=rust)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![中文文档](https://img.shields.io/badge/文档-中文版-blue.svg)](README.zh_CN.md)

`qubit-redact-derive` generates borrowed domain redaction and `RedactScalar` capabilities.
Business developers classify fields; complex objects delegate their internal rules through `nested`.

## Installation

Prefer the runtime re-export; a separate derive dependency is unnecessary:

<!-- redact-example: kind=cargo features=derive,serde,json -->
```toml
[dependencies]
qubit-redact = { version = "^0.12", features = ["derive", "serde", "json"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

This runtime release uses `qubit-redact-derive` ^0.12, using the workspace-shared version. Applications that depend on
`qubit-redact-derive` directly should use the matching `^0.12` requirement.

## Quick Start

<!-- redact-example: kind=run features=derive,serde,json -->
```rust
fn main() {
use qubit_redact::{Redact, Redactor};

#[derive(Redact)]
#[redact(serde, debug)]
struct Login {
    user: String,
    #[redact(level = "secret")]
    password: String,
}

let login = Login { user: "ada".into(), password: "raw-secret".into() };
let redactor = Redactor::standard();
let view = redactor.redact_view(&login);
assert!(!format!("{view}").contains("raw-secret"));
assert!(!format!("{login:?}").contains("raw-secret"));
let json = redactor.to_json(&login).expect("redacted JSON");
assert_eq!(json, r#"{"user":"ada","password":"<redacted>"}"#);
assert!(!serde_json::to_string(&login).expect("business JSON").contains("raw-secret"));
let output = redactor.redact_text(&login);
assert!(!output.text().as_str().contains("raw-secret"));
}
```

## Field and Container Attributes

| Field attribute | Meaning / supported values |
| --- | --- |
| None | Ordinary `Debug`; with the runtime `serde` feature, the view serializes through the generated redacted projection when its fields support Serde. |
| `unmarked` | Use ordinary `Debug` for this field and prevent automatic recursive `nested` normalization. Existing output trait requirements still apply. |
| `level = "low"/"medium"/"high"/"secret"` | Final level for each leaf; primitive scalars, `RedactScalar` and recursive supported containers. |
| `level = "...", display` | Explicit textual representation of a `Display` value; no `Debug` or ordinary `Serialize` required. |
| `skip` | Omit while enabled; disabled restores the field. |
| `nested` | Delegate to `Redact`; structured output follows the nested value's generated view projection. |
| `map` | `HashMap`/`BTreeMap` with `String`, `&str`, or `Cow<str>` keys, optionally wrapped in `Option`; values require level capability and `Debug` for pass-through text. |
| `map_key_level = "..."` | Fixed level for each map key; values remain ordinary. Key masking can collide and make structured serialization fail; see the [map key guide](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.md#sensitive-map-keys) for type bounds and error handling. |
| `map_key_level = "...", map_value_level = "..."` | Independently fixed key and value levels. |
| `keyed_by = key` | Classify by a sibling `AsRef<str>` key on a named field; value requires level capability and `Debug`. |
| `json` | JSON `String`/`str`/`Cow<str>`, parsed `serde_json::Value`, references and `Option`; requires `json`. |

An unannotated, supported self-recursive field is normalized to `nested` so its child fields keep
their redaction rules. This syntax-based recognition does not resolve arbitrary type aliases.
An explicit `unmarked` attribute or custom Serde serializer opts out of the normalization. The
Serde view projection supports direct self-recursion, `Option<Box<Self>>`, and `Vec<Box<Self>>`;
other shapes may still be recognized by text derive without a Serde recursive projection.

Container attributes: `debug`, `display`, `serde`, `transparent`, and `crate = path`.
Cargo metadata resolves the `qubit-redact` runtime path, including when its dependency is
renamed or when `qubit-redact-derive` is a direct dependency. Use `crate = path` only when the
runtime cannot be discovered from Cargo metadata or a wrapper re-exports the macro with a different
runtime path.
The runtime `serde` feature generates structured redaction for `redact_view()` for every
derived type. `#[redact(serde)]` additionally makes the source type's ordinary `Serialize`
use that redacted representation. Without it, a separately derived ordinary `Serialize`
remains unchanged. Enable the runtime `serde` feature; generated implementations do not
require a direct Serde dependency. Add `serde` when your own code uses its traits or derives.
The source need not implement `Serialize`: view serialization and `to_json()` require only
a serializable redacted projection.
`transparent` requires exactly one field and delegates its representation; it does not declare scalar capability.
For transparent types, `skip_serializing_if` is ignored just as it is by native Serde transparent serialization; the selected field event is forwarded. This can change an earlier `null` output back to the field's representation. The redaction-specific `skip` mode remains independent: it uses the safe replacement while enabled and restores the field when disabled.
Derived Serde output follows Serde's effective representation events and names for transparent types and tagged or untagged enums; JSON shape remains unchanged.
Redact attributes are supported on containers and fields, not enum variants. Put field behavior on the variant's fields; remove an attribute from a unit variant, which has no fields to redact.
Internally tagged variants accept map/struct, unit, unit-struct, and map/struct-wrapped newtype payloads. Scalar wrappers remain unsupported; see the [Serde representation guide](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.md#internally-tagged-variants-and-newtype-payloads).
Do not derive ordinary `Debug` together with `debug`, or ordinary `Serialize` together with `serde`.

## Scalar Value Objects

<!-- redact-example: kind=run features=derive,serde,json -->
```rust
fn main() {
use qubit_redact::{Redact, RedactScalar, Redactor};

#[derive(RedactScalar)]
struct Id(u64);

#[derive(RedactScalar)]
struct UserId { value: String }

#[derive(Redact)]
#[redact(serde)]
struct Account {
    #[redact(level = "secret")]
    id: Id,
    #[redact(level = "secret")]
    user_id: UserId,
}

let account = Account { id: Id(42), user_id: UserId { value: "raw-id".into() } };
assert_eq!(Redactor::standard().to_json(&account).expect("account JSON"),
    r#"{"id":"<redacted>","user_id":"<redacted>"}"#);
}
```

`RedactScalar` requires exactly one scalar field and supports named/tuple structs and nested
scalar wrappers. It generates no ordinary Debug, Display, or Serialize and selects no sensitivity.
Containers are not scalar inner fields. Third-party types use `#[redact(level = "secret", display)]`.

`max_serde_payload_bytes` bounds logical scalar payloads in structured Serde;
`max_output_bytes` bounds final text or `to_json()` JSON retained by the library.
Both default to 16 KiB and are independent. When serializing a view or derived source directly,
the caller's serializer/writer controls final encoded length. See the guide's budget matrix.

## Learn More

See the [English user guide](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.md), [Chinese user guide](https://github.com/qubit-ltd/rs-redact/blob/main/doc/user_guide.zh_CN.md),
and [runtime README](https://github.com/qubit-ltd/rs-redact/blob/main/README.md) for budgets, Serde compatibility, snapshots, and disabled policy.

## Testing

Run these commands from the repository root (the parent of `derive/`).

```bash
# Run tests with the default feature set
cargo test

# Run tests with all declared features
cargo test --all-features

# Format and run the complete project CI checks, including the feature matrix
./.infra/bin/align-ci.sh
./.infra/bin/ci-check.sh

# Check code coverage
./.infra/bin/coverage.sh
```

## License

Copyright (c) 2025 - 2026. Haixing Hu. All rights reserved.

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the
full license text.

## Contributing

Contributions are welcome. Please follow the Rust API guidelines, keep public
API documentation and tests current, and run `./.infra/bin/align-ci.sh` to format code and
`./.infra/bin/ci-check.sh` to satisfy CI requirements before submitting a pull request.

## Author

**Haixing Hu** - *Qubit Co. Ltd.*

Repository: [https://github.com/qubit-ltd/rs-redact](https://github.com/qubit-ltd/rs-redact)
