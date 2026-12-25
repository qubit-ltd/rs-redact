// =============================================================================
//    Copyright (c) 2025 - 2026 Haixing Hu.
//
//    SPDX-License-Identifier: Apache-2.0
//
//    Licensed under the Apache License, Version 2.0.
// =============================================================================
//! Verifies runtime dependency alias resolution.

#![cfg(feature = "derive")]

use std::env;
use std::path::PathBuf;
mod support;

/// Verifies generated code uses the Cargo dependency alias.
#[test]
fn test_renamed_runtime_dependency_compiles() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest = manifest_dir.join("tests/fixtures/crates/renamed_dependency/Cargo.toml");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = support::isolated_cargo::fixture_command(&cargo, &["qubit-redact", "qubit-redact-derive"])
        .args(["check", "--locked", "--manifest-path"])
        .arg(manifest)
        .output()
        .expect("the isolated cargo check starts");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "{stderr}");
}

/// Verifies both derives honor keyword aliases and explicit raw paths.
#[test]
fn test_keyword_runtime_dependency_runs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest = manifest_dir.join("tests/fixtures/crates/keyword_dependency/Cargo.toml");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = support::isolated_cargo::fixture_command(&cargo, &["qubit-redact"])
        .args(["run", "--locked", "--manifest-path"])
        .arg(manifest)
        .output()
        .expect("the isolated cargo run starts");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
