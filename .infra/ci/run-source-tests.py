"""Run the repository's standalone test targets against the current checkout."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
FUZZ = ROOT / "fuzz"


def cargo_test(manifest, *args):
    subprocess.run(
        ["cargo", "test", "--locked", "--manifest-path", manifest, *args],
        cwd=ROOT,
        check=True,
    )


def fuzz_smoke(toolchain):
    manifest = (FUZZ / "Cargo.toml").read_text(encoding="utf-8")
    config = tomllib.loads(manifest)
    targets = config["bin"]
    runtime = config["patch"]["crates-io"]["qubit-redact"]["path"]
    # Keep local paths valid when Cargo loads the copied manifest.
    for source in [runtime, *(target["path"] for target in targets)]:
        manifest = manifest.replace(
            f"path = {json.dumps(source)}",
            f"path = {json.dumps(str(FUZZ / source), ensure_ascii=False)}",
        )
    with tempfile.TemporaryDirectory(prefix="rs-redact-fuzz-") as directory:
        project = Path(directory)
        (project / "Cargo.toml").write_text(
            f"{manifest}\n[package.metadata]\ncargo-fuzz = true\n",
            encoding="utf-8",
        )
        shutil.copyfile(FUZZ / "Cargo.lock", project / "Cargo.lock")
        subprocess.run(
            ["cargo", f"+{toolchain}", "fetch", "--locked", "--manifest-path", project / "Cargo.toml"],
            cwd=ROOT,
            check=True,
        )
        for entry in targets:
            target = entry["name"]
            corpus = FUZZ / "corpus" / target
            artifacts = FUZZ / "artifacts" / target
            corpus.mkdir(parents=True, exist_ok=True)
            artifacts.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                ["cargo", f"+{toolchain}", "fuzz", "run", "--fuzz-dir", project,
                 "--target-dir", FUZZ / "target", target, corpus, "--", "-max_total_time=10",
                 "-max_len=4096", f"-artifact_prefix={artifacts.as_posix()}/"],
                cwd=ROOT,
                check=True,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    tests = commands.add_parser("fuzz-test")
    tests.add_argument("bins", nargs="+")
    smoke = commands.add_parser("fuzz-smoke")
    smoke.add_argument("toolchain")
    commands.add_parser("doc-test")
    args = parser.parse_args()

    if args.command == "fuzz-test":
        cargo_test(FUZZ / "Cargo.toml", *(arg for name in args.bins for arg in ("--bin", name)))
    elif args.command == "fuzz-smoke":
        fuzz_smoke(args.toolchain)
    else:
        cargo_test(ROOT / "tests/fixtures/documented_examples/Cargo.toml", "--doc", "--features", "all-doc-features")


if __name__ == "__main__":
    main()
