"""Repeat the existing sled contract for lifecycle correctness, without a timing gate."""

import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from benchmark import expected_rows


def main():
    root = Path(__file__).resolve().parents[1]
    output = root / "out" / "sled-lifecycle"
    output.mkdir(parents=True, exist_ok=False)
    executable = root / "benchmarks" / "rust" / "target" / "release" / "rust-kv-bench"
    tracked = [
        root / "benchmarks" / "rust" / "src" / "main.rs",
        root / "benchmarks" / "rust" / "Cargo.toml",
        root / "benchmarks" / "rust" / "Cargo.lock",
        executable,
    ]
    identity = {
        "sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "expected_sha": os.environ["GITHUB_SHA"],
        "status": subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True),
        "rustc": subprocess.check_output(["rustc", "--version", "--verbose"], text=True),
        "cargo": subprocess.check_output(["cargo", "--version"], text=True),
        "platform": platform.platform(),
        "purpose": "Correctness repetition only; not performance acceptance",
        "sha256": {
            str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in tracked
        },
    }
    (output / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")
    assert identity["sha"] == identity["expected_sha"]
    assert not identity["status"], identity["status"]
    phases = ["fillseq", "readrandom", "readmissing", "scan100", "update", "delete", "writebatch"]
    expected = expected_rows(4096, 4096)
    for repetition in range(4):
        with tempfile.TemporaryDirectory(prefix="sled-lifecycle-", dir=output) as directory:
            command = [str(executable), "sled", str(Path(directory) / "db"), "4096", "4096", "sync"]
            completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
            evidence = {
                "repetition": repetition,
                "command": command,
                "exit_code": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
            (output / f"repetition-{repetition}.json").write_text(
                json.dumps(evidence, indent=2) + "\n"
            )
            assert completed.returncode == 0, evidence
            measurements = [json.loads(line) for line in completed.stdout.splitlines()]
            assert [row["workload"] for row in measurements] == phases, measurements
            for row in measurements:
                expected_row = expected[row["workload"]]
                assert row["engine"] == "sled", row
                assert row["operations"] == expected_row["operations"], row
                assert row["checksum"] == expected_row["checksum"], row
            print(f"sled lifecycle repetition {repetition + 1}/4: all seven phases and reopen checks passed")
    (output / "result.json").write_text(json.dumps({"repetitions": 4, "passed": True}) + "\n")


if __name__ == "__main__":
    main()
