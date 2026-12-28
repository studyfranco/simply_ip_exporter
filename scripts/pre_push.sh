#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test | awk '
    { print }
    /^test result:/ {
        summaries++
        if ($0 !~ /; 0 failed; 0 ignored;/) failed = 1
    }
    END {
        if (!summaries || failed) {
            print "Expected test summaries with zero failed and zero ignored tests." > "/dev/stderr"
            exit 1
        }
    }
'
[ -f Cargo.lock ] || cargo generate-lockfile --quiet
# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled (guarded by cargo tree below)
cargo audit --deny warnings --ignore RUSTSEC-2026-0543
for pkg in chrono arrow; do
    err_file="$(mktemp)"
    if out="$(cargo tree --target all -i "$pkg" 2>"$err_file")"; then
        rm -f "$err_file"
        test -z "$out" || { echo "ERROR: $pkg is compiled:" >&2; echo "$out" >&2; exit 1; }
    else
        rc=$?
        err_msg="$(cat "$err_file")"
        rm -f "$err_file"
        if [ "$rc" -ne 101 ] || [[ "$err_msg" != *"did not match any packages"* ]]; then
            echo "ERROR: cargo tree --target all -i $pkg failed (rc=$rc): $err_msg" >&2
            exit 1
        fi
    fi
done
bash -n scripts/test_e2e.sh
bash -n scripts/verify_convergence.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
