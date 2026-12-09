#!/bin/sh
# Run scripts (a)-(d) in order and report a per-section PASS/FAIL line.
# Usage: cd scripts && sh run_all.sh [--require-liboqs]
#   --require-liboqs is passed to (a) and (c): with it, a missing
#   liboqs-python fails the run instead of skipping the cross-check.
#   CI passes it (it installs liboqs-python first).
# Invoke this file with `sh run_all.sh`, never `./run_all.sh`: snapshot
# pushes do not preserve the +x bit, and a direct exec fails with
# "Permission denied" (exit 126).
# Each section's stdout is captured FRESH into outputs/<name>.log (and
# printed to stdout, so the combined log still holds everything). The
# individual logs shipped in the repo are REFERENCE outputs from the
# last full run; re-running regenerates them — counts are deterministic,
# timings and temp-dir paths vary. Do not hand-edit a log: re-run.
# Exit 0 iff every section exits 0. All output is printed unedited;
# pipe through tee to capture the combined log.
set -u
cd "$(dirname "$0")"
pass=0
fail=0
run_section() {
    # $1 = section name, $2... = command
    name="$1"
    shift
    echo "===== $name ====="
    mkdir -p outputs
    "$@" > "outputs/$name.log" 2>&1
    rc=$?
    cat "outputs/$name.log"
    if [ $rc -eq 0 ]; then
        echo "run_all: $name PASS"
        pass=$((pass + 1))
    else
        echo "run_all: $name FAIL (exit $rc)"
        fail=$((fail + 1))
    fi
}
run_section a_keygen_audit python3 a_keygen_audit.py "$@"
run_section b_rotation_drill python3 b_rotation_drill.py
run_section c_compromise_sim python3 c_compromise_sim.py "$@"
run_section d_keystore_checker python3 d_keystore_checker.py
echo "run_all: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
