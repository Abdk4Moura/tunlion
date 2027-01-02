# Local developer shortcuts (https://just.systems). Optional: every recipe is
# a thin wrapper, so the scripts work without `just`. See docs/contributing/dev-loop.md.

default:
    @just --list

# Unit tests of a target through the fast-dev loop: just test access refusal::
test target *args:
    scripts/dev.sh test {{target}} {{args}}

# The same on the Cranelift backend (nightly)
test-cl target *args:
    scripts/dev.sh --cranelift test {{target}} {{args}}

# Build and run the CLI: just run --version
run *args:
    scripts/dev.sh run -- {{args}}

# cargo check with short messages (all packages, or one)
check *target:
    scripts/dev.sh check {{target}}

# Re-check on every save (bacon); `just watch clippy` for another job
watch job="check":
    bacon {{job}}

# rust-analyzer diagnostics for files, from a warm background server
diag +files:
    python3 scripts/ra_diag.py {{files}}

# Warm what the current change will need, in the background
prefetch *args:
    python3 scripts/dev_prefetch.py --run {{args}}
