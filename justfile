# Local developer shortcuts (https://just.systems). Optional: every recipe is
# a thin wrapper, so the scripts work without `just`. See docs/dev-fast-loop.md.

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
