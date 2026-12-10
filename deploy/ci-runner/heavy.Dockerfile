# Image for the heavy Linux CI jobs routed through HEAVY_LINUX_RUNS_ON.
#
# It extends the lease runner image, which pins the actions runner version and
# its sha256 and already carries Rust stable, nextest, mold, clang and the
# build tooling. This layer adds what the routed jobs would otherwise install
# with sudo: a container runner has no sudo, so the install steps skip when
# the tool is already on PATH.
#
# The base image is built outside this repository; build this one on top of it:
#   docker build -f deploy/ci-runner/heavy.Dockerfile -t ghr-heavy:current .
FROM ghr-lease:current

USER root
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      musl-tools tmux fuse3 coturn iproute2 procps \
      python3-pip python3-venv xz-utils \
    && rm -rf /var/lib/apt/lists/*

USER runner
RUN rustup target add x86_64-unknown-linux-musl
