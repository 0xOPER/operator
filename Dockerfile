FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG USER_UID=10001
ARG USER_GID=10001
# An apt mirror to fall back to when the archive answers nothing (empty: no fallback).
# A repository variable names it on CI; this tree names no host.
ARG APT_FALLBACK_MIRROR=""

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1

# The archive is not always whole when a runner asks for it (2026-12-01: an index file
# mid-sync, then an hour in which it answered no connection at all). apt-get update answers
# 0 with a warning and the install fails for want of a package list, so the pair is tried
# three times; the build fails when the third try is no better. Before the second try, when
# APT_FALLBACK_MIRROR is given, every source of the archive's own suite tree is pointed at
# that mirror (matched by its shape, not by a name); apt verifies every package against the
# archive keyring of this base image, so a mirror cannot change what is installed. The
# arm64 image reads the ports tree, which the rewrite does not touch.
RUN ok=0; for attempt in 1 2 3; do \
      if [ "$attempt" = 2 ] && [ -n "$APT_FALLBACK_MIRROR" ]; then \
        sed -i -E "s|^(URIs: )[a-z]+://[^[:space:]]+/ubuntu/?\$|\1${APT_FALLBACK_MIRROR}/ubuntu/|" /etc/apt/sources.list.d/ubuntu.sources; \
      fi; \
      apt-get update -qq && \
      apt-get install -y --no-install-recommends \
        bash \
        bubblewrap \
        ca-certificates \
        coreutils \
        curl \
        git \
        openssh-client \
        python3 \
        python3-pytest \
        python3-venv \
        util-linux && ok=1 && break; \
      echo "apt-get: attempt $attempt of 3 left the index incomplete (a mirror mid-sync, or a connection refused)"; \
      rm -rf /var/lib/apt/lists/*; \
      sleep 20; \
    done; \
    [ "$ok" = 1 ] && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -o -g "${USER_GID}" runner && \
    useradd -l -o -m -u "${USER_UID}" -g "${USER_GID}" -s /bin/bash runner && \
    mkdir -p /operator-state /home/runner/.local && \
    chown -R runner:runner /operator-state /home/runner

WORKDIR /work/operator
COPY . /work/operator
RUN chown -R runner:runner /work/operator

USER runner
ENV OPERATOR_HOME=/operator-state
ENTRYPOINT ["/work/operator/bin/operator.sh"]
CMD ["demo", "run"]
