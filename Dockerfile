FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG USER_UID=10001
ARG USER_GID=10001

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1

# The archive is not always whole when a runner asks for it (2026-12-01: an index file
# mid-sync, then five minutes of refused connections). apt-get update answers 0 with a
# warning and the install fails for want of a package list, so the pair is tried three
# times; the build fails when the third try is no better.
RUN ok=0; for attempt in 1 2 3; do \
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
