# VendiDesk Server image, built from this (modified) source.
# VendiDesk Server is a modified version of CrossDesk Server (LGPL-3.0).
#
# Build from the repository root:
#   docker build -f vendidesk/Dockerfile --build-arg VERSION=v1.1.52-vendidesk.1 \
#     -t vendidesk/vendidesk-server:v1.1.52-vendidesk.1 .
#
# Stage 1 compiles the server and runs its tests; the build stops if a test
# fails. Stage 2 is the same runtime image layout as upstream docker/dockerfile.

FROM ubuntu:22.04 AS build
ENV DEBIAN_FRONTEND=noninteractive XMAKE_GLOBALDIR=/data XMAKE_ROOT=y
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates gnupg software-properties-common git curl unzip \
        build-essential python3 && \
    add-apt-repository -y ppa:xmake-io/xmake && \
    apt-get update && \
    apt-get install -y --no-install-recommends xmake && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Dependencies first, so they are cached between builds.
COPY xmake.lua ./
COPY thirdparty ./thirdparty
RUN mkdir -p src/log && xmake f -m release --root -y || true
COPY src ./src
COPY tests ./tests
ARG VERSION=dev
# xmake.lua takes the version from these two variables when they are set.
ENV GITHUB_REF_TYPE=tag GITHUB_REF_NAME=${VERSION}
RUN xmake f -m release --root -y && xmake b --root -y crossdesk_server && xmake b --root -y vendidesk_admin
ARG RUN_TESTS=1
RUN if [ "$RUN_TESTS" = 1 ]; then set -e; \
      for t in presence_manager_test device_retention_test transmission_manager_test \
               signal_negotiation_test credential_queue_test turn_credentials_test \
               admin_auth_test admin_controller_test \
               vendidesk_technician_store_test vendidesk_portal_test vendidesk_library_test vendidesk_connect_test vendidesk_revoke_test vendidesk_enrol_test; do \
        echo "=== $t"; xmake b --root -y "$t" >/dev/null; xmake r --root "$t"; \
      done; \
    fi
RUN mkdir -p /out && cp "$(find build -type f -path '*/release/crossdesk_server' | head -n 1)" /out/crossdesk_server && \
    cp "$(find build -type f -path '*/release/vendidesk_admin' | head -n 1)" /out/vendidesk-admin

FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates libsqlite3-0 libstdc++6 openssl && \
    rm -rf /var/lib/apt/lists/*
COPY --chmod=755 docker/start.sh /start.sh
COPY --chmod=755 docker/generate_certs.sh /docker/generate_certs.sh
COPY --from=build --chmod=755 /out/crossdesk_server /crossdesk-server/crossdesk_server
COPY --from=build --chmod=755 /out/vendidesk-admin /crossdesk-server/vendidesk-admin
COPY src/admin/web /crossdesk-server/admin
COPY LICENSE vendidesk/NOTICE.md /crossdesk-server/
ENTRYPOINT ["/start.sh"]
