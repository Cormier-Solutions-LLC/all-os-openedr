FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder
WORKDIR /build
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends build-essential dpkg-dev bison libncurses-dev && \
    useradd -m openedr-builder && chown openedr-builder /build && \
    install -d -o openedr-builder /output
USER openedr-builder
# Build only when the current authenticated Debian source is the qualified version.
RUN apt-get source --download-only bash
COPY packaging/debian/bash-containment /recipe
ARG RELEASE_VERSION=0.0.0-ci
RUN dsc="bash_$(sh /recipe/build-local.sh --source-version).dsc" && \
    test -s "$dsc" && \
    OPENEDR_BASH_BUILD_JOBS=2 sh /recipe/bundle.sh "$RELEASE_VERSION" "$dsc" /output

FROM scratch AS artifacts
COPY --from=builder /output/ /
