FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder
WORKDIR /source
COPY packaging/debian/nautilus-intake/build-local.sh \
    packaging/debian/nautilus-intake/openedr-intake.patch \
    packaging/debian/nautilus-intake/COPYING.LIB ./
# Suppress repeated synchronization only during dependency installation in this disposable stage.
RUN printf 'Preparing authenticated Debian Nautilus dependencies\n' && \
    sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    source_version=$(sh build-local.sh --source-version) && \
    candidate=$(apt-cache policy nautilus | sed -n 's/^ *Candidate: //p') && \
    if [ "$candidate" != "$source_version" ]; then \
        printf 'Nautilus candidate %s differs from qualified Debian version %s\n' "$candidate" "$source_version" >&2; exit 1; \
    fi && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends eatmydata && \
    DEBIAN_FRONTEND=noninteractive eatmydata apt-get -o DPkg::Options::=--force-unsafe-io \
        install -y --no-install-recommends build-essential dpkg-dev xauth && \
    DEBIAN_FRONTEND=noninteractive eatmydata apt-get -o DPkg::Options::=--force-unsafe-io \
        build-dep -y --no-install-recommends "nautilus=$source_version" && \
    audit=$(dpkg --audit) && test -z "$audit" && \
    useradd -m openedr-builder && \
    install -d -o openedr-builder /build /output
USER openedr-builder
RUN printf 'Building and testing Debian Nautilus packages\n' && \
    DEB_BUILD_OPTIONS=parallel=2 sh build-local.sh /build
COPY packaging/debian/nautilus-intake/bundle.sh ./
ARG RELEASE_VERSION
RUN sh bundle.sh "$RELEASE_VERSION" /build/nautilus-* /output

FROM scratch AS artifacts
COPY --from=builder /output/ /
