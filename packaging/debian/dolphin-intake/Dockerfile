FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS builder
WORKDIR /source
COPY packaging/debian/dolphin-intake/build-local.sh \
    packaging/debian/dolphin-intake/openedr-activation.patch packaging/debian/dolphin-intake/
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    source_version=$(sh packaging/debian/dolphin-intake/build-local.sh --source-version) && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential dpkg-dev && \
    DEBIAN_FRONTEND=noninteractive apt-get build-dep -y --no-install-recommends "dolphin=$source_version" && \
    useradd -m openedr-builder && \
    install -d -o openedr-builder /build /output
USER openedr-builder
RUN LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2 sh packaging/debian/dolphin-intake/build-local.sh /build
COPY LICENSE.md NOTICE.md ./
COPY packaging/debian/dolphin-intake/bundle.sh packaging/debian/dolphin-intake/
ARG RELEASE_VERSION
RUN sh packaging/debian/dolphin-intake/bundle.sh "$RELEASE_VERSION" /build/dolphin-* /output

FROM scratch AS artifacts
COPY --from=builder /output/ /
