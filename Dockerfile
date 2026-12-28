# The binaries and licenses come from the released Linux wheels in dist/, so the image
# holds the same binaries as PyPI. Nothing is compiled here.

# Runs on the platform of the builder, so a build for another platform needs no emulation.
FROM --platform=$BUILDPLATFORM docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS unpack
ARG TARGETARCH
COPY dist/ /dist/
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "no wheel for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir /wheel /out; \
    unzip -q /dist/*-manylinux_*_"$arch".whl -d /wheel; \
    cp /wheel/*.data/scripts/unifi-agent-mcp /out/unifi-agent-mcp; \
    cp /wheel/*.data/scripts/unifi-firewall-executor /out/unifi-firewall-executor; \
    cp -r /wheel/*.dist-info/licenses /out/licenses; \
    chmod 0755 /out/unifi-agent-mcp /out/unifi-firewall-executor

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL io.modelcontextprotocol.server.name="io.github.mikomiel/unifi-agent-mcp" \
      org.opencontainers.image.title="unifi-agent-mcp" \
      org.opencontainers.image.description="MCP server for UniFi Network diagnostics and guarded firewall management" \
      org.opencontainers.image.source="https://github.com/mikomiel/unifi-agent-mcp" \
      org.opencontainers.image.licenses="Apache-2.0 AND BSD-3-Clause AND MIT"
COPY --from=unpack /out/unifi-agent-mcp /usr/local/bin/unifi-agent-mcp
COPY --from=unpack /out/unifi-firewall-executor /usr/local/bin/unifi-firewall-executor
COPY --from=unpack /out/licenses /usr/share/doc/unifi-agent-mcp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/unifi-agent-mcp"]
