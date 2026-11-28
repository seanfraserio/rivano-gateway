# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# Build stage and runtime base are pinned by digest. The tag is kept for
# readability; Dependabot may refresh the digest. The build context is
# narrowed by .dockerignore and by copying only the Go module inputs and the
# packages reachable from ./cmd/mcpgw.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build

ENV GOTOOLCHAIN=local \
    CGO_ENABLED=0
WORKDIR /src

# No replace directives and no VCS-only modules: the proxy is sufficient, so
# git is intentionally absent from the build image.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS
ARG TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/mcpgw ./cmd/mcpgw

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/mcpgw /usr/local/bin/mcpgw
COPY LICENSE NOTICE THIRD-PARTY-NOTICES.txt /usr/share/doc/mcpgw/
USER nonroot:nonroot
EXPOSE 7332
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/mcpgw", "healthcheck", "--config=/etc/mcpgw/mcpgw.yaml", "--timeout=2s"]
ENTRYPOINT ["/usr/local/bin/mcpgw"]
CMD ["--config=/etc/mcpgw/mcpgw.yaml"]
