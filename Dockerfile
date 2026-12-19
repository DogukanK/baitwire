# The baitwire image: the binary and the CA roots it needs to reach an https
# app or webhook, on no base image, run as a user with no privileges. Each
# platform is cross-compiled, so a multi-platform build needs no emulation:
#
#   docker build -t baitwire .
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=v0.1.0 .
#
# The plan and the secret go in read-only at /etc/baitwire. Both logs can go to
# standard output, or to a volume at /var/log/baitwire; see docs/deploy.md.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ARG TARGETOS TARGETARCH VERSION
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags="-s -w -X main.release=${VERSION}" -o /out/baitwire ./cmd/baitwire && \
    mkdir -p /out/log /out/tmp

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/baitwire /baitwire
COPY --from=build --chown=65532:65532 /out/log /var/log/baitwire
# demo and a piped report write to a temporary folder, which scratch lacks.
COPY --from=build --chown=65532:65532 /out/tmp /tmp
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/baitwire"]
CMD ["help"]
