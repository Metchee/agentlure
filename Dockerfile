# Build a static binary, then ship it alone in a distroless image that runs
# as a non-root user. No shell, no package manager: little to attack in a
# service whose whole job is to be visited by untrusted clients.
FROM golang:1.27-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/agentlure ./cmd/agentlure \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/agentlure /agentlure
COPY --from=build --chown=65532:65532 /out/data /data
ENV AGENTLURE_DATA=/data \
    AGENTLURE_ADDR=:8080
VOLUME ["/data"]
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/agentlure"]
