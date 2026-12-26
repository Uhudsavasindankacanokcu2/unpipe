FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/unpipe ./cmd/unpipe

FROM scratch
USER 65532:65532
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/unpipe /unpipe
ENTRYPOINT ["/unpipe"]
