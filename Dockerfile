FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/toolgate ./cmd/toolgate \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vulnerable-mcp-server ./examples/vulnerable-mcp-server

FROM alpine:3.21
RUN adduser -D -u 10001 toolgate
WORKDIR /app
COPY --from=builder /out/toolgate /usr/local/bin/toolgate
COPY --from=builder /out/vulnerable-mcp-server /usr/local/bin/vulnerable-mcp-server
COPY examples/policies/default.yaml /app/toolgate.yaml
USER toolgate
EXPOSE 8787
ENTRYPOINT ["toolgate"]
CMD ["serve", "--policy", "/app/toolgate.yaml", "--listen", "0.0.0.0:8787", "--", "/usr/local/bin/vulnerable-mcp-server"]
