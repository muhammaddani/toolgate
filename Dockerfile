FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/toolgate ./cmd/toolgate \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vulnerable-mcp-server ./examples/vulnerable-mcp-server

FROM alpine:3.25
RUN adduser -D -u 10001 toolgate
WORKDIR /app
COPY --from=builder /out/toolgate /usr/local/bin/toolgate
COPY --from=builder /out/vulnerable-mcp-server /usr/local/bin/vulnerable-mcp-server
COPY examples/policies/default.yaml /app/toolgate.yaml
# Pin the bundled demo server and let the unprivileged user write the audit database.
RUN toolgate pin --lock /app/toolgate.lock.json -- vulnerable-mcp-server && chown -R toolgate /app
USER toolgate
EXPOSE 8787
# Listens on all interfaces, so TOOLGATE_API_TOKEN and TOOLGATE_MCP_TOKEN must be set at run time.
ENTRYPOINT ["toolgate"]
CMD ["serve", "--policy", "/app/toolgate.yaml", "--listen", "0.0.0.0:8787", "--", "/usr/local/bin/vulnerable-mcp-server"]
