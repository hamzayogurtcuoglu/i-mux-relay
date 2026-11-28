# The relay in a container:
#   docker run -d --name imux-relay --restart unless-stopped -p 80:80 -p 443:443 \
#     -v imux-relay:/data ghcr.io/hamzayogurtcuoglu/i-mux-relay --domain relay.example.com
#   docker exec imux-relay imux-relay secret      # the link again
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /imux-relay ./cmd/imux-relay

# Static, with CA certificates for Let's Encrypt; root, so that the named
# volume (owned by root) can be written.
FROM gcr.io/distroless/static-debian12
COPY --from=build /imux-relay /usr/local/bin/imux-relay
ENV IMUX_RELAY_DATA=/data
VOLUME /data
EXPOSE 80 443
ENTRYPOINT ["/usr/local/bin/imux-relay"]
