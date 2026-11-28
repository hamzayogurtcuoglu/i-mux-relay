# i-mux-relay

A small relay that lets [i-mux](https://github.com/hamzayogurtcuoglu/i-mux)'s phone app reach your
computer from anywhere: on mobile data, at work, away from home. You run it on your own server;
i-mux depends on no service of anyone's.

Your computer dials the relay (HTTPS, port 443; no port is opened at home) and the relay forwards
your phone's requests to it. Every message between the phone and the computer is already sealed
with a key only those two hold, so the relay passes ciphertext it cannot read. Even the phone
app's files come from your computer, so a new i-mux never needs a new relay.

## Set it up

**On a Linux server**, one line:

```sh
curl -fsSL https://raw.githubusercontent.com/hamzayogurtcuoglu/i-mux-relay/main/install.sh | sudo sh
```

It installs the relay as a service, gets its HTTPS certificate and prints the relay's **link**:

```
  https://203-0-113-7.sslip.io#<secret>
```

**In i-mux:** **Phone → Connect a relay…**, paste the link, then **Pair a phone…** and scan the
QR code. That's all: the phone reaches i-mux anywhere, while the computer is on.

Ports 80 and 443 of the server must be open to the internet.

### Your own domain

With no domain, the relay uses the server's public address as `a-b-c-d.sslip.io`, a public name
that resolves to the address in it. To use your own, point it at the server and give it:

```sh
curl -fsSL https://raw.githubusercontent.com/hamzayogurtcuoglu/i-mux-relay/main/install.sh | sudo sh -s -- relay.example.com
```

The same line updates the relay later; the secret stays. `imux-relay secret --data
/var/lib/imux-relay` prints the link again, `--new` makes a new secret (every computer must then
connect again).

### Docker

```sh
docker run -d --name imux-relay --restart unless-stopped -p 80:80 -p 443:443 \
  -v imux-relay:/data ghcr.io/hamzayogurtcuoglu/i-mux-relay --domain relay.example.com
docker logs imux-relay          # the link
```

### Behind your own proxy

If Caddy, nginx or another proxy already serves HTTPS on the server, run the relay in plain
HTTP behind it and let the proxy pass `Upgrade` connections:

```sh
imux-relay --listen 127.0.0.1:8080 --no-tls --behind-proxy --domain relay.example.com
```

With your own certificate instead of Let's Encrypt: `--cert cert.pem --key key.pem`.

## What the relay can see

The addresses and times of your phone and computer, the sizes of what passes, and the app's own
files (HTML, JavaScript), which a relay could change. It cannot read what the phone and the
computer say. **Use a relay you run or trust.** The secret keeps strangers from connecting their
computers to yours.

## Protocol

The relay follows i-mux's
[docs/RELAY-PROTOCOL.md](https://github.com/hamzayogurtcuoglu/i-mux/blob/main/docs/RELAY-PROTOCOL.md),
version 1.

## Build

```sh
go install github.com/hamzayogurtcuoglu/i-mux-relay/cmd/imux-relay@latest
make ci   # lint for Linux, macOS and Windows, tests, build
```

MIT licence.
