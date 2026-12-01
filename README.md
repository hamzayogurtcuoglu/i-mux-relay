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

If nginx, Caddy or another proxy already serves HTTPS on the server (ports 80 and 443 are its),
run the relay in plain HTTP on a local port behind it. With the one-line install, give the
service its new command in an override, which updates keep:

```sh
sudo systemctl edit imux-relay
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/imux-relay --data /var/lib/imux-relay --listen 127.0.0.1:8080 --no-tls --behind-proxy --domain relay.example.com
```

```sh
sudo systemctl restart imux-relay
```

Point the name at the server (a DNS `A` record). The proxy must pass the computer's WebSocket,
the phones' live streams and their photos (up to 17 MiB). For nginx, get a certificate for the
name without touching the other sites (`sudo certbot certonly --nginx -d relay.example.com`; it
renews by itself), then add `/etc/nginx/conf.d/imux-relay.conf`:

```nginx
server {
    listen 443 ssl;
    server_name relay.example.com;
    ssl_certificate     /etc/letsencrypt/live/relay.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/relay.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;     # the computer's WebSocket
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off;                        # the phones' live streams
        proxy_read_timeout 1h;
        client_max_body_size 17m;                   # a photo from the phone
    }
}
```

```sh
sudo nginx -t && sudo systemctl reload nginx
sudo imux-relay secret --data /var/lib/imux-relay    # the link, with the domain
```

A relay at a new address is a new place for the computers: on each, **Phone → Connect a relay…**
with the new link (or `imux phone relay '<link>'`), then pair the phones again.

With your own certificate instead of Let's Encrypt, and no proxy: `--cert cert.pem --key key.pem`.

### Remove it

Installed with the one line:

```sh
sudo systemctl disable --now imux-relay
sudo rm -rf /etc/systemd/system/imux-relay.service /etc/systemd/system/imux-relay.service.d \
  /usr/local/bin/imux-relay /var/lib/imux-relay
sudo systemctl daemon-reload
sudo userdel imux-relay
```

`/var/lib/imux-relay` holds the secret, the rooms' keys and the certificates: the computers that
used the relay need another one then (`imux phone relay off` on each). With Docker:
`docker rm -f imux-relay && docker volume rm imux-relay`.

Behind nginx, remove its site too, and the certificate if you like:

```sh
sudo rm /etc/nginx/conf.d/imux-relay.conf && sudo systemctl reload nginx
sudo certbot delete --cert-name relay.example.com
```

## Each computer's room

Each computer has its own room on the relay, and a **room key** it sends when it connects. The
relay keeps the SHA-256 of the key a room was first connected with and from then on lets only
that key in: a computer that has the relay's link cannot take another's room. Older i-mux
versions send no key; they still connect, as before, to a room that has none.

The keys are kept in the relay's data folder (`--data`): `/var/lib/imux-relay/rooms` when set up
with the one line, `/data/rooms` in the Docker volume. A new secret (`--new`) leaves them: each
computer keeps its room.

This line in the relay's log (`journalctl -u imux-relay`, `docker logs imux-relay`):

```
room abcd… refused from 203.0.113.9: it has another key
```

means a computer tried to take a room that is not its own: someone else holds the relay's link.
Make a new one with `imux-relay secret --new`, restart the relay, and paste the new link in i-mux
on each of your computers.

## What the relay can see

The addresses and times of your phone and computer, and the sizes of what passes. It cannot read
what the phone and the computer say. **Use a relay you run or trust.** The secret keeps strangers
from connecting their computers to yours.

From i-mux 0.85.0 the phone's app comes from GitHub Pages, not from the relay, and i-mux serves
no page through it: a relay never hands your phone a program, so neither its link nor its server
reaches the phone's keys. Before 0.85.0 the relay served the app's code, which made it as trusted
as your computer.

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
