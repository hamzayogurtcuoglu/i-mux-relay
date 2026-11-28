# i-mux-relay

A small relay that lets [i-mux](https://github.com/hamzayogurtcuoglu/i-mux)'s phone app reach your
computer from anywhere: on mobile data, at work, away from home. You run it on your own server;
i-mux depends on no service of anyone's.

Your computer dials the relay (HTTPS, port 443; no port is opened at home) and the relay forwards
your phone's requests to it. Every message between the phone and the computer is already sealed
with a key only those two hold, so the relay passes ciphertext it cannot read. Even the phone
app's files come from your computer, so a new i-mux never needs a new relay.

## Set it up

1. **A server:** any small Linux server you can reach from the internet (a VPS of a few dollars
   a month is plenty).
2. **A domain:** point a name, such as `relay.example.com`, at the server's address.
3. **Run the relay** on the server:

   ```sh
   imux-relay --domain relay.example.com
   ```

   It gets its HTTPS certificate from Let's Encrypt by itself (ports 443 and 80 must be open)
   and prints the line for your computer.
4. **On your computer**, run the line it printed:

   ```sh
   imux phone relay https://relay.example.com --secret <secret>
   ```
5. **Pair your phone:** `imux phone pair` (or **Phone → Pair a phone…** in i-mux) and scan the QR
   code. From then on the phone reaches i-mux wherever it is, while the computer is on.

`imux-relay secret` prints the line again; `imux-relay secret --new` makes a new secret (every
computer must then be set up again).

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
