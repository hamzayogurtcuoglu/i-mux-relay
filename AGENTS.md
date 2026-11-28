# Notes for coding agents working on i-mux-relay

- **The protocol is i-mux's** `docs/RELAY-PROTOCOL.md`: the relay follows it and never goes beyond
  it. A change an older i-mux would not understand is a new version (v2), written there first.
- The relay knows nothing of i-mux: it forwards HTTP and opens no message. Never log what phones
  send (paths with ids, bodies); log only computers connecting and leaving.
- **Before a commit that will be pushed: `make ci`** (lint and vet for Linux, macOS and Windows,
  the tests with the race detector, the build). Do not push while it fails.
- Commits are in English, `<type>: <Sentence-case summary>`, and never carry `Co-Authored-By:`
  trailers for Claude or any other AI agent. Tags are `vX.Y.Z`.
- Every change works on Linux, macOS and Windows; the relay is meant for a Linux server.
