# micro_pbx

A small SIP (RFC 3261) registrar and stateful proxy with an RTP relay,
written in Zig. Phones register with it, call each other through it and send
instant messages.

**Status:** works on one machine or a trusted local network. There is no NAT
traversal or encryption.

## Features

- REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS and MESSAGE
- Digest authentication for registration and calls
- Call setup, cancel, hang-up and hold from either side
- RTP media relayed through the PBX
- IPv4 and UDP only; no TLS or SRTP

## Quick start

Requires Zig `0.17.1`.

Create `users.conf` with one `user:password` per line:

```
alice:choose-a-password
bob:choose-another
```

Then build and run, giving the address phones use to reach this machine:

```sh
zig build                           # builds zig-out/bin/micro_pbx
./zig-out/bin/micro_pbx --advertise 192.168.1.10 users.conf
```

| Option | Default |
|---|---|
| `--advertise IP` | the `--bind` address, else `127.0.0.1` (this machine only) |
| `--bind IP` | all interfaces |
| `--port N` | 5060 |
| `--state FILE` | none: registrations are lost on restart |
| users file | `./users.conf` |

There are no built-in accounts: without a users file nobody can register or
call. SIP and RTP are unencrypted, so run it only on a trusted network.

## Testing

```sh
zig build test     # unit and in-process end-to-end tests
./interop.sh       # live tests; needs SIPp 3.7.7, Python 3.10+ and uv
```

Never run the two at the same time; see
[testing](docs/testing-discipline.md).

## How it fits together

```mermaid
flowchart LR
    A[Caller] <-->|SIP| P[micro_pbx]
    P <-->|SIP| B[Callee]
    A <-.->|RTP| P
    P <-.->|RTP| B
```

| Source | Contents |
|---|---|
| `src/` | the PBX; `main.zig` is the entry point, `pbx.zig` the core |
| `src/sip/` | message types, parser, transactions and timers |
| `interop/` | live test suite |
| `docs/` | detailed documentation |

## Documentation

| Document | Read it to |
|---|---|
| [Architecture](docs/architecture.md) | follow a request through the code and see who owns what |
| [Security model](docs/auth-security-model.md) | know what authentication does and does not protect |
| [Transaction timers](docs/timers.md) | understand retransmission and expiry |
| [Testing](docs/testing-discipline.md) | run, understand or add tests |
| [SIPp quirks](docs/sipp-quirks.md) | debug a scenario that behaves unexpectedly |
| [Test on one laptop](docs/local-testing.md) | make a call between two clients on your own machine |
| [Manual testing](docs/manual-testing.md) | try it with phones or baresip |
| [Roadmap](docs/roadmap.md) | see limitations, open bugs and what is next |

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Soumil Kumar.
