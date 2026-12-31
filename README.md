# micro_pbx

A small SIP (RFC 3261) registrar and stateful proxy with an RTP relay,
written in Zig. Phones register with it, call each other through it and send
instant messages.

**Status:** works on loopback only. `127.0.0.1` is hardcoded in the addresses
it advertises, so it cannot yet serve phones on a network.

## Features

- REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS and MESSAGE
- Digest authentication for registration and calls
- Call setup, cancel, hang-up from either side and caller-initiated re-INVITE
- RTP media relayed through the PBX
- IPv4 and UDP only; no TLS or SRTP

## Quick start

Requires Zig `0.17.1`.

```sh
zig build                           # builds zig-out/bin/micro_pbx
./zig-out/bin/micro_pbx users.conf
```

It listens on UDP `0.0.0.0:5060` and logs to stderr. `users.conf` holds one
`user:password` per line and is optional (default `./users.conf`).

> **Warning:** the accounts `alice`, `bob` and `silent`, with the passwords
> `alicepass`, `bobpass` and `silentpass`, always exist. A users file can
> change their passwords but not remove them. Run only on a trusted network.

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
| [Manual testing](docs/manual-testing.md) | try it with two baresip clients |
| [Roadmap](docs/roadmap.md) | see limitations, open bugs and what is next |

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Soumil Kumar.
