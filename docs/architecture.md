# Architecture

How a datagram becomes a forwarded message. `Pbx` (`src/pbx.zig`) owns all
mutable state: the SIP socket, registrar, authenticator, transaction layer,
dialog table and RTP sessions.

## Source layout

| File | Contents |
|---|---|
| `main.zig` | entry point and log format |
| `pbx.zig` | server state, event loop, dispatch, end-to-end tests |
| `proxy.zig` | message building and per-method handlers |
| `auth.zig` | digest authentication |
| `registrar.zig` | address-of-record to contact table; lookup by `user@domain` or user name |
| `call.zig` | dialog table |
| `rtp.zig` | RTP parsing and relay sessions |
| `sdp.zig` | SDP parsing and rewriting |
| `transport.zig` | UDP socket wrapper (`std.Io.net`) |
| `test_alloc.zig` | counting allocator for tests |
| `sip/message.zig` | message types |
| `sip/parser.zig` | zero-copy parser |
| `sip/transaction.zig` | retransmission, timers, response cache |

The PBX generates 100, 200, 401, 403, 404, 408, 481, 483 and 503 itself.
Other responses are relayed.

## Event loop (`Pbx.run`)

Each iteration drains the relay sockets, sweeps expired registrations if due
(at most every 60s), then waits for a SIP datagram and dispatches it.

The wait ends at the earliest transaction deadline, in either the server cache
or a dialog (see [timers.md](timers.md)). While any relay socket is open it is
capped at 20ms (`rtp_poll_interval_ms`), because media is only read between
waits. On timeout, `handleTimeout` retransmits first and sweeps terminated
transactions afterwards.

## REGISTER

1. `Auth.verifyRequest`; any failure answers 401, with `stale=true` for an
   expired nonce.
2. The `To` user must be the authenticated user, else 403.
3. `Expires: 0` unregisters. Otherwise the source address is stored as the
   contact. A stale or retransmitted REGISTER still gets 200.

## INVITE (`onInvite`)

1. `Max-Forwards: 0` answers 483, before anything else.
2. A cached response for the same branch is replayed.
3. A new call is authenticated (401) before the registrar lookup, so an
   unauthenticated caller cannot probe which users exist.
4. An unregistered destination answers 404, cached under the caller's branch.
5. With 512 dialogs already open, a new call answers 503.
6. `forwardNewInvite` creates an RTP session if there is SDP, rewrites the SDP
   to the relay port, sends 100 to the caller, forwards to the contact and
   records the dialog with its client transaction.

An INVITE for a known call is either a re-INVITE or a duplicate. Duplicates
are absorbed silently: nothing is forwarded or re-challenged.

Forwarded INVITEs carry `Record-Route`, so user agents send ACK, BYE, re-INVITE
and UPDATE through the PBX. An UPDATE takes the re-INVITE path below, without an
ACK. A request with an unsupported method gets 501.

## Re-INVITE (`forwardReinvite`)

Either party of an established call may renegotiate, which is how hold works.
It is not challenged; the source address identifies the side. Each side has its
own CSeq. A second re-INVITE while one is pending gets 491.

`Call.reinvite` records the sender, branch and offered media. Responses are
matched by that branch and go back to the sender (`onReinviteResponse`), as does
a 408 on timeout. The relay keeps its ports, and takes the new media endpoints
only when the offer is accepted. A rejected or timed-out re-INVITE leaves the
call as it was, and the sender's ACK for the failure is absorbed.

## MESSAGE and OPTIONS

OPTIONS is answered by the PBX (200 if the target is registered, else 404) and
never forwarded. MESSAGE is challenged like INVITE, then gets a 200 and is
forwarded with a new `Via`; the callee's response is dropped. The PBX's answer
is cached, so a retransmit (whose nonce is already used) is not challenged or
delivered again.

## Responses (`handleResponse`)

- Replies to CANCEL and MESSAGE are dropped.
- Every non-2xx INVITE final is ACKed to the callee by the PBX, with or without
  a dialog. Without a dialog it goes no further.
- A provisional reply stops INVITE retransmission and starts the ring limit.
  100 is not relayed.
- A 2xx to the INVITE ends the client transaction. If it carries SDP, the relay
  learns the callee's endpoint and the SDP is rewritten; all other headers are
  kept. A retransmitted 2xx is relayed again.
- A failed initial INVITE is relayed, cached under the caller's branch, and the
  dialog removed.
- Responses to BYE travel back to whichever side sent it (`responseDest`), and
  the dialog is removed.
- A response with no matching dialog, or from an address that is not part of the
  dialog, is dropped.

Relayed responses have the top `Via` value removed, including from a
comma-folded `Via` line (`stripTopVia`).

## ACK, BYE and CANCEL

These are not challenged; the source address identifies the sender.

- **ACK** is accepted from the caller, and from the callee for its own
  re-INVITE. It is forwarded to the other side. The first one marks the call
  established.
- **BYE** is accepted from either party. It is forwarded to the registered
  contact of the Request-URI, falling back to the other leg. Media stops at
  once, but the dialog stays until the response arrives so it can be routed, or
  for 32s if none does.
- **CANCEL** is accepted from the caller while the call is proceeding or
  ringing. The caller gets 200 (again for a repeat) and the callee a CANCEL on
  the INVITE's branch, resent until answered or for 32s.
- Copies of one BYE are forwarded with the same branch.

A BYE or CANCEL that does not match gets 481.

## Ownership

| Resource | Owner | Released by |
|---|---|---|
| Dialog state and its client transaction | per-dialog arena | `Pbx.dropCall` |
| RTP session and relay sockets (bound at INVITE, busy ports skipped) | `rtp.Sessions` | `removeSession` or `deinit` |
| Server transaction cache | `TransactionLayer` | `sweepTerminated` or `deinit` |
| Registrations (saved to `--state FILE` on each change) | `Registrar` | unregister, expiry or `deinit` |
| Nonces | `Auth` | use, expiry, eviction or `deinit` |
| Generated branches | caller's `[32]u8` stack buffer | copied if kept |

All dialog teardown goes through `dropCall`, which frees the RTP session and
then the dialog.

Calls that no message will ever end are dropped by `reapAbandoned`
(`Call.deadline`): a BYE unanswered for 32s, a 2xx not ACKed within 32s, and an
established call with no audio and no SIP for 30 minutes. The PBX sends nothing
when it does this.

## Borrowing rules

- `Retransmission` and `TickEvent` point into map memory: send before mutating
  or removing anything.
- Expired dialog transactions are collected first and handled after iteration,
  because handling them removes dialogs.
- A `*Dialog` is invalidated by any insert into the dialog table; fetch it
  again after `ensureDialog`.
- Parsed messages are slices of the receive buffer and must not outlive the
  loop iteration unless copied.
