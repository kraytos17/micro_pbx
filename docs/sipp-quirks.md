# SIPp 3.7.7 quirks

Verified with `SIPp v3.7.7-TLS-SCTP-PCAP-SHA256` on 2026-10-11.

## 1. Responses match only SIPp-generated Call-IDs
An incoming dialog uses the caller's Call-ID, so one SIPp process cannot both
register and answer a call. SIPp plays the callee (and the `Max-Forwards`
caller); registration uses `interop/register.py`.

## 2. SIPp cannot answer digest challenges in custom scenarios
`[authentication]` does not answer a 401, and `-au`/`-ap` have no effect
outside built-in scenarios. Authenticated steps use `register.py` and
`invite.Dialog`. Callee scenarios do not authenticate.

## 3. Replayed responses cannot be asserted from SIPp
SIPp discards responses for completed transactions. Assert retransmit handling
and cache replays through the PBX log (`expect_log_growth`).

## 4. `Via` headers are folded on send
SIPp writes `Via: A, B` on one line. Split on commas before reading branches;
`via_branches()` in `interop/sipassert.py` does.

## 5. 100 Trying does not stop SIPp retransmitting INVITE
Duplicate INVITE tests are driven from Python instead, with
`Dialog.resend_last()`.

## 6. A failed call can still exit 0
An aborted scenario sends BYE and exits successfully. Check the counters with
`assert_sipp_ok()`, not the exit status.

## 7. Unexpected messages abort the call, even during `<pause/>`
- Keep a trailing pause: it catches stray messages such as a response sent back
  to its sender.
- Do not pause before a `recv`: the message may arrive during the pause and
  abort the call intermittently.

## 8. `<send>` retransmits only with `retrans`
Do not add it to final messages. Nothing cancels the timer, and the resend
reaches a dialog that is already gone.

## 9. Media needs a loopback source and pinned ports
The relay matches the exact endpoint from SIP source address and SDP port. Run
the callee with `-mi 127.0.0.1` and `-min_rtp_port`/`-max_rtp_port` equal to
the `m=audio` port. The Python caller binds the port it offers.

If `ss -uln` shows data queued on a relay port and the log has no `audio from`
lines, the PBX is not reading the socket.
