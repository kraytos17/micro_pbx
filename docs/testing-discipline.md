# Testing

## Running

```sh
zig build test          # unit and in-process end-to-end tests
./interop.sh            # live tests against SIPp and Python peers
./interop.sh --slow     # also the 32s Timer B scenario
./interop.sh -k s4      # select by name
```

The `pjsua_*` scenarios are skipped when `pjsua` (from pjproject) is not on the
`PATH`.

`interop.sh` passes extra arguments to pytest; `cd interop && uv run pytest
[--run-slow]` works too. Logs are written to `interop/logs/<timestamp>/`, with
`interop/logs/latest` pointing at the newest run.

GitHub Actions (`.github/workflows/ci.yml`) runs the format check and unit tests
on every push and pull request. It does not run the interop suite.

## Interop scenarios

| Scenario | Checks |
|---|---|
| `s1_register`, `s1_register_qop` | 401 challenge, then 200 |
| `register_wrong_password_fails`, `register_unknown_user_challenged` | bad credentials get 401, never 200 or 404 |
| `register_nonce_replay_fails` | a replayed `Authorization` gets 401 |
| `invite_unknown_user_challenged` | unknown caller gets 401 and nothing is forwarded |
| `s3_unregistered` | call to an unregistered user gets 404, replayed for duplicates |
| `s4_call_and_s5_absorb` | full call; a repeated INVITE is forwarded once |
| `s6_cancel` | CANCEL while ringing |
| `s7_max_forwards` | `Max-Forwards: 0` gets 483 |
| `s8_timer_b` (slow) | silent callee: 408 after 32s |
| `s9_rtp_relay` | RTP relayed intact in both directions |
| `s10_reinvite` | caller moves its media port mid-call |
| `callee_bye`, `callee_bye_rejected` | callee hangs up; caller answers 200 or 403 |
| `pjsua_callee` | a real user agent answers and its RTP arrives through the relay |
| `pjsua_to_pjsua` | two real user agents; hang-up from either side goes through the PBX |
| `pjsua_message` | a real client logs in to send a MESSAGE and it arrives |
| `pjsua_cancel` | a real caller cancels while the callee rings |
| `pjsua_over_lan_address` | a call with `--bind` on the machine's LAN address |
| `pjsua_callee_hold` | the callee holds and resumes |
| `large_message_arrives_whole` | a 20 kB datagram is forwarded intact |
| `registration_survives_restart` | with `--state`, a restarted PBX still finds the user |
| `garbage_datagrams_ignored` | malformed input does not disturb the PBX |
| `no_errors` | the PBX logged no errors during the run |

## Several phones (`test_multi.py`)

Six users (`alice` to `frank`) as scripted phones from `interop/phone.py`, which
label their audio so a test can tell who it came from, plus `pjsua` for real
client behavior. Covered: concurrent calls without cross-talk, ending one of
them, calls set up together, two users calling each other, a third party's BYE,
30 calls in a row, two devices on one account, sign-out, relay latency and
loss, a busy phone, and a phone that vanishes mid-call (slow).

## Run suites serially

Never run `zig build test` and pytest at the same time, or two pytest runs.
Both send real UDP on loopback, and SIPp aborts on any unexpected datagram. CI
must run them one after the other.

## Loopback ports

The PBX routes by source address, so these are fixed.

| Port | Owner |
|---|---|
| 5060 | PBX |
| 5061 | SIPp caller and Python callers (`UAC_PORT`) |
| 5063 | silent contact (`SILENT_PORT`); nothing listens |
| 5070 | SIPp callee and registered contact (`UAS_PORT`) |
| 5080 | second PBX on the LAN address (`pjsua_over_lan_address`) |
| 5081 | second PBX for the restart test |
| 5090, 5092 | unit-test peers (`test_alice_addr`, `test_bob_addr`) |
| 5100–5103 | `pjsua` phones in `test_multi.py` |
| 5200–5210 | scripted phones |
| 21000–21020 | scripted phones' RTP |
| 22000–22015 | `test_multi.py` `pjsua` RTP |
| 20000 | Python caller RTP |
| 20002 | Python caller RTP after re-INVITE |
| 4000–4001 | SIPp callee RTP and RTCP |
| 10000 and up | PBX relay ports |

Unit tests that need to read what the PBX sends bind ephemeral ports. When
changing the map, update `interop/conftest.py` and `src/pbx.zig` together.

## What to assert

1. **SIPp counters, not exit codes.** `assert_sipp_ok()` requires at least one
   successful and no failed call. Apply it to every SIPp leg.
2. **PBX log growth.** `expect_log_growth()` for events that must happen,
   `expect_no_log_growth()` for ones that must not. The log is shared by the
   whole run.
3. **Parsed messages.** Use `parse_sipp_msg_log()` and its helpers for wire
   format claims; do not slice SIP logs with shell tools.

## New scenario checklist

- Register with `register()` before starting the SIPp callee, then wait 1s.
- Drive authenticated callers with `invite.Dialog`; SIPp cannot compute the
  digest.
- ACK and CANCEL use the CSeq of the authenticated INVITE (2, not 1). BYE uses
  the next one.
- Use a new Call-ID and new branches.
- Give the callee's INVITE `recv` at least 15s; 8s is enough in dialog.
- Do not put a `<pause/>` before a `recv`. Keep trailing pauses: they catch
  unexpected messages.
- Assert the teardown log line in every call test.
- Keep `test_no_errors` last; tests run in file order and it checks the whole
  log.
- A new assertion helper needs a test showing it fails when it should.
- Record new SIPp behavior in [sipp-quirks.md](sipp-quirks.md).
