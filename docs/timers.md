# Transaction timers

Constants and logic are in `src/sip/transaction.zig`.

| Timer | Value | Meaning |
|---|---|---|
| T1 (`t1_ms`) | 500ms | first retransmit delay |
| T2 (`t2_ms`) | 4s | retransmit interval doubles up to this |
| Timer B (`timer_b_ms`) | 32s | INVITE with no reply at all: 408 |
| Timer C (`timer_c_ms`) | 181s | ring limit after a provisional: CANCEL and 408 |
| Timer D (`timer_d_ms`) | 32s | how long completed transactions are kept |
| Timer F (`timer_f_ms`) | 32s | non-INVITE transaction timeout |

## Behavior

- **Timer B is elapsed time**, measured from `created_at_ms`, not a count of
  retransmits. Backoff would otherwise stretch it to minutes.
- **The event loop wakes at the deadline**, not only at the next retransmit,
  which may fall up to 4s later (`nextTimeout`, `nextDialogTimeout`).
- **A provisional reply** moves the INVITE transaction to `proceeding`:
  retransmission stops and Timer C starts. Each further provisional restarts it.
- **On expiry**, `onInviteTimeout` sends 408 to the caller. If the callee had
  sent a provisional it also gets a CANCEL; without one, CANCEL is not allowed.
  The initial INVITE's dialog is removed; a re-INVITE's dialog stays.
- **A 2xx** ends the INVITE client transaction immediately.
- **Re-INVITE and UPDATE share a dialog's client transaction**, one at a time;
  a second gets 491. Either gets 408 if unanswered.
- **Otherwise only INVITE and CANCEL have client transactions.** The server cache holds final
  responses (404 and relayed INVITE failures) so that a retransmitted request
  gets the same answer. These entries are never retransmitted on a timer.

## Session timers (RFC 4028)

The PBX asks for a session interval of 1800s, keeping a shorter request and
never going below `Min-SE`. If the sender of a request supports timers and the
answering phone does not, the PBX adds `Session-Expires` to the 2xx so that the
sender refreshes. Each successful re-INVITE or UPDATE restarts the interval.
When it lapses the PBX drops the call (`session expired`) without sending BYE.
If neither phone supports timers, only the 30 minute idle limit applies.

## Table limits

At 512 cached transactions (`max_transactions`) a new entry is not cached; the
response is still sent. At 512 dialogs (`max_dialogs`) new calls get 503.
