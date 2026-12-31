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
- **Only INVITE has client transactions.** The server cache holds final
  responses (404 and relayed INVITE failures) so that a retransmitted request
  gets the same answer. These entries are never retransmitted on a timer.

## Table limits

At 512 cached transactions (`max_transactions`) a new entry is not cached; the
response is still sent. At 512 dialogs (`max_dialogs`) new calls get 503.
