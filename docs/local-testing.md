# Test on one laptop

Run the PBX and two SIP clients on one machine, and make calls between them.
No phones, network or firewall changes are needed.

To test with real phones, see [Manual testing](manual-testing.md).

## What you need

- Linux.
- Zig `0.17.1`.
- `pjsua`, the command-line client of [PJSIP](https://www.pjsip.org/). Arch has
  it in the `pjproject` package. If your distribution has no package, build it
  from the PJSIP source (`./configure && make dep && make`); the program is
  `pjsip-apps/bin/pjsua-<target>`.
- Three terminals, each in the repository directory.

## 1. Create the accounts

The PBX reads accounts from `users.conf`, one `name:password` per line. If you
do not have one, create it:

```sh
printf 'alice:alicepass\nbob:bobpass\n' > users.conf
```

These passwords are only for a local test. If you already have a `users.conf`,
keep it; the commands below read the passwords from it.

## 2. Terminal 1: the PBX

```sh
zig build && ./zig-out/bin/micro_pbx users.conf 2>&1 | tee phones.log
```

It should report `loaded 2 users` and `listening on 0.0.0.0:5060`. The warning
about `--advertise` is expected: without it only clients on this machine work.
Leave it running. It takes no input.

## 3. Terminal 2: alice

```sh
pjsua --null-audio --no-tcp --app-log-level=3 --local-port=5061 --rtp-port=20000 \
  --ip-addr=127.0.0.1 --bound-addr=127.0.0.1 \
  --id=sip:alice@127.0.0.1 --registrar=sip:127.0.0.1:5060 --realm='*' \
  --username=alice --password="$(sed -n 's/^alice://p' users.conf)"
```

## 4. Terminal 3: bob

```sh
pjsua --null-audio --no-tcp --app-log-level=3 --local-port=5070 --rtp-port=4000 \
  --ip-addr=127.0.0.1 --bound-addr=127.0.0.1 \
  --id=sip:bob@127.0.0.1 --registrar=sip:127.0.0.1:5060 --realm='*' \
  --username=bob --password="$(sed -n 's/^bob://p' users.conf)"
```

Each client prints `registration success` and a menu, and terminal 1 logs
`authenticated as alice` and `authenticated as bob`. `ALSA` and `jack` messages
while a client starts are harmless.

The two clients need different `--local-port` and `--rtp-port` values because
they share one machine.

## 5. Make calls

Type a command in a client terminal and press Enter. Press Enter on an empty
line to get the `>>>` prompt back.

| Command | Does |
|---|---|
| `m` | make a call; it then asks for the address |
| `a` | answer; it then asks for a code, `200` accepts and `486` is busy |
| `H` | hold |
| `v` | resume |
| `h` | hang up, or cancel a call that is still ringing |
| `i` | send a text message; it asks for the address, then the text |
| `dq` | show call quality and packet counts |
| `q` | quit |

Work through these, watching terminal 1:

| Test | Steps | Terminal 1 shows |
|---|---|---|
| Call | alice: `m`, `sip:bob@127.0.0.1`. bob: `a`, `200` | `answered`, `established`, `audio from caller started`, `audio from callee started` |
| Audio | alice: `dq` | nothing; the client shows RX and TX packets |
| Hold | alice: `H`, wait 40s, `v` | `re-INVITE forwarded`, `re-INVITE answered`, twice |
| Hold from the other side | the same in bob | the same |
| Hang up | bob: `h` | `terminated (BYE)`, `relayed N packets ...`, `removed on BYE response` |
| Cancel | alice: `m`, `sip:bob@127.0.0.1`, then `h` before bob answers | `canceling`, `terminated (487)` |
| Busy | alice calls; bob: `a`, `486` | `terminated (486 Busy Here)` |
| Call the other way | bob: `m`, `sip:alice@127.0.0.1` | as for the first call |
| Message | alice: `i`, `sip:bob@127.0.0.1`, `hello` | `MESSAGE sip:bob@127.0.0.1`; bob shows the text |

After a call, the `relayed` line should count packets from both sides, with
`rejected` at or near 0. A `debug` line saying `ACK for unknown call` when a
call starts is normal: it closes the password challenge of the first `INVITE`.

## 6. Finish

Type `q` in both clients, then press Ctrl+C in terminal 1. The log stays in
`phones.log`.

## Hearing audio

`--null-audio` makes the clients silent. Without it both use your microphone and
speakers, so wear headphones to avoid feedback.

## Problems

| Symptom | Cause and fix |
|---|---|
| The client does not start, and the shell waits for more input | a quote was lost when pasting; press Ctrl+C and paste the whole command |
| The PBX cannot bind, or a client cannot | the port is in use; stop the other copy (`pgrep -a 'micro_pbx\|pjsua'`) |
| No `registration success` | the PBX is not running, or the password differs from `users.conf` |
| `404 Not Found` when calling | the other client is not registered |

## What this does not test

Everything stays on the loopback interface, so it says nothing about your
firewall, your Wi-Fi or how real phones behave.
