# Manual testing

## Two phones on the LAN

```sh
./phone-test.sh
```

The script opens UDP 5060 and 10000–60000 to your subnet in `ufw` (it asks for
your `sudo` password), prints the phone settings and a checklist, and runs the
PBX. It removes the rules it added when it exits. If it is killed with
`kill -9`, remove them yourself (`sudo ufw status numbered`).

## With baresip

This exercises a call between two real clients.

1. Create `users.conf` with `alice:alicepass` and `bob:bobpass`, then start the
   PBX with your LAN address:
   `./zig-out/bin/micro_pbx --advertise 192.168.50.55 users.conf`
2. Create two baresip configurations, `~/.baresip` and `~/.baresip-bob`.
   Replace `192.168.50.55` with your machine's LAN address and `wlo1` with its
   interface.

   | | Alice | Bob |
   |---|---|---|
   | `sip_listen` | `0.0.0.0:5062` | `0.0.0.0:5064` |
   | account | `<sip:alice@192.168.50.55:5060>;regint=3600;auth_pass=alicepass` | `<sip:bob@192.168.50.55:5060>;regint=3600;auth_pass=bobpass;answerdelay=0;sip_autoanswer=yes` |
   | `net_interface` | `wlo1` | `wlo1` |

   On a headless machine, comment out `audio_player`, `audio_source` and
   `audio_alert`, and load `ausine.so` for a test tone.
3. Run `baresip -f ~/.baresip` and `baresip -f ~/.baresip-bob`; wait for
   `200 OK` in both.
4. In Alice's console, dial with `d sip:bob@192.168.50.55:5060` and hang up
   with `/hangup`.

baresip cannot dial `127.0.0.1` (`no laddr`), and in version 4.6.0 `/dial`
mangles the URI, hence the `d` shortcut.
