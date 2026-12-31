# Manual testing with baresip

This exercises registration and signalling between two real clients. Audio is
not expected to work when the clients use a LAN address, because the PBX
advertises `127.0.0.1` for media.

1. Start the PBX: `./zig-out/bin/micro_pbx`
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
