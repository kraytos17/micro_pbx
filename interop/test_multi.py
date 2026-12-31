"""Several users and phones at once: isolation, contention and churn."""

import select
import time

import pytest

from conftest import expect_log_growth, expect_no_log_growth
from phone import Phone, connect, hang_up
from pjsua import needs_pjsua, pjsua

USERS = ["alice", "bob", "carol", "dave", "erin", "frank"]


@pytest.fixture(autouse=True)
def clean_log(pbx, logs_dir):
    """test_no_errors only covers test_interop.py, so check every test here."""
    with expect_no_log_growth(logs_dir, "] error("):
        yield


@pytest.fixture
def phones():
    """Six registered phones; unregistered again afterwards."""
    made = {}
    try:
        for i, user in enumerate(USERS):
            made[user] = Phone(user, 5200 + i, 21000 + 2 * i)
            made[user].register()
        yield made
    finally:
        for phone in made.values():
            try:
                phone.register(expires=0)
            finally:
                phone.close()


def relayed(calls, packets=5):
    """Every side sends labelled audio; returns what each phone received."""
    time.sleep(0.1)  # relay sockets open on the ACK
    for seq in range(packets):
        for call in calls:
            call.send_audio(seq, call.phone.user)
        time.sleep(0.02)
    heard = {}
    deadline = time.time() + 2
    waiting = {call.phone.media: call.phone.user for call in calls}
    while time.time() < deadline:
        ready, _, _ = select.select(list(waiting), [], [], 0.3)
        if not ready:
            break
        for sock in ready:
            payload = sock.recv(2048)[12:].rstrip(b".")
            heard.setdefault(waiting[sock], []).append(payload.decode())
    return heard


def assert_only_hears(heard, user, peer, packets=5):
    assert heard.get(user) == [f"{peer}:{n}" for n in range(packets)], (
        f"{user} heard {heard.get(user)}")


PAIRS = [("alice", "bob"), ("carol", "dave"), ("erin", "frank")]


def test_concurrent_calls_do_not_cross(phones, logs_dir):
    calls = [connect(phones[a], phones[b]) for a, b in PAIRS]
    heard = relayed([side for call in calls for side in call])
    for a, b in PAIRS:
        assert_only_hears(heard, a, b)
        assert_only_hears(heard, b, a)
    for out, incoming in calls:
        hang_up(out, incoming)


def test_ending_one_call_leaves_the_others(phones, logs_dir):
    calls = [connect(phones[a], phones[b]) for a, b in PAIRS]
    out, incoming = calls.pop(1)
    hang_up(incoming, out)
    heard = relayed([side for call in calls for side in call])
    for a, b in (PAIRS[0], PAIRS[2]):
        assert_only_hears(heard, a, b)
        assert_only_hears(heard, b, a)
    for out, incoming in calls:
        hang_up(out, incoming)


def test_calls_set_up_together_and_answered_in_reverse(phones, logs_dir):
    outgoing = [phones[a].invite(b) for a, b in PAIRS]
    incoming = [phones[b].ring() for _, b in PAIRS]
    for (_, b), call in reversed(list(zip(PAIRS, incoming))):
        call.answer()
    for (_, b), out in zip(PAIRS, outgoing):
        out.answered()
        phones[b].expect("ACK ")
    for out, call in zip(outgoing, incoming):
        hang_up(out, call)


def test_two_users_calling_each_other_at_once(phones, logs_dir):
    alice, bob = phones["alice"], phones["bob"]
    from_alice = alice.invite("bob")
    at_bob = bob.ring()
    # Alice is now ringing for Bob's own call while hers is still pending.
    alice.expect("SIP/2.0 180")
    from_bob = bob.invite("alice")
    at_alice = alice.ring()
    at_bob.answer()
    at_alice.answer()
    from_alice.answered()
    from_bob.answered()
    bob.expect("ACK ")
    alice.expect("ACK ")
    hang_up(from_alice, at_bob)
    hang_up(from_bob, at_alice)


def test_stranger_cannot_end_anothers_call(phones, logs_dir):
    out, incoming = connect(phones["alice"], phones["bob"])
    carol = phones["carol"]
    carol.send(carol.request("BYE", "bob", out.id, 9, out.local, out.remote))
    carol.expect("SIP/2.0 481")
    phones["bob"].expect_silence()
    hang_up(out, incoming)


def test_call_churn_frees_every_dialog(phones, logs_dir):
    """Thirty calls between changing pairs, each fully torn down."""
    log = logs_dir / "pbx.log"
    before = log.read_text(errors="replace").count("removed on BYE response")
    for n in range(30):
        caller = phones[USERS[n % 6]]
        callee = phones[USERS[(n + 1 + n % 4) % 6]]
        out, incoming = connect(caller, callee)
        hang_up(*((out, incoming) if n % 2 else (incoming, out)))
    time.sleep(0.2)
    after = log.read_text(errors="replace").count("removed on BYE response")
    assert after - before == 30


def test_newest_registration_gets_the_call(phones, logs_dir):
    """Two devices on one account: only the last one to register rings."""
    second = Phone("bob", 5210, 21020)
    try:
        second.register()
        out = phones["alice"].invite("bob")
        incoming = second.ring()
        phones["bob"].expect_silence()
        incoming.answer()
        out.answered()
        second.expect("ACK ")
        hang_up(out, incoming)
    finally:
        second.close()


def test_signed_out_user_is_not_found(phones, logs_dir):
    phones["frank"].register(expires=0)
    phones["alice"].invite("frank")
    phones["alice"].expect("SIP/2.0 404")
    phones["frank"].expect_silence()


def test_relay_forwards_a_burst_at_once(phones, logs_dir):
    """Packets that arrive together must not be handed out one per tick."""
    out, incoming = connect(phones["alice"], phones["bob"])
    time.sleep(0.1)
    start = time.time()
    for seq in range(25):
        out.send_audio(seq, "alice")
    for _ in range(25):
        phones["bob"].media.recv(2048)
    elapsed = time.time() - start
    hang_up(out, incoming)
    assert elapsed < 0.15, f"25 queued packets took {elapsed:.2f}s"


def test_relay_keeps_up_with_three_calls(phones, logs_dir):
    """Three seconds of 50 packets/s both ways on three calls, with the delay
    of every packet measured."""
    calls = [connect(phones[a], phones[b]) for a, b in PAIRS]
    time.sleep(0.1)
    sides = [side for call in calls for side in call]
    sockets = {side.phone.media: side.peer for side in sides}
    sent, delays = {}, []

    def collect(until):
        while True:
            ready, _, _ = select.select(list(sockets), [], [],
                                        max(0, until - time.time()))
            if not ready:
                return
            for sock in ready:
                label = sock.recv(2048)[12:].rstrip(b".").decode()
                assert label.startswith(f"{sockets[sock]}:"), label
                delays.append(time.time() - sent.pop(label))

    tick = time.time()
    for seq in range(150):
        for side in sides:
            sent[f"{side.phone.user}:{seq}"] = time.time()
            side.send_audio(seq, side.phone.user)
        tick += 0.02
        collect(tick)
    collect(time.time() + 1)
    for out, incoming in calls:
        hang_up(out, incoming)
    assert not sent, f"{len(sent)} of 900 packets lost"
    assert max(delays) < 0.1, f"worst delay {max(delays) * 1000:.0f}ms"


def ringing_call(phones):
    out = phones["alice"].invite("bob")
    incoming = phones["bob"].ring()
    phones["alice"].expect("SIP/2.0 180")
    return out, incoming


def finish_cancel(phones, incoming, cancel):
    """The callee obeys `cancel` and the caller hears the 487."""
    bob = phones["bob"]
    bob.respond(cancel, "200 OK", incoming.tag)
    bob.respond(incoming.invite_msg, "487 Request Terminated", incoming.tag)
    assert bob.recv().startswith("ACK ")
    phones["alice"].expect("SIP/2.0 487")


def test_lost_cancel_is_sent_again(phones, logs_dir):
    out, incoming = ringing_call(phones)
    out.cancel()
    phones["alice"].expect("SIP/2.0 200")
    first = phones["bob"].recv()
    assert first.startswith("CANCEL ")
    # Bob never answers the first copy, as if it were lost.
    again = phones["bob"].recv()
    assert again == first
    finish_cancel(phones, incoming, again)
    # Answered, so no more copies.
    phones["bob"].expect_silence(2)


def test_repeated_cancel_gets_200_again(phones, logs_dir):
    out, incoming = ringing_call(phones)
    out.cancel()
    phones["alice"].expect("SIP/2.0 200")
    out.cancel()
    assert phones["alice"].recv().startswith("SIP/2.0 200")
    finish_cancel(phones, incoming, phones["bob"].recv())


@pytest.mark.slow
def test_answer_never_acked_frees_the_call(phones, logs_dir):
    out = phones["alice"].invite("bob")
    incoming = phones["bob"].ring()
    incoming.answer()
    out.remote = f"{out.remote};tag={incoming.tag}"
    time.sleep(34)
    phones["alice"].sip.settimeout(0.2)
    try:
        while True:
            phones["alice"].recv()  # the unacknowledged 180 and 200
    except TimeoutError:
        phones["alice"].sip.settimeout(5)
    out.bye()
    phones["alice"].expect("SIP/2.0 481")


def agent(logs_dir, name, user, slot, *extra):
    return pjsua(logs_dir, name, user, f"{user}pass", 5100 + slot,
                 22000 + 4 * slot, *extra)


CONFIRMED = "state changed to CONFIRMED"


@needs_pjsua
def test_pjsua_two_calls_at_once(logs_dir, pbx):
    with agent(logs_dir, "m1-bob", "bob", 1, "--auto-answer=200") as bob, \
         agent(logs_dir, "m1-dave", "dave", 3, "--auto-answer=200") as dave:
        bob.wait_for("registration success")
        dave.wait_for("registration success")
        with expect_log_growth(logs_dir, "removed on BYE response"), \
             agent(logs_dir, "m1-alice", "alice", 0,
                   "sip:bob@127.0.0.1:5060") as alice, \
             agent(logs_dir, "m1-carol", "carol", 2,
                   "sip:dave@127.0.0.1:5060") as carol:
            for phone in (alice, bob, carol, dave):
                phone.wait_for(CONFIRMED)
            alice.hang_up()
            bob.wait_for("DISCONNECTED")
            time.sleep(1)
            carol.command("dq")
            carol.wait_for(r"RX pt=0[\s\S]*?total [1-9]")
            assert "is DISCONNECTED" not in dave.text()
            carol.hang_up()
            dave.wait_for("DISCONNECTED")


@needs_pjsua
def test_pjsua_busy_phone_rejects_a_second_caller(logs_dir, pbx):
    with agent(logs_dir, "m2-bob", "bob", 1, "--auto-answer=200",
               "--max-calls=1") as bob:
        bob.wait_for("registration success")
        with agent(logs_dir, "m2-alice", "alice", 0,
                   "sip:bob@127.0.0.1:5060") as alice:
            alice.wait_for(CONFIRMED)
            with agent(logs_dir, "m2-carol", "carol", 2,
                       "sip:bob@127.0.0.1:5060") as carol:
                carol.wait_for(r"DISCONNECTED \[reason=486")
            assert "is DISCONNECTED" not in alice.text()
            alice.hang_up()
            bob.wait_for("DISCONNECTED")


@pytest.mark.slow
@needs_pjsua
def test_pjsua_session_timer_keeps_and_then_expires_a_call(logs_dir, pbx):
    """Refreshes carry a 90s session past its end; dead phones let it lapse."""
    timer = ("--use-timer=1", "--timer-se=90", "--timer-min-se=90")
    with agent(logs_dir, "m4-bob", "bob", 1, "--auto-answer=200", *timer) as bob:
        bob.wait_for("registration success")
        with agent(logs_dir, "m4-alice", "alice", 0, *timer,
                   "sip:bob@127.0.0.1:5060") as alice:
            alice.wait_for(CONFIRMED)
            bob.wait_for(CONFIRMED)
            with expect_log_growth(logs_dir, "UPDATE answered"):
                time.sleep(100)
            assert "is DISCONNECTED" not in alice.text()
            assert "is DISCONNECTED" not in bob.text()
            with expect_log_growth(logs_dir, "removed, session expired"):
                for phone in (alice, bob):
                    phone.proc.kill()
                    phone.proc.wait()
                time.sleep(95)


@pytest.mark.slow
@needs_pjsua
def test_pjsua_phone_vanishes_mid_call(logs_dir, pbx):
    """The other side hangs up on a dead phone; the dialog is still freed."""
    with agent(logs_dir, "m3-bob", "bob", 1, "--auto-answer=200") as bob:
        bob.wait_for("registration success")
        with agent(logs_dir, "m3-alice", "alice", 0,
                   "sip:bob@127.0.0.1:5060") as alice:
            alice.wait_for(CONFIRMED)
            bob.wait_for(CONFIRMED)
            bob.proc.kill()
            bob.proc.wait()
            with expect_log_growth(logs_dir, "removed, BYE unanswered"):
                alice.hang_up()
                time.sleep(34)
