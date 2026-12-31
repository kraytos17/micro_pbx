"""A scripted SIP phone with its own signalling and media sockets, for tests
that need several parties and exact control over who sends what."""

import os
import socket

from invite import rtp_packet, sdp_media_port
from register import digest_response, parse_www_auth, register

PBX = ("127.0.0.1", 5060)


def header(msg, name):
    """The first `name` header line of `msg`, without the name."""
    for line in msg.split("\r\n\r\n", 1)[0].split("\r\n")[1:]:
        key, _, value = line.partition(":")
        if key.lower() == name.lower():
            return value.strip()
    return None


def start_line(msg):
    return msg.split("\r\n", 1)[0]


def _udp(port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(timeout)
    return sock


class Phone:
    def __init__(self, user, sip_port, rtp_port, timeout=5):
        self.user = user
        self.password = f"{user}pass"
        self.sip_port = sip_port
        self.rtp_port = rtp_port
        self.sip = _udp(sip_port, timeout)
        self.media = _udp(rtp_port, timeout)
        self._seen = set()

    def close(self):
        self.sip.close()
        self.media.close()

    def register(self, expires=3600):
        # register() binds the signalling port itself.
        self.sip.close()
        try:
            register(self.user, self.password, self.sip_port, expires=expires)
        finally:
            self.sip = _udp(self.sip_port, self.sip.gettimeout() or 5)

    def send(self, text):
        self.sip.sendto(text.encode(), PBX)

    def recv(self):
        return self.sip.recv(65535).decode()

    def expect(self, prefix):
        """Next message, which must start with `prefix`. 100 Trying and
        retransmissions of messages already handled are skipped."""
        while True:
            try:
                msg = self.recv()
            except TimeoutError:
                raise AssertionError(f"{self.user}: no '{prefix}'") from None
            if msg.startswith(prefix):
                self._seen.add(msg)
                return msg
            if msg.startswith("SIP/2.0 100") or msg in self._seen:
                continue
            raise AssertionError(
                f"{self.user}: wanted '{prefix}', got '{start_line(msg)}'")

    def expect_silence(self, seconds=0.3):
        previous = self.sip.gettimeout()
        self.sip.settimeout(seconds)
        try:
            while True:
                msg = self.recv()
                assert msg in self._seen, (
                    f"{self.user}: unexpected '{start_line(msg)}'")
        except TimeoutError:
            pass
        finally:
            self.sip.settimeout(previous)

    def sdp(self):
        return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n"
                "c=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                f"m=audio {self.rtp_port} RTP/AVP 0\r\n")

    def request(self, method, peer, call_id, cseq, from_hdr, to_hdr,
                extra="", body=""):
        if body:
            extra += "Content-Type: application/sdp\r\n"
        return (f"{method} sip:{peer}@127.0.0.1:5060 SIP/2.0\r\n"
                f"Via: SIP/2.0/UDP 127.0.0.1:{self.sip_port};"
                f"branch=z9hG4bK{os.urandom(8).hex()}\r\n"
                f"From: {from_hdr}\r\nTo: {to_hdr}\r\n"
                f"Call-ID: {call_id}\r\nCSeq: {cseq} {method}\r\n"
                f"Contact: <sip:{self.user}@127.0.0.1:{self.sip_port}>\r\n"
                f"Max-Forwards: 70\r\n{extra}"
                f"Content-Length: {len(body)}\r\n\r\n{body}")

    def respond(self, request, status, tag=None, body=""):
        lines = [f"SIP/2.0 {status}"]
        for line in request.split("\r\n\r\n", 1)[0].split("\r\n")[1:]:
            name = line.split(":", 1)[0].lower()
            if name == "to" and tag and ";tag=" not in line:
                line += f";tag={tag}"
            if name in ("via", "record-route", "from", "to", "call-id",
                        "cseq"):
                lines.append(line)
        lines.append(f"Contact: <sip:{self.user}@127.0.0.1:{self.sip_port}>")
        if body:
            lines.append("Content-Type: application/sdp")
        lines.append(f"Content-Length: {len(body)}")
        self.send("\r\n".join(lines) + "\r\n\r\n" + body)

    def invite(self, peer):
        """Send an authenticated INVITE and return the outgoing call."""
        call = Call(self, peer, f"multi-{self.user}-{os.urandom(6).hex()}")
        call.local = f"<sip:{self.user}@127.0.0.1:5060>;tag={os.urandom(4).hex()}"
        call.remote = f"<sip:{peer}@127.0.0.1:5060>"
        self.send(self.request("INVITE", peer, call.id, 1, call.local,
                               call.remote, body=self.sdp()))
        challenge_msg = self.expect("SIP/2.0 401")
        self.send(self.request("ACK", peer, call.id, 1, call.local,
                               header(challenge_msg, "To")))
        challenge = parse_www_auth(challenge_msg)
        auth = digest_response(
            self.user, self.password, challenge["realm"], challenge["nonce"],
            "INVITE", f"sip:{peer}@127.0.0.1:5060", False)
        self.send(self.request(
            "INVITE", peer, call.id, 2, call.local, call.remote,
            extra=f"Authorization: {auth}\r\n", body=self.sdp()))
        call.cseq = 2
        return call

    def ring(self):
        """Receive an incoming call and answer 180."""
        msg = self.expect("INVITE ")
        peer = header(msg, "From").split("sip:", 1)[1].split("@", 1)[0]
        call = Call(self, peer, header(msg, "Call-ID"))
        call.invite_msg = msg
        call.tag = os.urandom(4).hex()
        call.local = f"{header(msg, 'To')};tag={call.tag}"
        call.remote = header(msg, "From")
        call.relay_port = sdp_media_port(msg)
        self.respond(msg, "180 Ringing", call.tag)
        return call


class Call:
    """One phone's side of a dialog."""

    def __init__(self, phone, peer, call_id):
        self.phone = phone
        self.peer = peer
        self.id = call_id
        self.cseq = 0
        self.relay_port = None

    def answer(self):
        self.phone.respond(self.invite_msg, "200 OK", self.tag,
                           self.phone.sdp())

    def answered(self):
        """Caller: skip provisionals, take the 200, then ACK."""
        ok = self.phone.expect("SIP/2.0 ")
        while ok.startswith("SIP/2.0 1"):
            ok = self.phone.expect("SIP/2.0 ")
        assert ok.startswith("SIP/2.0 200") and self.id in ok, start_line(ok)
        self.remote = header(ok, "To")
        self.relay_port = sdp_media_port(ok)
        self.phone.send(self.phone.request(
            "ACK", self.peer, self.id, self.cseq, self.local, self.remote))

    def cancel(self):
        self.phone.send(self.phone.request(
            "CANCEL", self.peer, self.id, self.cseq, self.local, self.remote))

    def bye(self):
        self.cseq += 1
        self.phone.send(self.phone.request(
            "BYE", self.peer, self.id, self.cseq, self.local, self.remote))

    def send_audio(self, seq, label):
        """One RTP packet to the relay, its payload naming the sender."""
        payload = f"{label}:{seq}".encode().ljust(160, b".")
        self.phone.media.sendto(
            rtp_packet(seq, seq * 160, hash(label) & 0xFFFFFFFF, payload),
            ("127.0.0.1", self.relay_port))


def connect(caller, callee):
    """Establish a call; returns (caller's side, callee's side)."""
    out = caller.invite(callee.user)
    incoming = callee.ring()
    incoming.answer()
    out.answered()
    callee.expect("ACK ")
    return out, incoming


def hang_up(leaving, staying):
    """`leaving` sends BYE; `staying` answers it."""
    leaving.bye()
    bye = staying.phone.expect("BYE ")
    staying.phone.respond(bye, "200 OK")
    leaving.phone.expect("SIP/2.0 200")
