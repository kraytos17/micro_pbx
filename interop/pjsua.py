"""Runs a pjsua user agent against the PBX for the interop suite."""

import re
import shutil
import subprocess
import time
from contextlib import contextmanager

import pytest

needs_pjsua = pytest.mark.skipif(shutil.which("pjsua") is None, reason="pjsua not installed")


class Pjsua:
    def __init__(self, proc, log_path):
        self.proc = proc
        self.log_path = log_path

    def wait_for(self, pattern, timeout=10, count=1):
        """Wait until the log matches the regex `pattern` `count` times."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if (self.log_path.exists() and len(re.findall(
                    pattern, self.log_path.read_text(errors="replace"))) >= count):
                return
            assert self.proc.poll() is None, f"pjsua exited, see {self.log_path}"
            time.sleep(0.1)
        raise AssertionError(f"no '{pattern}' x{count} in {self.log_path}")

    def text(self):
        return self.log_path.read_text(errors="replace")

    def command(self, line):
        self.proc.stdin.write(f"{line}\n".encode())
        self.proc.stdin.flush()

    def hang_up(self):
        self.command("h")


@contextmanager
def pjsua(logs_dir, name, user, password, port, rtp_port, *extra,
          host="127.0.0.1", pbx_port=5060):
    """Start a registered pjsua on `host`; always quit and reaped.

    One codec and no session timers, so a call carries no unasked-for UPDATE.
    """
    log_path = logs_dir / f"{name}.log"
    # pjsua buffers --log-file until exit; line-buffered stdout is live.
    cmd = [
        "stdbuf", "-oL", "pjsua", "--null-audio", "--no-tcp", "--no-vad",
        "--use-timer=0",
        f"--local-port={port}", f"--rtp-port={rtp_port}",
        f"--ip-addr={host}", f"--bound-addr={host}",
        f"--id=sip:{user}@{host}", f"--registrar=sip:{host}:{pbx_port}",
        "--realm=*", f"--username={user}", f"--password={password}",
        "--dis-codec=*", "--add-codec=pcmu",
        "--no-color", "--app-log-level=4", *extra,
    ]
    with open(log_path, "wb") as out:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=out,
                                stderr=subprocess.STDOUT)
    agent = Pjsua(proc, log_path)
    try:
        yield agent
    finally:
        if proc.poll() is None:
            agent.command("q")
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
