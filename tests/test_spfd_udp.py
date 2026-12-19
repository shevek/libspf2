#!/usr/bin/env python3
"""Exercise spfd's UDP parsing and reply bounds on loopback."""

import os
import socket
import subprocess
import time


def query(port, payload, timeout=1):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(timeout)
        client.sendto(payload, ("127.0.0.1", port))
        try:
            return client.recvfrom(8192)[0]
        except socket.timeout:
            return None


with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]

daemon = os.path.join(os.environ["top_builddir"], "src", "spfd", "spfd")
for option in ("--setuser", "--setgroup", "--pathuser", "--pathgroup", "--pathmode",
               "-u", "-g", "-x", "-y", "-m"):
    result = subprocess.run([daemon, option, "0", "-p", str(port)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
    assert result.returncode == 1 and b"Unsupported" in result.stderr, option

server = subprocess.Popen(
    [daemon, "-p", str(port)], stdout=subprocess.DEVNULL
)
try:
    for _ in range(30):
        if server.poll() is not None:
            raise AssertionError("spfd exited during startup")
        if query(port, b"broken\nip=bad\nsender=x@example.test", 0.1):
            break
        time.sleep(0.1)
    else:
        raise AssertionError("spfd did not answer a valid request")

    assert query(port, b"ip=bad\nsender=x@example.test\0AAAA", 0.2) is None
    reply = query(port, b"ip=bad\nsender=" + b"A" * 4080)
    assert reply is not None and len(reply) == 4095
    assert server.poll() is None
finally:
    server.terminate()
    server.wait(timeout=3)
