#!/usr/bin/env python3
"""Push a binary to the ONT over telnet as escaped echo commands.

The target login shell's stdin is a pipe (not a tty), so raw binary would
be eaten by the shell's read-ahead.  Instead send text commands:
    echo -en '\\000\\015...' >> DST
BusyBox echo -e emits the exact bytes, including NUL and 0xFF.

A reader thread drains the telnetd echo so the send path never deadlocks.
"""
import hashlib
import socket
import sys
import threading
import time

from ont import Telnet

CHUNK = 512
BATCH = 32


def main():
    src, dst = sys.argv[1], sys.argv[2]
    data = open(src, "rb").read()
    size = len(data)
    md5 = hashlib.md5(data).hexdigest()
    print(f"local: {size} bytes md5={md5}", flush=True)

    cmds = []
    for i in range(0, size, CHUNK):
        esc = "".join("\\%03o" % b for b in data[i:i + CHUNK])
        cmds.append(f"echo -en '{esc}' >> {dst}\n")
    print(f"commands: {len(cmds)}", flush=True)

    t = Telnet()
    t.login()
    s = t.s
    s.settimeout(0.2)

    buf = bytearray()
    closed = threading.Event()

    def reader():
        while not closed.is_set():
            try:
                d = s.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not d:
                break
            buf.extend(d)

    th = threading.Thread(target=reader, daemon=True)
    th.start()

    def send_all(payload):
        view = memoryview(payload)
        off = 0
        while off < len(view):
            try:
                off += s.send(view[off:])
            except socket.timeout:
                continue

    def wait_marker(marker, timeout):
        end = time.time() + timeout
        while marker not in buf:
            if time.time() > end:
                raise TimeoutError(f"no {marker!r}; tail={bytes(buf[-300:])!r}")
            time.sleep(0.2)

    send_all(f"rm -f {dst}\n".encode())
    sent = 0
    for i in range(0, len(cmds), BATCH):
        send_all("".join(cmds[i:i + BATCH]).encode())
        sent += len(cmds[i:i + BATCH])
        if sent % 256 < BATCH:
            print(f"  sent {sent}/{len(cmds)}", flush=True)

    send_all(f"wc -c {dst}; md5sum {dst}; chmod 755 {dst}; ls -l {dst}; "
             f"echo __PUSH_DO''NE__\n".encode())
    wait_marker(b"__PUSH_DONE__", 300)

    tail = bytes(buf[-4000:]).decode("utf-8", "replace")
    print(tail)
    closed.set()
    t.close()


if __name__ == "__main__":
    main()
