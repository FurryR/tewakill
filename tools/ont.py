#!/usr/bin/env python3
import os
import socket
import sys
import time

HOST = "192.168.1.1"
PORT = 23
USER = os.environ.get("ONT_USER", "telnetuser")
PASS = os.environ.get("ONT_PASS", "telnetuser")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


class Telnet:
    def __init__(self, host=HOST, port=PORT, timeout=10):
        self.s = socket.create_connection((host, port), timeout)
        self.s.settimeout(0.5)
        self.buf = ""

    def _negotiate(self, data):
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            if i + 1 >= len(data):
                break
            cmd = data[i + 1]
            if cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= len(data):
                    break
                opt = data[i + 2]
                if cmd == DO:
                    self.s.sendall(bytes([IAC, WONT, opt]))
                elif cmd == WILL:
                    self.s.sendall(bytes([IAC, DONT, opt]))
                i += 3
            elif cmd == SB:
                j = data.find(bytes([IAC, SE]), i + 2)
                i = len(data) if j < 0 else j + 2
            else:
                i += 2
        return bytes(out)

    def read(self, idle=0.6, total=8):
        end = time.time() + total
        last = time.time()
        chunks = []
        while time.time() < end:
            try:
                d = self.s.recv(4096)
            except socket.timeout:
                if time.time() - last >= idle:
                    break
                continue
            if not d:
                break
            last = time.time()
            chunks.append(self._negotiate(d))
        text = b"".join(chunks).decode("utf-8", "replace")
        self.buf += text
        return text

    def send(self, s):
        self.s.sendall(s.encode() + b"\n")

    def wait_for(self, needle, timeout=10):
        end = time.time() + timeout
        out = self.buf
        while needle not in out and time.time() < end:
            before = len(self.buf)
            self.read(idle=0.4, total=2)
            out = self.buf
            if len(self.buf) == before:
                time.sleep(0.1)
        if needle not in out:
            raise TimeoutError(f"timeout waiting for {needle!r}; got {out[-500:]!r}")
        idx = out.index(needle) + len(needle)
        self.buf = out[idx:]
        return out[:idx]

    def login(self):
        self.wait_for("Login:", 8)
        self.send(USER)
        self.wait_for("Password:", 8)
        self.send(PASS)
        time.sleep(0.8)
        self.read(idle=0.8, total=4)
        out = self.buf
        self.buf = ""
        return out

    def run(self, cmd, timeout=20):
        token = str(int(time.time() * 1000))
        marker = f"__END_{token}__"
        self.send(f"{cmd}; echo '__END_'\"{token}\"'__'")
        out = self.wait_for(marker, timeout)
        out += self.read(idle=0.2, total=1)
        self.buf = ""
        return out

    def close(self):
        try:
            self.send("exit")
        except Exception:
            pass
        self.s.close()


def main():
    t = Telnet()
    print("=== LOGIN ===")
    print(t.login())
    for cmd in sys.argv[1:]:
        print(f"=== CMD: {cmd} ===")
        print(t.run(cmd))
    t.close()


if __name__ == "__main__":
    main()
