#!/usr/bin/env python3
"""
Basic low-interaction honeypot (educational project).

Pretends to be a Linux login service (telnet-style). It:
  * logs every connection (IP, port, time, duration)
  * captures username/password attempts
  * lets the "attacker" in on the 3rd attempt to a FAKE shell
  * logs every command typed (commands are NEVER executed; responses are canned)

Events are written to logs/events.jsonl (one JSON object per line) and logs/honeypot.log.
Uses only the Python standard library.
"""

import argparse
import json
import logging
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path("logs")
LOG_DIR.mkdir(exist_ok=True)
EVENTS_FILE = LOG_DIR / "events.jsonl"

BANNER = "Ubuntu 22.04.3 LTS\r\n"
HOSTNAME = "srv-web01"
MAX_LINE = 256            # cap input length so nobody can flood memory
IDLE_TIMEOUT = 60         # seconds of silence before we drop the connection
MAX_CONNECTIONS = 50      # simultaneous connections allowed
ACCEPT_ON_ATTEMPT = 3     # fake login "succeeds" on this attempt

# Canned responses for the fake shell. Nothing is ever really executed.
CANNED = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "pwd": "/root",
    "uname -a": "Linux srv-web01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "ls": "backup.tar.gz  notes.txt  scripts",
    "ls -la": "total 12\r\ndrwx------ 3 root root 4096 Jan  5 10:12 .\r\n-rw-r--r-- 1 root root  220 Jan  5 10:12 notes.txt",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  inet 10.0.0.15  netmask 255.255.255.0",
}

# ---------- logging ----------
logger = logging.getLogger("honeypot")
logger.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s  %(message)s")
for handler in (logging.StreamHandler(), logging.FileHandler(LOG_DIR / "honeypot.log")):
    handler.setFormatter(_fmt)
    logger.addHandler(handler)

_file_lock = threading.Lock()
_conn_limit = threading.BoundedSemaphore(MAX_CONNECTIONS)


def log_event(event_type, ip, port, **data):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        "src_ip": ip,
        "src_port": port,
        **data,
    }
    with _file_lock:
        with open(EVENTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    logger.info("%s %s:%s %s", event_type, ip, port, data if data else "")


# ---------- helpers ----------
def send(conn, text):
    conn.sendall(text.encode("utf-8", errors="replace"))


def read_line(conn):
    """Read one line from the client. Returns None if the client disconnected."""
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        byte = b[0]
        if byte == 255:                      # telnet IAC negotiation: skip 2 more bytes
            conn.recv(2)
            continue
        if byte in (10, 13):                 # end of line (\n, \r, or \r\n)
            if byte == 13:                   # swallow the \n or \0 that follows a \r
                old_timeout = conn.gettimeout()
                conn.settimeout(0.05)
                try:
                    if conn.recv(1, socket.MSG_PEEK) in (b"\n", b"\x00"):
                        conn.recv(1)
                except (socket.timeout, BlockingIOError):
                    pass
                finally:
                    conn.settimeout(old_timeout)
            return buf.decode("utf-8", errors="replace").strip()
        if byte in (8, 127):                 # backspace
            buf = buf[:-1]
            continue
        if len(buf) < MAX_LINE:
            buf.append(byte)


def fake_shell(conn, ip, port):
    send(conn, "\r\nWelcome to Ubuntu 22.04.3 LTS\r\nLast login: Mon Jan  8 09:41:02 2024\r\n")
    while True:
        send(conn, f"root@{HOSTNAME}:~# ")
        cmd = read_line(conn)
        if cmd is None:
            return
        if not cmd:
            continue
        log_event("command", ip, port, command=cmd)
        if cmd in ("exit", "logout", "quit"):
            return
        if cmd in CANNED:
            send(conn, CANNED[cmd] + "\r\n")
        else:
            send(conn, f"bash: {cmd.split()[0]}: command not found\r\n")


def handle_client(conn, addr):
    ip, port = addr[0], addr[1]
    start = time.time()
    conn.settimeout(IDLE_TIMEOUT)
    log_event("connection", ip, port)
    try:
        send(conn, BANNER)
        attempts = 0
        while attempts < ACCEPT_ON_ATTEMPT:
            send(conn, f"{HOSTNAME} login: ")
            username = read_line(conn)
            if username is None:
                break
            send(conn, "Password: ")
            password = read_line(conn)
            if password is None:
                break
            attempts += 1
            success = attempts >= ACCEPT_ON_ATTEMPT
            log_event("login_attempt", ip, port, username=username,
                      password=password, accepted=success)
            if success:
                fake_shell(conn, ip, port)
                break
            send(conn, "\r\nLogin incorrect\r\n")
    except (socket.timeout, ConnectionError, OSError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        log_event("disconnect", ip, port, duration_sec=round(time.time() - start, 1))
        _conn_limit.release()


def main():
    parser = argparse.ArgumentParser(description="Basic Python honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="interface to bind (default: all)")
    parser.add_argument("--port", type=int, default=2222, help="port to listen on (default: 2222)")
    args = parser.parse_args()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(20)
    logger.info("Honeypot listening on %s:%s  (Ctrl+C to stop)", args.host, args.port)

    try:
        while True:
            conn, addr = server.accept()
            if not _conn_limit.acquire(blocking=False):   # too many clients: drop
                conn.close()
                continue
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        logger.info("Shutting down.")
    finally:
        server.close()


if __name__ == "__main__":
    main()