#!/usr/bin/env python3
"""Summarise logs/events.jsonl produced by honeypot.py."""

import json
import sys
from collections import Counter
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else "logs/events.jsonl")
if not path.exists():
    sys.exit(f"No log file found at {path}. Run honeypot.py and generate some traffic first.")

events = []
with open(path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line:
            events.append(json.loads(line))


def top(title, counter, n=5):
    print(f"\n{title}")
    print("-" * len(title))
    if not counter:
        print("  (none)")
    for item, count in counter.most_common(n):
        print(f"  {count:>4}  {item}")


connections = [e for e in events if e["event"] == "connection"]
logins = [e for e in events if e["event"] == "login_attempt"]
commands = [e for e in events if e["event"] == "command"]

print(f"Total events:      {len(events)}")
print(f"Connections:       {len(connections)}")
print(f"Login attempts:    {len(logins)}")
print(f"Commands entered:  {len(commands)}")

top("Top source IPs", Counter(e["src_ip"] for e in connections))
top("Top usernames tried", Counter(e["username"] for e in logins))
top("Top passwords tried", Counter(e["password"] for e in logins))
top("Top commands", Counter(e["command"] for e in commands))
top("Activity by hour (UTC)", Counter(e["timestamp"][11:13] + ":00" for e in events), n=24)