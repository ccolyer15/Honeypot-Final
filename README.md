Python Honeypot

A basic, low-interaction honeypot written in Python. It imitates a Linux login service, attracts connection attempts, and logs everything an "attacker" does so the activity can be analyzed afterward. Built as a security automation project.

> Educational use only. Run this only on networks and machines you own or have permission to use. See [Safety notes](#safety-notes).

Features

- Fake telnet-style Linux login service (default port 2222)
- Logs every connection: source IP, source port, and session duration
- Captures every username and password attempted
- Accepts the 3rd login attempt and drops the attacker into a **fake shell**
- Logs every command typed. Commands are never executed; only canned responses are returned
- Structured logs in JSON Lines format (logs/events.jsonl) plus a human-readable log (logs/honeypot.log)
- Analysis script that summarizes top IPs, usernames, passwords, commands, and activity by hour
- Test client that simulates an attacker so you can try everything locally
- Standard library only, with no dependencies to install

Project structure


├── honeypot.py       # The honeypot (collector)
├── analyze_logs.py   # Summarizes the captured logs
├── test_client.py    # Simulated attacker for testing
├── README.md
└── logs/             # Created automatically on first run
    ├── events.jsonl
    └── honeypot.log

Requirements

- Python 3.9 or newer
- No third-party packages

Quick start

1. Clone the repository

bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>


2. Start the honeypot

bash
python honeypot.py


You should see:

Honeypot listening on 0.0.0.0:2222  (Ctrl+C to stop)

The terminal will appear to "hang". That is normal, because the honeypot is waiting for connections. Leave it running.

Options:

| Option   | Default   | Description                                      |
|----------|-----------|--------------------------------------------------|
| --host | 0.0.0.0 | Interface to bind. Use 127.0.0.1 for local-only testing |
| --port | 2222    | TCP port to listen on                            |

Example: python honeypot.py --host 127.0.0.1 --port 2223

3. Generate test traffic

Open a second terminal in the same folder and run:

bash
python test_client.py

You can also connect manually with telnet localhost 2222 or nc localhost 2222. If you changed the port, update PORT at the top of test_client.py.

4. Analyze the logs

Stop the honeypot with Ctrl+C, then run:

bash
python analyze_logs.py

To analyze a different file: python analyze_logs.py path/to/events.jsonl

How it works

1. The honeypot listens on a TCP port and starts a new thread for each connection.
2. The client sees an Ubuntu banner and a login: prompt.
3. Each username and password pair is logged. The first two attempts fail with Login incorrect; the third is accepted.
4. The attacker gets a fake root shell. Known commands (whoami, id, uname -a, ls, cat /etc/passwd, etc.) return canned output; anything else returns command not found.
5. Every event is appended to logs/events.jsonl and echoed to the console.

Event types

| Event           | Extra fields                          |
|-----------------|---------------------------------------|
| connection    | none                                  |
| login_attempt | username, password, accepted    |
| command       | command                             |
| disconnect    | duration_sec                        |

Every event also includes timestamp (UTC, ISO 8601), src_ip, and src_port.

Example log entry

json
{"timestamp": "2026-12-11T18:42:07.113+00:00", "event": "login_attempt", "src_ip": "127.0.0.1", "src_port": 51322, "username": "root", "password": "toor", "accepted": true}

Example analyzer output

Total events:      10
Connections:       1
Login attempts:    3
Commands entered:  5

Top usernames tried
-------------------
     2  root
     1  admin

Top commands
------------
     1  whoami
     1  uname -a
     1  cat /etc/passwd

Configuration

Adjust these constants at the top of honeypot.py:

| Constant            | Default | Purpose                                        |
|---------------------|---------|------------------------------------------------|
| BANNER            | Ubuntu 22.04.3 LTS | Text shown on connect               |
| HOSTNAME          | srv-web01 | Hostname shown in prompts                  |
| MAX_CONNECTIONS   | 50    | Maximum simultaneous connections               |
| IDLE_TIMEOUT      | 60    | Seconds of silence before dropping a client    |
| MAX_LINE          | 256   | Maximum characters accepted per input line     |
| ACCEPT_ON_ATTEMPT | 3     | Login attempt number that "succeeds"           |
| CANNED            | dict    | Commands and the fake output they return       |

Built-in safeguards

- Commands typed by attackers are never run on the host
- Connection cap, idle timeout, and input length limit to resist resource exhaustion
- Thread-safe log writes
- Non-privileged default port (2222), so no admin rights are needed

Safety notes

- Run on 127.0.0.1 or a private lab network while testing.
- If you expose it to the internet, do so only from an isolated VM, container, or cloud instance, never your main machine.
- Logs can contain real passwords from real attackers. Treat them as sensitive and do not commit them to Git (logs/ is in .gitignore).
- Only deploy on networks you own or are authorized to use.

Limitations

- Low-interaction: a skilled attacker could recognize the fake shell from its limited responses.
- Plaintext telnet-style protocol only. There is no SSH, HTTP, or FTP emulation yet.
- Logs are flat files, which is fine for small experiments but not for large-scale collection.

Future improvements

- SSH emulation (for example with paramiko), plus HTTP and FTP listeners
- GeoIP enrichment and charts or a dashboard
- SQLite storage instead of flat files
- Email or Discord alerts on successful logins
- Automatic rate limiting or blocking of repeat offenders
- Docker container for safer deployment

Author

Cayden Colyer, CYB333
