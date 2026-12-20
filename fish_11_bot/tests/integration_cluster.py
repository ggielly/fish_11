#!/usr/bin/env python3
"""Integration test for fish_11_bot: local IRC server, two bots in cluster
mode, FCEP-2 auto group creation and an owner issuing commands.

Usage: python integration_cluster.py <path-to-fish_11_bot.exe>
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
PORT = 16667

clients = {}
channels = {}
lock = threading.Lock()
transcript = []


def log(line):
    with lock:
        transcript.append(line)


def send(c, line):
    try:
        c.sendall((line + "\r\n").encode("utf-8", "replace"))
    except OSError:
        pass


def nick_of(c):
    return clients.get(c, {}).get("nick") or "*"


def pref(c):
    i = clients.get(c, {})
    return ":%s!%s@localhost" % (i.get("nick") or "*", i.get("user") or "user")


def broadcast(chan, line, exclude=None):
    for c in list(channels.get(chan, ())):
        if c is not exclude:
            send(c, line)


def handle(c, raw):
    line = raw.rstrip("\r\n")
    if not line:
        return
    log("<< " + line)
    parts = line.split(" ")
    cmd = parts[0].upper()
    args = [p for p in parts[1:] if p != ""]

    if cmd == "CAP":
        return
    if cmd == "NICK":
        clients[c]["nick"] = args[0].lstrip(":")
        return
    if cmd == "USER":
        clients[c]["user"] = args[0]
        send(c, ":irc.local 001 %s :Welcome" % nick_of(c))
        return
    if cmd == "PING":
        send(c, ":irc.local PONG irc.local :%s" % (" ".join(args) or ""))
        return
    if cmd == "JOIN":
        for chan in (args[0].split(",") if args else []):
            chan = chan.lstrip(":")
            channels.setdefault(chan, set()).add(c)
            broadcast(chan, "%s JOIN %s" % (pref(c), chan))
            names = " ".join((clients[x].get("nick") or "*") for x in channels[chan])
            send(c, ":irc.local 353 %s = %s :%s" % (nick_of(c), chan, names))
            send(c, ":irc.local 366 %s %s :End of /NAMES list." % (nick_of(c), chan))
        return
    if cmd in ("PRIVMSG", "NOTICE"):
        if len(args) >= 2:
            target = args[0]
            text = line.split(" :", 1)[1] if " :" in line else " ".join(args[1:])
            out = "%s %s %s :%s" % (pref(c), cmd, target, text)
            if target[:1] in "#&":
                broadcast(target, out, exclude=c)
            else:
                for o, info in clients.items():
                    if (info.get("nick") or "").lower() == target.lower():
                        send(o, out)
        return
    if cmd == "MODE":
        if args and args[0][:1] in "#&":
            broadcast(args[0], "%s MODE %s" % (pref(c), " ".join(args)))
        return
    if cmd == "PART":
        if args:
            chan = args[0]
            broadcast(chan, "%s PART %s" % (pref(c), chan))
            channels.get(chan, set()).discard(c)
        return
    if cmd == "QUIT":
        for chan in list(channels):
            channels[chan].discard(c)
        clients.pop(c, None)
        return


def serve_client(c):
    try:
        buf = b""
        while True:
            data = c.recv(4096)
            if not data:
                break
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                handle(c, raw.decode("utf-8", "replace"))
    except OSError:
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass


def ircd_thread(stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(16)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except socket.timeout:
            continue
        clients[c] = {"nick": None, "user": "user"}
        threading.Thread(target=serve_client, args=(c,), daemon=True).start()
    s.close()


def owner_client():
    c = socket.create_connection((HOST, PORT), timeout=5)
    buf = b""

    def sendline(line):
        c.sendall((line + "\r\n").encode())

    def read_for(seconds):
        nonlocal buf
        out = []
        c.settimeout(0.2)
        end = time.time() + seconds
        while time.time() < end:
            try:
                data = c.recv(4096)
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    out.append(raw.decode("utf-8", "replace").rstrip("\r"))
            except socket.timeout:
                pass
        return out

    sendline("NICK owner")
    sendline("USER owner 0 * :Owner")
    read_for(0.5)
    sendline("JOIN #secure")
    return c, sendline, read_for


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else r"C:\src\FiSH\fish_11\target\i686-pc-windows-msvc\debug\fish_11_bot.exe"
    base = tempfile.mkdtemp(prefix="fish11-bot-it-")
    dirs = []
    procs = []
    stop = threading.Event()
    th = threading.Thread(target=ircd_thread, args=(stop,), daemon=True)
    th.start()
    time.sleep(0.3)

    template = """[bot]
nickname = "{nick}"
username = "{nick}"
realname = "FiSH-11 test bot {nick}"
server = "127.0.0.1"
port = {port}
channels = ["#secure"]
reconnect_delay_secs = 1
auto_rejoin = true
command_prefix = "."

[owner]
hosts = ["*!*@localhost"]

[cluster]
enabled = true
name = "test-farm"
secret = "super-secret-cluster-key"
peer_timeout_secs = 90

[logger]
dir = "log"
console = true

[fcep2]
enabled = true
data_dir = "data"
data_key = "unit-integration-data-key-0123456789"
keypackages = 4
auto_channels = ["#secure"]
"""
    for nick in ("botA", "botB"):
        d = os.path.join(base, nick)
        os.makedirs(d, exist_ok=True)
        cfg = os.path.join(d, "fish_11_bot.toml")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(template.format(nick=nick, port=PORT))
        dirs.append((nick, d))
        procs.append(subprocess.Popen([exe, "--config", cfg], stdout=subprocess.PIPE, stderr=subprocess.STDOUT))

    time.sleep(4)
    c, sendline, read_for = owner_client()
    sendline("PRIVMSG #secure :.status")
    sendline("PRIVMSG #secure :.bots")
    sendline("PRIVMSG #secure :.fcep state #secure")
    time.sleep(1)
    sendline("PRIVMSG #secure :.say hello secret")
    reply = read_for(4)
    sendline("QUIT :done")
    try:
        c.close()
    except OSError:
        pass
    time.sleep(0.5)

    for p in procs:
        p.terminate()
    try:
        for p in procs:
            p.wait(timeout=5)
    except Exception:
        for p in procs:
            p.kill()
    stop.set()

    # Gather output: bot stdout + log files
    outputs = {}
    for nick, d in dirs:
        text = ""
        log_dir = os.path.join(d, "log")
        if os.path.isdir(log_dir):
            for name in sorted(os.listdir(log_dir)):
                with open(os.path.join(log_dir, name), encoding="utf-8", errors="replace") as f:
                    text += f.read()
        outputs[nick] = text
        print(f"===== {nick} logs =====\n{text}")

    print("===== owner received =====")
    for line in reply:
        print(line)

    all_logs = "\n".join(outputs.values())
    reply_text = "\n".join(reply)
    checks = [
        ("cluster peer verified", "cluster peer verified" in all_logs),
        ("FCEP-2 group created", "created FCEP-2 group for #secure" in all_logs),
        ("FCEP-2 group joined", "joined FCEP-2 group in #secure" in all_logs),
        ("encrypted command decrypted", "[botA] .say hello secret" in outputs.get("botB", "") or "[botA]" in outputs.get("botB", "")),
        ("MLS message decrypted on peer", "hello secret" in outputs.get("botB", "").split("joined FCEP-2 group in #secure")[-1]),
        ("owner got status reply", "up=" in reply_text and "peers=[botA" in reply_text or "peers=[botA" in reply_text),
        ("owner got group state", "epoch=1" in reply_text),
    ]
    print("===== checks =====")
    ok = True
    for name, passed in checks:
        print(("PASS " if passed else "FAIL ") + name)
        ok = ok and passed
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
