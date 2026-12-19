"""Minimal IRC server for FiSH_11 mIRC integration tests.

Supports just enough of RFC1459 for two mIRC clients to connect, join a
channel, exchange NOTICE/PRIVMSG and TOPIC. Every line is logged.
"""
import os
import socket
import threading
import time

HOST = os.environ.get("FISH11_IRCD_HOST", "127.0.0.1")
PORT = int(os.environ.get("FISH11_IRCD_PORT", "6667"))
BASE = os.path.dirname(os.path.abspath(__file__))
LOG = os.environ.get("FISH11_IRCD_LOG", os.path.join(BASE, "ircd.log"))

lock = threading.Lock()
clients = {}   # conn -> dict(nick, user, channels:set)
channels = {}  # name -> set(conn)
topics = {}    # name -> topic


def log(line):
    with lock:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%H:%M:%S ") + line + "\n")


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


def find_nick(nick):
    for c, i in clients.items():
        if (i.get("nick") or "").lower() == nick.lower():
            return c
    return None


def names(chan):
    return " ".join((clients[c].get("nick") or "*") for c in channels.get(chan, ()))


def welcome(c):
    n = nick_of(c)
    for line in (
        ":irc.local 001 %s :Welcome to the Local IRC Network, %s" % (n, n),
        ":irc.local 002 %s :Your host is irc.local, running version test-1.0" % n,
        ":irc.local 003 %s :This server was created for FiSH_11 tests" % n,
        ":irc.local 004 %s irc.local test-1.0 iow biklmnopstv" % n,
        ":irc.local 005 %s CHANTYPES=#& PREFIX=(ov)@+ CHANMODES=b,k,l,imnpst "
        "NETWORK=LocalNet CASEMAPPING=rfc1459 :are supported by this server" % n,
        ":irc.local 375 %s :- irc.local Message of the Day -" % n,
        ":irc.local 372 %s :- FiSH_11 local test server" % n,
        ":irc.local 376 %s :End of /MOTD command." % n,
    ):
        send(c, line)
    log("WELCOME " + n)


def join(c, chan):
    if chan not in channels:
        channels[chan] = set()
    if c in channels[chan]:
        return
    channels[chan].add(c)
    clients[c]["channels"].add(chan)
    broadcast(chan, "%s JOIN %s" % (pref(c), chan))
    if chan in topics:
        send(c, ":irc.local 332 %s %s :%s" % (nick_of(c), chan, topics[chan]))
    else:
        send(c, ":irc.local 331 %s %s :No topic is set" % (nick_of(c), chan))
    send(c, ":irc.local 353 %s = %s :%s" % (nick_of(c), chan, names(chan)))
    send(c, ":irc.local 366 %s %s :End of /NAMES list." % (nick_of(c), chan))


def part(c, chan, reason=""):
    if chan in channels and c in channels[chan]:
        broadcast(chan, "%s PART %s :%s" % (pref(c), chan, reason))
        channels[chan].discard(c)
        clients[c]["channels"].discard(chan)


def remove(c):
    i = clients.pop(c, None)
    if not i:
        return
    for chan in list(i["channels"]):
        broadcast(chan, "%s QUIT :Client exited" % pref(c))
        channels.get(chan, set()).discard(c)
    log("DISCONNECT " + (i.get("nick") or "?"))


def route_msg(c, target, text, is_notice):
    cmd = "NOTICE" if is_notice else "PRIVMSG"
    line = "%s %s %s :%s" % (pref(c), cmd, target, text)
    route = target
    if route[:1] in "@+%&~" and len(route) > 1 and route[1] in "#&":
        route = route[1:]
    if route[:1] in "#&":
        broadcast(route, line, exclude=c)
    else:
        dst = find_nick(route)
        if dst is not None:
            send(dst, line)
        else:
            send(c, ":irc.local 401 %s %s :No such nick/channel" % (nick_of(c), route))


def handle(c, raw):
    line = raw.rstrip("\r\n")
    if not line:
        return
    log("<< " + line)
    parts = line.split(" ")
    cmd = parts[0].upper()
    args = [p for p in parts[1:] if p != ""]

    if cmd == "CAP":
        sub = args[1].upper() if len(args) > 1 else ""
        if sub == "LS":
            send(c, ":irc.local CAP * LS :")
        elif sub == "REQ":
            send(c, ":irc.local CAP * NAK :%s" % " ".join(args[2:]))
        elif sub == "END":
            pass
        return

    if cmd == "NICK":
        if args:
            old = pref(c)
            clients[c]["nick"] = args[0].lstrip(":")
            if clients[c].get("registered"):
                # Echo with the OLD prefix so the client accepts the change.
                send(c, "%s NICK :%s" % (old, clients[c]["nick"]))
        return

    if cmd == "USER":
        clients[c]["user"] = args[0] if args else "user"
        if clients[c].get("nick"):
            clients[c]["registered"] = True
            welcome(c)
        return

    if cmd == "PING":
        send(c, ":irc.local PONG irc.local :%s" % (" ".join(args) or ""))
        return

    if cmd == "PONG":
        return

    if cmd == "JOIN":
        for chan in (args[0].split(",") if args else []):
            join(c, chan.lstrip(":"))
        return

    if cmd == "PART":
        if args:
            part(c, args[0], " ".join(args[1:]).lstrip(":"))
        return

    if cmd in ("PRIVMSG", "NOTICE"):
        if len(args) >= 2:
            target = args[0]
            text = line.split(" :", 1)[1] if " :" in line else " ".join(args[1:])
            route_msg(c, target, text, cmd == "NOTICE")
        return

    if cmd == "TOPIC":
        if args:
            chan = args[0]
            text = line.split(" :", 1)[1] if " :" in line else None
            if text is None:
                send(c, ":irc.local 332 %s %s :%s" % (nick_of(c), chan, topics.get(chan, "")))
            else:
                topics[chan] = text
                broadcast(chan, "%s TOPIC %s :%s" % (pref(c), chan, text))
        return

    if cmd == "WHO":
        target = args[0] if args else "*"
        if target[:1] in "#&":
            for m in channels.get(target, ()):
                send(c, ":irc.local 352 %s %s localhost irc.local %s H :0 %s"
                     % (nick_of(c), target, clients[m].get("nick") or "*",
                        clients[m].get("nick") or "*"))
        send(c, ":irc.local 315 %s %s :End of /WHO list." % (nick_of(c), target))
        return

    if cmd == "WHOIS":
        t = args[-1] if args else ""
        dst = find_nick(t)
        if dst is not None:
            send(c, ":irc.local 311 %s %s localhost * :%s" % (nick_of(c), t, t))
            send(c, ":irc.local 319 %s %s :%s" % (nick_of(c), t, " ".join(clients[dst]["channels"])))
        send(c, ":irc.local 318 %s %s :End of /WHOIS list." % (nick_of(c), t))
        return

    if cmd == "MODE":
        if args and args[0][:1] in "#&":
            if len(args) > 1:
                broadcast(args[0], "%s MODE %s" % (pref(c), " ".join(args)))
        else:
            send(c, "%s MODE %s" % (pref(c), " ".join(args)))
        return

    if cmd == "ISON":
        found = [a for a in args if find_nick(a) is not None]
        send(c, ":irc.local 303 %s :%s" % (nick_of(c), " ".join(found)))
        return

    if cmd == "USERHOST":
        out = []
        for a in args:
            if find_nick(a) is not None:
                out.append("%s=+user@localhost" % a)
        send(c, ":irc.local 302 %s :%s" % (nick_of(c), " ".join(out)))
        return

    if cmd == "QUIT":
        remove(c)
        return

    # Unknown command: ignore quietly.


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
        remove(c)
        try:
            c.close()
        except OSError:
            pass


def main():
    open(LOG, "w", encoding="utf-8").close()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(16)
    log("LISTEN %s:%d" % (HOST, PORT))
    while True:
        c, _ = s.accept()
        clients[c] = {"nick": None, "user": None, "channels": set(), "registered": False}
        threading.Thread(target=serve_client, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
