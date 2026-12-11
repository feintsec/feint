import os
import time
import threading

from feint import config
from feint import detect
from feint import events
from feint import llm

REDIS_INFO = (
    "# Server\r\nredis_version:6.0.16\r\nredis_mode:standalone\r\nos:Linux 4.15.0-112-generic x86_64\r\n"
    "arch_bits:64\r\nprocess_id:1823\r\nrun_id:9d3a1f2c7b4e5a6d8f0c1e2a3b4c5d6e7f8a9b0c\r\ntcp_port:6379\r\n"
    "uptime_in_seconds:184027\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\n"
    "# Clients\r\nconnected_clients:1\r\n# Memory\r\nused_memory:874512\r\nused_memory_human:853.00K\r\n"
    "maxmemory:0\r\nmaxmemory_policy:noeviction\r\n# Persistence\r\nloading:0\r\nrdb_bgsave_in_progress:0\r\n"
    "# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\n"
)
REDIS_CFG = {"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "save": "3600 1 300 100 60 10000",
             "maxmemory": "0", "maxmemory-policy": "noeviction", "requirepass": "", "appendonly": "no",
             "bind": "127.0.0.1 -::1", "protected-mode": "yes", "logfile": "/var/log/redis/redis-server.log"}


def _bulk(s):
    b = s.encode("latin-1", "replace")
    return b"$%d\r\n%s\r\n" % (len(b), b)


def _arr(items):
    out = b"*%d\r\n" % len(items)
    for it in items:
        out += _bulk(it)
    return out


def _resp_cmd(buf):
    if not buf:
        return None, buf, False
    if buf[:1] != b"*":
        nl = buf.find(b"\n")
        if nl < 0:
            return None, buf, False
        line = buf[:nl].strip()
        buf = buf[nl + 1:]
        parts = line.decode("latin-1", "replace").split()
        return (parts or None), buf, True
    nl = buf.find(b"\n")
    if nl < 0:
        return None, buf, False
    try:
        n = int(buf[1:nl].strip())
    except Exception:
        return None, buf[nl + 1:], True
    rest = buf[nl + 1:]
    args = []
    for _ in range(n):
        if rest[:1] != b"$":
            return None, rest, False
        nl2 = rest.find(b"\n")
        if nl2 < 0:
            return None, buf, False
        try:
            ln = int(rest[1:nl2].strip())
        except Exception:
            return None, rest[nl2 + 1:], True
        body = rest[nl2 + 1:]
        if len(body) < ln + 2:
            return None, buf, False
        args.append(body[:ln].decode("latin-1", "replace"))
        rest = body[ln + 2:]
    return args, rest, True


def _redis_reply(cmd, creds):
    name = cmd[0].upper() if cmd else ""
    arg = cmd[1] if len(cmd) > 1 else ""
    loot = None
    if name == "PING":
        return (b"+" + (arg.encode("latin-1", "replace") if arg else b"PONG") + b"\r\n"), loot
    if name in ("AUTH",):
        if cmd[1:]:
            creds.append(cmd[-1][:80])
        return b"+OK\r\n", loot
    if name == "INFO":
        return _bulk(REDIS_INFO), loot
    if name == "CONFIG":
        sub = arg.upper()
        if sub == "GET":
            key = cmd[2] if len(cmd) > 2 else "*"
            pairs = []
            for k, v in REDIS_CFG.items():
                if key == "*" or key.lower() == k:
                    pairs += [k, v]
            return _arr(pairs), loot
        if sub == "SET":
            return b"+OK\r\n", loot
        return b"+OK\r\n", loot
    if name in ("SLAVEOF", "REPLICAOF"):
        if len(cmd) >= 3 and cmd[1].upper() != "NO":
            host = cmd[1]
            loot = {"hosts": [host], "cmd": " ".join(cmd)[:160], "payloads": [], "urls": []}
        return b"+OK\r\n", loot
    if name == "MODULE":
        if arg.upper() == "LOAD" and len(cmd) > 2:
            loot = {"hosts": [], "cmd": " ".join(cmd)[:160], "payloads": [cmd[2][:160]], "urls": []}
            return b"+OK\r\n", loot
        if arg.upper() == "LIST":
            return b"*0\r\n", loot
        return b"+OK\r\n", loot
    if name == "SET":
        if len(cmd) > 2 and detect.detect_loader(cmd[2]):
            loot = detect.detect_loader(cmd[2])
        return b"+OK\r\n", loot
    if name in ("GET", "GETSET"):
        return b"$-1\r\n", loot
    if name in ("SELECT", "CLIENT", "FLUSHALL", "FLUSHDB", "RESET", "MULTI", "EXEC", "SCRIPT"):
        return b"+OK\r\n", loot
    if name in ("SAVE", "BGSAVE"):
        return b"+Background saving started\r\n", loot
    if name == "BGREWRITEAOF":
        return b"+Background append only file rewriting started\r\n", loot
    if name in ("COMMAND", "KEYS", "SCAN"):
        return b"*0\r\n", loot
    if name == "DBSIZE":
        return b":3\r\n", loot
    if name in ("QUIT",):
        return b"+OK\r\n", loot
    if name == "ECHO":
        return _bulk(arg), loot
    return (b"-ERR unknown command '" + name.encode("latin-1", "replace")[:40] + b"'\r\n"), loot


def redis_session(conn, ip, port, svc):
    start = time.time()
    transcript = []
    captured = []
    creds = []
    buf = b""
    turns = 0
    first = True
    while turns < 60 and time.time() - start < config.LLM_SESSION_SECS:
        cmd, buf2, ok = _resp_cmd(buf)
        if cmd is None and ok:
            buf = buf2
            continue
        if cmd is None:
            try:
                conn.settimeout(25)
                data = conn.recv(4096)
            except Exception:
                break
            if not data:
                break
            buf += data
            if first:
                first = False
                if detect.is_binary(buf[:64].decode("latin-1", "replace")):
                    break
            continue
        buf = buf2
        text = " ".join(cmd)
        captured.append(text[:120])
        transcript.append(("in", text[:200]))
        reply, loot = _redis_reply(cmd, creds)
        if loot:
            events.record_loader(ip, port, svc, loot)
        transcript.append(("out", reply.decode("latin-1", "replace").strip()[:200]))
        try:
            conn.sendall(reply)
        except Exception:
            break
        if cmd and cmd[0].upper() == "QUIT":
            break
        turns += 1
    try:
        conn.close()
    except Exception:
        pass
    events.record_decoy(ip, port, svc, " | ".join(captured)[:200], creds,
                        [c for c in captured if c][:12], match="\n".join(captured), engaged=True, transcript=transcript)
    events.record_conn(ip, port, (" | ".join(captured))[:140])


def _irc_line(buf):
    nl = buf.find(b"\n")
    if nl < 0:
        return None, buf
    line = buf[:nl].decode("latin-1", "replace").rstrip("\r")
    return line, buf[nl + 1:]


def irc_session(conn, ip, port, svc):
    start = time.time()
    transcript = []
    captured = []
    creds = []
    buf = b""
    nick = "user"
    host = "irc.undernet.org"
    got_nick = got_user = registered = False
    turns = 0
    first = True

    def send(s):
        try:
            conn.sendall(s.encode("latin-1", "replace"))
            transcript.append(("out", s.strip()[:200]))
            return True
        except Exception:
            return False

    send(":%s NOTICE AUTH :*** Looking up your hostname\r\n" % host)
    send(":%s NOTICE AUTH :*** Found your hostname\r\n" % host)
    while turns < 80 and time.time() - start < config.LLM_SESSION_SECS:
        line, buf = _irc_line(buf)
        if line is None:
            try:
                conn.settimeout(30)
                data = conn.recv(4096)
            except Exception:
                break
            if not data:
                break
            buf += data
            if first:
                first = False
                if detect.is_binary(buf[:64].decode("latin-1", "replace")):
                    break
            continue
        if not line:
            continue
        captured.append(line[:160])
        transcript.append(("in", line[:200]))
        parts = line.split(" ")
        cmd = parts[0].upper()
        if cmd == "PASS" and len(parts) > 1:
            creds.append(parts[1].lstrip(":")[:80])
        elif cmd == "NICK" and len(parts) > 1:
            nick = parts[1].lstrip(":")[:32]
            got_nick = True
        elif cmd == "USER":
            got_user = True
        elif cmd == "PING":
            tok = line[5:] if len(line) > 5 else ""
            send("PONG %s\r\n" % tok)
        elif cmd == "JOIN" and len(parts) > 1:
            chan = parts[1].split(",")[0]
            send(":%s!%s@decoy JOIN :%s\r\n" % (nick, nick, chan))
            send(":%s 353 %s = %s :%s @op\r\n" % (host, nick, chan, nick))
            send(":%s 366 %s %s :End of /NAMES list.\r\n" % (host, nick, chan))
            events.record_intrusion(ip, "irc-c2", "joined channel %s as %s" % (chan, nick), port, "high")
        elif cmd == "PRIVMSG" and len(parts) > 1:
            loot = detect.detect_loader(line)
            if loot:
                events.record_loader(ip, port, svc, loot)
        elif cmd == "QUIT":
            break
        if got_nick and got_user and not registered:
            registered = True
            for n, msg in ((1, "Welcome to the Internet Relay Network %s" % nick), (2, "Your host is %s running version u2.10" % host),
                           (3, "This server was created Tue Jan 7 2020"), (4, "%s u2.10 dioswkg biklmnopstv" % host)):
                send(":%s 00%d %s :%s\r\n" % (host, n, nick, msg))
            send(":%s 375 %s :- %s Message of the Day -\r\n" % (host, nick, host))
            send(":%s 372 %s :- Welcome.\r\n" % (host, nick))
            send(":%s 376 %s :End of /MOTD command.\r\n" % (host, nick))
        turns += 1
    try:
        conn.close()
    except Exception:
        pass
    events.record_decoy(ip, port, svc, (" | ".join(captured))[:200], creds,
                        [c for c in captured if c][:12], match="\n".join(captured), engaged=True, transcript=transcript)
    events.record_conn(ip, port, (" | ".join(captured))[:140])


MYSQL_OK = b"\x00\x00\x00\x02\x00\x00\x00"


def _pkt(seq, payload):
    return len(payload).to_bytes(3, "little") + bytes([seq & 0xff]) + payload


def _lenenc_int(n):
    if n < 251:
        return bytes([n])
    if n < 65536:
        return b"\xfc" + n.to_bytes(2, "little")
    if n < 16777216:
        return b"\xfd" + n.to_bytes(3, "little")
    return b"\xfe" + n.to_bytes(8, "little")


def _lenenc_str(s):
    b = s.encode("utf-8", "replace")
    return _lenenc_int(len(b)) + b


def _mysql_handshake(salt):
    cap = 1 | 2 | 4 | 8 | 512 | 8192 | 32768 | (1 << 19)
    p = b"\x0a" + b"5.7.38\x00"
    p += (1).to_bytes(4, "little")
    p += salt[:8] + b"\x00"
    p += (cap & 0xffff).to_bytes(2, "little")
    p += bytes([0x21])
    p += (2).to_bytes(2, "little")
    p += ((cap >> 16) & 0xffff).to_bytes(2, "little")
    p += bytes([21])
    p += b"\x00" * 10
    p += salt[8:20] + b"\x00"
    p += b"mysql_native_password\x00"
    return p


def _read_pkt(conn, buf):
    while len(buf) < 4:
        try:
            d = conn.recv(4096)
        except Exception:
            return None, buf
        if not d:
            return None, buf
        buf += d
    ln = int.from_bytes(buf[:3], "little")
    seq = buf[3]
    while len(buf) < 4 + ln:
        try:
            d = conn.recv(4096)
        except Exception:
            return None, buf
        if not d:
            return None, buf
        buf += d
    return (seq, buf[4:4 + ln]), buf[4 + ln:]


def _parse_login(payload):
    try:
        end = payload.index(b"\x00", 32)
        return payload[32:end].decode("latin-1", "replace")[:64]
    except Exception:
        return ""


def _coldef(name):
    return (_lenenc_str("def") + _lenenc_str("") + _lenenc_str("") + _lenenc_str("")
            + _lenenc_str(name) + _lenenc_str(name)
            + b"\x0c" + (0x21).to_bytes(2, "little") + (255).to_bytes(4, "little")
            + bytes([0xfd]) + (0).to_bytes(2, "little") + bytes([0]) + b"\x00\x00")


def _eof():
    return b"\xfe\x00\x00\x02\x00"


def _result_single(conn, seq, col, rows):
    conn.sendall(_pkt(seq, _lenenc_int(1))); seq += 1
    conn.sendall(_pkt(seq, _coldef(col))); seq += 1
    conn.sendall(_pkt(seq, _eof())); seq += 1
    for r in rows:
        conn.sendall(_pkt(seq, _lenenc_str(r))); seq += 1
    conn.sendall(_pkt(seq, _eof()))


def mysql_session(conn, ip, port, svc):
    start = time.time()
    transcript = []
    captured = []
    creds = []
    buf = b""
    salt = os.urandom(20)
    try:
        conn.settimeout(25)
        conn.sendall(_pkt(0, _mysql_handshake(salt)))
    except Exception:
        return
    pkt, buf = _read_pkt(conn, buf)
    if not pkt:
        try:
            conn.close()
        except Exception:
            pass
        return
    seq, payload = pkt
    user = _parse_login(payload)
    if user:
        creds.append("user=" + user)
    transcript.append(("in", "login user=%s" % user))
    try:
        conn.sendall(_pkt(seq + 1, MYSQL_OK))
    except Exception:
        return
    transcript.append(("out", "auth ok"))
    turns = 0
    while turns < 40 and time.time() - start < config.LLM_SESSION_SECS:
        pkt, buf = _read_pkt(conn, buf)
        if not pkt:
            break
        seq, payload = pkt
        if not payload:
            break
        op = payload[0]
        if op == 0x01:
            break
        if op in (0x0e, 0x02):
            try:
                conn.sendall(_pkt(seq + 1, MYSQL_OK))
            except Exception:
                break
            turns += 1
            continue
        if op == 0x03:
            q = payload[1:].decode("utf-8", "replace")
            captured.append(q[:160])
            transcript.append(("in", q[:200]))
            loot = detect.detect_loader(q)
            if loot:
                events.record_loader(ip, port, svc, loot)
            ql = q.strip().lower().rstrip(";")
            try:
                if "@@version_comment" in ql:
                    _result_single(conn, seq + 1, "@@version_comment", ["(Ubuntu)"])
                elif "version()" in ql or "@@version" in ql:
                    _result_single(conn, seq + 1, "version()", ["5.7.38-0ubuntu0.18.04.1"])
                elif "user()" in ql or "current_user" in ql:
                    _result_single(conn, seq + 1, "user()", ["root@localhost"])
                elif "@@hostname" in ql or "@@datadir" in ql:
                    _result_single(conn, seq + 1, "v", ["/var/lib/mysql/"])
                elif ql.startswith("show databases"):
                    _result_single(conn, seq + 1, "Database", ["information_schema", "mysql", "performance_schema", "sys"])
                elif ql.startswith("select"):
                    _result_single(conn, seq + 1, "?", ["0"])
                else:
                    conn.sendall(_pkt(seq + 1, MYSQL_OK))
            except Exception:
                break
            transcript.append(("out", "result"))
            turns += 1
            continue
        try:
            conn.sendall(_pkt(seq + 1, MYSQL_OK))
        except Exception:
            break
        turns += 1
    try:
        conn.close()
    except Exception:
        pass
    events.record_decoy(ip, port, svc, (" | ".join(captured))[:200], creds,
                        [c for c in captured if c][:12], match="\n".join(captured), engaged=True, transcript=transcript)
    events.record_conn(ip, port, (" | ".join(captured))[:140])


_SSH_KEY = None


def ssh_available():
    try:
        import paramiko  # noqa
        return True
    except Exception:
        return False


def _ssh_hostkey():
    global _SSH_KEY
    import paramiko
    if _SSH_KEY is not None:
        return _SSH_KEY
    path = config.DATA_DIR + "/ssh_host_rsa"
    if not os.path.exists(path):
        paramiko.RSAKey.generate(2048).write_private_key_file(path)
    _SSH_KEY = paramiko.RSAKey(filename=path)
    return _SSH_KEY


def _shell_once(line, hist, ip, port):
    loot = detect.detect_loader(line)
    if loot:
        events.record_loader(ip, port, "ssh", loot)
        return detect.loader_fake_output(line)
    canned = detect.shell_canned(line)
    if canned == "__CLOSE__":
        return "__CLOSE__"
    if canned is not None:
        return canned
    hist.append({"role": "user", "content": line})
    with llm.SEM:
        try:
            r = llm.reply("shell", hist)
        except Exception:
            r = detect.llm_fallback("telnet", line)
    if not (r or "").strip():
        r = detect.llm_fallback("telnet", line)
    if detect.looks_leaky(r):
        r = detect.llm_fallback("telnet", line)
        if detect.looks_leaky(r):
            r = ""
    hist.append({"role": "assistant", "content": r})
    return r[:2000]


def ssh_session(conn, ip, port, svc):
    import paramiko
    key = _ssh_hostkey()
    transcript = []
    captured = []
    creds = []

    class Server(paramiko.ServerInterface):
        def __init__(self):
            self.event = threading.Event()
            self.exec_cmd = None

        def check_auth_password(self, username, password):
            creds.append("%s:%s" % (username[:48], password[:48]))
            transcript.append(("in", "auth %s / %s" % (username[:48], password[:48])))
            return paramiko.AUTH_SUCCESSFUL

        def check_auth_publickey(self, username, pkey):
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password"

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_pty_request(self, *a):
            return True

        def check_channel_shell_request(self, channel):
            self.event.set()
            return True

        def check_channel_exec_request(self, channel, command):
            self.exec_cmd = command.decode("utf-8", "replace") if isinstance(command, bytes) else command
            self.event.set()
            return True

    t = paramiko.Transport(conn)
    t.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    t.add_server_key(key)
    server = Server()
    try:
        t.start_server(server=server)
        chan = t.accept(20)
    except Exception:
        try:
            t.close()
        except Exception:
            pass
        chan = None
    if chan is None:
        _record_ssh(ip, port, captured, creds, transcript)
        try:
            t.close()
        except Exception:
            pass
        return
    server.event.wait(10)
    start = time.time()
    hist = []
    if server.exec_cmd is not None:
        captured.append(server.exec_cmd[:160])
        transcript.append(("in", server.exec_cmd[:200]))
        out = _shell_once(server.exec_cmd, hist, ip, port)
        if out == "__CLOSE__":
            out = ""
        transcript.append(("out", out[:200]))
        try:
            chan.sendall((out + "\r\n").encode("latin-1", "replace"))
        except Exception:
            pass
    else:
        try:
            chan.sendall(b"\r\nBusyBox v1.31.1 built-in shell (ash)\r\n# ")
        except Exception:
            pass
        buf = ""
        turns = 0
        chan.settimeout(30)
        while turns < config.LLM_MAX_TURNS and time.time() - start < config.LLM_SESSION_SECS:
            try:
                data = chan.recv(2048)
            except Exception:
                break
            if not data:
                break
            try:
                chan.sendall(data)
            except Exception:
                break
            buf += data.decode("latin-1", "replace").replace("\r\n", "\n").replace("\r", "\n")
            done = False
            while "\n" in buf:
                raw, buf = buf.split("\n", 1)
                line = raw.strip()
                if not line:
                    try:
                        chan.sendall(b"\r\n# ")
                    except Exception:
                        done = True
                        break
                    continue
                captured.append(line[:160])
                transcript.append(("in", line[:200]))
                reply = _shell_once(line, hist, ip, port)
                if reply == "__CLOSE__":
                    done = True
                    break
                transcript.append(("out", reply[:200]))
                out = "\r\n" + reply + ("\r\n# " if not reply.endswith("# ") else "")
                try:
                    chan.sendall(out.encode("latin-1", "replace"))
                except Exception:
                    done = True
                    break
                turns += 1
            if done:
                break
    try:
        t.close()
    except Exception:
        pass
    _record_ssh(ip, port, captured, creds, transcript)


def _record_ssh(ip, port, captured, creds, transcript):
    events.record_decoy(ip, port, "ssh", (" | ".join(captured))[:200], creds,
                        [c for c in captured if c][:12], match="\n".join(captured), engaged=True, transcript=transcript)
    events.record_conn(ip, port, (" | ".join(captured))[:140])
