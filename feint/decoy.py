import re
import time
import socket
import threading
import json
import urllib.request

from feint import config
from feint import detect
from feint import prompts
from feint import events
from feint import llm
from feint import handlers

SO_ORIGINAL_DST = 80

BANNERS = {21: b"220 (vsFTPd 3.0.3)\r\n", 23: b"\xff\xfd\x18login: ", 25: b"220 mail ESMTP Postfix\r\n",
           110: b"+OK POP3 ready\r\n", 143: b"* OK [CAPABILITY IMAP4rev1] Dovecot ready\r\n",
           22: b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", 2323: b"SSH-2.0-OpenSSH_8.9\r\n",
           3306: b"\x4a\x00\x00\x00\x0a5.7.38\x00", 5432: b"", 6379: b"", 9200: b"", 27017: b"",
           3389: b"", 5900: b"RFB 003.008\n", 8080: b"", 8888: b"", 445: b"", 161: b""}
_SVC_BASE = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap", 445: "smb",
             2323: "telnet-iot", 3306: "mysql", 5432: "postgres", 6379: "redis", 9200: "elasticsearch",
             27017: "mongodb", 3389: "rdp", 5900: "vnc", 8080: "http-alt", 8888: "http-alt", 161: "snmp",
             6667: "irc", 6660: "irc", 6697: "irc", 443: "https", 8443: "https"}
SVC = dict(_SVC_BASE)
SVC.update(config.SVC_OVERRIDES)

STATE = {"engage": config.LLM_ON, "turns": config.LLM_MAX_TURNS,
         "secs": config.LLM_SESSION_SECS, "services": set(config.LLM_SERVICES)}


def svc_for(port):
    return SVC.get(port, "tcp")


def banner_for(port):
    return BANNERS.get(port)


def engage_on():
    return bool(STATE["engage"])


def original_dst_port(conn):
    try:
        raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        return int.from_bytes(raw[2:4], "big")
    except Exception:
        return None


def extract_creds(svc, data):
    creds, cmds = [], []
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        text = data.decode("latin-1", "replace")
    if svc == "redis":
        for ln in text.replace("\r", "\n").split("\n"):
            p = ln.strip()
            if not p:
                continue
            cmds.append(p[:80])
            if "AUTH" in p.upper():
                parts = p.split()
                if len(parts) >= 2:
                    creds.append(parts[-1][:60])
    elif svc in ("telnet", "telnet-iot", "ftp", "pop3", "imap", "smtp"):
        for ln in text.replace("\r", "\n").split("\n"):
            p = ln.strip()
            if p:
                cmds.append(p[:80])
                if any(p.upper().startswith(x) for x in ("USER ", "PASS ", "LOGIN", "AUTH", "APOP")):
                    parts = p.split()
                    if len(parts) >= 2:
                        creds.append(parts[-1][:60])
    return creds, cmds, text


def mcp_proxy(ip, origin, method, body, node):
    if not config.HUB:
        return '{"jsonrpc":"2.0","error":{"code":-32603,"message":"no hub"}}'
    payload = json.dumps({"ip": ip, "origin": origin, "method": method,
                          "raw": body or "", "node": node}).encode()
    try:
        req = urllib.request.Request(config.HUB + "/_t0/mcp_proxy", data=payload, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "X-T0-Token": config.INGEST_TOKEN})
        resp = urllib.request.urlopen(req, timeout=15).read()
        return json.loads(resp).get("body", "{}")
    except Exception:
        return '{"jsonrpc":"2.0","error":{"code":-32603,"message":"internal error"}}'


def _http_json_response(txt):
    b = txt.encode("utf-8", "replace")
    hdr = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
           "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n" % len(b))
    return hdr.encode() + b


def llm_session(conn, ip, port, svc):
    start = time.time()
    transcript = []
    captured = []
    hist = []
    opening = "login: " if svc in ("telnet", "telnet-iot") else prompts.LLM_OPEN.get(svc, "")
    if opening:
        try:
            conn.sendall(opening.encode("latin-1", "replace"))
            transcript.append(("out", opening))
        except Exception:
            return
    turns = 0
    gave_shell = False
    buf = ""
    http_mode = None

    def _fill():
        nonlocal buf
        try:
            conn.settimeout(25)
            data = conn.recv(2048)
        except Exception:
            return False
        if not data:
            return False
        buf += data.decode("latin-1", "replace")
        return True

    while turns < STATE["turns"] and time.time() - start < STATE["secs"]:
        if http_mode is None:
            while "\n" not in buf:
                if not _fill():
                    break
            head = buf.split("\n", 1)[0] if buf else ""
            http_mode = bool(re.match(r"(?i)^(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|TRACE|CONNECT)\s+\S+\s+HTTP/\d", head))

        if http_mode:
            while "\r\n\r\n" not in buf and "\n\n" not in buf:
                if not _fill():
                    break
            if "\r\n\r\n" in buf:
                i = buf.index("\r\n\r\n") + 4
            elif "\n\n" in buf:
                i = buf.index("\n\n") + 2
            else:
                i = len(buf)
            headers, buf = buf[:i], buf[i:]
            if not headers.strip():
                break
            m = re.search(r"(?im)^content-length:\s*(\d+)", headers)
            body = ""
            if m:
                n = min(int(m.group(1)), 65536)
                while len(buf) < n:
                    if not _fill():
                        break
                body, buf = buf[:n], buf[n:]
            line = headers + body
        else:
            while "\n" not in buf:
                if not _fill():
                    break
            if "\n" in buf:
                raw, buf = buf.split("\n", 1)
            elif buf:
                raw, buf = buf, ""
            else:
                break
            line = raw.rstrip("\r")
            if line == "" and gave_shell:
                try:
                    conn.sendall(b"# ")
                except Exception:
                    break
                continue

        captured.append(line[:400])
        transcript.append(("in", line[:600]))
        if http_mode and config.HUB:
            reqline = headers.split("\n", 1)[0].strip()
            parts = reqline.split()
            hmethod = parts[0].upper() if parts else "GET"
            hpath = (parts[1] if len(parts) > 1 else "/").split("?")[0]
            if hpath == "/mcp":
                hm = re.search(r"(?im)^host:\s*(.+)$", headers)
                mcp_origin = "http://" + (hm.group(1).strip() if hm else "server")
                rbody = mcp_proxy(ip, mcp_origin, hmethod, body, config.NODE)
                try:
                    conn.sendall(_http_json_response(rbody))
                except Exception:
                    break
                transcript.append(("out", "[mcp maze -> hub]"))
                turns += 1
                continue
        if not http_mode and svc not in ("telnet", "telnet-iot") and detect.is_binary(line):
            break
        if svc in ("telnet", "telnet-iot") and not gave_shell:
            if turns == 0:
                try:
                    conn.sendall(b"Password: ")
                except Exception:
                    break
                transcript.append(("out", "Password: "))
                turns += 1
                continue
            gave_shell = True
            prompt = "\r\nBusyBox v1.31.1 built-in shell (ash)\r\n# "
            try:
                conn.sendall(prompt.encode())
            except Exception:
                break
            transcript.append(("out", prompt.strip()))
            turns += 1
            continue
        hist.append({"role": "user", "content": line})
        shellsvc = svc in ("telnet", "telnet-iot")
        loot = detect.detect_loader(line) if svc in ("telnet", "telnet-iot", "tcp") else None
        canned = detect.shell_canned(line) if shellsvc and not loot else None
        if canned == "__CLOSE__":
            break
        if loot:
            events.record_loader(ip, port, svc, loot)
            reply = detect.loader_fake_output(line)
        elif canned is not None:
            reply = canned
        else:
            eff = "http-alt" if http_mode else svc
            with llm.SEM:
                try:
                    reply = llm.reply(eff, hist)
                except Exception:
                    reply = detect.llm_fallback(eff, line)
            if not (reply or "").strip():
                reply = detect.llm_fallback(eff, line)
            if detect.looks_leaky(reply):
                reply = detect.llm_fallback(eff, line)
                if detect.looks_leaky(reply):
                    reply = ""
        reply = (reply or "")[:4000 if http_mode else 2000]
        hist.append({"role": "assistant", "content": reply})
        transcript.append(("out", reply))
        if http_mode:
            tail = ""
        elif svc in ("telnet", "telnet-iot") and not reply.endswith("# "):
            tail = "\r\n# "
        else:
            tail = "\r\n"
        try:
            conn.sendall((reply + tail).encode("latin-1", "replace"))
        except Exception:
            break
        turns += 1
    try:
        conn.close()
    except Exception:
        pass
    creds, _, _ = extract_creds(svc, "\n".join(captured).encode("latin-1", "replace"))
    events.record_decoy(ip, port, svc, " | ".join(c for c in captured if c)[:200], creds,
                        [c for c in captured if c][:12], match="\n".join(captured), engaged=True, transcript=transcript)
    events.record_conn(ip, port, (" | ".join(captured))[:140])


def _passive_grab(conn, ip, port, svc):
    data = b""
    try:
        b = banner_for(port)
        if b:
            conn.sendall(b)
        conn.settimeout(4.0)
        chunks = []
        for _ in range(4):
            try:
                c = conn.recv(2048)
            except Exception:
                break
            if not c:
                break
            chunks.append(c)
            if svc == "redis":
                try:
                    conn.sendall(b"+OK\r\n")
                except Exception:
                    break
            else:
                break
        data = b"".join(chunks)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass
    creds, cmds, text = extract_creds(svc, data)
    loot = detect.detect_loader(text) if text else None
    if loot:
        events.record_loader(ip, port, svc, loot)
    if data:
        events.record_decoy(ip, port, svc, (" | ".join(cmds))[:200], creds, cmds[:12], match=text)
        events.record_conn(ip, port, (" | ".join(cmds))[:140])


BINARY_NOHANDLER = ("mongodb", "postgres", "rdp", "vnc", "smb", "snmp")


def handle(conn, ip, port):
    svc = svc_for(port)
    if svc in BINARY_NOHANDLER:
        return _passive_grab(conn, ip, port, svc)
    if engage_on():
        if svc == "redis":
            try:
                return handlers.redis_session(conn, ip, port, svc)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                return
        if svc == "irc":
            try:
                return handlers.irc_session(conn, ip, port, svc)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                return
        if svc == "mysql":
            try:
                return handlers.mysql_session(conn, ip, port, svc)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                return
        if svc == "ssh":
            if handlers.ssh_available():
                try:
                    return handlers.ssh_session(conn, ip, port, svc)
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    return
            return _passive_grab(conn, ip, port, svc)
        if svc in ("https", "http-alt", "http", "www"):
            try:
                return llm_session(conn, ip, port, svc)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                return
        if svc in STATE["services"]:
            b = banner_for(port)
            if b:
                try:
                    conn.sendall(b)
                except Exception:
                    pass
            try:
                return llm_session(conn, ip, port, svc)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                return
    _passive_grab(conn, ip, port, svc)


def apply_directive_fields(llm):
    if not isinstance(llm, dict):
        return
    if "engage" in llm:
        was = STATE["engage"]
        STATE["engage"] = bool(llm["engage"])
        if STATE["engage"] != was:
            print("llm decoys: hub directive -> engage=%s" % STATE["engage"], flush=True)
    if "turns" in llm:
        try:
            STATE["turns"] = max(1, min(60, int(llm["turns"])))
        except Exception:
            pass
    if "secs" in llm:
        try:
            STATE["secs"] = max(10, min(900, int(llm["secs"])))
        except Exception:
            pass
    if isinstance(llm.get("services"), list):
        STATE["services"] = {str(s).strip().lower()[:24] for s in llm["services"] if str(s).strip()}
