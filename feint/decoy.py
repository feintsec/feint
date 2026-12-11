import time
import socket
import threading
import json
import urllib.request

from feint import config
from feint import detect
from feint import prompts
from feint import events

SO_ORIGINAL_DST = 80

BANNERS = {21: b"220 (vsFTPd 3.0.3)\r\n", 23: b"\xff\xfd\x18login: ", 25: b"220 mail ESMTP Postfix\r\n",
           110: b"+OK POP3 ready\r\n", 143: b"* OK [CAPABILITY IMAP4rev1] Dovecot ready\r\n",
           22: b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", 2323: b"SSH-2.0-OpenSSH_8.9\r\n",
           3306: b"\x4a\x00\x00\x00\x0a5.7.38\x00", 5432: b"", 6379: b"", 9200: b"", 27017: b"",
           3389: b"", 5900: b"RFB 003.008\n", 8080: b"", 8888: b"", 445: b"", 161: b""}
_SVC_BASE = {21: "ftp", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap", 445: "smb",
             2323: "telnet-iot", 3306: "mysql", 5432: "postgres", 6379: "redis", 9200: "elasticsearch",
             27017: "mongodb", 3389: "rdp", 5900: "vnc", 8080: "http-alt", 8888: "http-alt", 161: "snmp"}
SVC = dict(_SVC_BASE)
SVC.update(config.SVC_OVERRIDES)

STATE = {"engage": config.LLM_ON, "turns": config.LLM_MAX_TURNS,
         "secs": config.LLM_SESSION_SECS, "services": set(config.LLM_SERVICES)}
LLM_SEM = threading.Semaphore(config.LLM_CONC)
_LLM_CLIENT = None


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


def _llm_via_hub(svc, hist):
    payload = json.dumps({"svc": svc, "hist": hist[-16:]}).encode()
    req = urllib.request.Request(config.HUB + "/_t0/llm", data=payload, method="POST",
                                 headers={"Content-Type": "application/json", "X-T0-Token": config.INGEST_TOKEN,
                                          "X-T0-Node": config.NODE, "User-Agent": "feint-edge/1.0"})
    with urllib.request.urlopen(req, timeout=35) as r:
        return (json.loads(r.read().decode() or "{}").get("reply") or "").strip("\n")


def _llm_local(svc, hist):
    global _LLM_CLIENT
    from openai import OpenAI
    if _LLM_CLIENT is None:
        _LLM_CLIENT = OpenAI(timeout=30, max_retries=1)
    msgs = [{"role": "developer", "content": prompts.LLM_SYS[prompts.llm_prompt_key(svc)]}] + hist[-16:]
    r = _LLM_CLIENT.responses.create(model=config.LLM_MODEL, input=msgs, reasoning={"effort": "minimal"},
                                     max_output_tokens=400, store=False)
    return (r.output_text or "").strip("\n")


def llm_reply(svc, hist):
    return _llm_via_hub(svc, hist) if config.LLM_REMOTE else _llm_local(svc, hist)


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
    while turns < STATE["turns"] and time.time() - start < STATE["secs"]:
        while "\n" not in buf:
            try:
                conn.settimeout(25)
                data = conn.recv(2048)
            except Exception:
                data = b""
            if not data:
                break
            buf += data.decode("latin-1", "replace")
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
        captured.append(line)
        transcript.append(("in", line))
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
            with LLM_SEM:
                try:
                    reply = llm_reply(svc, hist)
                except Exception:
                    reply = detect.llm_fallback(svc, line)
            if not (reply or "").strip():
                reply = detect.llm_fallback(svc, line)
        reply = (reply or "")[:2000]
        hist.append({"role": "assistant", "content": reply})
        transcript.append(("out", reply))
        tail = "\r\n# " if svc in ("telnet", "telnet-iot") and not reply.endswith("# ") else "\r\n"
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


def handle(conn, ip, port):
    svc = svc_for(port)
    if engage_on() and svc in STATE["services"]:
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
