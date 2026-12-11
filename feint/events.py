import time
import queue

FORWARD_Q = queue.Queue(maxsize=8000)


def enqueue(kind, data):
    try:
        FORWARD_Q.put_nowait({"type": kind, "d": data})
    except Exception:
        pass


def record_decoy(ip, port, svc, captured, creds, cmds, match="", engaged=False, transcript=None):
    tr = [{"d": d, "x": str(x)[:600]} for (d, x) in (transcript or [])][-40:]
    enqueue("decoy", {"t": time.strftime("%H:%M:%S"), "ts": time.time(), "ip": ip, "port": port, "svc": svc,
                      "captured": captured, "creds": creds, "cmds": cmds, "match": match,
                      "engaged": bool(engaged), "transcript": tr})


def record_conn(ip, port, captured):
    enqueue("conn", {"t": time.strftime("%H:%M:%S"), "ts": time.time(), "ip": ip, "port": port, "captured": captured})


def record_loader(ip, port, svc, intel):
    enqueue("loader", {"t": time.strftime("%H:%M:%S"), "ts": time.time(), "ip": ip, "port": port, "svc": svc,
                       "hosts": intel.get("hosts") or [], "urls": intel.get("urls") or [],
                       "payloads": intel.get("payloads") or [], "cmd": intel.get("cmd", "")})


def record_intrusion(ip, kind, detail, port=0, sev="med"):
    enqueue("intrusion", {"t": time.strftime("%H:%M:%S"), "ts": time.time(), "ip": ip, "port": port,
                          "kind": kind, "detail": detail, "sev": sev})
