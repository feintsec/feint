import json
import time
import socket
import threading
import subprocess
import atexit
import os
import ssl
import urllib.request

from feint import config
from feint import decoy
from feint import events

LOCK = threading.Lock()
DROPPED = set()
BOUND = {}
PKT = {"pkts": 0, "bytes": 0, "win_pkts": 0, "win_bytes": 0, "proto": {}, "flags": {}, "talkers": {}, "dports": {}}
SCAN = {}
PKT_SAMPLE = []


def nft(cmd, ip):
    if not config.NFT:
        return
    try:
        subprocess.run(["nft", cmd, "element", "inet", "filter", config.NFT_SET, "{ %s }" % ip],
                       check=False, capture_output=True, timeout=5)
    except Exception as e:
        print("nft %s failed for %s (%s)" % (cmd, ip, e))


def drop_ip(ip):
    with LOCK:
        DROPPED.add(ip)
    nft("add", ip)


def undrop_ip(ip):
    with LOCK:
        DROPPED.discard(ip)
    nft("delete", ip)


def dispatch(conn, addr, port):
    ip = addr[0]
    if ip in DROPPED:
        try:
            conn.close()
        except Exception:
            pass
        return
    threading.Thread(target=decoy.handle, args=(conn, ip, port), daemon=True).start()


def static_listener(port):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(64)
    except Exception as e:
        print("decoy :%d skipped (%s)" % (port, e))
        return
    with LOCK:
        BOUND[port] = time.time()
    while True:
        try:
            conn, addr = srv.accept()
        except Exception:
            continue
        dispatch(conn, addr, port)


def redirect_listener():
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", config.REDIRECT_PORT))
        srv.listen(256)
    except Exception as e:
        print("redirect handler :%d failed (%s)" % (config.REDIRECT_PORT, e))
        return
    print("redirect handler up on :%d (original-dst persona)" % config.REDIRECT_PORT)
    while True:
        try:
            conn, addr = srv.accept()
        except Exception:
            continue
        port = decoy.original_dst_port(conn) or config.REDIRECT_PORT
        dispatch(conn, addr, port)


def dynamic_bind(port):
    with LOCK:
        if port in BOUND or len(BOUND) >= config.DYNAMIC_MAX:
            return
        BOUND[port] = time.time()
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(32)
    except Exception as e:
        with LOCK:
            BOUND.pop(port, None)
        print("dynamic decoy :%d skipped (%s)" % (port, str(e)[:60]))
        return
    srv.settimeout(config.DYNAMIC_TTL)
    print("dynamic decoy bound :%d (%s)" % (port, decoy.svc_for(port)))
    while True:
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            break
        except Exception:
            continue
        with LOCK:
            BOUND[port] = time.time()
        dispatch(conn, addr, port)
    try:
        srv.close()
    except Exception:
        pass
    with LOCK:
        BOUND.pop(port, None)
    print("dynamic decoy released :%d (idle %ds)" % (port, config.DYNAMIC_TTL))


def build_tls_ctx():
    if not (os.path.exists(config.CERT_FILE) and os.path.exists(config.KEY_FILE)):
        cn = config.DECOY_DOMAIN or "localhost"
        try:
            os.makedirs(config.DATA_DIR, exist_ok=True)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", config.KEY_FILE,
                            "-out", config.CERT_FILE, "-days", "3650", "-nodes", "-subj", "/CN=mail.%s" % cn],
                           check=True, capture_output=True, timeout=30)
            print("tls: generated self-signed cert for mail.%s" % cn)
        except Exception as e:
            print("tls: could not generate cert (%s); tls ports will passive-grab" % str(e)[:80])
            return None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(config.CERT_FILE, config.KEY_FILE)
        return ctx
    except Exception as e:
        print("tls: could not load cert (%s)" % str(e)[:80])
        return None


def _tls_serve(conn, addr, port, ctx):
    ip = addr[0]
    if ip in DROPPED:
        try:
            conn.close()
        except Exception:
            pass
        return
    try:
        conn.settimeout(15)
        s = ctx.wrap_socket(conn, server_side=True)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        return
    decoy.handle(s, ip, port)


def tls_listener(port, ctx):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(64)
    except Exception as e:
        print("tls decoy :%d skipped (%s)" % (port, str(e)[:60]))
        return
    with LOCK:
        BOUND[port] = time.time()
    print("tls decoy up on :%d" % port)
    while True:
        try:
            conn, addr = srv.accept()
        except Exception:
            continue
        threading.Thread(target=_tls_serve, args=(conn, addr, port, ctx), daemon=True).start()


def parse_packet(data):
    n = len(data)
    if n < 34:
        return None
    eth_proto = int.from_bytes(data[12:14], "big")
    off = 14
    if eth_proto == 0x8100:
        eth_proto = int.from_bytes(data[16:18], "big")
        off = 18
    if eth_proto != 0x0800:
        return {"proto": "arp" if eth_proto == 0x0806 else "other", "len": n, "src": "", "dst": "", "sport": 0, "dport": 0, "flags": ""}
    if n < off + 20:
        return None
    ihl = (data[off] & 0x0f) * 4
    ipproto = data[off + 9]
    src = ".".join(str(b) for b in data[off + 12:off + 16])
    dst = ".".join(str(b) for b in data[off + 16:off + 20])
    l4 = off + ihl
    rec = {"src": src, "dst": dst, "len": n, "proto": "ip", "sport": 0, "dport": 0, "flags": ""}
    if ipproto == 6 and n >= l4 + 14:
        rec["proto"] = "tcp"
        rec["sport"] = int.from_bytes(data[l4:l4 + 2], "big")
        rec["dport"] = int.from_bytes(data[l4 + 2:l4 + 4], "big")
        fl = data[l4 + 13]
        names = []
        if fl & 0x02: names.append("SYN")
        if fl & 0x10: names.append("ACK")
        if fl & 0x01: names.append("FIN")
        if fl & 0x04: names.append("RST")
        if fl & 0x08: names.append("PSH")
        if fl & 0x20: names.append("URG")
        rec["flags"] = "-".join(names)
    elif ipproto == 17 and n >= l4 + 8:
        rec["proto"] = "udp"
        rec["sport"] = int.from_bytes(data[l4:l4 + 2], "big")
        rec["dport"] = int.from_bytes(data[l4 + 2:l4 + 4], "big")
    elif ipproto == 1:
        rec["proto"] = "icmp"
    return rec


def pkt_account(rec):
    proto = rec["proto"]
    ln = rec["len"]
    src = rec.get("src", "")
    dport = rec.get("dport", 0)
    flags = rec.get("flags", "")
    scan_fire = None
    bind_fire = None
    with LOCK:
        PKT["pkts"] += 1; PKT["bytes"] += ln
        PKT["win_pkts"] += 1; PKT["win_bytes"] += ln
        PKT["proto"][proto] = PKT["proto"].get(proto, 0) + 1
        for f in (flags.split("-") if flags else []):
            PKT["flags"][f] = PKT["flags"].get(f, 0) + 1
        if src:
            tk = PKT["talkers"].setdefault(src, [0, 0])
            tk[0] += 1; tk[1] += ln
            if len(PKT["talkers"]) > 4000:
                for k in sorted(PKT["talkers"], key=lambda x: PKT["talkers"][x][0])[:1000]:
                    del PKT["talkers"][k]
        if dport:
            PKT["dports"][dport] = PKT["dports"].get(dport, 0) + 1
        if proto == "tcp" and src and flags == "SYN":
            sc = SCAN.setdefault(src, {"dports": set(), "dsts": set(), "last": 0, "fp": 0, "fs": 0})
            sc["dports"].add(dport); sc["dsts"].add(rec.get("dst", "")); sc["last"] = time.time()
            if len(sc["dports"]) in (15, 50, 200) and len(sc["dports"]) > sc["fp"]:
                sc["fp"] = len(sc["dports"]); scan_fire = ("portscan", "%d ports SYN-scanned" % len(sc["dports"]))
            elif len(sc["dsts"]) in (10, 40, 150) and len(sc["dsts"]) > sc["fs"]:
                sc["fs"] = len(sc["dsts"]); scan_fire = ("hostsweep", "%d hosts swept" % len(sc["dsts"]))
            if len(SCAN) > 5000:
                cutoff = time.time() - 120
                for k in [k for k, v in SCAN.items() if v["last"] < cutoff][:2000]:
                    del SCAN[k]
            if (config.CAPTURE == "dynamic" and dport and dport not in BOUND
                    and dport not in config.RESERVED_PORTS and dport not in config.TLS_PORTS
                    and len(BOUND) < config.DYNAMIC_MAX):
                bind_fire = dport
        if len(PKT_SAMPLE) < 40 and (flags in ("SYN", "RST", "FIN", "SYN-ACK") or proto in ("udp", "icmp") or dport in decoy.SVC):
            PKT_SAMPLE.append({"t": time.strftime("%H:%M:%S"), "ip": src, "sport": rec.get("sport", 0),
                               "dst": rec.get("dst", ""), "dport": dport, "proto": proto, "flags": flags, "len": ln})
    if scan_fire:
        events.record_intrusion(src, scan_fire[0], scan_fire[1], dport, "high")
    if bind_fire:
        threading.Thread(target=dynamic_bind, args=(bind_fire,), daemon=True).start()


def sniffer():
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except Exception as e:
        print("packet sniffer skipped (%s) -- needs root or CAP_NET_RAW" % str(e)[:80])
        return
    print("packet sniffer up (AF_PACKET, node=%s)" % config.NODE)
    while True:
        try:
            data = s.recv(65535)
        except Exception:
            continue
        rec = parse_packet(data)
        if rec:
            try:
                pkt_account(rec)
            except Exception:
                pass


def pkt_reporter():
    while True:
        time.sleep(3)
        with LOCK:
            pps = round(PKT["win_pkts"] / 3.0, 1)
            bps = round(PKT["win_bytes"] / 3.0)
            PKT["win_pkts"] = 0; PKT["win_bytes"] = 0
            talkers = sorted(([k, v[0], v[1]] for k, v in PKT["talkers"].items()), key=lambda x: -x[1])[:10]
            dports = sorted(PKT["dports"].items(), key=lambda x: -x[1])[:15]
            data = {"node": config.NODE, "ts": time.time(), "pps": pps, "bps": bps,
                    "pkts": PKT["pkts"], "bytes": PKT["bytes"], "proto": dict(PKT["proto"]), "flags": dict(PKT["flags"]),
                    "talkers": [{"ip": t[0], "pkts": t[1], "bytes": t[2]} for t in talkers],
                    "dports": [{"port": p, "c": c} for p, c in dports]}
            samples = PKT_SAMPLE[:12]
            del PKT_SAMPLE[:len(samples)]
        if PKT["pkts"] == 0:
            continue
        for smp in samples:
            smp["node"] = config.NODE
            events.enqueue("packet", smp)
        events.enqueue("netstat", data)


def nat_rule(add=True):
    if os.geteuid() != 0:
        skip = ",".join(str(p) for p in sorted(set(config.RESERVED_PORTS) | set(config.TLS_PORTS) | {config.REDIRECT_PORT}))
        print("redirect: not root, cannot manage nat. run this yourself:")
        print("  nft add table ip feint_nat")
        print("  nft add chain ip feint_nat prerouting '{ type nat hook prerouting priority -100 ; }'")
        print("  nft add rule ip feint_nat prerouting tcp dport != { %s } redirect to :%d" % (skip, config.REDIRECT_PORT))
        return
    if add:
        skip = ",".join(str(p) for p in sorted(set(config.RESERVED_PORTS) | set(config.TLS_PORTS) | {config.REDIRECT_PORT}))
        script = ("add table ip feint_nat\n"
                  "flush table ip feint_nat\n"
                  "add chain ip feint_nat prerouting { type nat hook prerouting priority -100 ; }\n"
                  "add rule ip feint_nat prerouting tcp dport != { %s } redirect to :%d\n") % (skip, config.REDIRECT_PORT)
        try:
            subprocess.run(["nft", "-f", "-"], input=script.encode(), check=True, capture_output=True, timeout=5)
            print("redirect: nft nat rule installed (all tcp except { %s } -> :%d)" % (skip, config.REDIRECT_PORT))
        except Exception as e:
            print("redirect: failed to install nat rule (%s)" % str(e)[:120])
    else:
        try:
            subprocess.run(["nft", "delete", "table", "ip", "feint_nat"], check=False, capture_output=True, timeout=5)
        except Exception:
            pass


_UPDATING = False


def self_update(unit):
    def run():
        try:
            subprocess.run(["git", "-C", config.REPO_DIR, "fetch", "origin"], timeout=120)
            subprocess.run(["git", "-C", config.REPO_DIR, "reset", "--hard", "origin/main"], timeout=60)
        except Exception as e:
            print("self-update pull failed: %s" % str(e)[:120])
        try:
            subprocess.Popen(["systemctl", "restart", unit])
        except Exception as e:
            print("self-update restart failed: %s" % str(e)[:120])
    threading.Thread(target=run, daemon=True).start()


def apply_directive(llm):
    global _UPDATING
    decoy.apply_directive_fields(llm)
    if isinstance(llm, dict) and "drops" in llm:
        want = set(llm.get("drops") or [])
        with LOCK:
            have = set(DROPPED)
        for ip in want - have:
            drop_ip(ip)
        for ip in have - want:
            undrop_ip(ip)
    if isinstance(llm, dict) and llm.get("update") and not _UPDATING:
        _UPDATING = True
        print("update directive received, pulling and restarting")
        self_update("feint-edge")


def forwarder():
    url = config.HUB + "/_t0/ingest"
    while True:
        batch = []
        try:
            batch.append(events.FORWARD_Q.get(timeout=15))
        except Exception:
            pass
        if batch:
            deadline = time.time() + 1.0
            while len(batch) < 100 and time.time() < deadline:
                try:
                    batch.append(events.FORWARD_Q.get(timeout=0.3))
                except Exception:
                    break
        payload = json.dumps({"node": config.NODE, "ver": config.VER, "events": batch}).encode()
        try:
            req = urllib.request.Request(url, data=payload, method="POST",
                                         headers={"Content-Type": "application/json", "X-T0-Token": config.INGEST_TOKEN,
                                                  "X-T0-Node": config.NODE, "User-Agent": "feint-edge/1.0"})
            resp = urllib.request.urlopen(req, timeout=10).read()
            try:
                apply_directive(json.loads(resp or b"{}").get("llm"))
            except Exception:
                pass
        except Exception as e:
            print("forward to hub failed (%d events): %s" % (len(batch), str(e)[:120]))
            time.sleep(2)


def main():
    if not config.HUB:
        print("FEINT_HUB is not set. an edge must point at a hub. exiting.")
        raise SystemExit(2)
    mode = config.CAPTURE if config.CAPTURE in ("ports", "dynamic", "redirect") else "ports"
    print("feint-edge node=%s -> hub=%s capture=%s sniff=%s nft=%s llm=%s" % (
        config.NODE, config.HUB, mode, config.SNIFF, config.NFT,
        "remote" if config.LLM_REMOTE else ("local" if config.LLM_ON else "off")))

    if mode == "redirect":
        if config.REDIRECT_MANAGE:
            nat_rule(add=True)
            atexit.register(nat_rule, add=False)
        threading.Thread(target=redirect_listener, daemon=True).start()
        if config.SNIFF:
            threading.Thread(target=sniffer, daemon=True).start()
            threading.Thread(target=pkt_reporter, daemon=True).start()
    elif mode == "dynamic":
        for p in config.DECOY_PORTS:
            threading.Thread(target=static_listener, args=(p,), daemon=True).start()
        if not config.SNIFF:
            print("capture=dynamic needs the sniffer; starting it anyway")
        threading.Thread(target=sniffer, daemon=True).start()
        threading.Thread(target=pkt_reporter, daemon=True).start()
    else:
        for p in config.DECOY_PORTS:
            threading.Thread(target=static_listener, args=(p,), daemon=True).start()
        if config.SNIFF:
            threading.Thread(target=sniffer, daemon=True).start()
            threading.Thread(target=pkt_reporter, daemon=True).start()

    if config.TLS_PORTS:
        ctx = build_tls_ctx()
        if ctx is not None:
            for p in config.TLS_PORTS:
                threading.Thread(target=tls_listener, args=(p, ctx), daemon=True).start()

    threading.Thread(target=forwarder, daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
