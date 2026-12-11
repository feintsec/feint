import os
import re
import sys
import json
import html
import argparse
from datetime import datetime, timezone
from collections import Counter, defaultdict

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def default_log():
    base = os.environ.get("FEINT_DATA_DIR", "/var/lib/feint")
    return os.environ.get("FEINT_LOG", "") or os.path.join(base, "requests.jsonl")


def load(path, since_hours):
    out = []
    cutoff = None
    if since_hours:
        cutoff = datetime.now(timezone.utc).timestamp() - since_hours * 3600
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if cutoff and num(e.get("ts")) < cutoff:
                    continue
                out.append(e)
    except FileNotFoundError:
        sys.stderr.write("log not found: %s\n" % path)
    return out


def num(v):
    try:
        return float(v)
    except Exception:
        return 0.0


def ts_fmt(ts):
    ts = num(ts)
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def esc(s):
    return html.escape(str(s))


def render(tpl, d):
    for k, v in d.items():
        tpl = tpl.replace("{{%s}}" % k.upper(), v)
    return tpl


def aggregate(events):
    a = {
        "n": len(events), "kinds": Counter(), "sources": Counter(), "nodes": Counter(),
        "svc": Counter(), "creds": Counter(), "c2": defaultdict(lambda: {"urls": set(), "cmds": set(), "payloads": set(),
                                                                          "srcs": set(), "first": None, "last": None, "n": 0}),
        "intr": [], "intr_sev": Counter(), "intr_type": Counter(), "loaders": 0, "canary": [],
        "urls": set(), "domains": set(), "ips": set(), "first": None, "last": None, "hours": Counter(),
    }
    for e in events:
        k = e.get("kind", "?")
        a["kinds"][k] += 1
        ts = num(e.get("ts"))
        if ts:
            a["first"] = ts if a["first"] is None else min(a["first"], ts)
            a["last"] = ts if a["last"] is None else max(a["last"], ts)
            a["hours"][datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:00Z")] += 1
        ip = e.get("ip")
        if ip:
            a["sources"][ip] += 1
            a["ips"].add(ip)
        if e.get("node"):
            a["nodes"][e["node"]] += 1
        if k in ("decoy", "ssh"):
            if e.get("svc"):
                a["svc"][e["svc"]] += 1
            for c in (e.get("creds") or []):
                c = str(c).strip()
                if c:
                    a["creds"][c[:80]] += 1
        if k == "loader":
            a["loaders"] += 1
            for h in (e.get("hosts") or []):
                rec = a["c2"][str(h)[:120]]
                rec["n"] += 1
                if ip:
                    rec["srcs"].add(ip)
                rec["first"] = ts if rec["first"] is None else min(rec["first"], ts)
                rec["last"] = ts if rec["last"] is None else max(rec["last"], ts)
                for u in (e.get("urls") or []):
                    rec["urls"].add(str(u)[:200])
                if e.get("cmd"):
                    rec["cmds"].add(str(e["cmd"])[:200])
                for p in (e.get("payloads") or []):
                    rec["payloads"].add(str(p)[:200])
                if IP_RE.match(str(h)):
                    a["ips"].add(str(h))
                else:
                    a["domains"].add(str(h))
            for u in (e.get("urls") or []):
                a["urls"].add(str(u)[:200])
        if k == "exploit":
            for u in (e.get("ioc_urls") or []):
                a["urls"].add(str(u)[:200])
            for i in (e.get("ioc_ips") or []):
                a["ips"].add(str(i))
        if k == "intrusion":
            a["intr"].append(e)
            a["intr_sev"][e.get("sev", "?")] += 1
            d = str(e.get("detail", "")).lower()
            t = "port scan" if "scan" in d else ("host sweep" if "sweep" in d else ("brute force" if "brute" in d else "other"))
            a["intr_type"][t] += 1
        if k == "canary":
            a["canary"].append(e)
    return a


def bar(n, mx, width=40):
    if mx <= 0:
        return ""
    return "█" * max(1, round(n / mx * width))


def table(caption, headers, rows, empty="No records for this reporting period."):
    h = "".join("<th>%s</th>" % esc(x) for x in headers)
    if rows:
        body = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % c for c in r) for r in rows)
    else:
        body = '<tr><td class="empty" colspan="%d">%s</td></tr>' % (len(headers), esc(empty))
    return '<table><caption>%s</caption><thead><tr>%s</tr></thead><tbody>%s</tbody></table>' % (esc(caption), h, body)


def build(a, log_path):
    now = datetime.now(timezone.utc)
    docnum = "FEINT-TM-%s" % now.strftime("%Y%m%d-%H%M")
    period = "%s  to  %s" % (ts_fmt(a["first"]), ts_fmt(a["last"]))
    n_src = len(a["sources"])
    n_c2 = len(a["c2"])
    abstract = (
        "This memorandum summarizes activity recorded by the feint deception grid over the stated "
        "reporting period. A total of %d sensor events were ingested from %d distinct source addresses. "
        "%d command-and-control endpoints were harvested from decoy interactions, and %d credential pairs "
        "were observed. Findings and indicators of compromise are enumerated in Sections 1 through 8 and "
        "Appendix A." % (a["n"], n_src, n_c2, len(a["creds"]))
    ) if a["n"] else "No sensor events were recorded for the stated reporting period."

    s1 = table("Table 1. Summary of operations.", ["Metric", "Value"], [
        ["Sensor events ingested", a["n"]],
        ["Distinct source addresses", n_src],
        ["Sensor nodes reporting", len(a["nodes"])],
        ["Decoy / shell sessions", a["kinds"].get("decoy", 0) + a["kinds"].get("ssh", 0)],
        ["Loader chains captured", a["loaders"]],
        ["C2 endpoints harvested", n_c2],
        ["Credential pairs observed", len(a["creds"])],
        ["Reconnaissance events", a["kinds"].get("intrusion", 0)],
        ["Cross-layer canary reuse", len(a["canary"])],
    ])

    s2 = table("Table 2. Threat sources, ranked by event volume (top 20).",
               ["Rank", "Source address", "Events", "Nodes engaged"],
               [[i + 1, "<span class=m>%s</span>" % esc(ip), n,
                 esc(", ".join(sorted({e.get("node", "") for e in a["intr"] if e.get("ip") == ip})) or "-")]
                for i, (ip, n) in enumerate(a["sources"].most_common(20))])

    c2rows = []
    for host, r in sorted(a["c2"].items(), key=lambda kv: -kv[1]["n"]):
        kind = "IPv4" if IP_RE.match(host) else "domain"
        cmd = sorted(r["cmds"])[0] if r["cmds"] else (sorted(r["urls"])[0] if r["urls"] else "")
        c2rows.append(["<span class=m>%s</span>" % esc(host), kind, r["n"], len(r["srcs"]),
                       ts_fmt(r["first"]), "<span class=m>%s</span>" % esc(cmd[:90])])
    s3 = table("Table 3. Command-and-control infrastructure harvested from decoys.",
               ["Endpoint", "Type", "Hits", "Src", "First seen", "Representative command"], c2rows,
               empty="No C2 infrastructure harvested.")

    s4 = table("Table 4. Credentials observed at decoys, ranked by frequency (top 25).",
               ["Rank", "Credential (user / pass or token)", "Attempts"],
               [[i + 1, "<span class=m>%s</span>" % esc(c), n] for i, (c, n) in enumerate(a["creds"].most_common(25))],
               empty="No credentials captured.")

    s5 = table("Table 5. Reconnaissance and intrusion events (most recent 30).",
               ["Time", "Source", "Severity", "Detail", "Node"],
               [[ts_fmt(e.get("ts")), "<span class=m>%s</span>" % esc(e.get("ip", "-")),
                 esc(str(e.get("sev", "-")).upper()), esc(e.get("detail", "")), esc(e.get("node", "-"))]
                for e in sorted(a["intr"], key=lambda x: num(x.get("ts")), reverse=True)[:30]],
               empty="No reconnaissance events recorded.")

    s6 = table("Table 6. Service engagement by decoy protocol.",
               ["Protocol / service", "Sessions"],
               [[esc(s), n] for s, n in a["svc"].most_common()], empty="No decoy sessions recorded.")

    s7 = table("Table 7. Sensor node activity.",
               ["Node", "Events"], [[esc(n), c] for n, c in a["nodes"].most_common()],
               empty="No node telemetry recorded.")

    hrs = sorted(a["hours"].items())
    mx = max([c for _, c in hrs], default=0)
    s8 = table("Table 8. Activity distribution by hour (UTC).",
               ["Hour", "Events", "Distribution"],
               [[esc(h), c, "<span class=m>%s</span>" % bar(c, mx)] for h, c in hrs],
               empty="No timed events recorded.")

    def ioc_block(title, items):
        if not items:
            return "<h4>%s</h4><p class=empty>None.</p>" % esc(title)
        li = "".join("<li>%s</li>" % esc(x) for x in sorted(items))
        return "<h4>%s</h4><ul class=ioc>%s</ul>" % (esc(title), li)

    appendix = (ioc_block("A.1  Source and C2 IPv4 addresses", a["ips"])
                + ioc_block("A.2  Domains", a["domains"])
                + ioc_block("A.3  URLs", a["urls"]))

    seal = ('<svg class=seal viewBox="0 0 120 120" aria-hidden="true">'
            '<circle cx="60" cy="60" r="56" fill="none" stroke="#000" stroke-width="1.5"/>'
            '<circle cx="60" cy="60" r="46" fill="none" stroke="#000" stroke-width="0.6"/>'
            '<path d="M60 26 L74 50 L60 44 L46 50 Z" fill="#000"/>'
            '<path d="M60 94 L46 70 L60 76 L74 70 Z" fill="none" stroke="#000" stroke-width="1"/>'
            '<text x="60" y="63" text-anchor="middle" font-size="11" letter-spacing="2" font-family="monospace">FEINT</text>'
            '<text x="60" y="108" text-anchor="middle" font-size="6.5" letter-spacing="1.5" font-family="monospace">DECEPTION OPS</text>'
            '</svg>')

    sec = lambda num, name, body: '<section><h2><span class=num>%s</span>%s</h2>%s</section>' % (num, esc(name), body)

    return render(TEMPLATE, {
        "docnum": esc(docnum),
        "generated": esc(now.strftime("%Y-%m-%d %H:%M:%SZ")),
        "period": esc(period),
        "source": esc(log_path),
        "seal": seal,
        "abstract": esc(abstract),
        "body": "\n".join([
            sec("1.0", "SUMMARY OF OPERATIONS", s1),
            sec("2.0", "THREAT SOURCES", s2),
            sec("3.0", "COMMAND-AND-CONTROL INFRASTRUCTURE", s3),
            sec("4.0", "CREDENTIAL HARVEST", s4),
            sec("5.0", "RECONNAISSANCE AND INTRUSION", s5),
            sec("6.0", "SERVICE ENGAGEMENT", s6),
            sec("7.0", "SENSOR NODE ACTIVITY", s7),
            sec("8.0", "ACTIVITY TIMELINE", s8),
            '<section><h2><span class=num>A</span>APPENDIX A: INDICATORS OF COMPROMISE</h2>%s</section>' % appendix,
        ]),
    })


TEMPLATE = """<!doctype html>
<html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>{{DOCNUM}}</title>
<style>
:root{--ink:#000;--paper:#fff;--rule:#000;--mut:#555;--hair:#bbb}
*{box-sizing:border-box}
html{background:#d8d8d8}
body{margin:0;color:var(--ink);font-family:"Times New Roman",Georgia,serif;font-size:11pt;line-height:1.45}
.page{max-width:8.5in;margin:18px auto;background:var(--paper);padding:0.75in 0.85in;border:1px solid #999}
.classif{text-align:center;font-family:monospace;font-size:9pt;letter-spacing:2px;border-top:2px solid #000;border-bottom:2px solid #000;padding:3px 0;margin-bottom:14px}
header.doc{display:grid;grid-template-columns:90px 1fr;gap:14px;border-bottom:2px solid #000;padding-bottom:12px}
.seal{width:84px;height:84px}
.masthead .org{font-family:monospace;font-size:9pt;letter-spacing:3px}
.masthead h1{font-size:18pt;margin:4px 0 2px;letter-spacing:.5px}
.masthead .sub{font-style:italic;color:var(--mut)}
.ctrl{width:100%;border-collapse:collapse;font-family:monospace;font-size:8.5pt;margin:10px 0 0}
.ctrl td{border:1px solid #000;padding:3px 6px;vertical-align:top}
.ctrl td.k{background:#eee;font-weight:bold;white-space:nowrap;letter-spacing:1px}
.abstract{border:1px solid #000;padding:10px 12px;margin:16px 0}
.abstract .lbl{font-family:monospace;font-size:8.5pt;letter-spacing:2px;font-weight:bold;display:block;margin-bottom:4px}
section{margin:18px 0}
h2{font-family:monospace;font-size:11pt;letter-spacing:1px;border-bottom:1px solid #000;padding-bottom:3px;margin:0 0 10px}
h2 .num{display:inline-block;min-width:34px}
h4{font-family:monospace;font-size:9.5pt;letter-spacing:1px;margin:12px 0 4px}
table{width:100%;border-collapse:collapse;margin:6px 0 4px;font-size:9.5pt}
caption{caption-side:top;text-align:left;font-family:monospace;font-size:8.5pt;color:var(--mut);padding:2px 0 5px;letter-spacing:.5px}
th,td{border:1px solid #000;padding:3px 7px;text-align:left;vertical-align:top}
thead th{background:#eaeaea;font-family:monospace;font-size:8.5pt;letter-spacing:1px;text-transform:uppercase}
tbody tr:nth-child(even) td{background:#f4f4f4}
td.empty{color:var(--mut);font-style:italic;text-align:center}
.m{font-family:monospace;font-size:9pt}
ul.ioc{columns:2;font-family:monospace;font-size:9pt;margin:4px 0;padding-left:18px}
ul.ioc li{break-inside:avoid}
p.empty{color:var(--mut);font-style:italic;font-family:monospace;font-size:9pt}
footer{border-top:2px solid #000;margin-top:22px;padding-top:8px;font-family:monospace;font-size:8pt;letter-spacing:1px;color:var(--mut);display:flex;justify-content:space-between}
@media print{html{background:#fff}.page{border:none;margin:0;max-width:none}}
</style></head>
<body><div class=page>
<div class=classif>UNCLASSIFIED // FOR INTERNAL USE ONLY</div>
<header class=doc>
{{SEAL}}
<div class=masthead>
<div class=org>FEINT DECEPTION GRID &middot; TECHNICAL MEMORANDUM</div>
<h1>Deception Grid Operations Report</h1>
<div class=sub>Automated summary of honeypot sensor telemetry</div>
</div>
</header>
<table class=ctrl>
<tr><td class=k>DOCUMENT NO.</td><td>{{DOCNUM}}</td><td class=k>GENERATED</td><td>{{GENERATED}}</td></tr>
<tr><td class=k>REPORTING PERIOD</td><td>{{PERIOD}}</td><td class=k>REVISION</td><td>1.0</td></tr>
<tr><td class=k>DATA SOURCE</td><td colspan=3 class=m>{{SOURCE}}</td></tr>
</table>
<div class=abstract><span class=lbl>ABSTRACT</span>{{ABSTRACT}}</div>
{{BODY}}
<footer><span>{{DOCNUM}}</span><span>UNCLASSIFIED // FOR INTERNAL USE ONLY</span><span>END OF REPORT</span></footer>
</div></body></html>
"""


def main():
    ap = argparse.ArgumentParser(description="generate an html operations report from the feint event log")
    ap.add_argument("--log", default=default_log(), help="path to requests.jsonl")
    ap.add_argument("--out", default="", help="output html path")
    ap.add_argument("--hours", type=float, default=0, help="only include the last N hours")
    args = ap.parse_args()

    events = load(args.log, args.hours)
    a = aggregate(events)
    doc = build(a, args.log)

    out = args.out or ("feint_report_%s.html" % datetime.now(timezone.utc).strftime("%Y%m%d-%H%M"))
    with open(out, "w") as f:
        f.write(doc)
    sys.stderr.write("wrote %s (%d events)\n" % (out, a["n"]))
    print(out)


if __name__ == "__main__":
    main()
