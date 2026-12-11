import re
import random

DL_RE = re.compile(r"\b(?:wget|curl|tftp|ftpget|ftpput)\b|busybox\s+(?:wget|ftpget|tftp)", re.I)
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s;|&)'\"\\]+", re.I)
FORB_RE = re.compile(r"for\s+\w+\s+in\s+([^;]+?);?\s*do", re.I)
LOADER_SIG = re.compile(r"chmod\s+777|/dev/null\s+2>&1|tftp\s+-[gr]|busybox\s+wget|\bmain_arm|\.x\b|cd\s+/tmp", re.I)


def detect_loader(line):
    if not DL_RE.search(line):
        return None
    urls = URL_RE.findall(line)
    if not (urls or LOADER_SIG.search(line)):
        return None
    hosts = set()
    for u in urls:
        m = re.match(r"\w+://([^/:\s]+)", u)
        if m:
            hosts.add(m.group(1))
    for m in re.finditer(r"tftp[^\n]*?\s((?:[a-z0-9][a-z0-9.\-]+\.[a-z]{2,})|(?:\d{1,3}(?:\.\d{1,3}){3}))", line, re.I):
        hosts.add(m.group(1))
    payloads = set()
    for u in urls:
        p = u.rsplit("/", 1)[-1]
        if p and "$" not in p:
            payloads.add(p[:40])
    fm = FORB_RE.search(line)
    if fm:
        for tok in fm.group(1).split():
            if re.match(r"[\w.\-]+$", tok):
                payloads.add(tok[:40])
    return {"urls": sorted(set(urls))[:8], "hosts": sorted(hosts)[:8],
            "payloads": sorted(payloads)[:12], "cmd": line[:400]}


BB_BANNER = ("BusyBox v1.30.1 (2019-01-15 12:34:56 UTC) multi-call binary.\n"
             "Usage: busybox [function [arguments]...]\n"
             "   or: busybox --list")
BB_APPLETS = {"ls", "cat", "echo", "cp", "rm", "mv", "ps", "kill", "wget", "tftp", "chmod", "sh",
              "sleep", "mount", "free", "ifconfig", "netstat", "cut", "grep", "sed", "dd", "nc", "ash",
              "pwd", "id", "uname", "whoami", "head", "tail", "ln", "mkdir", "touch", "which"}
PROBE_SHELLS = {"enable", "system", "shell", "linuxshell", "sh", "/bin/sh", "ash", "/bin/busybox sh"}


def shell_canned(line):
    cmd = line.strip()
    low = cmd.lower()
    m = re.match(r"(?:/bin/)?busybox\s*(\S*)\s*$", cmd)
    if m is not None and re.match(r"(?:/bin/)?busybox\b", cmd):
        applet = m.group(1)
        if not applet:
            return BB_BANNER
        if applet.lower() in BB_APPLETS:
            return None
        return "%s: applet not found" % applet
    if low in PROBE_SHELLS:
        return ""
    if low in ("exit", "quit", "logout"):
        return "__CLOSE__"
    return None


def loader_fake_output(line):
    if line.rstrip().endswith("&"):
        return "[1] %d" % random.randint(1180, 29997)
    return ""


def llm_fallback(svc, line):
    printable = sum(1 for c in line if 32 <= ord(c) < 127)
    binary = len(line) > 0 and printable / max(1, len(line)) < 0.7
    if svc in ("telnet", "telnet-iot"):
        return "sh: %s: not found" % (line.split()[0] if line.split() and not binary else "")
    if svc == "redis":
        return "-ERR unknown command" if binary else "+OK"
    if svc == "ftp":
        return "500 Unknown command."
    if svc == "smtp":
        return "500 5.5.2 Error: command not recognized"
    if svc == "imap":
        tag = line.split()[0] if line.split() and not binary else "*"
        return "%s BAD Command not recognized" % tag[:16]
    if svc == "pop3":
        return "-ERR unknown command"
    if svc in ("postgres", "mysql", "mssql", "oracle"):
        return "ERROR:  syntax error at or near input"
    if svc in ("mongodb", "elasticsearch", "memcached"):
        return "ERROR"
    return "" if binary else "ERROR: command not recognized"
