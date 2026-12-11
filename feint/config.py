import os
import socket
import hashlib

_CONF = {}


def _load_conf_file():
    path = os.environ.get("FEINT_CONF") or os.environ.get("T0_CONF") or "/etc/feint/feint.conf"
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                _CONF[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass


_load_conf_file()


def get(name, default=None, *aliases):
    for key in (name,) + aliases:
        if key in os.environ:
            return os.environ[key]
        if key in _CONF:
            return _CONF[key]
    return default


def flag(name, default="0", *aliases):
    return get(name, default, *aliases) not in ("0", "", "false", "no", "off")


def intval(name, default, *aliases):
    try:
        return int(get(name, str(default), *aliases))
    except Exception:
        return default


def ports(name, default, *aliases):
    return [int(p) for p in get(name, default, *aliases).split(",") if p.strip()]


ROLE = get("FEINT_ROLE", "hub", "T0_ROLE").lower()
NODE = get("FEINT_NODE", "", "T0_NODE") or socket.gethostname()[:24] or "node"
TOKEN = get("FEINT_TOKEN", "", "T0_TOKEN") or hashlib.sha1(os.urandom(16)).hexdigest()[:16]
INGEST_TOKEN = get("FEINT_INGEST_TOKEN", "", "T0_INGEST_TOKEN") or TOKEN
HUB = get("FEINT_HUB", "", "T0_HUB").rstrip("/")

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git_rev():
    import subprocess
    try:
        rev = subprocess.run(["git", "-C", REPO_DIR, "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5).stdout.strip()
        when = subprocess.run(["git", "-C", REPO_DIR, "log", "-1", "--format=%cd", "--date=format:%Y-%m-%d %H:%M"],
                              capture_output=True, text=True, timeout=5).stdout.strip()
        return ("%s %s" % (rev, when)).strip() if rev else "unknown"
    except Exception:
        return "unknown"


VER = git_rev()

PORT = intval("FEINT_PORT", 80, "T0_PORT")
DECOY_PORTS = ports("FEINT_DECOY_PORTS", "21,23,25,110,143,2323,3306,5432,6379,6667,9200,27017,3389,8080,8888", "T0_DECOY_PORTS")
DNS_PORT = intval("FEINT_DNS_PORT", 53, "T0_DNS_PORT")
SNIFF = flag("FEINT_SNIFF", "1", "T0_SNIFF")
TARPIT = flag("FEINT_TARPIT", "1", "T0_TARPIT")

DATA_DIR = get("FEINT_DATA_DIR", "/var/lib/feint", "T0_DATA_DIR")
LOGFILE = get("FEINT_LOG", "", "T0_LOG") or os.path.join(DATA_DIR, "requests.jsonl")
_logdir = os.path.dirname(LOGFILE) or DATA_DIR

NFT = flag("FEINT_NFT", "0", "T0_NFT")
NFT_SET = get("FEINT_NFT_SET", "feint_block", "T0_NFT_SET")

# firewall log sources (optional, hub ids bridge)
AUTHLOG = get("FEINT_AUTHLOG", "", "T0_AUTHLOG") or next(
    (p for p in ("/var/log/secure", "/var/log/auth.log") if os.path.exists(p)), "")
KERNLOG = get("FEINT_KERNLOG", "", "T0_KERNLOG")
ZEEK_LOG = get("FEINT_ZEEK_LOG", "", "T0_ZEEK_LOG")
SURICATA_EVE = get("FEINT_SURICATA_EVE", "", "T0_SURICATA_EVE")

# state files
CANARY_REG_FILE = get("FEINT_CANARY_REG", "", "T0_CANARY_REG") or os.path.join(_logdir, "canary_reg.json")
CANARY_PROV_FILE = get("FEINT_CANARY_PROV", "", "T0_CANARY_PROV") or os.path.join(_logdir, "canary_prov.json")
NODE_META_FILE = get("FEINT_NODE_META", "", "T0_NODE_META") or os.path.join(_logdir, "node_meta.json")
INTRUSION_CFG_FILE = get("FEINT_INTRUSION_CFG", "", "T0_INTRUSION_CFG") or os.path.join(_logdir, "intrusion_cfg.json")
CONFIG_FILE = get("FEINT_AUTOQ_CFG", "", "T0_CONFIG") or os.path.join(_logdir, "autoq.json")
ASN_CACHE_FILE = get("FEINT_ASN_CACHE", "", "T0_ASN_CACHE") or os.path.join(_logdir, "asn_cache.json")
LLM_CFG_FILE = get("FEINT_LLM_CFG", "", "T0_LLM_CFG") or os.path.join(_logdir, "llm_cfg.json")
LLM_TOK_FILE = get("FEINT_LLM_TOKS", "", "T0_LLM_TOKS") or os.path.join(_logdir, "llm_toks.json")

# llm decoys
LLM_ON = flag("FEINT_LLM", "0", "T0_LLM")
LLM_MODEL = get("FEINT_LLM_MODEL", "gpt-6-luna", "OPENAI_MODEL")
LLM_MAX_TURNS = intval("FEINT_LLM_TURNS", 14, "T0_LLM_TURNS")
LLM_SESSION_SECS = intval("FEINT_LLM_SECS", 150, "T0_LLM_SECS")
LLM_CONC = intval("FEINT_LLM_CONCURRENCY", 4, "T0_LLM_CONCURRENCY")
LLM_LOCAL = flag("FEINT_LLM_LOCAL", "0", "T0_LLM_LOCAL")
LLM_SERVICES = set((get("FEINT_LLM_SERVICES", "", "T0_LLM_SERVICES") or
                    "telnet,telnet-iot,ftp,smtp,pop3,imap,redis,postgres,mysql,mongodb,elasticsearch,memcached,tcp").split(","))
LLM_REMOTE = bool(HUB) and not os.environ.get("OPENAI_API_KEY") and not LLM_LOCAL

# decoy capture mode (edge):
#   ports    listen only on DECOY_PORTS (explicit list)
#   dynamic  the sniffer binds a listener on any probed port on demand (no nat,
#            catches the scanner's follow-up pass; needs SNIFF + root/CAP_NET_RAW)
#   redirect one handler socket; an nft nat rule sends all other ports to it, so
#            every port is live and every touch is a full session (needs nat + root)
CAPTURE = get("FEINT_CAPTURE", "ports", "T0_CAPTURE").lower()
REDIRECT_PORT = intval("FEINT_REDIRECT_PORT", 60000, "T0_REDIRECT_PORT")
REDIRECT_MANAGE = flag("FEINT_REDIRECT_MANAGE", "0", "T0_REDIRECT_MANAGE")
DYNAMIC_TTL = intval("FEINT_DYNAMIC_TTL", 600, "T0_DYNAMIC_TTL")
DYNAMIC_MAX = intval("FEINT_DYNAMIC_MAX", 200, "T0_DYNAMIC_MAX")
# ports the catch-all must never touch: your real admin services. 22 is reserved
# by default so a real sshd stays reachable. if this box has no real ssh and you
# want the honeypot to emulate port 22, remove 22 here.
RESERVED_PORTS = ports("FEINT_RESERVED_PORTS", "22", "T0_RESERVED_PORTS")


def _svc_overrides():
    out = {}
    for item in get("FEINT_SVC_MAP", "", "T0_SVC_MAP").split(","):
        if ":" in item:
            p, s = item.split(":", 1)
            try:
                out[int(p.strip())] = s.strip().lower()[:24]
            except Exception:
                pass
    return out


SVC_OVERRIDES = _svc_overrides()

# tls termination: these ports get an ssl-wrapped listener (self-signed cert),
# and the decrypted stream (usually http) is handled normally.
TLS_PORTS = ports("FEINT_TLS_PORTS", "443,8443", "T0_TLS_PORTS")
CERT_FILE = get("FEINT_CERT", "", "T0_CERT") or (DATA_DIR + "/feint.crt")
KEY_FILE = get("FEINT_KEY", "", "T0_KEY") or (DATA_DIR + "/feint.key")

# decoy connection strings handed to attackers point at these reachable decoy hosts
LURE_HOSTS = [h.strip() for h in get("FEINT_LURE_HOSTS", "", "T0_LURE_HOSTS").split(",") if h.strip()]

# the fake company the honeypot presents to attackers. a persona, not your brand. set your own.
DECOY_COMPANY = get("FEINT_DECOY_COMPANY", "Northwind Data")
DECOY_DOMAIN = get("FEINT_DECOY_DOMAIN", "northwind-data.example")
DECOY_PRODUCT = get("FEINT_DECOY_PRODUCT", DECOY_COMPANY + " Platform")
DECOY_SECURITY_EMAIL = get("FEINT_DECOY_SECURITY_EMAIL", "security@" + DECOY_DOMAIN)

# real project identity (branding for the console + landing site the hub serves)
BRAND = "Feint"
BRAND_DOMAIN = get("FEINT_BRAND_DOMAIN", "feintsec.com")
REPO = get("FEINT_REPO", "github.com/feintsec/feint")
WEB_DIR = get("FEINT_WEB_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web"))

RATE = 3e-6
