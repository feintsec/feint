# feint

a honeypot fleet that holds a conversation. edges expose fake services and
forward what they see to a central hub. the hub correlates events across layers
and across boxes, serves a live console, and holds the only model key.

mostly standard-library python. the hub uses `openai` for the llm personas, and
edges use `paramiko` for the ssh decoy. both are isolated in a venv by the
installer, and both are optional: without them the hub falls back to canned
replies and ssh just banner-grabs. there is nothing to compile.

## hub vs edge

the code splits into two roles that run from the same package.

the **edge** is lightweight and keyless. it runs the decoys, sniffs packets,
detects scans and loader/c2 activity, and forwards every event to the hub over
https. it enforces firewall drops the hub tells it to apply. it holds no model
key. run it on every box you want exposed.

the **hub** is the brain. it ingests events from every edge, links app-layer
canaries (leaked creds, tokens) to network-layer reuse, deduplicates c2 across
the fleet, serves the console at `/_t0/`, serves the fake corporate web maze,
and holds the openai key. run one of these somewhere your edges can reach over
443.

llm personas route through the hub: an edge forwards the transcript, the hub
calls the model, the reply comes back. so the key lives in one place and the
fleet shares one budget and one switch. the real protocol handlers (below) run
entirely on the edge with no model call.

## services

some ports get real, deterministic protocol handlers. no model, no latency,
they run on the keyless edge:

- **ssh** (22, via paramiko): accepts any login, captures the plaintext
  username and password, then drops to a busybox shell.
- **redis** (6379): real RESP. captures AUTH creds, and harvests the c2 from
  `SLAVEOF` / `REPLICAOF` / `MODULE LOAD` (the redis rce path).
- **mysql** (3306): real handshake, accepts any login, captures the username
  and every query, answers version / user / show-databases.
- **irc** (6667): completes registration, logs the nick and the channel the bot
  joins.
- **http / https** (8080, 443): reads the whole request, answers as a server.

everything else text-based (telnet, ftp, smtp, and so on) uses an llm persona.
the llm never runs attacker input: the parts that matter are hardcoded (busybox
applet checks, the mirai unlock sequence), anything pulling a payload has its c2
harvested instead of fetched, and any reply that would reveal the decoy is
dropped. binary protocols with no handler (mongodb, postgres, rdp, vnc, smb) are
logged and dropped rather than guessed at, and binary junk on any port is never
fed to the model.

which service a port maps to comes from the built-in map, extendable with
`FEINT_SVC_MAP` (`"8081:http-alt,1883:tcp"`).

## layout

```
feint/
  feint/
    config.py      central config: env + /etc/feint/feint.conf
    detect.py      shared detection (regexes, loader sigs, canned shell, guards)
    prompts.py     llm personas
    llm.py         the llm call layer (edge -> hub, or hub -> openai)
    events.py      event sink: the queue + record helpers the edge forwards
    handlers.py    real protocol handlers: ssh, redis, mysql, irc
    decoy.py       service dispatch, llm session, per-port capture
    edge.py        the edge: listeners, tls, sniffer, forwarder     (-m feint.edge)
    hub.py         the hub: ingest, correlate, console, web maze     (-m feint.hub)
    gen.py         fake corporate site generator (hub only)
  web/
    console.html   the operator console
    (site/)        optional: drop an index.html here to serve at /_t0/site.
                   the feintsec.com marketing site is not shipped in the repo.
  systemd/         feint-hub.service, feint-edge.service
  install.sh       role-based installer (hub|edge)
  feint.example.conf
```

the edge never imports `hub` or `gen`, so you can deploy the package to an edge
and it stays lean.

## capture modes

a passive sniffer sees a copy of every packet, but the kernel owns the
connection. a syn to a port with no listener gets a kernel rst before any code
runs, so a scan is only ever logged as a scan. to capture a session you need a
listener in place at connect time. `FEINT_CAPTURE` picks how:

- `ports` (default): listen only on `FEINT_DECOY_PORTS`, the explicit list.
- `dynamic`: the sniffer binds a listener on any probed port on demand, up to
  `FEINT_DYNAMIC_MAX`, held open for `FEINT_DYNAMIC_TTL` seconds of idle. you
  miss the first syn (already rst'd) but catch the scanner's follow-up pass. no
  nat rules, but needs the sniffer (root / `CAP_NET_RAW`).
- `redirect`: one handler socket on `FEINT_REDIRECT_PORT`. an nft nat rule sends
  all other inbound tcp to it; the handler reads the original destination port
  via `SO_ORIGINAL_DST` and picks the service from that. every port is live,
  every touch is a full session, one socket.

### redirect: the nat rule

set `FEINT_REDIRECT_MANAGE=1` and the edge installs and removes the rule itself
(needs root). or add it yourself:

```
nft add table ip feint_nat
nft add chain ip feint_nat prerouting '{ type nat hook prerouting priority -100 ; }'
nft add rule ip feint_nat prerouting tcp dport != { 22, 60000 } redirect to :60000
```

`FEINT_RESERVED_PORTS` is the exclusion set: your real admin services. `22` is
reserved by default so a real sshd stays reachable.

### tls (443)

`FEINT_TLS_PORTS` (default `443,8443`) get their own ssl-wrapped listener with a
self-signed cert generated on first boot. the decrypted stream (usually http) is
handled normally, so you capture the full https request. scanners don't check
the cert. these are bound separately and excluded from the redirect nat.

### ssh (22)

the ssh decoy is opt-in, because you manage the box over 22. to turn it on for a
box:

1. move your real sshd to another port (e.g. `Port 2200`), reload, and reconnect
   on it before going further.
2. set `FEINT_RESERVED_PORTS` to that new port, add `22` to `FEINT_DECOY_PORTS`,
   and `systemctl restart feint-edge`.

every login attempt on 22 then hands you the plaintext username and password.

## install

on each box, as root:

```
git clone https://github.com/feintsec/feint
cd feint
chmod +x install.sh

sudo ./install.sh hub     # or: sudo ./install.sh edge
```

the installer copies the code to `/opt/feint`, writes `/etc/feint/feint.conf`
from the example, sets up a venv (openai on the hub, paramiko on the edge),
installs the systemd unit, and starts it. if `python3-venv` is missing the
installer says so; install it (`apt install -y python3-venv`) and rerun.

then edit `/etc/feint/feint.conf` and restart:

- hub: set `FEINT_TOKEN` (shared secret) and `OPENAI_API_KEY`.
- edge: set `FEINT_HUB` to the hub url and the same `FEINT_TOKEN`.

```
sudo systemctl restart feint-hub      # or feint-edge
journalctl -u feint-hub -f            # watch it
```

open the console at `https://your-hub/_t0/` and authenticate with `FEINT_TOKEN`.

## run without systemd

from a checkout:

```
FEINT_TOKEN=secret OPENAI_API_KEY=sk-... python3 -m feint.hub
FEINT_ROLE=edge FEINT_HUB=https://your-hub FEINT_TOKEN=secret python3 -m feint.edge
```

## update

a deploy box is a disposable checkout. to update, re-clone and reinstall:

```
cd ~ && rm -rf feint && git clone https://github.com/feintsec/feint
cd feint && chmod +x install.sh
sudo ./install.sh edge && sudo systemctl restart feint-edge   # or hub
```

`/etc/feint/feint.conf` and the data dir live outside the checkout, so they
survive.

## config

every setting reads from the environment first, then `/etc/feint/feint.conf` (or
`$FEINT_CONF`). see `feint.example.conf` for the full list. the common ones:

- `FEINT_ROLE`: `hub` or `edge`
- `FEINT_TOKEN`: shared secret for the console and edge/hub ingest
- `FEINT_HUB`: on an edge, the hub base url
- `FEINT_PORT`: console/ingest port on the hub (default 80)
- `FEINT_DECOY_PORTS`: ports the decoys listen on
- `FEINT_CAPTURE`: `ports`, `dynamic`, or `redirect`
- `FEINT_REDIRECT_PORT` / `FEINT_REDIRECT_MANAGE`: redirect handler port, and
  whether the edge installs the nat rule itself
- `FEINT_RESERVED_PORTS`: ports the catch-all never touches (default `22`)
- `FEINT_TLS_PORTS`: ports that get tls termination (default `443,8443`)
- `OPENAI_API_KEY`: hub only, enables the llm personas
- `FEINT_DECOY_COMPANY` / `FEINT_DECOY_DOMAIN`: the persona the honeypot presents
  to attackers. set your own, and do not point it at your real domain.

older `T0_*` variable names are still accepted as a fallback.

## firewall drops

the hub decides which source ips to drop and pushes the drop set to every edge
in the ingest response. each edge reconciles its local nftables set to match, so
a block from the console applies fleet-wide. turn it on per edge with
`FEINT_NFT=1` and the set named by `FEINT_NFT_SET`.

## the decoy persona

the fake company the honeypot pretends to be is deliberately not feint. it is a
persona you choose per deployment via `FEINT_DECOY_COMPANY` and
`FEINT_DECOY_DOMAIN`. the default is a generic placeholder so a fresh install
never impersonates anything real. pick a plausible name that fits your
environment and leave your actual brand out of it.

## safety

the decoys fabricate output and never execute attacker input. shell interaction
is handled deterministically where it matters (busybox applet checks, probe
menus), binary input is never fed to the model, and any reply that would out the
decoy is dropped. edges hold no model key.

## license

mit. see [LICENSE](LICENSE).
