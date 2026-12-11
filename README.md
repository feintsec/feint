# feint

a honeypot fleet that holds a conversation. edges expose fake services and
forward what they see to a central hub. the hub correlates events across
layers and across boxes, serves a live console, and holds the only model key.

pure-stdlib python. the hub needs `openai` only if you turn on the llm decoys;
nothing else is required and there is nothing to build.

## hub vs edge

the code splits into two roles that run from the same package.

the **edge** is lightweight and keyless. it runs the tcp decoys, sniffs
packets, detects scans and loader/c2 activity, and forwards every event to the
hub over https. it enforces firewall drops the hub tells it to apply. it holds
no secrets and no model key. run it on every box you want exposed.

the **hub** is the brain. it ingests events from every edge, links app-layer
canaries (leaked creds, tokens) to network-layer reuse, deduplicates c2 across
the fleet, serves the console at `/_t0/`, serves the fake corporate web maze,
and holds the openai key. run one of these somewhere your edges can reach over
443.

llm decoys route through the hub: an edge forwards the attacker transcript, the
hub calls the model, the reply comes back. so the key lives in exactly one
place and the fleet shares one usage budget and one switch.

## layout

```
feint/
  feint/
    config.py      central config: env + /etc/feint/feint.conf
    detect.py      shared detection (regexes, loader sigs, canned shell)
    prompts.py     llm personas
    events.py      event sink: the queue + record helpers the edge forwards
    decoy.py       service emulation: personas, llm session, per-port capture
    edge.py        the edge: listeners, sniffer, forwarder         (-m feint.edge)
    hub.py         the hub: ingest, correlate, console, web maze    (-m feint.hub)
    gen.py         fake corporate site generator (hub only)
  web/
    console.html   the operator console
    (site/)        optional: drop an index.html here to serve at /_t0/site.
                   the feintsec.com marketing site is not shipped in the repo.
  systemd/         feint-hub.service, feint-edge.service
  install.sh       role-based installer (hub|edge)
  feint.example.conf
```

the edge imports `config`, `decoy`, `events` (and through `decoy`, `detect`
and `prompts`). it never imports `hub` or `gen`, so you can deploy the package
to an edge and it stays lean. the decoy/llm emulation lives entirely in
`decoy.py`: personas, the session loop, loader harvesting, and per-port capture.

## capture modes

a passive sniffer sees a copy of every packet, but the kernel owns the
connection. a syn to a port with no listener gets a kernel rst before any code
runs, so a scan is only ever logged as a scan. to capture a session you need a
listener in place at connect time. `FEINT_CAPTURE` picks how:

- `ports` (default) — listen only on `FEINT_DECOY_PORTS`. the explicit list.
- `dynamic` — the sniffer binds a listener on any probed port on demand, up to
  `FEINT_DYNAMIC_MAX`, held open for `FEINT_DYNAMIC_TTL` seconds of idle. you
  miss the first syn (already rst'd) but catch the scanner's follow-up pass. no
  nat rules, but needs the sniffer (root / `CAP_NET_RAW`).
- `redirect` — one handler socket on `FEINT_REDIRECT_PORT`. an nft nat rule
  sends all other inbound tcp to it; the handler reads the original destination
  port via `SO_ORIGINAL_DST` and picks the persona from that. every port is
  live, every touch is a full session, one socket.

the persona for a port comes from the built-in service map, extendable with
`FEINT_SVC_MAP` (`"8081:http-alt,1883:tcp"`). unknown ports fall back to a
generic line/banner persona. the full llm shell runs on plaintext services
(telnet/2323, redis, ftp, smtp, http, db wire protocols). real ssh on 22 is
encrypted after the banner, so redirect captures the banner grab and client
fingerprint there but cannot run an interactive shell over genuine ssh without
an ssh protocol shim; the interactive shell lands on telnet, the actual
iot-botnet vector.

### redirect: the nat rule

set `FEINT_REDIRECT_MANAGE=1` and the edge installs and removes the rule itself
(needs root). or add it yourself:

```
nft add table ip feint_nat
nft add chain ip feint_nat prerouting '{ type nat hook prerouting priority -100 ; }'
nft add rule ip feint_nat prerouting tcp dport != { 22, 60000 } redirect to :60000
```

`FEINT_RESERVED_PORTS` is the exclusion set: your real admin services. `22` is
reserved by default so a real sshd stays reachable. if this box has no real ssh
and you want the honeypot to emulate port 22, drop 22 from the reserved list.

## install

on each box, as root:

```
git clone https://github.com/feintsec/feint
cd feint

sudo ./install.sh hub     # or: sudo ./install.sh edge
```

the installer copies the code to `/opt/feint`, writes
`/etc/feint/feint.conf` from the example, sets up a python venv with `openai`
on the hub, installs the systemd unit for the role, and starts it.

then edit `/etc/feint/feint.conf` and restart:

- hub: set `FEINT_TOKEN` (shared secret) and `OPENAI_API_KEY` for llm decoys.
- edge: set `FEINT_HUB` to the hub url and the same `FEINT_TOKEN`.

```
sudo systemctl restart feint-hub      # or feint-edge
journalctl -u feint-hub -f            # watch it
```

open the console at `https://your-hub/_t0/` and authenticate with
`FEINT_TOKEN`.

## run without systemd

from a checkout:

```
FEINT_TOKEN=secret OPENAI_API_KEY=sk-... python3 -m feint.hub
FEINT_ROLE=edge FEINT_HUB=https://your-hub FEINT_TOKEN=secret python3 -m feint.edge
```

## config

every setting reads from the environment first, then from
`/etc/feint/feint.conf` (or `$FEINT_CONF`). see `feint.example.conf` for the
full list with comments. the common ones:

- `FEINT_ROLE` — `hub` or `edge`
- `FEINT_TOKEN` — shared secret for the console and edge/hub ingest
- `FEINT_HUB` — on an edge, the hub base url
- `FEINT_PORT` — console/ingest port on the hub (default 80)
- `FEINT_DECOY_PORTS` — ports the decoys listen on
- `OPENAI_API_KEY` — hub only, enables llm decoys
- `FEINT_CAPTURE` — `ports`, `dynamic`, or `redirect` (see capture modes)
- `FEINT_REDIRECT_PORT` / `FEINT_REDIRECT_MANAGE` — redirect handler port, and
  whether the edge installs the nat rule itself
- `FEINT_RESERVED_PORTS` — ports the catch-all never touches (default `22`)
- `FEINT_DECOY_COMPANY` / `FEINT_DECOY_DOMAIN` — the persona the honeypot
  presents to attackers. set your own; the default is a neutral placeholder.
  do not point this at your real domain.

older `T0_*` variable names are still accepted as a fallback.

## the decoy persona

the fake company the honeypot pretends to be is deliberately not feint. it is a
persona you choose per deployment via `FEINT_DECOY_COMPANY` and
`FEINT_DECOY_DOMAIN`. the default is a generic placeholder so a fresh install
never impersonates anything real. pick a plausible name that fits your
environment and leave your actual brand out of it.

## firewall drops

the hub decides which source ips to drop. it pushes the drop set to every edge
in the ingest response, and each edge reconciles its local nftables set to
match. this means a block from the console applies fleet-wide, not just on the
hub. the edges need `nft` available and the `CAP_NET_RAW` /
`CAP_NET_BIND_SERVICE` capabilities the systemd units already request.

## safety

the llm decoys fabricate output. they never execute attacker input. shell
interaction is handled deterministically where it matters (busybox applet
checks, probe menus) so the model cannot be steered into running anything.

## license

mit. see [LICENSE](LICENSE).
