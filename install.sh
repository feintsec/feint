#!/usr/bin/env bash
# feint installer. usage: sudo ./install.sh hub   |   sudo ./install.sh edge
set -euo pipefail

ROLE="${1:-}"
REPO_URL="${FEINT_REPO_URL:-https://github.com/feintsec/feint}"
DEST="${FEINT_DEST:-/opt/feint}"
CONF_DIR="/etc/feint"
DATA_DIR="/var/lib/feint"

if [[ "$ROLE" != "hub" && "$ROLE" != "edge" ]]; then
  echo "usage: sudo $0 hub|edge"; exit 2
fi
if [[ "$(id -u)" != "0" ]]; then
  echo "run as root (sudo)."; exit 2
fi

echo "==> installing feint ($ROLE) to $DEST"

# get the code: use the current checkout if we're in one, else clone
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
if [[ -f "$SELF_DIR/feint/hub.py" ]]; then
  mkdir -p "$DEST"
  cp -r "$SELF_DIR/." "$DEST/"
else
  command -v git >/dev/null || { apt-get update && apt-get install -y git; }
  rm -rf "$DEST"
  git clone --depth 1 "$REPO_URL" "$DEST"
fi

mkdir -p "$CONF_DIR" "$DATA_DIR"
if [[ ! -f "$CONF_DIR/feint.conf" ]]; then
  cp "$DEST/feint.example.conf" "$CONF_DIR/feint.conf"
  sed -i "s/^FEINT_ROLE=.*/FEINT_ROLE=$ROLE/" "$CONF_DIR/feint.conf"
  echo "==> wrote $CONF_DIR/feint.conf (edit it: set FEINT_TOKEN, and on an edge set FEINT_HUB)"
else
  echo "==> keeping existing $CONF_DIR/feint.conf"
fi

PYBIN="/usr/bin/python3"
# hub needs openai (llm decoys); edge needs paramiko (ssh decoy on 22). isolate
# either in a venv so we never fight the system python's packages.
command -v python3 >/dev/null || { apt-get update && apt-get install -y python3; }
if [[ "$ROLE" == "hub" ]]; then PKGS="openai"; FEAT="llm decoys"; else PKGS="paramiko"; FEAT="the ssh decoy"; fi
if python3 -m venv "$DEST/venv" 2>/dev/null; then
  "$DEST/venv/bin/pip" install --quiet --upgrade pip || true
  "$DEST/venv/bin/pip" install --quiet $PKGS || echo "   ($PKGS install failed; $FEAT disabled)"
  PYBIN="$DEST/venv/bin/python3"
else
  echo "   (python3-venv missing; run 'apt-get install -y python3-venv' to enable $FEAT)"
fi

UNIT="/etc/systemd/system/feint-$ROLE.service"
sed "s#/usr/bin/python3 -u#$PYBIN -u#; s#/opt/feint#$DEST#g" \
  "$DEST/systemd/feint-$ROLE.service" > "$UNIT"

systemctl daemon-reload
systemctl enable --now "feint-$ROLE"

echo
echo "==> feint-$ROLE installed and started."
echo "    config:  $CONF_DIR/feint.conf"
echo "    logs:    journalctl -u feint-$ROLE -f"
if [[ "$ROLE" == "hub" ]]; then
  echo "    console: http://<this-host>/_t0/   (token = FEINT_TOKEN)"
  echo "    set OPENAI_API_KEY in $CONF_DIR/feint.conf for llm decoys, then: systemctl restart feint-hub"
else
  echo "    set FEINT_HUB in $CONF_DIR/feint.conf, then: systemctl restart feint-edge"
fi
echo "    firewall drops (drop-p/block): see README 'firewall' for the nft setup."
