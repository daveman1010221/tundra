#!/usr/bin/env bash
# The control plane's API port, as cluster.sh reads it for a kubeconfig: from the running control plane, whatever image
# the script was told of, and never empty. Found 2026-12-18: u7s's hourly renewal, run by its timer, which carried
# TOPOLOGY alone, asked for the API port of an image that did not exist (the default name; u7s runs its own), got none,
# and wrote w1's kubeconfigs with `server: https://10.77.0.11:`; its kubelet failed to start from 06:01 until restored.
#
#   bash tests/api-port.sh cluster.sh tests/cluster.dhall
set -euo pipefail
script=$(realpath "$1") topology=$(realpath "$2")
work=$(mktemp -d)
mkdir -p "$work/bin" "$work/run"

# podman as whitey answered that morning: the control plane's container runs and has its ports register; no image is
# known by the default name. ANSWERS=none: nothing runs and no image answers.
# Its interpreter is the bash running this, as a build's sandbox has no /usr/bin/env.
printf '#!%s\n' "$BASH" > "$work/bin/podman"
cat >> "$work/bin/podman" <<'STUB'
case "$1" in
  container) [ "${ANSWERS:-}" = none ] && exit 125; echo running ;;
  exec)      [ "${ANSWERS:-}" = none ] && exit 125; echo '{"kube-apiserver": {"api": {"port": 6443}}}' ;;
  run)       echo "Error: localhost/tundra-control-plane:1.37.1: image not known" >&2; exit 125 ;;
  *)         exit 125 ;;
esac
STUB
chmod +x "$work/bin/podman"

port() {
  env PATH="$work/bin:$PATH" XDG_RUNTIME_DIR="$work/run" TOPOLOGY="$topology" ANSWERS="${1:-}" \
    bash -c 'source "$1"; api_port' api-port "$script"
}

got=$(port 2>/dev/null) || got="(failed)"
[ "$got" = 6443 ] || { echo "a running control plane's API port read as '$got', not 6443"; exit 1; }

if got=$(port none 2>/dev/null); then
  echo "with nothing to read it from, the API port was given as '$got', not refused"; exit 1
fi

# The gap that let it through: `$(api_port)` written into a string, inside a function run on the right of `||`, where
# `set -e` is off, left the port empty and went on. Every caller takes it alone, and returns on failure.
if grep -n '[^=]\$(api_port)' "$script" | grep -v '^\s*#'; then
  echo "api_port interpolated into a string above: its failure would not stop the caller"; exit 1
fi

echo "api_port: read from the running control plane; refused when nothing answers"
