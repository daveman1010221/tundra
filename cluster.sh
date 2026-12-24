#!/usr/bin/env bash
# cluster.sh — a cluster of tundra nodes on this host, as cluster.dhall describes it. The Justfile's cluster-*
# recipes run it: up, init, down, reset, kubeconfig, status.
#
# The network. Rootless podman's bridge networks need iptables extensions (xt_comment, xt_nat) or nftables' `inet`
# family, which a kernel without IPv6 does not have, so the cluster brings its own, all inside podman's rootless user
# namespace (`podman unshare`), with no privilege beyond what the user already has there:
#   - the hub, a container on slirp4netns, owns a bridge (10.77.0.1/24). It masquerades the nodes' traffic out through
#     slirp4netns, sends their DNS to the host's resolver (10.0.2.2:5300, as the single node's CoreDNS does), and
#     publishes the control plane's apiserver on the host (cluster.dhall's apiserverPort).
#   - each node has a network namespace of its own, kept on a file under $XDG_RUNTIME_DIR, wired to the bridge by a veth
#     pair (its end is the node's eth0) before the node starts, and joined by the node's container (--network ns:).
#     A node that restarts keeps its network; a hub that restarts takes its ends of the pairs with it, and `up` wires
#     the nodes again.
#   - every node has a route to each other node's pod range through that node, so pods reach each other directly.
#
# Each node's first process is published at $XDG_RUNTIME_DIR/tundra/<cluster>/pid/<node> (podman's --pidfile, written
# again whenever the node starts), as a Polar machine publishes its node's at /run/tundra/node/pid: so a reader of the
# node on this host, as its user (Polar's end effector, tundra-check), finds the node's root at /proc/<pid>/root.
#
# The roles. The control plane (control-plane.dhall) runs etcd and the control plane, and no kubelet: it is no
# Kubernetes node, and no pod runs on it. The workers (worker.dhall) run the pods, CoreDNS among them, on a worker with
# no taint.
#
# Needs: podman, jq, dhall-to-json, and ip, nft, nsenter and unshare on the host (the dev shell has them all).
set -euo pipefail
cd "$(dirname "$0")"

TOPOLOGY=${TOPOLOGY:-cluster.dhall}
CONTROL_PLANE_IMAGE=${CONTROL_PLANE_IMAGE:-localhost/tundra-control-plane:1.37.1}

# The control plane's API port, from its own register of ports (/etc/tundra/ports.json): the running control plane's,
# and its image's only before it runs, as a renewal run by its timer knows the cluster but not the images it was brought
# up with. Read once when asked, and never empty: a caller takes it with `port=$(api_port) || return 1`, never into a
# string, so that it stops wherever it is called, `set -e` or not (2026-12-18, tests/api-port.sh).
api_port() {
    local ports=""
    if [ -z "${_API_PORT:-}" ]; then
        if [ "$(state "$(ctr "$CONTROL_PLANE")")" = running ]; then
            ports=$(podman exec "$(ctr "$CONTROL_PLANE")" cat /etc/tundra/ports.json 2>/dev/null) || ports=""
        else
            ports=$(podman run --rm --entrypoint cat "$CONTROL_PLANE_IMAGE" /etc/tundra/ports.json 2>/dev/null) || ports=""
        fi
        _API_PORT=$(jq -r '."kube-apiserver".api.port // empty' <<<"$ports" 2>/dev/null) || _API_PORT=""
    fi
    [[ "$_API_PORT" =~ ^[0-9]+$ ]] || {
        echo "the control plane's API port could not be read: from $(ctr "$CONTROL_PLANE"), or from $CONTROL_PLANE_IMAGE before it runs" >&2
        return 1
    }
    echo "$_API_PORT"
}
WORKER_IMAGE=${WORKER_IMAGE:-localhost/tundra-worker:1.37.1}

BRIDGE_NET=10.77.0      # the hub is .1, the nodes .11, .12, ... in cluster.dhall's order
POD_NET=10.244          # node i has 10.244.i.0/24
HOST_DNS=10.0.2.2:5300  # the host's resolver, as slirp4netns presents it (DNSStubListenerExtra)

TOPO=$(dhall-to-json --file "$TOPOLOGY")
CLUSTER=$(jq -r .name <<<"$TOPO")
PORT=$(jq -r .apiserverPort <<<"$TOPO")
mapfile -t NODES < <(jq -r '.nodes[].name' <<<"$TOPO")
mapfile -t CONTROL_PLANES < <(jq -r '.nodes[] | select(.role == "ControlPlane") | .name' <<<"$TOPO")
mapfile -t WORKERS < <(jq -r '.nodes[] | select(.role == "Worker") | .name' <<<"$TOPO")

[ "${#CONTROL_PLANES[@]}" -eq 1 ] || { echo "$TOPOLOGY: a cluster has exactly one ControlPlane node (it has ${#CONTROL_PLANES[@]})" >&2; exit 1; }
[ "$(printf '%s\n' "${NODES[@]}" | sort -u | wc -l)" -eq "${#NODES[@]}" ] || { echo "$TOPOLOGY: node names repeat" >&2; exit 1; }
[ "${#NODES[@]}" -le 200 ] || { echo "$TOPOLOGY: at most 200 nodes" >&2; exit 1; }
CONTROL_PLANE=${CONTROL_PLANES[0]}
[ "$(jq --arg n "$CONTROL_PLANE" '.nodes[] | select(.name == $n) | (.labels | length) + (.taints | length)' <<<"$TOPO")" -eq 0 ] \
    || { echo "$TOPOLOGY: the ControlPlane node ($CONTROL_PLANE) runs no kubelet, so it is no node to label or taint" >&2; exit 1; }
[ "$(jq '[.nodes[] | select(.role == "Worker" and (.taints | length) == 0)] | length' <<<"$TOPO")" -gt 0 ] \
    || echo "$TOPOLOGY: every worker is tainted, so CoreDNS, and every pod that tolerates no taint, has nowhere to run" >&2

HUB=$CLUSTER-hub
NETNS_DIR=$XDG_RUNTIME_DIR/tundra/$CLUSTER/netns
PID_DIR=$XDG_RUNTIME_DIR/tundra/$CLUSTER/pid
KUBECONFIG_OUT=kubeconfig-$CLUSTER

index_of() { local i; for i in "${!NODES[@]}"; do [ "${NODES[$i]}" = "$1" ] && { echo "$i"; return; }; done; return 1; }
node_ip()  { echo "$BRIDGE_NET.$((11 + $(index_of "$1")))"; }
pod_cidr() { echo "$POD_NET.$(index_of "$1").0/24"; }
ctr()      { echo "$CLUSTER-$1"; }
role()     { jq -r --arg n "$1" '.nodes[] | select(.name == $n) | .role' <<<"$TOPO"; }
volumes()  { local v=(pki etcd audit); [ "$(role "$1")" = Worker ] && v=(pki kubelet containerd local-path); printf "$CLUSTER-$1-%s\n" "${v[@]}"; }
state()    { podman container inspect --format '{{.State.Status}}' "$1" 2>/dev/null || echo absent; }
control_plane_kubectl() { podman exec "$(ctr "$CONTROL_PLANE")" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }

# ── up ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

start_hub() {
    case "$(state "$HUB")" in
        running) return ;;
        absent)  ;;
        *)       podman rm -f "$HUB" >/dev/null ;;
    esac
    local port
    port=$(api_port) || return 1
    echo "Starting the hub ($HUB)."
    # port_handler=slirp4netns: with podman's default handler, a published port bypasses the hub's DNAT. The hub keeps
    # nothing, and its sleep, as PID 1, ignores SIGTERM: it is stopped with SIGKILL.
    podman run -d --rm --name "$HUB" \
        --network slirp4netns:allow_host_loopback=true,port_handler=slirp4netns \
        --publish "127.0.0.1:$PORT:$port" \
        --stop-signal KILL \
        --entrypoint /bin/sleep "$CONTROL_PLANE_IMAGE" infinity >/dev/null
}

# The bridge, every node's network namespace and veth pair, their routes, and the hub's NAT, as they should be; what is
# there already is left alone.
wire() {
    local hub_pid spec="" n i port
    port=$(api_port) || return 1
    hub_pid=$(podman inspect -f '{{.State.Pid}}' "$HUB")
    for n in "${NODES[@]}"; do
        i=$(index_of "$n")
        spec+="$n $i $(node_ip "$n") $(pod_cidr "$n")"$'\n'
    done
    podman unshare bash -s "$hub_pid" "$NETNS_DIR" "$BRIDGE_NET" "$(node_ip "$CONTROL_PLANE")" "$HOST_DNS" "$spec" "$port" <<'EOF'
set -euo pipefail
hub_pid=$1 netns_dir=$2 net=$3 control_plane_ip=$4 host_dns=$5 spec=$6 api=$7
in_hub() { nsenter --net=/proc/$hub_pid/ns/net "$@"; }

if ! in_hub ip link show br0 >/dev/null 2>&1; then
    in_hub ip link add br0 type bridge
    in_hub ip addr add "$net.1/24" dev br0
    in_hub ip link set br0 up
    in_hub sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
fi

mkdir -p "$netns_dir"
while read -r name i ip cidr; do
    [ -n "$name" ] || continue
    ns=$netns_dir/$name
    if ! nsenter --net="$ns" true 2>/dev/null; then
        touch "$ns"
        unshare --net="$ns" true
    fi
    # A veth pair dies with either end's namespace: no eth0 here means a new namespace, or a hub that restarted.
    if ! nsenter --net="$ns" ip link show eth0 >/dev/null 2>&1; then
        in_hub ip link del "veth$i" 2>/dev/null || true
        in_hub ip link add "veth$i" type veth peer name eth0 netns "$ns"
        in_hub ip link set "veth$i" master br0 up
        nsenter --net="$ns" ip link set lo up
        nsenter --net="$ns" ip link set eth0 up
        nsenter --net="$ns" ip addr add "$ip/24" dev eth0
        nsenter --net="$ns" ip route add default via "$net.1"
        echo "wired $name ($ip, pods $cidr)"
    fi
    while read -r other _ other_ip other_cidr; do
        [ -n "$other" ] && [ "$other" != "$name" ] || continue
        nsenter --net="$ns" ip route replace "$other_cidr" via "$other_ip"
    done <<<"$spec"
done <<<"$spec"

in_hub nft delete table ip tundra-hub 2>/dev/null || true
in_hub nft -f - <<NFT
table ip tundra-hub {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "tap0" tcp dport $api dnat to $control_plane_ip:$api
        ip daddr $net.1 udp dport 53 dnat to $host_dns
        ip daddr $net.1 tcp dport 53 dnat to $host_dns
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr $net.0/24 oifname != "br0" masquerade
    }
}
NFT
EOF
}

# The host's kernel modules, read-only in a worker, where the host has them: NixOS's, else the usual place.
MODULES=()
for d in /run/booted-system/kernel-modules/lib/modules /lib/modules; do
    if [ -d "$d" ]; then MODULES=(--volume "$d:/lib/modules:ro"); break; fi
done

start_node() {
    local n=$1 c image vols=() v
    c=$(ctr "$n")
    case "$(state "$c")" in
        running) return ;;
        absent)  ;;
        *)       echo "Starting the stopped node $c."; podman start "$c" >/dev/null; return ;;
    esac
    image=$WORKER_IMAGE
    [ "$(role "$n")" = ControlPlane ] && image=$CONTROL_PLANE_IMAGE
    for v in $(volumes "$n"); do
        case "$v" in
            *-pki)        vols+=(--volume "$v:/etc/kubernetes") ;;
            *-kubelet)    vols+=(--volume "$v:/var/lib/kubelet") ;;
            *-containerd) vols+=(--volume "$v:/var/lib/containerd") ;;
            *-local-path) vols+=(--volume "$v:/opt/local-path-provisioner") ;;
            *-etcd)       vols+=(--volume "$v:/var/lib/etcd") ;;
            *-audit)      vols+=(--volume "$v:/var/log/kubernetes/audit") ;;
        esac
    done
    echo "Starting node $c ($(role "$n"), $(node_ip "$n"))."
    # As `just up` runs u7s, but on the node's own network namespace, with the hub as its resolver. A worker runs pods,
    # in cgroups and namespaces of its own, as u7s does; the control plane runs only etcd and the control plane, and
    # needs no privilege for that.
    local runs_pods=()
    [ "$(role "$n")" = Worker ] && runs_pods=(
        --privileged
        --pids-limit -1
        --cgroupns=private
        --ipc=host
        --security-opt seccomp=unconfined
        --security-opt apparmor=unconfined
        "${MODULES[@]}"
    )
    mkdir -p "$PID_DIR"
    podman run -d \
        --name "$c" \
        --pidfile "$PID_DIR/$n" \
        --hostname "$n" \
        --network "ns:$NETNS_DIR/$n" \
        --dns "$BRIDGE_NET.1" \
        --dns-search=. \
        "${runs_pods[@]}" \
        --tmpfs /run \
        --tmpfs /run/lock \
        --tmpfs /tmp \
        "${vols[@]}" \
        --env NODE_NAME="$n" \
        --env NODE_IP="$(node_ip "$n")" \
        --env POD_CIDR="$(pod_cidr "$n")" \
        --env NODE_LABELS="$(jq -r --arg n "$n" '.nodes[] | select(.name == $n) | .labels | to_entries | map("\(.key)=\(.value)") | join(",")' <<<"$TOPO")" \
        --env NODE_TAINTS="$(jq -r --arg n "$n" '.nodes[] | select(.name == $n) | .taints | map("\(.key)=\(.value):\(.effect)") | join(",")' <<<"$TOPO")" \
        "$image" >/dev/null
}

cmd_up() {
    start_hub
    wire
    local n
    for n in "${NODES[@]}"; do start_node "$n"; done
    schedule_renewal
    echo "Cluster '$CLUSTER' is up; its certificates are renewed hourly ($RENEW_UNIT.timer)."
    if ! podman exec "$(ctr "$CONTROL_PLANE")" test -f /etc/kubernetes/admin.conf 2>/dev/null; then
        echo "Next, once: just cluster-init"
        return
    fi
    for n in "${WORKERS[@]}"; do
        has_joined "$n" || { echo "Next: just cluster-init, to join the new nodes"; return; }
    done
    # Certificates that lapsed or came due while the cluster was down, renewed and carried now.
    cmd_renew
}

# ── init ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

# ── Workers whose node has no custodian ───────────────────────────────────────────────────────────────────────────
# A worker on an image from before the custodian (u7c's, u7s's) is given its certificates and keys as files, made on the
# control plane, as it always was: what follows is that, unchanged, until its images carry the custodian and it joins
# as below.
# A kubeconfig for a client certificate the control plane's CA signed, written into a node.
write_kubeconfig_carried() {
    local node_ctr=$1 dest=$2 user=$3 dir=$4 name=$5 server=$6 ca cert key
    ca=$(podman exec "$(ctr "$CONTROL_PLANE")" base64 -w0 /etc/kubernetes/pki/ca.crt)
    cert=$(podman exec "$(ctr "$CONTROL_PLANE")" base64 -w0 "$dir/$name.crt")
    key=$(podman exec "$(ctr "$CONTROL_PLANE")" base64 -w0 "$dir/$name.key")
    podman exec -i "$node_ctr" sh -c "cat > $dest" <<YAML
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: $ca
    server: $server
  name: kubernetes
contexts:
- context:
    cluster: kubernetes
    user: $user
  name: $user@kubernetes
current-context: $user@kubernetes
users:
- name: $user
  user:
    client-certificate-data: $cert
    client-key-data: $key
YAML
}

# A worker's certificates, made on the control plane by tundra-pki and kept on its volume (pki/nodes/<name>/): its
# kubelet's, as the node it is (system:node:<name> in system:nodes, which the Node authorizer and NodeRestriction hold
# to that node) and as the server the API server verifies (from the kubelet-serving CA); kube-proxy's
# (system:kube-proxy); and kube-nftpolicy's (system:kube-nftpolicy, which its rbac.yaml lets read pods, namespaces and
# NetworkPolicies). The CAs a worker trusts are carried at every init; its certificates by refresh_worker.
node_credentials() {
    local w=$1
    podman exec "$(ctr "$CONTROL_PLANE")" tundra-pki node --node "$w" --ip "$(node_ip "$w")" | sed "s/^/  $w: /"
}

# What a worker holds of its certificates and the CAs it trusts, as the control plane has them: a fingerprint of them,
# which the worker keeps (pki/carried.sha256) once they are carried to it. A CA's rotation changes the bundles, so it is
# carried as a renewal is.
fingerprint_carried() {
    podman exec "$(ctr "$CONTROL_PLANE")" sh -c \
        "cd /etc/kubernetes/pki && cat ca.crt kubelet-client-ca.crt nodes/$1/*.crt | sha256sum | cut -d' ' -f1"
}

# Whether a worker has ever joined: it keeps the fingerprint of what the join carried to it. Its kubelet's kubeconfig
# does not say so: a node that started again has none until it joins again (tundra-prepare).
has_joined() {
    podman exec "$(ctr "$1")" test -f /etc/kubernetes/pki/carried.sha256 2>/dev/null
}

# A worker given its certificates as the control plane now has them, if it holds others or none: its serving
# certificate and key, and its kubeconfigs written again with its client certificates in them (the kubelet's last: a
# joining worker's kubelet waits for it, and its being there is what makes the worker joined). A worker that was already
# joined has its services restarted to take them. Whether the certificates were renewed while it was down or are its
# first, this is the one way they reach it.
refresh_worker_carried() {
    local w=$1 c dir=/etc/kubernetes/pki/nodes/$1 server want held joined=no port
    c=$(ctr "$w")
    port=$(api_port) || return 1
    server="https://$(node_ip "$CONTROL_PLANE"):$port"
    want=$(fingerprint_carried "$w")
    held=$(podman exec "$c" cat /etc/kubernetes/pki/carried.sha256 2>/dev/null || true)
    [ "$want" = "$held" ] && return
    podman exec "$c" test -f /etc/kubernetes/kubelet.conf 2>/dev/null && joined=yes
    carry "$w" ca.crt ca.crt 644
    carry "$w" kubelet-client-ca.crt kubelet-client-ca.crt 644
    carry "$w" "nodes/$w/kubelet-serving.crt" kubelet-serving.crt 644
    carry "$w" "nodes/$w/kubelet-serving.key" kubelet-serving.key 600
    write_kubeconfig_carried "$c" /etc/kubernetes/kube-nftpolicy.conf system:kube-nftpolicy "$dir" kube-nftpolicy "$server"
    write_kubeconfig_carried "$c" /etc/kubernetes/kube-proxy.conf system:kube-proxy "$dir" kube-proxy "$server"
    write_kubeconfig_carried "$c" /etc/kubernetes/kubelet.conf "system:node:$w" "$dir" kubelet-client "$server"
    podman exec "$c" sh -c "echo $want > /etc/kubernetes/pki/carried.sha256"
    if [ $joined = yes ]; then
        podman exec "$c" vigil services restart kubelet kube-proxy kube-nftpolicy >/dev/null
        echo "$w: its renewed certificates carried, its kubelet, kube-proxy and kube-nftpolicy restarted."
    else
        echo "$w: joined."
    fi
}

# ── Workers whose node has a custodian ─────────────────────────────────────────────────────────────────────────────
# A worker's kubeconfig at <dest> for <user>: the cluster's CA, the API server, the client certificate <cert> (PEM), and
# for its key the custodian's slot <slot>, never a key: the kubelet, kube-proxy and kube-nftpolicy sign through the
# worker's custodian.
write_kubeconfig() {
    local node_ctr=$1 dest=$2 user=$3 cert=$4 slot=$5 server=$6 ca
    ca=$(podman exec "$(ctr "$CONTROL_PLANE")" base64 -w0 /etc/kubernetes/pki/ca.crt)
    podman exec -i "$node_ctr" sh -c "umask 077; cat > $dest.partial && mv $dest.partial $dest" <<YAML
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: $ca
    server: $server
  name: kubernetes
contexts:
- context:
    cluster: kubernetes
    user: $user
  name: $user@kubernetes
current-context: $user@kubernetes
users:
- name: $user
  user:
    client-certificate-data: $(printf '%s' "$cert" | base64 -w0)
    client-key-data: $(printf 'custodian:%s\n' "$slot" | base64 -w0)
YAML
}

# carry <worker> <file in the control plane's PKI> <file in the worker's> <mode>: the file replaced whole, never seen
# half written.
carry() {
    podman exec "$(ctr "$CONTROL_PLANE")" cat "/etc/kubernetes/pki/$2" | podman exec -i "$(ctr "$1")" sh -c \
        "umask 077; cat > /etc/kubernetes/pki/$3.partial && chmod $4 /etc/kubernetes/pki/$3.partial && mv /etc/kubernetes/pki/$3.partial /etc/kubernetes/pki/$3"
}

# The worker's custodian, as the join: its own UID (971), the custodian's installer, which the node's root is not.
JOIN_UID=971
custodian_of() {
    local c=$1
    shift
    podman exec -i --user "$JOIN_UID:$JOIN_UID" "$c" custodian --socket /run/custodian/custodian.sock "$@"
}

# The CAs a worker trusts, as the control plane has them: a fingerprint, which the worker keeps (pki/carried.sha256)
# once they are pinned in its custodian. A CA's rotation changes it, and the worker joins again.
fingerprint() {
    podman exec "$(ctr "$CONTROL_PLANE")" sh -c \
        "cd /etc/kubernetes/pki && cat ca.crt kubelet-client-ca.crt kubelet-serving-ca.crt | sha256sum | cut -d' ' -f1"
}

# Whether the worker's custodian holds the kubelet's client certificate with more than half its life left. It holds none
# after it starts again (its keys are in its memory alone), so a worker whose node restarted joins again.
holds_fresh() {
    custodian_of "$1" certificate --slot kubelet-client 2>/dev/null | podman exec -i "$1" sh -c '
        cert=$(cat); [ -n "$cert" ] || exit 1
        start=$(printf "%s\n" "$cert" | openssl x509 -noout -startdate | cut -d= -f2)
        end=$(printf "%s\n" "$cert" | openssl x509 -noout -enddate | cut -d= -f2)
        s=$(date -d "$start" +%s); e=$(date -d "$end" +%s); now=$(date +%s)
        [ $((now - s)) -lt $(((e - s) / 2)) ]'
}

# One slot of the worker's custodian filled: a new key and its request, made there; signed by the control plane's
# tundra-pki, for the worker's name and address and the slot's leaf (the subject, use and names are its own, never the
# request's); installed. The certificate, to stdout.
fill_slot() {
    local w=$1 c=$2 slot=$3 common_name=$4 organization=${5:-} args
    args=(request --slot "$slot" --common-name "$common_name")
    [ -n "$organization" ] && args+=(--organization "$organization")
    custodian_of "$c" "${args[@]}" </dev/null \
        | podman exec -i "$(ctr "$CONTROL_PLANE")" tundra-pki sign --node "$w" --ip "$(node_ip "$w")" --leaf "$slot" \
        | custodian_of "$c" install --slot "$slot"
    custodian_of "$c" certificate --slot "$slot" </dev/null
}

# A worker joined, or joined again: its custodian given the cluster's CAs and a new key in each slot, each certificated
# by the control plane; its serving certificate, and in place of its key the custodian's slot; and its kubeconfigs,
# naming the custodian's slots for their keys (the kubelet's last: a joining worker's kubelet waits for it, and its
# being there is what makes the worker joined). It joins again when its custodian holds no certificate (its node
# restarted), when that is past half its life, or when the CAs changed, in which case its custodian starts again, to pin
# the new ones. A worker whose components run has them restarted to take the new certificates; one whose node restarted
# has none running, for they wait for their kubeconfigs, as at its first join.
# Whether the worker's node carries the custodian (its images do from Tundra's custodian on).
has_custodian() {
    podman exec "$(ctr "$1")" sh -c 'command -v custodian' >/dev/null 2>&1
}

refresh_worker() {
    local w=$1 c server want held joined=no client serving proxy nftpolicy port
    has_custodian "$w" || { refresh_worker_carried "$w"; return; }
    c=$(ctr "$w")
    port=$(api_port) || return 1
    server="https://$(node_ip "$CONTROL_PLANE"):$port"
    want=$(fingerprint)
    held=$(podman exec "$c" cat /etc/kubernetes/pki/carried.sha256 2>/dev/null || true)
    if [ "$want" = "$held" ] && holds_fresh "$c"; then return; fi
    # Its components have their kubeconfigs, and run with them: a node that started again has none (tundra-prepare).
    podman exec "$c" test -f /etc/kubernetes/kubelet.conf 2>/dev/null && joined=yes
    if [ -n "$held" ] && [ "$want" != "$held" ]; then
        # The custodian pins the CAs once: new ones need a custodian started again.
        podman exec "$c" vigil services restart custodian >/dev/null
    fi
    until podman exec "$c" test -S /run/custodian/custodian.sock 2>/dev/null; do sleep 1; done
    podman exec "$(ctr "$CONTROL_PLANE")" sh -c "cat /etc/kubernetes/pki/ca.crt /etc/kubernetes/pki/kubelet-serving-ca.crt" \
        | custodian_of "$c" anchors 2>/dev/null || true
    client=$(fill_slot "$w" "$c" kubelet-client "system:node:$w" system:nodes)
    serving=$(fill_slot "$w" "$c" kubelet-serving "system:node:$w")
    proxy=$(fill_slot "$w" "$c" kube-proxy system:kube-proxy)
    nftpolicy=$(fill_slot "$w" "$c" kube-nftpolicy system:kube-nftpolicy)
    carry "$w" ca.crt ca.crt 644
    carry "$w" kubelet-client-ca.crt kubelet-client-ca.crt 644
    printf '%s\n' "$serving" | podman exec -i "$c" sh -c \
        "cat > /etc/kubernetes/pki/kubelet-serving.crt.partial && mv /etc/kubernetes/pki/kubelet-serving.crt.partial /etc/kubernetes/pki/kubelet-serving.crt"
    printf 'custodian:kubelet-serving\n' | podman exec -i "$c" sh -c \
        "umask 077; cat > /etc/kubernetes/pki/kubelet-serving.key.partial && mv /etc/kubernetes/pki/kubelet-serving.key.partial /etc/kubernetes/pki/kubelet-serving.key"
    write_kubeconfig "$c" /etc/kubernetes/kube-nftpolicy.conf system:kube-nftpolicy "$nftpolicy" kube-nftpolicy "$server"
    write_kubeconfig "$c" /etc/kubernetes/kube-proxy.conf system:kube-proxy "$proxy" kube-proxy "$server"
    write_kubeconfig "$c" /etc/kubernetes/kubelet.conf "system:node:$w" "$client" kubelet-client "$server"
    podman exec "$c" sh -c "echo $want > /etc/kubernetes/pki/carried.sha256"
    if [ $joined = yes ]; then
        podman exec "$c" vigil services restart kubelet kube-proxy kube-nftpolicy >/dev/null
        echo "$w: joined again, new keys in its custodian; its kubelet, kube-proxy and kube-nftpolicy restarted."
    else
        echo "$w: joined, its keys in its custodian."
    fi
}

# The renewal of a running cluster's certificates, scheduled: a transient user timer (systemd-run) that runs
# `cluster.sh renew` hourly, in the flake's dev shell, so it holds nothing garbage collection can take. It lives as the
# cluster does: `up` makes it again, `down` removes it, and a reboot, which stops the cluster too, leaves nothing behind.
# The user's manager must linger (loginctl enable-linger) for it to run while the user is logged out, as the cluster's
# containers do.
RENEW_UNIT=tundra-renew-$CLUSTER

unschedule_renewal() {
    systemctl --user stop "$RENEW_UNIT.timer" "$RENEW_UNIT.service" >/dev/null 2>&1 || true
    systemctl --user reset-failed "$RENEW_UNIT.timer" "$RENEW_UNIT.service" >/dev/null 2>&1 || true
}

schedule_renewal() {
    local here
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
    unschedule_renewal
    systemd-run --user --quiet --unit="$RENEW_UNIT" --description="renew the $CLUSTER cluster's certificates" \
        --on-calendar=hourly --property=Type=oneshot --working-directory="$here" \
        --setenv=TOPOLOGY="$(realpath "$TOPOLOGY")" \
        "$(command -v nix)" develop "$here" --command "$here/cluster.sh" renew
}

# The control plane's certificates renewed by itself (its pki-renew service; every one with --force), and every running
# worker joined again where its custodian holds no certificate or one past half its life, or the CAs changed: new keys
# in its custodian, certificated anew. Run at every `up`, so that a cluster left off past its certificates' life comes
# back with new ones, and on a schedule (`just cluster-renew`). Workers that joined before their keys were custodied
# have certificates in pki/nodes/, renewed as before until they join again.
cmd_renew() {
    local n force=()
    [ "${1:-}" = --force ] && { force=(--force); shift; }
    [ "$(state "$(ctr "$CONTROL_PLANE")")" = running ] || { echo "The control plane is not running." >&2; return 1; }
    podman exec "$(ctr "$CONTROL_PLANE")" test -f /etc/kubernetes/pki/issued.json 2>/dev/null || { echo "No PKI yet: nothing to renew."; return 0; }
    if [ ${#force[@]} -gt 0 ] || [ "${1:-}" = --rotate-now ]; then
        podman exec "$(ctr "$CONTROL_PLANE")" tundra-pki renew "${force[@]}" "$@" --restart | sed "s/^/  control plane: /"
    fi
    podman exec "$(ctr "$CONTROL_PLANE")" tundra-pki renew --scope nodes "${force[@]}" | sed "s/^/  /"
    # Joined workers only: joining one, with its labels and taints, is init's.
    for n in "${WORKERS[@]}"; do
        if [ "$(state "$(ctr "$n")")" != running ]; then
            echo "$n is not running: its certificates are carried at the next renew."
        elif ! has_joined "$n"; then
            echo "$n is not joined yet: cluster-init joins it."
        else
            refresh_worker "$n"
        fi
    done
    # The administrator's kubeconfig on this host, where one was written: its certificate is the control plane's, renewed
    # there, and a copy left behind expires within a week (u7c's, 2026-12-21).
    if [ -e "$KUBECONFIG_OUT" ]; then cmd_kubeconfig >/dev/null && echo "  $KUBECONFIG_OUT written again"; fi
}

# The node-role label kubectl shows, and cluster.dhall's labels and taints, on every worker (the control plane is no
# node). A worker registers with its labels and taints (NODE_LABELS, NODE_TAINTS); these are set again here, for a
# worker created before they changed, and with the node-role label, which a kubelet may not set (NodeRestriction).
apply_topology() {
    local n k v t
    for n in "${WORKERS[@]}"; do
        control_plane_kubectl label node "$n" --overwrite "node-role.kubernetes.io/worker=" >/dev/null
        while IFS=$'\t' read -r k v; do
            [ -n "$k" ] && control_plane_kubectl label node "$n" --overwrite "$k=$v" >/dev/null
        done < <(jq -r --arg n "$n" '.nodes[] | select(.name == $n) | .labels | to_entries[] | [.key, .value] | @tsv' <<<"$TOPO")
        while read -r t; do
            [ -n "$t" ] && control_plane_kubectl taint node "$n" --overwrite "$t" >/dev/null
        done < <(jq -r --arg n "$n" '.nodes[] | select(.name == $n) | .taints[] | "\(.key)=\(.value):\(.effect)"' <<<"$TOPO")
    done
    echo "Labels and taints applied."
}

wait_for_nodes() {
    local n i
    for n in "${WORKERS[@]}"; do
        for i in $(seq 1 60); do
            control_plane_kubectl get node "$n" >/dev/null 2>&1 && break
            [ "$i" -eq 60 ] && { echo "Node $n did not register. Check: just cluster-status, podman exec $(ctr "$n") vigil logs kubelet" >&2; exit 1; }
            sleep 3
        done
    done
    echo "All nodes registered."
}

cmd_init() {
    local n
    for n in "${NODES[@]}"; do
        [ "$(state "$(ctr "$n")")" = running ] || { echo "Node $(ctr "$n") is not running. Run 'just cluster-up' first." >&2; exit 1; }
    done
    just _gen-pki "$(ctr "$CONTROL_PLANE")" "$CONTROL_PLANE" control-plane
    # Each worker's CAs and certificates first, then what joins it: a joining worker's kubelet starts as soon as its
    # kubeconfig is written.
    for n in "${WORKERS[@]}"; do has_custodian "$n" || node_credentials "$n"; done
    for n in "${WORKERS[@]}"; do refresh_worker "$n"; done
    wait_for_nodes
    apply_topology
    # Applied by the control plane's cluster-bootstrap, once the apiserver answers
    until control_plane_kubectl -n kube-system get deployment coredns >/dev/null 2>&1; do sleep 2; done
    control_plane_kubectl -n kube-system rollout status deployment coredns --timeout=180s \
        || { echo "CoreDNS did not start. Check: kubectl -n kube-system describe pods -l k8s-app=kube-dns" >&2; exit 1; }
    echo ""
    echo "✓ Cluster '$CLUSTER' initialised. Run 'just cluster-kubeconfig', then:"
    echo "  export KUBECONFIG=$(pwd)/$KUBECONFIG_OUT"
    echo "  kubectl get nodes -o wide"
}

# A cluster made before Tundra's hardening, brought onto these images with its state (run after `up` on them). Its
# control plane's PKI is made anew as a fresh cluster's (P-384, seven-day leaves, no system:masters, the kubelets' own
# CAs, the encryption config), the old one moved aside in its volume (/etc/kubernetes/pre-tundra): reissuing leaves under
# the old CAs (RSA, ten years) would keep a PKI no check here was made for. The control plane then starts again on it,
# so etcd is given its keys (tundra-prepare does, once issued.json is there); init gives each worker its certificates;
# and every Secret is rewritten once, so those written before are encrypted at rest, not left until the first key
# rotation. A cluster whose PKI is Tundra's already (issued.json) has nothing moved: upgrade is init and the rewrite.
# Rehearsed on a copy of u7c, its own images and Tundra 92a1c00's cluster.sh, state kept (2026-12-14).
cmd_upgrade() {
    local control_plane recut=no; control_plane=$(ctr "$CONTROL_PLANE")
    [ "$(state "$control_plane")" = running ] || { echo "The control plane $control_plane is not running. Run '$0 up' on the new images first." >&2; exit 1; }
    if podman exec "$control_plane" test -f /etc/kubernetes/pki/issued.json; then
        echo "The control plane's PKI is Tundra's already: nothing moved."
    else
        echo "The control plane's PKI predates Tundra's: moving it to /etc/kubernetes/pre-tundra and making it anew."
        podman exec "$control_plane" sh -c 'cd /etc/kubernetes && mkdir -p pre-tundra && for f in *; do [ "$f" = pre-tundra ] || mv "$f" pre-tundra/; done'
        just _gen-pki "$control_plane" "$CONTROL_PLANE" control-plane
        echo "Starting the control plane again on its new PKI."
        podman restart --time 30 "$control_plane" >/dev/null
        recut=yes
    fi
    cmd_init
    echo "Rewriting every Secret once, so each is encrypted at rest..."
    podman exec "$control_plane" sh -c 'kubectl --kubeconfig /etc/kubernetes/admin.conf get secrets --all-namespaces -o json \
        | kubectl --kubeconfig /etc/kubernetes/admin.conf replace -f - >/dev/null'
    # A legacy service-account token (a Secret of type kubernetes.io/service-account-token) was signed once, under the
    # old key, and stored: every pod that mounts it is refused, a new pod too (u7c, 2026-12-14: attestation, the
    # deployer and two more answered Unauthorized). Emptied, the token controller signs it again under the new key, and
    # the kubelet carries the new token into the pods that mount it.
    if [ "$recut" = yes ]; then
        echo "Signing each legacy service-account token again under the new key..."
        podman exec "$control_plane" sh -c "kubectl --kubeconfig /etc/kubernetes/admin.conf get secrets --all-namespaces \
            --field-selector type=kubernetes.io/service-account-token -o json \
            | jq -r '.items[] | [.metadata.namespace, .metadata.name] | @tsv'" \
        | while IFS=$'\t' read -r ns name; do
            podman exec "$control_plane" kubectl --kubeconfig /etc/kubernetes/admin.conf -n "$ns" patch secret "$name" \
                --type json -p '[{"op":"remove","path":"/data/token"}]' >/dev/null && echo "  $ns/$name"
        done
    fi
    echo "✓ Cluster '$CLUSTER' upgraded."
    [ "$recut" = no ] || echo "  An administrator's kubeconfig from before its PKI was made anew no longer works: run '$0 kubeconfig'."
}

# ── the rest ─────────────────────────────────────────────────────────────────────────────────────────────────────────

cmd_kubeconfig() {
    # The administrator's, self-contained (the control plane's names its files by path, inside the node).
    # Written whole or not at all: a failed write leaves the one there.
    (umask 077; podman exec "$(ctr "$CONTROL_PLANE")" tundra-pki kubeconfig --server "https://127.0.0.1:$PORT" > "$KUBECONFIG_OUT.partial")
    mv "$KUBECONFIG_OUT.partial" "$KUBECONFIG_OUT"
    echo "export KUBECONFIG=$(pwd)/$KUBECONFIG_OUT"
}

cmd_down() {
    local n c
    unschedule_renewal
    for n in "${NODES[@]}"; do
        c=$(ctr "$n")
        podman stop --time 30 "$c" >/dev/null 2>&1 || true
        podman rm "$c" >/dev/null 2>&1 || true
    done
    podman stop --time 2 "$HUB" >/dev/null 2>&1 || true
    podman unshare sh -c 'for f in "$1"/*; do [ -e "$f" ] || continue; umount "$f" 2>/dev/null || true; rm -f "$f"; done' _ "$NETNS_DIR"
    rm -rf "$PID_DIR"
    echo "Cluster '$CLUSTER' is down. Its state stays on its volumes."
}

# Every volume of the cluster's, also those of a node no longer in cluster.dhall, or of a role it no longer has.
cmd_reset() {
    cmd_down
    local v
    podman volume ls -q | grep -E "^$CLUSTER-.+-(pki|etcd|kubelet|containerd|local-path|audit)\$" | while read -r v; do
        podman volume rm -f "$v" >/dev/null
    done
    rm -f "$KUBECONFIG_OUT"
    echo "Cluster '$CLUSTER' wiped. Next: just cluster-up && just cluster-init"
}

cmd_status() {
    podman ps -a --filter "name=^$CLUSTER-" --format 'table {{.Names}}\t{{.Status}}'
    echo ""
    control_plane_kubectl get nodes -o wide 2>/dev/null || echo "(the control plane's apiserver does not answer)"
}

# Its commands, when run; sourced (tests/api-port.sh), it only defines its functions.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    case "${1:-}" in
        up)         cmd_up ;;
        init)       cmd_init ;;
        upgrade)    cmd_upgrade ;;
        down)       cmd_down ;;
        reset)      cmd_reset ;;
        kubeconfig) cmd_kubeconfig ;;
        renew)      shift; cmd_renew "$@" ;;
        status)     cmd_status ;;
        *)          echo "usage: $0 up|init|upgrade|down|reset|kubeconfig|renew [--force] [--rotate-now]|status" >&2; exit 2 ;;
    esac
fi
