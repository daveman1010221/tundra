# host/node.nix
#
# A machine that carries one Tundra node, rootless, as the development hosts carry theirs (Polar's
# docs/plans/node-base.md, part 3.2): the node is a podman container run by an unprivileged user, `tundra`, and holds
# rights over its own user and network namespaces and nothing else. What it needs from the machine, the machine gives
# it here, as a development host's configuration does (the README's Requirements):
#   - the user, its subordinate IDs, and a user manager that runs without a login (lingering);
#   - the cgroup controllers a kubelet in a user namespace needs, delegated to that user;
#   - the kernel modules its pods' networking uses, loaded, since a rootless node cannot load them;
#   - the kernel key quota raised, since every container on the node draws on the user's;
#   - its state on a disk of its own, the machine's root being in memory;
#   - its network, which the machine plumbs (part 3.3), as cluster.sh's hub does on a development host.
# The node runs from the machine's own store: its root is the node's directory there (nix-container-lib's rootfs),
# read-only, with the store mounted in read-only, so every byte it runs is read from the store, as dm-verity checks it
# there, and none is copied out of it; nothing is pulled. It writes only to its volumes, on the state disk, and to the
# small tmpfs its image names, each of a bounded size.
#
# The network. The node's user makes the node's network namespace, inside its own user namespace (podman's), so the
# node holds the network rights a kubelet and its CNI need there, and no others; a process of the user holds it open
# and says which it is. The machine, as root, checks that process is the user's and in namespaces of its own, not the
# machine's, then gives the namespace a veth pair to the machine (eth0 in the node, tundra0 on the machine), its
# address, and a route to the node's pods. The node waits for its address before it starts. Inside, the node manages
# its pods' network itself. The machine is also 10.0.2.2 on that link, the address every Tundra image calls the host
# (where slirp4netns put it on a development host), and answers DNS there, on the port the images ask (5300).
#
# The topology. One image serves every machine: what a machine is (its node's role, its name, its index among the
# cluster's machines, the others' addresses) is its topology, read at boot (Polar's node-base, part 3.3). Each machine
# says where it comes from (`tundra-topology-source`: on Azure its user data, in a test a file), into
# /run/tundra/topology.in; `tundra-topology` checks it and publishes it as /run/tundra/topology.json, and sets the
# kernel's hostname to the node's name (V-242404: a node's name is its host's). Everything after reads that. A machine
# whose topology is missing or malformed holds: its node never starts.
{ config, lib, pkgs, ... }:
let
  cfg = config.tundra.node;
  uid = 900;
  podman = config.virtualisation.podman.package;
  container = "tundra-node";
  topology = "/run/tundra/topology.json";
  # The label and taint a worker's pool is named by on its node, as a dev cluster's are (cluster.dhall, poolKey).
  poolKey = "polar.dev/pool";
  # Each of the node's volumes, by a name made from where it is mounted (/var/lib/kubelet: tundra-var-lib-kubelet).
  volumeName = path: "tundra" + lib.replaceStrings [ "/" ] [ "-" ] path;

  # The node's addresses, from its index among the cluster's machines (the topology's): the link's two ends (a /30), and
  # its pods' range. Shell, for the scripts below, read once from the published topology; exported, since not every
  # script uses all four.
  addresses = ''
    index=$(jq -r .index ${topology})
    name=$(jq -r .name ${topology})
    host_ip=10.77.$index.1
    node_ip=10.77.$index.2
    pod_cidr=10.244.$index.0/24
    export name host_ip node_ip pod_cidr
  '';

  # What the services that answer a request on a socket share: a command in the node, a refusal (a reply like any other,
  # its reason in it), and the address the cluster's API server answers at.
  answering = ''
    in_node() { podman exec -i ${container} "$@"; }
    refuse() { jq -cn --arg why "$1" '{refused: $why}'; exit 0; }
    api_server() {
      printf 'https://%s:%s' "$node_ip" "$(in_node cat /etc/tundra/ports.json </dev/null | jq -r '.["kube-apiserver"].api.port')"
    }
  '';

  # The topology, checked: a name a node may have, one of the roles, an index in range, and peers each with an index
  # in range, not the machine's own, and an IPv4 address; and for a worker, the pool it may name, dedicated (labelled and
  # tainted) unless it says otherwise.
  checkTopology = pkgs.writeShellApplication {
    name = "tundra-topology";
    runtimeInputs = [ pkgs.jq pkgs.coreutils ];
    text = ''
      until [ -s /run/tundra/topology.in ]; do sleep 1; done
      jq -e -f ${./topology.jq} /run/tundra/topology.in >/dev/null || { echo "tundra-topology: malformed; the node holds" >&2; exit 1; }
      jq '{name, role, index, peers: (.peers // [])}
        + (if .pool then {pool, dedicated: (if .dedicated == null then true else .dedicated end)} else {} end)' \
        /run/tundra/topology.in > ${topology}.partial
      chmod 0444 ${topology}.partial
      mv ${topology}.partial ${topology}
      name=$(jq -r .name ${topology})
      echo "$name" > /proc/sys/kernel/hostname
      echo "tundra-topology: $name, $(jq -r .role ${topology}), index $(jq -r .index ${topology}), $(jq '.peers | length' ${topology}) peers$(jq -r 'if .pool then ", pool \(.pool)\(if .dedicated then "" else ", open" end)" else "" end' ${topology})"
    '';
  };
  # Every Tundra image's name for the host (its CoreDNS forwards to 10.0.2.2:5300).
  theHost = "10.0.2.2";
  # Where the node's user says which process holds its network namespace.
  netnsPid = "/run/user/${toString uid}/tundra/netns.pid";

  # The user's side: a network namespace in podman's user namespace, held open by this process, which names itself.
  hold = pkgs.writeShellScript "tundra-node-netns-hold" ''
    echo $$ > ${netnsPid}
    exec ${pkgs.util-linux}/bin/unshare --net ${pkgs.coreutils}/bin/sleep infinity
  '';
  netns = pkgs.writeShellApplication {
    name = "tundra-node-netns";
    runtimeInputs = [ podman pkgs.coreutils ];
    text = ''
      mkdir -p "$(dirname ${netnsPid})"
      exec podman unshare ${hold}
    '';
  };

  # The machine's side, as root: the node's link, once the holding process is shown to be the user's, and again
  # whenever the namespace it holds changes. Its traffic out is the machine's (masqueraded), except to Azure's
  # metadata service and platform endpoint, which no pod reaches; to another node or its pods it keeps its own address,
  # so a control plane sees each kubelet as the node it is.
  netRules = pkgs.writeText "tundra-node.nft" ''
    table ip tundra-node
    delete table ip tundra-node
    table ip tundra-node {
      chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "tundra0" ip daddr { 169.254.169.254, 168.63.129.16 } drop
      }
      chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr { 10.77.0.0/16, 10.244.0.0/16 } ip daddr != { 10.77.0.0/16, 10.244.0.0/16 } oifname != "tundra0" masquerade
      }
    }
  '';
  plumb = pkgs.writeShellApplication {
    name = "tundra-node-network";
    runtimeInputs = [ pkgs.iproute2 pkgs.util-linux pkgs.nftables pkgs.coreutils pkgs.gnugrep pkgs.jq ];
    text = ''
      ${addresses}
      # The process named is the node's user's, in a network and a user namespace that are not the machine's: what the
      # machine plumbs is then the user's own, and gives it nothing it could not have made itself.
      theirs() {
        local pid=$1 r e s f
        [[ $pid =~ ^[0-9]+$ ]] || return 1
        read -r _ r e s f < <(grep '^Uid:' "/proc/$pid/status" 2>/dev/null) || return 1
        [ "$r $e $s $f" = "${toString uid} ${toString uid} ${toString uid} ${toString uid}" ] || return 1
        [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || return 1
        [ "$(readlink "/proc/$pid/ns/user")" != "$(readlink /proc/1/ns/user)" ]
      }
      plumb() {
        local pid=$1
        in_node() { nsenter --target "$pid" --net "$@"; }
        ip link del tundra0 2>/dev/null || true
        ip link add tundra0 type veth peer name eth0 netns "$pid"
        ip addr add "$host_ip/30" dev tundra0
        ip addr add ${theHost}/32 dev tundra0
        ip link set tundra0 up
        in_node ip link set lo up
        in_node ip addr add "$node_ip/30" dev eth0
        in_node ip link set eth0 up
        in_node ip route add default via "$host_ip"
        ip route replace "$pod_cidr" via "$node_ip" dev tundra0
        ${lib.optionalString config.tundra.node.peerRoutes ''
        # The other machines' nodes and pods, through each machine's own address.
        jq -r '.peers[] | "\(.index) \(.address)"' ${topology} | while read -r peer address; do
          ip route replace "10.77.$peer.0/30" via "$address"
          ip route replace "10.244.$peer.0/24" via "$address"
        done
        ''}
        echo "tundra-node-network: the node's link is up (process $pid; node $node_ip, pods $pod_cidr)"
      }

      nft -f ${netRules}
      last=""
      while true; do
        pid=$(cat ${netnsPid} 2>/dev/null || true)
        if [ -n "$pid" ] && theirs "$pid"; then
          ns=$(readlink "/proc/$pid/ns/net")
          if [ "$ns" != "$last" ] && plumb "$pid"; then last=$ns; fi
        fi
        sleep 2
      done
    '';
  };

  # What the machine may ask the node's supervisor: to read, never to change (vigild's `read`; Polar's end effector reads
  # the components' logs so). A process of the machine that is not the node's user is, to the node, the user nobody maps
  # to (65534). It reaches the socket through the node's first process's root (/run/tundra/node/pid), which takes a
  # capability of its own (CAP_SYS_PTRACE) or being the node's user, so the socket's mode opens it to no other user of
  # the machine; and vigild answers each caller by its user, whatever the mode. The node's own layer is 001 (nix-container-lib).
  machineReads = pkgs.writeText "002-machine-reader.yaml" ''
    identities:
      machine-reader:
        access: read
        local:
          user-id: 65534
  '';

  # The node's container, as `just up` runs it, in the foreground under its service: systemd supervises conmon, and
  # hears from it once the container runs. It joins the namespace its user holds, once the machine has given that its
  # address, and is told its address and pods' range, as cluster.sh tells a cluster's node. Its root and its settings
  # (command, user, working directory, environment) are what its image would carry. One for each role the image
  # carries; the topology's role chooses. Its own name resolves (--add-host), as tundra-prepare makes sure of: on a
  # development host by appending it to /etc/hosts, which a read-only root cannot (found on Azure, 2026-12-15, where
  # no hosts file lists the node's name, as a test's does).
  runFor = role: node: let runsPods = role != "control-plane"; in pkgs.writeShellApplication {
    name = "tundra-node-run-${role}";
    runtimeInputs = [ podman pkgs.coreutils pkgs.gnugrep pkgs.iproute2 pkgs.util-linux pkgs.jq ];
    text = ''
      ${addresses}
      settings=${node.rootfsConfig}
      env=()
      while IFS= read -r e; do env+=(--env "$e"); done < <(jq -r '.Env[]' "$settings")
      # Its pool, where its topology names one: its node registers labelled with it, and tainted for it unless it is open.
      pool=$(jq -r '.pool // empty' ${topology})
      if [ -n "$pool" ]; then
        env+=(--env "NODE_LABELS=${poolKey}=$pool")
        if [ "$(jq -r .dedicated ${topology})" = true ]; then
          env+=(--env "NODE_TAINTS=${poolKey}=$pool:NoSchedule")
        fi
      fi
      mapfile -t command < <(jq -r '.Cmd[]' "$settings")
      until [ -s ${netnsPid} ]; do sleep 1; done
      pid=$(cat ${netnsPid})
      until podman unshare nsenter --target "$pid" --net ip -4 -o addr show dev eth0 2>/dev/null | grep -q " $node_ip/"; do
        sleep 2
      done
      exec podman run \
        --name ${container} --replace --rm \
        --pidfile /run/tundra/node/pid \
        --sdnotify=conmon --cgroups=split \
        --hostname "$name" \
        --add-host "$name:127.0.0.1" \
        --network "ns:/proc/$pid/ns/net" \
        --dns ${theHost} --dns-search=. \
        ${lib.optionalString runsPods "--privileged --pids-limit -1 --cgroupns=private --ipc=host --security-opt seccomp=unconfined --security-opt apparmor=unconfined --volume /run/booted-system/kernel-modules/lib/modules:/lib/modules:ro"} \
        --rootfs --read-only --read-only-tmpfs=false \
        --volume /nix/store:/nix/store:ro \
        ${lib.concatStringsSep " " (lib.mapAttrsToList (path: size: "--mount type=tmpfs,destination=${path},tmpfs-size=${size}") node.scratch)} \
        ${lib.concatMapStringsSep " " (path: "--volume ${volumeName path}:${path}") (node.volumes ++ node.writtenVolumes)} \
        --user "$(jq -r .User "$settings")" --workdir "$(jq -r .WorkingDir "$settings")" "''${env[@]}" \
        --env NODE_NAME="$name" \
        --env NODE_IP="$node_ip" \
        --env POD_CIDR="$pod_cidr" \
        --env VIGIL_SOCKET_MODE=666 \
        --volume ${machineReads}:/run/vigil/layers/002-machine-reader.yaml:ro \
        ${node.rootfs} "''${command[@]}"
    '';
  };
  # The role, from the topology, chooses which of the image's nodes runs.
  byRole = what: pkgs.writeShellApplication {
    name = "tundra-node-${what.name}";
    runtimeInputs = [ pkgs.jq ];
    text = ''
      case "$(jq -r .role ${topology})" in
      ${lib.concatStrings (lib.mapAttrsToList (role: node: ''
        ${role}) exec ${lib.getExe (what.for role node)} ;;
      '') cfg.builds)}
        *) echo "tundra-node: this image carries no node of the role its topology names" >&2; exit 1 ;;
      esac
    '';
  };
  run = byRole { name = "run"; for = runFor; };

  # Once, and again harmlessly, by the node's role. A single node: its PKI (`just init`'s _gen-pki), then untainted
  # once Ready (_untaint), so its own pods schedule. A control plane: its PKI, as cluster.sh's _gen-pki makes it, until
  # its API server answers. A worker: joined once its credentials are carried to it, until its node is Ready.
  initFor = role: node: pkgs.writeShellApplication {
    name = "tundra-node-init-${role}";
    runtimeInputs = [ podman pkgs.coreutils pkgs.gnugrep pkgs.jq ];
    text = addresses + {
      single = ''
        podman exec ${container} tundra-pki init --role single --node "$name" --ip "$node_ip"
        k() { podman exec ${container} kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
        until k get nodes 2>/dev/null | grep -q ' Ready'; do sleep 3; done
        k taint nodes --all node-role.kubernetes.io/control-plane- 2>/dev/null || true
        echo "tundra-node: $name is Ready"
      '';
      control-plane = ''
        podman exec ${container} tundra-pki init --role control-plane --node "$name" --ip "$node_ip"
        until podman exec ${container} kubectl --kubeconfig /etc/kubernetes/admin.conf get --raw /readyz >/dev/null 2>&1; do
          sleep 3
        done
        echo "tundra-node: $name, the control plane, answers"
      '';
      # A worker carries no kubectl: its kubelet's own health, on the port its image registers, says it runs; the
      # control plane says it is Ready.
      # Joined once its kubelet has its kubeconfig and its custodian holds the certificate that names: a node that
      # started again has neither until it joins again (tundra-prepare).
      worker = ''
        until podman exec ${container} test -s /etc/kubernetes/kubelet.conf 2>/dev/null \
          && podman exec --user ${toString joinUid}:${toString joinUid} ${container} \
               custodian --socket /run/custodian/custodian.sock certificate --slot kubelet-client >/dev/null 2>&1; do
          sleep 3
        done
        healthz=$(jq -r '.kubelet.healthz | "http://\(.bind):\(.port)/healthz"' ${node.rootfs}/etc/tundra/ports.json)
        until podman exec ${container} curl -fsS "$healthz" >/dev/null 2>&1; do sleep 3; done
        echo "tundra-node: $name, joined, runs its kubelet"
      '';
    }.${role};
  };
  init = byRole { name = "init"; for = initFor; };

  # The join of a worker on another machine, machine by machine (Polar's docs/plans/node-base/joining.md): one JSON
  # request on standard input, one JSON reply on standard output, for whatever carries the join between the machines
  # (Polar's overlay), which is the gate: it asks a control plane to sign only for a worker it admitted, by the name and
  # address that worker's signed topology gives. By the machine's role:
  #   worker:        {"op":"need"}      -> {"requests": {slot: CSR}} for a join, or {"requests": null} if none is due
  #                  {"op":"install", "cas", "certificates", "server"} -> {"done": true}, or {"again": true} where the
  #                                       cluster's CAs changed and the custodian started again: join again at once
  #   control plane: {"op":"sign", "node", "ip", "requests"} -> {"certificates": {slot: PEM}, "cas", "server"}
  # A join is due where the custodian holds no certificate (its node started again: its keys are in its memory alone) or
  # one past half its life. The keys are made in the worker's custodian and never leave it; the control plane's
  # tundra-pki signs each request for the leaf the slot names, its subject, use and names tundra-pki's own.
  joinUid = 971;
  joinScript = pkgs.writeShellApplication {
    name = "tundra-join";
    runtimeInputs = [ podman pkgs.coreutils pkgs.gnugrep pkgs.jq pkgs.openssl ];
    text = addresses + answering + ''
      request=$(head -c 1048576)
      op=$(jq -r '.op // empty' <<<"$request")
      role=$(jq -r .role ${topology})
      custodian() {
        podman exec -i --user ${toString joinUid}:${toString joinUid} ${container} \
          custodian --socket /run/custodian/custodian.sock "$@"
      }
      slots=(kubelet-client kubelet-serving kube-proxy kube-nftpolicy)

      # Whether the custodian holds the kubelet's client certificate with more than half its life left.
      fresh() {
        local cert start end s e now
        cert=$(custodian certificate --slot kubelet-client </dev/null 2>/dev/null) || return 1
        start=$(openssl x509 -noout -startdate <<<"$cert" | cut -d= -f2)
        end=$(openssl x509 -noout -enddate <<<"$cert" | cut -d= -f2)
        s=$(date -d "$start" +%s); e=$(date -d "$end" +%s); now=$(date +%s)
        [ $((now - s)) -lt $(((e - s) / 2)) ]
      }

      # A file of the node's, replaced whole, never seen half written.
      put() {
        in_node sh -c "umask 077; cat > $1.partial && chmod $2 $1.partial && mv $1.partial $1"
      }

      # A kubeconfig for a user whose client key is the custodian's slot, never a key.
      kubeconfig() {
        local user=$1 slot=$2 ca server cert key
        ca=$(jq -r '.cas.ca' <<<"$request" | base64 -w0)
        server=$(jq -r .server <<<"$request")
        cert=$(jq -r --arg s "$slot" '.certificates[$s]' <<<"$request" | base64 -w0)
        key=$(printf 'custodian:%s\n' "$slot" | base64 -w0)
        printf 'apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: %s\n    server: %s\n  name: kubernetes\ncontexts:\n- context:\n    cluster: kubernetes\n    user: %s\n  name: %s@kubernetes\ncurrent-context: %s@kubernetes\nusers:\n- name: %s\n  user:\n    client-certificate-data: %s\n    client-key-data: %s\n' \
          "$ca" "$server" "$user" "$user" "$user" "$user" "$cert" "$key"
      }

      case "$role:$op" in
        worker:need)
          if fresh; then jq -cn '{requests: null}'; exit 0; fi
          requests='{}'
          for spec in "kubelet-client|system:node:$name|system:nodes" "kubelet-serving|system:node:$name|" \
                      "kube-proxy|system:kube-proxy|" "kube-nftpolicy|system:kube-nftpolicy|"; do
            IFS='|' read -r slot common_name organization <<<"$spec"
            args=(request --slot "$slot" --common-name "$common_name")
            [ -n "$organization" ] && args+=(--organization "$organization")
            csr=$(custodian "''${args[@]}" </dev/null)
            requests=$(jq -c --arg s "$slot" --arg c "$csr" '. + {($s): $c}' <<<"$requests")
          done
          jq -cn --argjson r "$requests" '{requests: $r}'
          ;;
        worker:install)
          # One PEM bundle: each certificate on lines of its own, whether or not it came with a newline at its end.
          anchors=$(jq -r '[.cas.ca, .cas.kubelet_serving_ca] | map(rtrimstr("\n")) | join("\n")' <<<"$request")
          want=$(sha256sum <<<"$anchors" | cut -d' ' -f1)
          pinned=$(custodian anchors <<<"$anchors" 2>&1) || true
          if grep -q AnchorsPinned <<<"$pinned"; then
            held=$(in_node cat /etc/kubernetes/pki/anchors.sha256 </dev/null 2>/dev/null || true)
            if [ "$want" != "$held" ]; then
              # The custodian pins the CAs once: new ones need it started again, and with it new keys.
              in_node vigil services restart custodian </dev/null >/dev/null
              jq -cn '{again: true}'; exit 0
            fi
          elif [ -n "$pinned" ]; then
            refuse "the custodian did not pin the cluster's CAs: $pinned"
          fi
          for slot in "''${slots[@]}"; do
            jq -r --arg s "$slot" '.certificates[$s]' <<<"$request" | custodian install --slot "$slot" \
              || refuse "the custodian did not take $slot's certificate"
          done
          # Its components have their kubeconfigs, and run with them: a node that started again has none until now
          # (tundra-prepare), so nothing of it is restarted as it starts.
          joined=no
          in_node test -f /etc/kubernetes/kubelet.conf </dev/null && joined=yes
          jq -r .cas.ca <<<"$request" | put /etc/kubernetes/pki/ca.crt 644
          jq -r .cas.kubelet_client_ca <<<"$request" | put /etc/kubernetes/pki/kubelet-client-ca.crt 644
          jq -r '.certificates["kubelet-serving"]' <<<"$request" | put /etc/kubernetes/pki/kubelet-serving.crt 644
          printf 'custodian:kubelet-serving\n' | put /etc/kubernetes/pki/kubelet-serving.key 600
          printf '%s\n' "$want" | put /etc/kubernetes/pki/anchors.sha256 644
          kubeconfig system:kube-nftpolicy kube-nftpolicy | put /etc/kubernetes/kube-nftpolicy.conf 600
          kubeconfig system:kube-proxy kube-proxy | put /etc/kubernetes/kube-proxy.conf 600
          # The kubelet's last: a joining worker's kubelet starts as soon as its kubeconfig is there.
          kubeconfig "system:node:$name" kubelet-client | put /etc/kubernetes/kubelet.conf 600
          if [ $joined = yes ]; then
            in_node vigil services restart kubelet kube-proxy kube-nftpolicy </dev/null >/dev/null
          fi
          echo "tundra-join: $name joined, its keys in its custodian" >&2
          jq -cn '{done: true}'
          ;;
        control-plane:sign)
          node=$(jq -r .node <<<"$request")
          ip=$(jq -r .ip <<<"$request")
          [[ $node =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || refuse "no node name: $node"
          [[ $ip =~ ^10\.77\.([0-9]{1,3})\.2$ ]] || refuse "no node address: $ip"
          certificates='{}'
          for slot in "''${slots[@]}"; do
            cert=$(jq -r --arg s "$slot" '.requests[$s] // empty' <<<"$request" \
              | in_node tundra-pki sign --node "$node" --ip "$ip" --leaf "$slot") \
              || refuse "tundra-pki did not sign $slot for $node"
            certificates=$(jq -c --arg s "$slot" --arg c "$cert" '. + {($s): $c}' <<<"$certificates")
          done
          jq -cn --argjson c "$certificates" --arg server "$(api_server)" \
            --arg ca "$(in_node cat /etc/kubernetes/pki/ca.crt </dev/null)" \
            --arg client "$(in_node cat /etc/kubernetes/pki/kubelet-client-ca.crt </dev/null)" \
            --arg serving "$(in_node cat /etc/kubernetes/pki/kubelet-serving-ca.crt </dev/null)" \
            '{certificates: $c, server: $server, cas: {ca: $ca, kubelet_client_ca: $client, kubelet_serving_ca: $serving}}'
          echo "tundra-join: signed $node at $ip" >&2
          ;;
        *) refuse "a $role machine does not answer \"$op\"" ;;
      esac
    '';
  };

  # An administrator's certificate, asked of a control plane's machine: one JSON request on standard input,
  #   {"name", "until", "request"} -> {"certificate", "ca", "server"}
  # the person's name, when the certificate ends (seconds since 1970) and their own certificate request; the reply, what
  # their kubeconfig needs beside the key they made and keep. For whatever decides who may administer the cluster (Polar's
  # administrator's listener), which is the gate: this signs for any name it is given. Its own socket and group, never the
  # join's: what carries a worker's join has no way to make an administrator.
  administratorScript = pkgs.writeShellApplication {
    name = "tundra-administrator";
    runtimeInputs = [ podman pkgs.coreutils pkgs.jq ];
    text = addresses + answering + ''
      request=$(head -c 65536)
      role=$(jq -r .role ${topology})
      case "$role" in
        control-plane|single) ;;
        *) refuse "a $role machine signs no administrator's certificate" ;;
      esac
      person=$(jq -er '.name | strings' <<<"$request") || refuse "no name"
      ends=$(jq -er '.until | numbers' <<<"$request") || refuse "no moment for it to end"
      [[ $ends =~ ^[0-9]{1,12}$ ]] || refuse "no moment for it to end: $ends"
      ca=$(in_node cat /etc/kubernetes/pki/ca.crt </dev/null) || refuse "the control plane has no CA yet"
      certificate=$(jq -r '.request | strings' <<<"$request" \
        | in_node tundra-pki sign-administrator --name="$person" --until="$ends") \
        || refuse "tundra-pki did not sign for $person"
      jq -cn --arg certificate "$certificate" --arg ca "$ca" --arg server "$(api_server)" \
        '{certificate: $certificate, ca: $ca, server: $server}'
      echo "tundra-administrator: signed for $person, until $(date -u -d "@$ends" +%FT%TZ)" >&2
    '';
  };

  # A program that answers one request at a time on a socket of the machine's, as the node's user.
  answers = { description, socket, group, program }: {
    socket = {
      inherit description;
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = socket;
        Accept = true;
        SocketMode = "0660";
        SocketGroup = group;
        RemoveOnStop = true;
      };
    };
    service = {
      description = "${description}, one request";
      path = [ "/run/wrappers" ];
      unitConfig.RequiresMountsFor = "/var/lib/tundra";
      environment = { XDG_RUNTIME_DIR = "/run/user/${toString uid}"; HOME = "/var/lib/tundra"; };
      serviceConfig = {
        User = "tundra";
        Group = "tundra";
        StandardInput = "socket";
        StandardOutput = "socket";
        StandardError = "journal";
        ExecStart = lib.getExe program;
        TimeoutSec = 120;
      };
    };
  };
  join = answers {
    description = "The machine's join of a worker";
    socket = "/run/tundra/join.sock";
    group = cfg.joinGroup;
    program = joinScript;
  };
  administrator = answers {
    description = "The machine's signing of an administrator's certificate";
    socket = "/run/tundra/administrator.sock";
    group = cfg.administratorGroup;
    program = administratorScript;
  };
in
{
  options.tundra.node = {
    builds = lib.mkOption {
      type = lib.types.attrsOf lib.types.attrs;
      description = "The nodes the image carries, by role (single, control-plane, worker), each as the flake's mkNode builds it: its rootfs and rootfsConfig, its volumes and writtenVolumes, and its scratch tmpfs with their sizes. The topology's role chooses which runs.";
    };
    peerRoutes = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Whether the machine routes the other machines' nodes and pods through each one's own address, in clear on the machines' network. Off where something else carries them: Polar's overlay, encrypted (Polar's docs/plans/node-base/overlay.md).";
    };
    joinGroup = lib.mkOption {
      type = lib.types.str;
      default = "root";
      description = "The group that reaches the machine's join socket (/run/tundra/join.sock), beside root: what carries a worker's join between the machines (Polar's overlay), which asks a control plane to sign only for a worker it admitted. It signs certificates for any node name it is given, so nothing else may reach it.";
    };
    administratorGroup = lib.mkOption {
      type = lib.types.str;
      default = "root";
      description = "The group that reaches the machine's administrator socket (/run/tundra/administrator.sock), beside root: what decides who may administer the cluster (Polar's administrator's listener). It signs an administrator's certificate for any person's name it is given, so nothing else may reach it.";
    };
    stateDevice = lib.mkOption {
      type = lib.types.str;
      description = "The disk the node's state is kept on, by a name of its own (never the kernel's), given a filesystem the first time it is used.";
    };
  };

  config = {
    # Fixed as its user is: its files outlive the image, on the state disk.
    users.groups.tundra.gid = uid;
    users.users.tundra = {
      isSystemUser = true;
      # Fixed, so that its user manager's unit (user@900) can be named below.
      uid = uid;
      group = "tundra";
      home = "/var/lib/tundra";
      # Its user manager runs from boot, with no login: the node's service is one of its units.
      linger = true;
      # As a development host's user has (`/etc/subuid`): the node's root and its pods' users map into this range.
      subUidRanges = [ { startUid = 100000; count = 65536; } ];
      subGidRanges = [ { startGid = 100000; count = 65536; } ];
    };

    # The node's state, on its own disk, which is the user's home; the first boot gives it a filesystem. A machine
    # without the disk still boots (`nofail`), and its node waits for the disk.
    fileSystems."/var/lib/tundra" = {
      device = cfg.stateDevice;
      fsType = "ext4";
      autoFormat = true;
      # Waited for however long it takes: Azure attaches a machine's data disk only once the machine has reported ready,
      # minutes into its first boot (seen on Azure, 2026-12-15: at 226 s). The boot does not wait on a `nofail` disk;
      # only the node does, and holds until the disk is there.
      options = [ "nofail" "x-systemd.device-timeout=infinity" ];
    };
    # In order, since the boot does not wait for a `nofail` disk: the disk mounted, its root made the user's, and only
    # then the user's manager, so the node starts in a home of its own. (A rule run at boot instead found the directory
    # before the disk was mounted over it, and podman, in a home owned by root, could not make its configuration.)
    systemd.services.tundra-home = {
      description = "The Tundra node's state disk, its user's";
      unitConfig.RequiresMountsFor = "/var/lib/tundra";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = [
          "${pkgs.coreutils}/bin/chown tundra:tundra /var/lib/tundra"
          "${pkgs.coreutils}/bin/chmod 0700 /var/lib/tundra"
        ];
      };
    };
    systemd.services."user@${toString uid}" = {
      overrideStrategy = "asDropin";
      requires = [ "tundra-home.service" "tundra-topology.service" ];
      after = [ "tundra-home.service" "tundra-topology.service" ];
    };

    # The machine's topology, from wherever the machine says (`tundra-topology-source`), checked and published.
    systemd.services.tundra-topology = {
      description = "The machine's topology, checked";
      wantedBy = [ "multi-user.target" ];
      wants = [ "tundra-topology-source.service" ];
      after = [ "tundra-topology-source.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = lib.getExe checkTopology;
        StandardOutput = "journal+console";
        TimeoutStartSec = 600;
      };
    };

    virtualisation.podman.enable = true;

    # The join and the administrator's certificate, a request at a time, each on its own socket (above).
    systemd.sockets.tundra-join = join.socket;
    systemd.services."tundra-join@" = join.service;
    systemd.sockets.tundra-administrator = administrator.socket;
    systemd.services."tundra-administrator@" = administrator.service;

    # What a kubelet in a user namespace needs of the cgroup tree, as a development host delegates it.
    systemd.services."user@".serviceConfig.Delegate = "cpu cpuset io memory pids";
    # Memory the node's processes may lock: the custodian locks all of its own, up to 8 MiB, and will not hold keys
    # without; twice that, on the user's manager (whose limit its services inherit) and on the node's service.
    systemd.services."user@".serviceConfig.LimitMEMLOCK = "16M";

    # The modules the node's networking uses (kube-proxy and kube-nftpolicy in nftables mode, the pods' bridge and
    # veth pairs, the container's overlay filesystem), as a development host has them loaded.
    boot.kernelModules = [
      "overlay" "bridge" "veth" "tun"
      "nf_tables" "nft_chain_nat" "nft_compat" "nft_ct" "nft_fib" "nft_fib_ipv4" "nft_limit" "nft_log" "nft_masq"
      "nft_nat" "nft_numgen" "nft_reject" "nft_reject_ipv4" "nf_reject_ipv4" "nf_log_syslog"
    ];
    boot.kernel.sysctl = {
      # Every container on a rootless node is the host user, drawing on one key quota (the README's Requirements).
      "kernel.keys.maxkeys" = 20000;
      "kernel.keys.maxbytes" = 2000000;
      # The machine routes its node's traffic: the node's link to the machine's network (a divergence from a STIG rule
      # that a machine which is not a router does not forward, to write down with the NixOS STIG's).
      "net.ipv4.ip_forward" = 1;
      # No process may ptrace another, root's included, so that root in the node cannot read the custodian's keys
      # through it (the custodian refuses its own callers' memory and is undumpable; this holds off the rest). A value
      # the running kernel will not lower: undoing it needs a reboot.
      "kernel.yama.ptrace_scope" = 3;
    };

    # The machine's resolver, which the node's CoreDNS forwards to, on the address and port every image asks; only that
    # port is open to the node's link.
    services.resolved = {
      enable = true;
      settings.Resolve.DNSStubListenerExtra = "${theHost}:5300";
    };
    networking.firewall.interfaces.tundra0 = {
      allowedUDPPorts = [ 5300 ];
      allowedTCPPorts = [ 5300 ];
    };

    systemd.services.tundra-node-network = {
      description = "The Tundra node's network, plumbed by the machine";
      wantedBy = [ "multi-user.target" ];
      requires = [ "tundra-topology.service" ];
      after = [ "network.target" "tundra-topology.service" ];
      serviceConfig = {
        ExecStart = lib.getExe plumb;
        StandardOutput = "journal+console";
        Restart = "always";
        RestartSec = 5;
      };
    };

    # The node's first process, published for what runs on the machine beside it and reads the node through it
    # (/proc/<pid>/root): a directory of the node's user's, which anyone on the machine may read.
    systemd.tmpfiles.rules = [ "d /run/tundra/node 0755 tundra tundra -" ];
    systemd.user.services.tundra-node-netns = {
      description = "The Tundra node's network namespace, in its user's own";
      wantedBy = [ "default.target" ];
      unitConfig.ConditionUser = "tundra";
      path = [ "/run/wrappers" ];
      serviceConfig = {
        ExecStart = lib.getExe netns;
        Restart = "always";
        RestartSec = 5;
      };
    };
    systemd.user.services.tundra-node = {
      description = "The Tundra node";
      wantedBy = [ "default.target" ];
      # A new namespace means a new node: the old one's network went with the old namespace.
      bindsTo = [ "tundra-node-netns.service" ];
      after = [ "tundra-node-netns.service" ];
      unitConfig = {
        ConditionUser = "tundra";
        RequiresMountsFor = "/var/lib/tundra";
      };
      path = [ "/run/wrappers" ];
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "all";
        Delegate = true;
        KillMode = "mixed";
        ExecStart = lib.getExe run;
        ExecStop = "${lib.getExe podman} stop --time 30 ${container}";
        # podman writes the node's PID file for its user alone; the machine's readers are given it once it is there.
        ExecStartPost = "${pkgs.coreutils}/bin/chmod 0644 /run/tundra/node/pid";
        Restart = "always";
        RestartSec = 10;
        TimeoutStartSec = 300;
        LimitMEMLOCK = "16M";
      };
    };
    # The node's progress on the machine's console, the only place a machine with no login is read from: what its
    # container says as it starts and as it ends, and what its init says, as they say it (the container's own output,
    # `stdout`: podman's log driver writes the journal the same lines again).
    systemd.services.tundra-node-console = {
      description = "The Tundra node's container and its init, on the console";
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "exec";
        ExecStart = "${config.systemd.package}/bin/journalctl --boot --follow --output=cat _UID=${toString uid}"
          + " _SYSTEMD_USER_UNIT=tundra-node.service _SYSTEMD_USER_UNIT=tundra-node-init.service _TRANSPORT=stdout";
        StandardOutput = "tty";
        TTYPath = "/dev/console";
      };
    };
    systemd.user.services.tundra-node-init = {
      description = "The Tundra node's PKI, and its taint removed once Ready";
      wantedBy = [ "default.target" ];
      after = [ "tundra-node.service" ];
      requires = [ "tundra-node.service" ];
      unitConfig.ConditionUser = "tundra";
      path = [ "/run/wrappers" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = lib.getExe init;
        TimeoutStartSec = 900;
      };
    };
  };
}
