# tundra Justfile
# Single-node rootless Kubernetes for a developer workstation.
# Start it when you need it. Stop it when you don't.
#
# Prerequisites: podman, just, jq
#
# Quickstart:
#   nix build .#node-image -o result-node-image
#   just load-node-image
#   just up
#   just init
#   just kubeconfig
#   export KUBECONFIG=$(pwd)/kubeconfig
#
# CoreDNS is baked into the node image and starts automatically as a static
# pod. No manual DNS setup is required after `just init`.

# ── configuration ─────────────────────────────────────────────────────────────

IMAGE        := "localhost/tundra-node:1.37.1"
# The host's kernel modules, read-only in the node, where the host has them: NixOS's, else the usual place; none on a
# host without them (a Mac, whose podman machine is the host).
MODULES      := `for d in /run/booted-system/kernel-modules/lib/modules /lib/modules; do if [ -d "$d" ]; then echo "--volume $d:/lib/modules:ro"; break; fi; done`
CONTAINER    := "u7s"
NODE_NAME    := "u7s-node"
POD_SUBNET   := "10.244.0.0/16"
SVC_SUBNET   := "10.96.0.0/16"

# The host's port the apiserver is published on, on the host's loopback alone; etcd's and the kubelet's ports are not
# published at all (Kubernetes STIG V-242410 to V-242413). The node's own port it forwards to is the image's, read from
# its register of ports (/etc/tundra/ports.json), as every recipe reads a node's ports.
PORT_APISERVER := "6443"

# ── core lifecycle ────────────────────────────────────────────────────────────

# Start the node container. Idempotent: a running node is left alone, a stopped one (after the host rebooted) is started,
# and a missing one is created on the existing state volumes. Everything the cluster keeps is on a volume, so a node
# container that was removed (`just down`, or by hand) comes back as it was, persistent volumes included.
# --dns-search=. keeps the host's search domain out of the node's resolv.conf. Kubelet copies that file into every pod,
# and with ndots:5 a host domain (a corporate or wifi one) is tried before the real name; when the host's resolver does
# not answer it, every lookup waits out CoreDNS's 5 s upstream timeout and clients with shorter budgets give up.
up:
    #!/usr/bin/env bash
    set -euo pipefail
    state=$(podman container inspect --format '{{{{.State.Status}}' {{CONTAINER}} 2>/dev/null || echo absent)
    case "$state" in
        running) echo "Container '{{CONTAINER}}' already running."; exit 0 ;;
        absent)  ;;
        *)       echo "Starting the stopped container '{{CONTAINER}}' ($state)."; exec podman start {{CONTAINER}} ;;
    esac
    podman run -d \
        --name {{CONTAINER}} \
        --hostname {{NODE_NAME}} \
        --network slirp4netns:allow_host_loopback=true \
        --dns 10.0.2.2 \
        --dns-search=. \
        --privileged \
        --pids-limit -1 \
        --cgroupns=private \
        --ipc=host \
        --security-opt seccomp=unconfined \
        --security-opt apparmor=unconfined \
        --tmpfs /run \
        --tmpfs /run/lock \
        --tmpfs /tmp \
        --publish "127.0.0.1:{{PORT_APISERVER}}:$(podman run --rm --entrypoint cat {{IMAGE}} /etc/tundra/ports.json | jq -r '."kube-apiserver".api.port')" \
        {{MODULES}} \
        --volume u7s-pki:/etc/kubernetes \
        --volume u7s-etcd:/var/lib/etcd \
        --volume u7s-kubelet:/var/lib/kubelet \
        --volume u7s-containerd:/var/lib/containerd \
        --volume u7s-local-path:/opt/local-path-provisioner \
        --volume u7s-audit:/var/log/kubernetes/audit \
        --env NODE_NAME={{NODE_NAME}} \
        {{IMAGE}}

# Stop the node container gracefully and remove it. The cluster's state stays on the volumes.
down:
    podman stop --time 30 {{CONTAINER}} 2>/dev/null || true
    podman rm {{CONTAINER}} 2>/dev/null || true

# Recreate the node container on the same state: how a newly loaded node image takes effect. For a newer Kubernetes
# minor version than one up from the cluster's, use `reset` instead: the control plane and etcd go one minor at a time.
restart: down up

# Stop and wipe all state, persistent volumes included. Next `just up && just init` starts fresh.
reset: down
    podman volume rm -f u7s-pki u7s-etcd u7s-kubelet u7s-containerd u7s-local-path u7s-audit 2>/dev/null || true
    rm -f kubeconfig
    @echo "State wiped. Run 'just up && just init' to start fresh."

# Follow a service's log (`just logs kubelet`), or every service's with none given. vigild keeps the last 5000 lines of
# each in memory; `podman logs` has only vigild's own messages (services starting, exiting, being restarted).
logs *services:
    podman exec -it {{CONTAINER}} vigil logs -f {{services}}

# Open a shell inside the node.
shell:
    podman exec -it {{CONTAINER}} bash

# Show status of Kubernetes components inside the node.
status:
    @echo "=== services ==="
    podman exec {{CONTAINER}} vigil services list || true
    @echo ""
    @echo "=== static pods ==="
    podman exec {{CONTAINER}} \
        crictl --runtime-endpoint unix:///run/containerd/containerd.sock pods 2>/dev/null || true

# ── cluster bootstrap (run once after first `just up`) ───────────────────────

# Generate PKI, configs, and static pod manifests. Safe to re-run.
# CoreDNS starts automatically via static pod — no manual DNS setup needed.
init: _gen-pki _untaint
    @echo ""
    @echo "✓ Cluster initialised. Run 'just kubeconfig' then:"
    @echo "  export KUBECONFIG=$(pwd)/kubeconfig"
    @echo "  kubectl get pods -A"
    @echo ""
    @echo "CoreDNS will start automatically as a static pod."

# The administrator's kubeconfig, self-contained, for the host (the node's own names its files by path).
kubeconfig: _check-running
    podman exec {{CONTAINER}} tundra-pki kubeconfig --server https://127.0.0.1:{{PORT_APISERVER}} > kubeconfig
    chmod 600 kubeconfig
    @echo "export KUBECONFIG=$(pwd)/kubeconfig"

# ── checks ────────────────────────────────────────────────────────────────────

# Check a throwaway single node, built from this checkout, against DISA's Kubernetes STIG (checks/, tundra-check). The node
# image is loaded under its own tag (never the node image's), started as `tundra-check` with no published port and no named
# volume, initialised, checked natively through /proc, and removed (`just check keep` leaves it running). The findings
# go to check-results/<time>.txt and .json; the recipe fails if any rule is not met.
# `image`: another flake's node image archive (Polar's, with its end effector), checked instead of this checkout's.
check keep="" image="":
    #!/usr/bin/env bash
    set -euo pipefail
    name=u7s-check node=u7s-check-node tag=localhost/tundra-node:check
    if [ -n "{{image}}" ]; then ln -sfn "{{image}}" result-node-image-check; else nix build .#node-image -o result-node-image-check; fi
    nix build .#tundra-check -o result-tundra-check
    # The checker runs in the node's user namespace (podman unshare), as its root: from outside it, this user can read
    # nothing a node's own user keeps to itself (etcd's data, 700).
    nix build .#test-image -o result-test-image
    # podman's own storage, named: skopeo alone reads the system's storage.conf, which is root's.
    store=$(podman info --format '{{{{.Store.GraphDriverName}}@{{{{.Store.GraphRoot}}+{{{{.Store.RunRoot}}')
    skopeo copy --quiet docker-archive:result-node-image-check "containers-storage:[$store]$tag"
    podman rm -f -v $name >/dev/null 2>&1 || true
    if [ -z "{{keep}}" ]; then trap "podman rm -f -v $name >/dev/null 2>&1" EXIT; fi
    podman run -d \
        --name $name \
        --hostname $node \
        --network slirp4netns:allow_host_loopback=true \
        --dns 10.0.2.2 \
        --dns-search=. \
        --privileged \
        --pids-limit -1 \
        --cgroupns=private \
        --ipc=host \
        --security-opt seccomp=unconfined \
        --security-opt apparmor=unconfined \
        --tmpfs /run \
        --tmpfs /run/lock \
        --tmpfs /tmp \
        {{MODULES}} \
        --volume /etc/kubernetes \
        --volume /var/lib/etcd \
        --volume /var/lib/kubelet \
        --volume /var/lib/containerd \
        --volume /var/log/kubernetes/audit \
        --env NODE_NAME=$node \
        $tag >/dev/null
    just _gen-pki $name $node >/dev/null
    pid=$(podman inspect -f '{{{{.State.Pid}}' $name)
    echo "Waiting for the node's components to run..."
    for i in $(seq 1 90); do
        # tundra-check fails while any rule is not met, which is expected here: only its findings are read.
        if { podman unshare result-tundra-check/bin/tundra-check --pid "$pid" --format json || true; } \
            | jq -e 'all(.[]; .evidence | test("this node runs no") | not)' >/dev/null 2>&1; then
            break
        fi
        if [ "$i" -eq 90 ]; then echo "The node's components did not all start; see: podman logs $name"; exit 1; fi
        sleep 2
    done
    mkdir -p check-results
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    status=0
    just _cluster-state $name "check-results/$stamp-cluster.json"
    cluster=(--cluster "check-results/$stamp-cluster.json")
    podman unshare result-tundra-check/bin/tundra-check --pid "$pid" "${cluster[@]}" --format json > "check-results/$stamp.json" || status=$?
    podman unshare result-tundra-check/bin/tundra-check --pid "$pid" "${cluster[@]}" | tee "check-results/$stamp.txt" || true
    echo "Findings: check-results/$stamp.txt and .json"
    # The node must still work, not only be configured (tests/works.sh): its pods run, from the test image loaded here.
    echo "Checking that the node works..."
    podman exec -i $name ctr -n k8s.io images import - < result-test-image >/dev/null
    k() { podman exec $name kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
    k taint nodes --all node-role.kubernetes.io/control-plane- >/dev/null 2>&1 || true
    for i in $(seq 1 60); do k -n kube-system get deploy coredns >/dev/null 2>&1 && break; sleep 2; done
    k -n kube-system rollout status deploy/coredns --timeout=180s >/dev/null || echo "  CoreDNS is not ready"
    tests/works.sh $name || status=1
    # Renewal must leave the node working: every certificate renewed, its services restarted, and the tests again.
    echo "Renewing every certificate, then checking that the node works again..."
    podman exec $name tundra-pki renew --force --restart | tail -1 | sed 's/^/  /'
    just _settle $name $name
    tests/works.sh $name || status=1
    # And a rotation of every CA (trust, sign, drop, each step at once), and the tests again.
    echo "Rotating every CA and the encryption key, then checking that the node works again..."
    for step in trust sign drop; do
        podman exec $name tundra-pki renew --rotate-now --restart | grep '^rotated ca:' | sed 's/^/  /'
        just _settle $name $name
    done
    tests/works.sh $name || status=1
    exit $status

# Check a throwaway cluster (tests/cluster.dhall: `u7t`, a control plane and two workers, apiserver on 7543), built
# from this checkout, as `just check` checks a single node: every node against the STIG, then the works-tests with the
# server on one worker and its client on the other, so their traffic crosses nodes. Removed after (`keep` leaves it).
check-cluster keep="":
    #!/usr/bin/env bash
    set -euo pipefail
    topology=tests/cluster.dhall
    # cluster.sh falls back to cluster.dhall (u7c) without a topology, and reset wipes the cluster it names: be sure
    # of the name before anything runs.
    name=$(dhall-to-json --file $topology | jq -r .name)
    [ "$name" = u7t ] || { echo "tests/cluster.dhall names '$name', not u7t: refusing"; exit 1; }
    control_plane_image=localhost/tundra-control-plane:check worker_image=localhost/tundra-worker:check
    c() { TOPOLOGY=$topology CONTROL_PLANE_IMAGE=$control_plane_image WORKER_IMAGE=$worker_image ./cluster.sh "$@"; }
    nix build .#control-plane-image -o result-control-plane-image-check
    nix build .#worker-image -o result-worker-image-check
    nix build .#tundra-check -o result-tundra-check
    nix build .#test-image -o result-test-image
    store=$(podman info --format '{{{{.Store.GraphDriverName}}@{{{{.Store.GraphRoot}}+{{{{.Store.RunRoot}}')
    skopeo copy --quiet docker-archive:result-control-plane-image-check "containers-storage:[$store]$control_plane_image"
    skopeo copy --quiet docker-archive:result-worker-image-check "containers-storage:[$store]$worker_image"
    c reset >/dev/null 2>&1 || true
    if [ -z "{{keep}}" ]; then trap "TOPOLOGY=$topology ./cluster.sh reset >/dev/null 2>&1" EXIT; fi
    c up >/dev/null
    timer=tundra-renew-$name
    systemctl --user is-active --quiet $timer.timer || { echo "cluster-up scheduled no renewal ($timer.timer)"; exit 1; }
    c init >/dev/null
    mkdir -p check-results
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    status=0
    # Each node's first process, published where a reader of the node on this host finds it (cluster.sh's PID_DIR,
    # as a Polar machine's /run/tundra/node/pid): the running container's, and again once a node is restarted.
    pidfiles() {
        local n want got
        for n in cp w1 w2; do
            want=$(podman inspect -f '{{{{.State.Pid}}' $name-$n)
            got=$(cat "$XDG_RUNTIME_DIR/tundra/$name/pid/$n" 2>/dev/null || echo none)
            if [ "$got" = "$want" ]; then
                echo "  PASS  $name-$n's first process is published ($1)"
            else
                echo "  FAIL  $name-$n's published pid is '$got', its first process $want ($1)"; status=1
            fi
        done
    }
    pidfiles "the cluster up"
    # Each node against the STIG, once what it runs is running: the control plane's apiserver, a worker's kubelet. The
    # node is found as a reader on this host finds it, by its published pid.
    for n in cp w1 w2; do
        pid=$(cat "$XDG_RUNTIME_DIR/tundra/$name/pid/$n" 2>/dev/null || podman inspect -f '{{{{.State.Pid}}' $name-$n)
        rule=V-242391; [ $n = cp ] && rule=V-242390
        for i in $(seq 1 90); do
            if { podman unshare result-tundra-check/bin/tundra-check --pid "$pid" --format json || true; } \
                | jq -e --arg r $rule '.[] | select(.vuln == $r) | .evidence | test("this node runs no") | not' >/dev/null 2>&1; then
                break
            fi
            if [ "$i" -eq 90 ]; then echo "$name-$n did not start its components; see: podman logs $name-$n"; exit 1; fi
            sleep 2
        done
        echo "== $name-$n"
        # The cluster's checks once, with the control plane's: what its API answers, read as tundra:check.
        cluster=()
        if [ $n = cp ]; then
            just _cluster-state $name-cp "check-results/$stamp-cluster.json"
            cluster=(--cluster "check-results/$stamp-cluster.json")
        fi
        podman unshare result-tundra-check/bin/tundra-check --pid "$pid" "${cluster[@]}" --format json > "check-results/$stamp-$n.json" || status=1
        podman unshare result-tundra-check/bin/tundra-check --pid "$pid" "${cluster[@]}" | tee "check-results/$stamp-$n.txt" | tail -1 || true
    done
    echo "Findings: check-results/$stamp-{cp,w1,w2}.txt and .json"
    echo "Checking that the cluster works..."
    for w in w1 w2; do
        podman exec -i $name-$w ctr -n k8s.io images import - < result-test-image >/dev/null
    done
    k() { podman exec $name-cp kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
    for i in $(seq 1 60); do k -n kube-system get deploy coredns >/dev/null 2>&1 && break; sleep 2; done
    k -n kube-system rollout status deploy/coredns --timeout=180s >/dev/null || echo "  CoreDNS is not ready"
    SERVER_HOST=w1 CLIENT_HOST=w2 tests/works.sh $name-cp $name-w1 || status=1
    pidfiles "w1 restarted by the works-tests"
    # Renewal must leave the cluster working: every certificate renewed (the control plane's by itself, the workers'
    # carried to them), their services restarted, and the tests again.
    echo "Renewing every certificate, then checking that the cluster works again..."
    c kubeconfig >/dev/null
    c renew --force | sed 's/^/  /'
    # The administrator's kubeconfig on this host follows the control plane's renewed certificate: a copy left behind
    # expires within a week (u7c's, 2026-12-21).
    held=$(grep client-certificate-data kubeconfig-$name | awk '{print $2}' | base64 -d)
    if [ "$held" = "$(podman exec $name-cp cat /etc/kubernetes/pki/admin.crt)" ]; then
        echo "  PASS  the renewal writes this host's kubeconfig again, with the control plane's new certificate"
    else
        echo "  FAIL  kubeconfig-$name still holds the certificate it had before the renewal"; status=1
    fi
    just _settle $name-cp $name-w1 $name-w2
    SERVER_HOST=w1 CLIENT_HOST=w2 tests/works.sh $name-cp $name-w1 || status=1
    # And a rotation of every CA (trust, sign, drop, each step at once, carried to the workers after each), and the
    # tests again.
    echo "Rotating every CA and the encryption key, then checking that the cluster works again..."
    for step in trust sign drop; do
        c renew --rotate-now | grep 'rotated ca:\|carried' | sed 's/^/  /'
        just _settle $name-cp $name-w1 $name-w2
    done
    SERVER_HOST=w1 CLIENT_HOST=w2 tests/works.sh $name-cp $name-w1 || status=1
    # The scheduled renewal, run as its timer runs it: it must succeed, and find nothing due right after the above.
    if systemctl --user start $timer.service; then
        echo "  PASS  the scheduled renewal runs as its timer runs it ($timer.service)"
    else
        echo "  FAIL  the scheduled renewal: journalctl --user -u $timer.service"; status=1
    fi
    if [ -z "{{keep}}" ]; then
        trap - EXIT
        c reset >/dev/null 2>&1
        if systemctl --user is-active --quiet $timer.timer; then
            echo "  FAIL  the renewal is still scheduled after cluster-reset"; status=1
        else
            echo "  PASS  cluster-reset removes the scheduled renewal"
        fi
    fi
    exit $status

# Kubernetes's [Conformance] tests (e2e.test from the same source) against the throwaway cluster, which
# `just check-cluster 1` leaves up: that the hardening broke nothing Kubernetes promises. About two hours. Findings
# (junit, the JSON report, and the log) in check-results/conformance-<time>/. `focus` narrows it, among the
# [Conformance] tests only, to re-run what failed.
# Judged against tests/conformance-refused.json (_conformance-judge): the tests Tundra's admission policies refuse, each
# by its policy, either because what it exercises is refused or because of how it exercises it.
conformance focus="\\[Conformance\\]":
    #!/usr/bin/env bash
    set -euo pipefail
    name=$(dhall-to-json --file tests/cluster.dhall | jq -r .name)
    [ "$name" = u7t ] || { echo "tests/cluster.dhall names '$name', not u7t: refusing"; exit 1; }
    [ "$(podman container inspect -f '{{{{.State.Status}}' u7t-cp 2>/dev/null)" = running ] \
        || { echo "The throwaway cluster is not up: just check-cluster 1"; exit 1; }
    TOPOLOGY=tests/cluster.dhall ./cluster.sh kubeconfig >/dev/null
    nix build .#e2e-test -o result-e2e-test
    out=check-results/conformance-$(date -u +%Y%m%dT%H%M%SZ)
    mkdir -p $out
    echo "Conformance against u7t; findings in $out"
    # e2e.test fails when a test does; the judge decides, from the report.
    result-e2e-test/bin/e2e.test --kubeconfig kubeconfig-u7t --provider skeleton --report-dir $out \
        --ginkgo.json-report $out/report.json \
        --ginkgo.label-filter Conformance --ginkgo.focus '{{focus}}' --ginkgo.timeout 4h --ginkgo.no-color 2>&1 \
        | tee $out/e2e.log || true
    just _conformance-judge $out/report.json

# A conformance run's report (e2e.test's --ginkgo.json-report), judged against tests/conformance-refused.json: each
# test listed there that ran must have failed, refused by its policy (named in its failure or in the events it dumped);
# every other test that ran must have passed. A listed test that passes is a policy no longer enforced; a failure not
# listed, or a listed one failing otherwise, is a fault. A listed test the run did not include (a narrowed focus) is
# passed over.
_conformance-judge report:
    #!/usr/bin/env bash
    set -euo pipefail
    jq -r --slurpfile refused tests/conformance-refused.json '
        [.[].SpecReports[] | select(.LeafNodeType == "It" and .State != "skipped" and .State != "pending")
         | ((.ContainerHierarchyTexts + [.LeafNodeText]) | join(" ")) as $name
         | ([$refused[0][] | select(. as $r | ($name | contains($r.in)) and ($name | contains($r.test)))] | first) as $listed
         | ((.Failure.Message // "") + (.CapturedGinkgoWriterOutput // "")) as $said
         | if $listed == null then
               (if .State == "passed" then empty else "UNEXPECTED  \(.State): \($name)" end)
           elif .State == "passed" then "NOT REFUSED  passed, so \($listed.policy) did not refuse it: \($name)"
           elif ($said | contains("ValidatingAdmissionPolicy \u0027\($listed.policy)\u0027")) then
               "refused     by \($listed.policy) (\($listed.refused)): \($name)"
           else "OTHERWISE   \(.State), not by \($listed.policy): \($name)" end] as $lines
        | ($lines[]),
          "",
          "\([.[].SpecReports[] | select(.LeafNodeType == "It" and .State == "passed")] | length) passed, \([$lines[] | select(startswith("refused"))] | length) refused by policy as listed, \([$lines[] | select(startswith("refused") | not)] | length) faults"
    ' {{report}} | tee {{report}}.judged.txt
    ! grep -qE '^(UNEXPECTED|NOT REFUSED|OTHERWISE)' {{report}}.judged.txt

# After a node's services restart (renewal, rotation), what they serve, waited for: the API server ready, every node
# Ready, and each given node's kube-proxy synced (its healthz answers 200 once its rules are written). Three minutes at
# most.
_settle control +nodes:
    #!/usr/bin/env bash
    set -uo pipefail
    k() { podman exec {{control}} kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
    for i in $(seq 1 90); do
        waiting=()
        k get --raw /readyz >/dev/null 2>&1 || waiting+=("the API server's readyz")
        notready=$(k get nodes --no-headers 2>/dev/null | awk '$2 != "Ready" { print $1 }' | tr '\n' ' ')
        [ -z "$notready" ] || waiting+=("nodes not Ready: $notready")
        for n in {{nodes}}; do
            # kube-proxy's health, where the node's own register (/etc/tundra/ports.json) puts it
            health=$(podman exec $n cat /etc/tundra/ports.json | jq -r '."kube-proxy".healthz | "\(.bind):\(.port)"')
            code=$(podman exec $n curl -s -o /dev/null -w '%{http_code}' "http://$health/healthz")
            [ "$code" = 200 ] || waiting+=("$n's kube-proxy (healthz $code)")
        done
        [ ${#waiting[@]} = 0 ] && exit 0
        sleep 2
    done
    echo "  {{control}} did not settle in three minutes; still waiting for: $(IFS=';'; echo "${waiting[*]}")"; exit 1

# The cluster's state for tundra-check's cluster checks (--cluster), read on <container> as tundra:check, the read-only
# identity tundra-pki issues (pods, workloads, Services, admission policy bindings, ConfigMaps and cluster RBAC, never a
# Secret), once the bootstrap has bound its policies and CoreDNS runs. Two minutes at most. No value is written, only
# names: a ConfigMap's values, a variable's literal value and kubectl's copy of what was applied are blanked first, so
# the record never carries a secret put where it should not be (the checks judge names, V-274883).
_cluster-state container out:
    #!/usr/bin/env bash
    set -euo pipefail
    k() { podman exec {{container}} kubectl --kubeconfig /etc/kubernetes/tundra-check.conf "$@"; }
    # Judged once the cluster runs what it is made to: its policies bound and its own workload, CoreDNS, running.
    for i in $(seq 1 60); do
        k get validatingadmissionpolicybinding tundra-system-namespace-components >/dev/null 2>&1 \
            && [ -n "$(k -n kube-system get pods -l k8s-app=kube-dns --field-selector=status.phase=Running -o name 2>/dev/null)" ] \
            && break
        [ "$i" = 60 ] && { echo "  {{container}}: the cluster's policies were not bound, or CoreDNS not running, within two minutes"; exit 1; }
        sleep 2
    done
    # The server's own version (/version) goes among the items, kinded ServerVersion, for the version-skew check.
    { k get pods,services,replicationcontrollers,deployments,daemonsets,statefulsets,replicasets,jobs,cronjobs,horizontalpodautoscalers,validatingadmissionpolicybindings,configmaps,clusterroles,clusterrolebindings,nodes \
        --all-namespaces -o json; k get --raw /version; } \
        | jq -s '.[0].items += [.[1] + {kind: "ServerVersion"}] | .[0]' \
        | jq 'del(.items[].metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
              | .items |= map(if .kind == "ConfigMap"
                              then (.data |= (if . then with_entries(.value = "") else . end))
                                 | (.binaryData |= (if . then with_entries(.value = "") else . end))
                              else . end)
              | walk(if type == "object" and has("name") and (.value | type) == "string" then .value = "" else . end)' \
        > {{out}}

# ── private bootstrap steps ──────────────────────────────────────────────────

_check-running container=CONTAINER:
    @podman inspect {{container}} --format '{{{{.State.Running}}}}' 2>/dev/null \
        | grep -q true \
        || (echo "Container '{{container}}' is not running. Run 'just up' first." && exit 1)

# The cluster's PKI and its components' kubeconfigs, made in the node by tundra-pki: the CAs, one per trust domain; each
# component's certificate, none in system:masters (the administrator is in tundra:cluster-admins, which cluster-bootstrap
# binds to cluster-admin); and kubeconfigs that name them by path. For u7s (role single: the control plane and a
# kubelet) or a cluster's control plane (cluster.sh, role control-plane). What exists is kept.
_gen-pki container=CONTAINER node=NODE_NAME role="single": (_check-running container)
    #!/usr/bin/env bash
    set -euo pipefail
    ip=$(podman exec {{container}} tundra-node-ip)
    podman exec {{container}} tundra-pki init --role {{role}} --node {{node}} --ip "$ip"

# Wait for apiserver and remove the control-plane taint so pods schedule on this node.
_untaint: _check-running
    #!/usr/bin/env bash
    set -euo pipefail
    echo "Waiting for apiserver to become ready..."
    for i in $(seq 1 60); do
        if podman exec {{CONTAINER}} \
            kubectl --kubeconfig /etc/kubernetes/admin.conf \
            get nodes 2>/dev/null | grep -q Ready; then
            echo "Apiserver ready."
            break
        fi
        if [ "$i" -eq 60 ]; then
            echo "Timed out waiting for apiserver. Check: just status, then just logs kube-apiserver (or kubelet)"
            exit 1
        fi
        sleep 3
    done
    podman exec {{CONTAINER}} \
        kubectl --kubeconfig /etc/kubernetes/admin.conf \
        taint nodes --all node-role.kubernetes.io/control-plane- 2>/dev/null || true
    podman exec {{CONTAINER}} \
        kubectl --kubeconfig /etc/kubernetes/admin.conf \
        taint nodes --all node-role.kubernetes.io/master- 2>/dev/null || true
    echo "Node untainted — workloads will schedule."

# ── pod debugging tools ───────────────────────────────────────────────────────

_u7s_kubeconf := justfile_directory() + "/kubeconfig"

# Build and load the debug image into the cluster.
debug-image: _check-running
    nix build .#debug-image -o result-debug-image
    podman load -i result-debug-image
    podman exec -i {{CONTAINER}} ctr -n k8s.io images import - < result-debug-image

# Deploy a debug pod (stays running for exec). Idempotent.
debug-deploy: _check-running
    #!/usr/bin/env bash
    set -euo pipefail
    if KUBECONFIG={{_u7s_kubeconf}} kubectl get pod tundra-debug &>/dev/null; then
        echo "Debug pod already exists, skipping."
        exit 0
    fi
    KUBECONFIG={{_u7s_kubeconf}} kubectl run tundra-debug \
        --image=docker.io/library/tundra-debug:latest \
        --image-pull-policy=Never \
        --restart=Never \
        --command -- sleep infinity

# Run debug script in node context.
debug-run: _check-running
    KUBECONFIG={{_u7s_kubeconf}} kubectl exec tundra-debug -- /usr/local/bin/tundra-debug

# Drop into a debug shell.
debug-shell: _check-running
    KUBECONFIG={{_u7s_kubeconf}} kubectl exec -it tundra-debug -- nu

# Run debug script in a specific pod's netns.
# Usage: just debug-pod polar/cassini-xxxxx
debug-pod pod: _check-running
    #!/usr/bin/env bash
    set -euo pipefail
    NS=$(echo "{{pod}}" | cut -d/ -f1)
    NAME=$(echo "{{pod}}" | cut -d/ -f2)
    NETNS=$(podman exec {{CONTAINER}} sh -c "crictl --runtime-endpoint unix:///run/containerd/containerd.sock pods --namespace $NS --name $NAME -q 2>/dev/null | xargs -I{} crictl --runtime-endpoint unix:///run/containerd/containerd.sock inspectp {} 2>/dev/null | jq -r '.info.runtimeSpec.linux.namespaces[] | select(.type==\"network\") | .path'")
    echo "Pod netns: $NETNS"
    KUBECONFIG={{_u7s_kubeconf}} kubectl exec tundra-debug -- nsenter --net=$NETNS /usr/local/bin/tundra-debug

# Load the node image into podman after a `nix build`.
# Run this after every `nix build .#node-image -o result-node-image`.
load-node-image:
    podman load -i result-node-image

# Load a cluster's control-plane image, after `nix build .#control-plane-image -o result-control-plane-image`.
load-control-plane-image:
    podman load -i result-control-plane-image

# Load a cluster's worker image, after `nix build .#worker-image -o result-worker-image`.
load-worker-image:
    podman load -i result-worker-image

# Build and load both of a cluster's images.
build-cluster-images:
    nix build .#control-plane-image -o result-control-plane-image
    nix build .#worker-image -o result-worker-image
    podman load -i result-control-plane-image
    podman load -i result-worker-image

# Render node.dhall, control-plane.dhall and worker.dhall (what each role runs: its packages, boot steps and services)
# to .nix files, which nix build reads. Commit them all. Needs dhall-to-nix (nix shell nixpkgs#dhall-nix) and the
# network, for the library's prelude.
render:
    dhall-to-nix < node.dhall > node.nix
    dhall-to-nix < control-plane.dhall > control-plane.nix
    dhall-to-nix < worker.dhall > worker.nix

# ── a cluster of nodes (cluster.dhall, cluster.sh) ───────────────────────────────────────────────────────────────────
# One control plane and workers, each its own container, on a network of their own; u7s above is separate, and the two
# can run side by side. The images: control-plane-image and worker-image (build-cluster-images).

# Start the cluster: the hub, the nodes' network, the nodes. Idempotent, as `up` is.
cluster-up:
    ./cluster.sh up

# After the first `cluster-up`: the control plane's PKI and kubeconfigs, the workers joined, labels and taints. Run it
# again after adding a node to cluster.dhall, or changing labels or taints: it skips what is done.
cluster-init:
    ./cluster.sh init

# A pre-hardening cluster onto these images, its state kept (after cluster-up on them): PKI anew, init, Secrets rewritten
cluster-upgrade:
    ./cluster.sh upgrade

# The workers' certificates renewed (each at half its life) and carried to them, their services restarted; the control
# plane renews its own by itself. Run by `cluster-up`, and hourly while the cluster is up by the user timer that
# `cluster-up` starts and `cluster-down` stops (tundra-renew-<cluster>; `force`: every certificate now, the
# control plane's too).
cluster-renew force="":
    ./cluster.sh renew {{ if force == "" { "" } else { "--force" } }}

# Write kubeconfig-<cluster>, which reaches the apiserver on the host's apiserverPort (cluster.dhall).
cluster-kubeconfig:
    ./cluster.sh kubeconfig

# The cluster's containers and nodes.
cluster-status:
    ./cluster.sh status

# Stop and remove the nodes and the hub. The cluster's state stays on its volumes.
cluster-down:
    ./cluster.sh down

# cluster-down, and wipe the cluster's volumes and kubeconfig.
cluster-reset:
    ./cluster.sh reset
