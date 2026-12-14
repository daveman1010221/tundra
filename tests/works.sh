#!/usr/bin/env bash
# Whether a tundra node works, not only how it is configured: each test does something a working node must do,
# through the API server, as a user of the cluster would. Run by `just check` against its throwaway node, after the
# test image (`nix build .#test-image`) is loaded into the node's containerd.
#
#   tests/works.sh <container running kubectl> [<container running a kubelet>]
#
# On a single node both are that node. On a cluster, kubectl runs on the control plane, and the kubelet's container is
# a worker: its kubelet is probed, and it is the node restarted. SERVER_HOST and CLIENT_HOST (node names) put the server
# and the client pod on given nodes, so that on a cluster their traffic crosses from one node to another.
#
# Prints PASS or FAIL for each test and exits non-zero if any failed. It leaves the namespace tundra-test behind only if a
# test failed, for a look.
set -uo pipefail

control=$1
node=${2:-$1}
ns=tundra-test
image=docker.io/library/tundra-test:latest
# A port of a node's component, from the node's own register (/etc/tundra/ports.json): port <node> <component> <role>
port() { podman exec "$1" cat /etc/tundra/ports.json | jq -r ".\"$2\".$3.port"; }
failed=0

k() { podman exec "$control" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
kin() { podman exec -i "$control" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1: $2"; failed=1; }

# Run a command in the client pod; prints its output.
in_client() { k -n "$ns" exec t-client -- "$@" 2>&1; }

# The server answers "ok" to every connection on 8080; the client only waits; a third pod prints what it was given.
setup() {
    # Unless told, both pods go to the first node: on a single node, the only one.
    local first
    first=$(k get nodes -o jsonpath='{.items[0].metadata.name}')
    server_host=${SERVER_HOST:-$first}
    client_host=${CLIENT_HOST:-$first}
    k delete namespace "$ns" --ignore-not-found --wait=true >/dev/null 2>&1
    k create namespace "$ns" >/dev/null
    kin apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: t-server, namespace: $ns, labels: { app: server } }
spec:
  nodeSelector: { kubernetes.io/hostname: $server_host }
  securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: server
      image: $image
      imagePullPolicy: Never
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      command: [socat, "TCP-LISTEN:8080,fork,reuseaddr", "SYSTEM:echo ok"]
      ports: [ { containerPort: 8080 } ]
---
apiVersion: v1
kind: Service
metadata: { name: server, namespace: $ns }
spec:
  selector: { app: server }
  ports: [ { port: 80, targetPort: 8080 } ]
---
apiVersion: v1
kind: Pod
metadata: { name: t-client, namespace: $ns, labels: { app: client } }
spec:
  nodeSelector: { kubernetes.io/hostname: $client_host }
  securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: client
      image: $image
      imagePullPolicy: Never
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      command: [sleep, infinity]
---
apiVersion: v1
kind: ConfigMap
metadata: { name: t-config, namespace: $ns }
data: { greeting: hello-from-configmap }
---
apiVersion: v1
kind: Secret
metadata: { name: t-secret, namespace: $ns }
stringData: { token: hello-from-secret }
---
apiVersion: v1
kind: Pod
metadata: { name: t-files, namespace: $ns }
spec:
  securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: files
      image: $image
      imagePullPolicy: Never
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      command: [bash, -c, "for f in /config/greeting /secret/token; do cat \$f; echo; done; sleep infinity"]
      volumeMounts:
        - { name: config, mountPath: /config, readOnly: true }
        - { name: secret, mountPath: /secret, readOnly: true }
  volumes:
    - { name: config, configMap: { name: t-config } }
    - { name: secret, secret: { secretName: t-secret } }
EOF
}

ready() { k -n "$ns" wait --for=condition=Ready pod/t-server pod/t-client pod/t-files --timeout=180s >/dev/null 2>&1; }

# A connection from the client to host:port gets "ok" within 5 s; one that cannot connect fails in 5 s, rather than
# waiting out the kernel's connect timeout.
reaches() { [ "$(in_client socat -T5 - "TCP:$1,connect-timeout=5" </dev/null)" = "ok" ]; }

test_pods_run() {
    if ready; then pass "pods schedule, pull from the node, and run"; else fail "pods run" "not Ready in 180 s"; fi
}

test_dns() {
    local api svc
    api=$(in_client getent hosts kubernetes.default.svc.cluster.local | cut -d' ' -f1)
    svc=$(in_client getent hosts "server.$ns.svc.cluster.local" | cut -d' ' -f1)
    if [ "$api" = "10.96.0.1" ] && [ -n "$svc" ]; then
        pass "cluster DNS resolves the API server's and a Service's names"
    else
        fail "cluster DNS" "kubernetes.default -> '${api}', server.$ns -> '${svc}'"
    fi
}

test_pod_network() {
    local ip
    ip=$(k -n "$ns" get pod t-server -o jsonpath='{.status.podIP}')
    if reaches "$ip:8080"; then pass "a pod reaches another pod by its address"; else fail "pod network" "no answer from $ip:8080"; fi
}

test_service() {
    if reaches "server.$ns:80"; then pass "a Service reaches its pod (kube-proxy)"; else fail "Service" "no answer from server.$ns:80"; fi
}

test_network_policy() {
    kin apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: deny-all, namespace: $ns }
spec: { podSelector: {}, policyTypes: [Ingress] }
EOF
    local denied=no allowed=no
    for _ in 1 2 3 4 5; do sleep 2; reaches "server.$ns:80" || { denied=yes; break; }; done
    kin apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: allow-client, namespace: $ns }
spec:
  podSelector: { matchLabels: { app: server } }
  policyTypes: [Ingress]
  ingress: [ { from: [ { podSelector: { matchLabels: { app: client } } } ] } ]
EOF
    for _ in 1 2 3 4 5; do sleep 2; reaches "server.$ns:80" && { allowed=yes; break; }; done
    k -n "$ns" delete networkpolicy deny-all allow-client >/dev/null 2>&1
    if [ "$denied" = yes ] && [ "$allowed" = yes ]; then
        pass "a NetworkPolicy denies, and another allows again (kube-nftpolicy)"
    else
        fail "NetworkPolicy" "denied: $denied, allowed again: $allowed"
    fi
}

test_exec_and_logs() {
    local out logs
    out=$(in_client echo exec-works)
    logs=$(k -n "$ns" logs t-files 2>&1)
    if [ "$out" = "exec-works" ] && [[ "$logs" == *hello-from-configmap*hello-from-secret* ]]; then
        pass "exec and logs through the API server; a ConfigMap and a Secret mount"
    else
        fail "exec, logs and mounts" "exec '$out', logs '$logs'"
    fi
}

test_port_forward() {
    local out
    out=$(podman exec "$control" bash -c "
        kubectl --kubeconfig /etc/kubernetes/admin.conf -n $ns port-forward pod/t-server 18080:8080 >/dev/null 2>&1 &
        pf=\$!
        for _ in \$(seq 1 20); do
            if { exec 3<>/dev/tcp/127.0.0.1/18080; } 2>/dev/null; then head -1 <&3; break; fi
            sleep 0.5
        done
        kill \$pf 2>/dev/null")
    if [ "$out" = "ok" ]; then pass "port-forward through the API server"; else fail "port-forward" "got '${out}'"; fi
}

test_kubelet_refuses_anonymous() {
    local answer
    answer=$(printf 'GET /pods HTTP/1.0\r\n\r\n' \
        | podman exec -i "$node" openssl s_client -quiet -connect "127.0.0.1:$(port "$node" kubelet api)" 2>/dev/null | head -1)
    case "$answer" in
        *" 401"*) pass "the kubelet refuses a request with no certificate ($answer)" ;;
        *) fail "kubelet anonymous access" "answered '${answer:-nothing}'" ;;
    esac
}

# A Secret as etcd holds it: AES-GCM ciphertext under the API server's encryption key, not its value.
test_secret_encrypted() {
    local stored
    stored=$(podman exec "$control" sh -c "etcdctl --endpoints=https://127.0.0.1:$(port "$control" etcd client) \
        --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/apiserver-etcd-client.crt \
        --key=/etc/kubernetes/pki/apiserver-etcd-client.key get /registry/secrets/$ns/t-secret --print-value-only" 2>&1 \
        | head -c 64 | tr -c '[:print:]' '.')
    if [[ "$stored" == k8s:enc:aesgcm:v1:* ]] && [[ "$stored" != *hello-from-secret* ]]; then
        pass "a Secret is AES-GCM ciphertext in etcd (${stored%%:*}:enc:aesgcm:v1:...)"
    else
        fail "Secret at rest" "etcd holds '${stored:0:40}'"
    fi
}

# The API server's audit log, as the setup left it: every request recorded with who, what and when, and bodies only for
# the kinds reasoned to carry no secret (policies/audit-policy.yaml). The ConfigMap's and the Secret's creations are
# recorded, their values nowhere in the log, plain or base64; the Service's creation is recorded with its body.
test_audit() {
    local log=/var/log/kubernetes/audit/audit.log made="" secret_made="" body="" leaked="" service=""
    for _ in $(seq 1 15); do
        made=$(podman exec "$control" grep -c "\"verb\":\"create\".*\"username\":\"kubernetes-admin\".*\"objectRef\":{\"resource\":\"configmaps\",\"namespace\":\"$ns\",\"name\":\"t-config\"" "$log" 2>/dev/null)
        [ "${made:-0}" -gt 0 ] && break
        sleep 2
    done
    secret_made=$(podman exec "$control" grep -c "\"verb\":\"create\".*\"objectRef\":{\"resource\":\"secrets\",\"namespace\":\"$ns\",\"name\":\"t-secret\"" "$log" 2>/dev/null)
    service=$(podman exec "$control" grep "\"verb\":\"create\".*\"objectRef\":{\"resource\":\"services\",\"namespace\":\"$ns\",\"name\":\"server\"" "$log" 2>/dev/null | grep -c '"targetPort":8080')
    body=$(podman exec "$control" grep -c "hello-from-configmap" "$log" 2>/dev/null)
    leaked=$(podman exec "$control" grep -c -e "hello-from-secret" -e "aGVsbG8tZnJvbS1zZWNyZXQ" "$log" 2>/dev/null)
    if [ "${made:-0}" -gt 0 ] && [ "${secret_made:-0}" -gt 0 ] && [ "${service:-0}" -gt 0 ] \
        && [ "${body:-1}" = 0 ] && [ "${leaked:-1}" = 0 ]; then
        pass "the audit log records who did what to which object, bodies only where no secret can be, and never a value"
    else
        fail "audit" "ConfigMap created: ${made:-none}, its value: ${body:-unreadable}; Secret created: ${secret_made:-none}, its value: ${leaked:-unreadable}; Service with its body: ${service:-none}"
    fi
}

# A refused request is recorded for the node agent: the policy's binding audits its refusals, so the audit log names
# the policy and its check, and tundra-check (--audit-log) reads it back typed, with the other way, and never with the
# request's body (a literal value sent with it is nowhere in what it prints).
test_refusals_recorded() {
    local log=/var/log/kubernetes/audit/audit.log name="refused-$RANDOM$RANDOM" copy found="" leaked=""
    copy=$(mktemp)
    # Restricted, so that Pod Security admits it and the policy under test is what refuses it.
    kin -n "$ns" apply --dry-run=server -f - >/dev/null 2>&1 <<<"$(pod "$ns" \
        'env: [ { name: MARKER, value: refusal-marker-not-recorded }, { name: P, valueFrom: { secretKeyRef: { name: t-secret, key: token } } } ]' \
        "$name")"
    for _ in $(seq 1 15); do
        podman exec "$control" cat "$log" > "$copy" 2>/dev/null
        found=$(result-tundra-check/bin/tundra-check --audit-log "$copy" \
            | jq -c --arg pod "$name" 'select(.name == $pod and .why.by == "policy")
                | [.why.policy, .why.check, .why.proposal.by, .user]')
        [ -n "$found" ] && break
        sleep 2
    done
    leaked=$(result-tundra-check/bin/tundra-check --audit-log "$copy" | grep -c refusal-marker-not-recorded)
    rm -f "$copy"
    if [ "$found" = '["tundra-no-secrets-in-env",0,"workload","kubernetes-admin"]' ] && [ "${leaked:-1}" = 0 ]; then
        pass "a refused request is recorded with the policy and check that refused it, and the other way"
    else
        fail "refusals recorded" "read back: ${found:-nothing}; the request's literal value printed: ${leaked:-unreadable}"
    fi
}

# The API server's and the kubelet's key exchange: P-384 is accepted, and a client offering only X25519, or only the
# X25519MLKEM768 hybrid, is refused (they offer SecP384r1MLKEM1024 and P-384 only).
test_key_exchange() {
    local where=() problems=""
    hello() { podman exec "$1" openssl s_client -connect "127.0.0.1:$2" -groups "$3" -brief </dev/null 2>&1; }
    for where in "$control $(port "$control" kube-apiserver api) API server" "$node $(port "$node" kubelet api) kubelet"; do
        set -- $where
        local c=$1 port=$2 name="$3 ${4:-}"
        local said
        said=$(hello "$c" "$port" P-384)
        grep -q "Negotiated TLS1.3 group: secp384r1\|Server Temp Key: ECDH, secp384r1\|CONNECTION ESTABLISHED" <<<"$said" \
            || problems+="$name refused P-384 ($(grep -m1 -i 'error\|errno\|refused\|alert' <<<"$said" | cut -c1-120)); "
        for group in X25519 X25519MLKEM768; do
            hello "$c" "$port" "$group" | grep -q "CONNECTION ESTABLISHED" && problems+="$name accepted $group; "
        done
    done
    if [ -z "$problems" ]; then
        pass "the API server and the kubelet accept P-384 and refuse X25519 and X25519MLKEM768"
    else
        fail "key exchange" "$problems"
    fi
}

# Pod Security, as the cluster enforces it: restricted by default; in a namespace lowered to privileged, baseline plus
# the extras named for a ServiceAccount (the tundra-named-extras policy, its extras in kube-system's
# tundra-pod-security-extras), and nothing else. Every pod is a server-side dry run: judged by admission, never created.
test_pod_security() {
    local x=tundra-test-extras problems=""
    admits() { # admits <namespace> <serviceaccount> <container securityContext> [hostPath]
        local vol="" mount=""
        [ -n "${4:-}" ] && vol="  volumes: [ { name: h, hostPath: { path: $4 } } ]" && mount="      volumeMounts: [ { name: h, mountPath: /h } ]"
        kin -n "$1" apply --dry-run=server -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: { name: probe }
spec:
  serviceAccountName: $2
  containers:
    - name: c
      image: $image
      imagePullPolicy: Never
      command: [sleep, infinity]
      securityContext: $3
$mount
$vol
EOF
    }
    local lock='{ capabilities: { add: [IPC_LOCK] } }'
    admits "$ns" default '{ privileged: true }' && problems+="a privileged pod admitted in $ns; "
    admits "$ns" default "$lock" && problems+="IPC_LOCK admitted in $ns; "
    k create namespace "$x" >/dev/null 2>&1
    k label namespace "$x" --overwrite pod-security.kubernetes.io/enforce=privileged \
        pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted >/dev/null
    k -n "$x" create serviceaccount locker >/dev/null 2>&1
    k -n kube-system patch configmap tundra-pod-security-extras --type merge \
        -p "{\"data\":{\"$x.locker.capabilities\":\"IPC_LOCK\",\"$x.locker.hostPaths\":\"/opt/named\"}}" >/dev/null
    admits "$x" locker "$lock" || problems+="IPC_LOCK refused for $x's locker, which names it; "
    admits "$x" default "$lock" && problems+="IPC_LOCK admitted for $x's default, which does not name it; "
    admits "$x" locker '{ capabilities: { add: [SYS_ADMIN] } }' && problems+="SYS_ADMIN admitted in $x; "
    admits "$x" locker '{ privileged: true }' && problems+="a privileged pod admitted in $x; "
    admits "$x" locker '{}' /etc && problems+="a host path admitted in $x; "
    # A named path is the directory it names, written with or without one trailing slash (local-path-provisioner asks for
    # its own with one); nothing past it, beside it or above it.
    admits "$x" locker '{}' /opt/named || problems+="the named host path refused in $x; "
    admits "$x" locker '{}' /opt/named/ || problems+="the named host path with a trailing slash refused in $x; "
    admits "$x" locker '{}' /opt/named/sub && problems+="a path under the named one admitted in $x; "
    admits "$x" locker '{}' /opt/namedx && problems+="a path beside the named one admitted in $x; "
    admits "$x" locker '{}' /opt && problems+="the named path's parent admitted in $x; "
    admits "$x" locker '{}' /opt/named// && problems+="the named path with two trailing slashes admitted in $x; "
    admits "$x" locker '{}' || problems+="a plain pod refused in $x; "
    k -n kube-system patch configmap tundra-pod-security-extras --type json \
        -p "[{\"op\":\"remove\",\"path\":\"/data/$x.locker.capabilities\"},{\"op\":\"remove\",\"path\":\"/data/$x.locker.hostPaths\"}]" >/dev/null 2>&1
    k delete namespace "$x" --wait=false >/dev/null 2>&1
    if [ -z "$problems" ]; then
        pass "Pod Security: restricted by default, and only a ServiceAccount's named extras past baseline"
    else
        fail "Pod Security" "$problems"
    fi
}

# A pod that restricted Pod Security admits, but for what <extra> (YAML flow) adds to its one container, so that what
# refuses it is the policy under test: pod <namespace> [extra] [name, probe by default].
pod() {
    local sc='{ allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }'
    local podsc='{ runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }'
    printf 'apiVersion: v1\nkind: Pod\nmetadata: { name: %s, namespace: %s }\nspec:\n  securityContext: %s\n  containers:\n    - { name: c, image: %s, imagePullPolicy: Never, command: [sleep, infinity], securityContext: %s%s }\n' \
        "${3:-probe}" "$1" "$podsc" "$image" "$sc" "${2:+, $2}"
}

# The cluster's other admission policies, each refusal named by the policy that made it (server-side dry runs): no
# Secret through a container's environment (tundra-no-secrets-in-env, V-242415); nothing of the user's in default,
# kube-public or kube-node-lease (tundra-system-namespaces-empty, V-242383); only the cluster's own bootstrap and
# controllers put workloads into kube-system (tundra-system-namespace-components, V-242417); and no privileged host port
# (V-242414, refused by Pod Security).
test_admission_policies() {
    local problems="" said
    refused_by() { # refused_by <policy> <namespace> <manifest>: refused, and by that policy
        said=$(kin -n "$2" apply --dry-run=server -f - 2>&1 <<<"$3")
        grep -q "$1" <<<"$said"
    }
    refused_by tundra-no-secrets-in-env "$ns" "$(pod "$ns" 'env: [ { name: T, valueFrom: { secretKeyRef: { name: t-secret, key: token } } } ]')" \
        || problems+="a Secret through env not refused by tundra-no-secrets-in-env ($said); "
    refused_by tundra-no-secrets-in-env "$ns" "$(pod "$ns" 'envFrom: [ { secretRef: { name: t-secret } } ]')" \
        || problems+="a Secret through envFrom not refused ($said); "
    refused_by tundra-system-namespaces-empty default "$(pod default)" \
        || problems+="a pod in default not refused by tundra-system-namespaces-empty ($said); "
    refused_by tundra-system-namespaces-empty kube-public \
        "$(printf 'apiVersion: v1\nkind: Service\nmetadata: { name: probe, namespace: kube-public }\nspec: { ports: [ { port: 80 } ] }\n')" \
        || problems+="a Service in kube-public not refused ($said); "
    refused_by tundra-system-namespace-components kube-system "$(pod kube-system)" \
        || problems+="the administrator's pod in kube-system not refused by tundra-system-namespace-components ($said); "
    refused_by "hostPort" "$ns" "$(pod "$ns" 'ports: [ { containerPort: 80, hostPort: 80 } ]')" \
        || problems+="a host port below 1024 not refused ($said); "
    # Every policy type-checks: a warning is an expression the API server could not check, though it may still run.
    local warned
    warned=$(k get validatingadmissionpolicy -o json | jq -r '.items[] | select(.status.typeChecking.expressionWarnings) | .metadata.name' | tr '\n' ' ')
    [ -z "$warned" ] || problems+="type-checking warnings in: $warned; "
    if [ -z "$problems" ]; then
        pass "admission: no Secret in an environment, nothing in the system namespaces but the cluster's own, no privileged host port"
    else
        fail "admission policies" "$problems"
    fi
}

# A pod's CPU resized in place (the resize subresource), and the kubelet applying it to the running container, unrestarted.
test_resize() {
    kin apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: t-resize, namespace: $ns }
spec:
  nodeSelector: { kubernetes.io/hostname: $server_host }
  securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: $image
      imagePullPolicy: Never
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      command: [sleep, infinity]
      resources: { requests: { cpu: 10m }, limits: { cpu: 100m } }
EOF
    k -n "$ns" wait --for=condition=Ready pod/t-resize --timeout=120s >/dev/null 2>&1
    k -n "$ns" patch pod t-resize --subresource resize --type merge \
        -p '{"spec":{"containers":[{"name":"c","resources":{"requests":{"cpu":"20m"},"limits":{"cpu":"200m"}}}]}}' >/dev/null 2>&1
    local applied="" restarts="" ready=""
    for _ in $(seq 1 30); do
        applied=$(k -n "$ns" get pod t-resize -o jsonpath='{.status.containerStatuses[0].resources.limits.cpu}' 2>/dev/null)
        [ "$applied" = 200m ] && break
        sleep 2
    done
    restarts=$(k -n "$ns" get pod t-resize -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null)
    sleep 5
    ready=$(k get node "$server_host" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
    if [ "$applied" = 200m ] && [ "$restarts" = 0 ] && [ "$ready" = True ]; then
        pass "a pod's CPU is resized in place, and its node stays Ready"
    else
        fail "resize" "limit applied: '${applied}', restarts: '${restarts}', node $server_host Ready: '${ready}'"
    fi
    k -n "$ns" delete pod t-resize --wait=false >/dev/null 2>&1
}

# A node service that fails again and again, past vigild's backoff limit (its delay doubles from 0.5s to 30s), is
# restarted for as long as it fails and runs again once it stops failing: never given up (on-backoff-limit: restart).
# kube-nftpolicy is killed as soon as it is running, eight times in a row, faster than its healthy-time (10s), so every
# failure counts toward the limit.
test_supervisor_keeps_restarting() {
    local svc=kube-nftpolicy state="" given_up=no running=no
    status_of() { podman exec "$node" vigil services list 2>/dev/null | awk -v s="$svc" '$1 == s { print $3 }'; }
    for _ in $(seq 1 8); do
        for _ in $(seq 1 100); do
            state=$(status_of)
            [ "$state" = active ] && break
            [ "$state" = error ] && { given_up=yes; break 2; }
            sleep 0.5
        done
        podman exec "$node" pkill -KILL -x "$svc" >/dev/null 2>&1
    done
    for _ in $(seq 1 100); do
        state=$(status_of)
        [ "$state" = error ] && given_up=yes
        [ "$state" = active ] && { running=yes; break; }
        sleep 0.5
    done
    if [ "$given_up" = no ] && [ "$running" = yes ]; then
        pass "a service failing past the backoff limit is restarted, not given up ($svc)"
    else
        fail "supervisor" "$svc given up: $given_up, running again: $running (last state '${state}')"
    fi
}

# The cluster's bootstrap runs at every control-plane start, and the named extras' ConfigMap is the deployer's to fill:
# the bootstrap makes it when absent and never applies it, so what the deployer wrote stays, however it wrote it. u7c,
# 2026-12-14: the bootstrap applied it client-side, over a last-applied annotation that named the deployer's keys, and
# the three-way merge deleted every one. Both ways a deployer writes it are held: client-side (the annotation names its
# keys) and server-side (no annotation).
test_bootstrap_keeps_others_data() {
    local key=tundra-test.deployer.hostPaths problems="" found how
    for how in client-side server-side; do
        k -n kube-system delete configmap tundra-pod-security-extras >/dev/null 2>&1
        local apply=(apply)
        [ "$how" = server-side ] && apply=(apply --server-side --field-manager=tundra-test-deployer)
        kin "${apply[@]}" -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata: { name: tundra-pod-security-extras, namespace: kube-system }
data: { $key: /opt/deployer }
EOF
        podman exec "$control" tundra-cluster-bootstrap >/dev/null 2>&1
        found=$(k -n kube-system get configmap tundra-pod-security-extras -o json | jq -r --arg k "$key" '.data[$k] // empty')
        [ "$found" = /opt/deployer ] || problems+="written $how, the deployer's extra is '${found}' after the bootstrap; "
    done
    k -n kube-system delete configmap tundra-pod-security-extras >/dev/null 2>&1
    podman exec "$control" tundra-cluster-bootstrap >/dev/null 2>&1
    k -n kube-system get configmap tundra-pod-security-extras >/dev/null 2>&1 \
        || problems+="the bootstrap did not make the ConfigMap when it was absent; "
    if [ -z "$problems" ]; then
        pass "the cluster's bootstrap makes the named extras' ConfigMap when absent, and keeps what a deployer wrote there"
    else
        fail "bootstrap" "$problems"
    fi
}

test_restart() {
    podman restart --time 30 "$node" >/dev/null
    local up=no
    for _ in $(seq 1 90); do
        if k get --raw /readyz >/dev/null 2>&1 && ready; then up=yes; break; fi
        sleep 2
    done
    # The pods come back with new addresses, and the Service's endpoints and rules follow them shortly after.
    local served=no
    if [ "$up" = yes ]; then
        for _ in $(seq 1 30); do reaches "server.$ns:80" && { served=yes; break; }; sleep 2; done
    fi
    if [ "$served" = yes ]; then
        pass "the node restarts with its state, and its pods and Services work again"
    else
        fail "restart" "API server ready and pods Ready: $up; the Service answers again within a minute: $served"
    fi
}

setup
test_pods_run
test_dns
test_pod_network
test_service
test_network_policy
test_exec_and_logs
test_port_forward
test_kubelet_refuses_anonymous
test_secret_encrypted
test_audit
test_pod_security
test_admission_policies
test_refusals_recorded
test_key_exchange
test_resize
test_supervisor_keeps_restarting
test_bootstrap_keeps_others_data
test_restart
[ "$failed" -eq 0 ] && k delete namespace "$ns" --wait=false >/dev/null 2>&1
exit "$failed"
