# Tundra

Rootless, hardened Kubernetes, built from source with Nix.

Tundra runs Kubernetes 1.37 nodes as unprivileged podman containers, either a single node on a workstation or a cluster
of nodes on one host. Each node is a [nix-container-lib](https://github.com/daveman1010221/nix-container-lib) `System`
container with [vigild](https://github.com/git001/vigil-rs) as PID 1. Every component is built from source with Nix,
FIPS 140-3 mode included. The node is hardened against DISA's Kubernetes STIG, and a checker reports, rule by rule,
which rules a running node meets, and where it diverges on purpose and why.

It began as a Nix-native take on [usernetes](https://github.com/rootless-containers/usernetes), to run Kubernetes on a
host whose filesystems are all f2fs.

## What it is

- **Kubernetes 1.37.1 from source:** the kubelet, kube-apiserver, kube-controller-manager, kube-scheduler, kube-proxy
  and kubectl, as static binaries. etcd, containerd and runc come from nixpkgs. Every Go binary is built with Go's
  CMVP-certified FIPS 140-3 module, so FIPS mode is its default.
- **Rootless:** each node is a podman container run by an ordinary user. Its root is that user, mapped through a user
  namespace. The kubelet runs in that namespace (`KubeletInUserNamespace`).
- **vigild as PID 1:** each component is a supervised service, restarted when it fails. A service that keeps failing
  is restarted every 30 seconds for as long as it fails, never given up.
- **Hardened:** the security posture below, checked by `tundra-check` and tested by `just check`, `just check-cluster`
  and `just conformance`.

## Requirements

- Linux with podman 5.x, `just`, and Nix with flakes enabled. Tested on NixOS 26.05, x86_64. For a Mac, see
  [Runs on](#runs-on).
- The host user's kernel key quota raised well past the default of 200. runc gives every container a session keyring,
  and a rootless node maps every container's root to the host user, so every container on every node this user runs
  draws on one quota. At 200, a container fails to start with `unable to create session key: disk quota exceeded`. In
  the host's NixOS configuration:

  ```nix
  boot.kernel.sysctl = { "kernel.keys.maxkeys" = 20000; "kernel.keys.maxbytes" = 2000000; };
  ```

  At once, until the next boot: `sudo sysctl -w kernel.keys.maxkeys=20000 kernel.keys.maxbytes=2000000`. Current use is
  in `/proc/key-users`, on the user's line: keys held, then the limit.

## Runs on

| Host | Single node | Cluster, checks and tests |
|------|-------------|---------------------------|
| Linux, x86_64 (NixOS) | yes, tested | yes, tested |
| Linux, aarch64 | built (`nix build .#packages.aarch64-linux.*`); not yet run | not yet run |
| macOS, Apple silicon | through podman machine, with the arm64 images; not yet proven on a Mac | not yet: see below |

**On a Mac.** podman runs containers in a Linux virtual machine (`podman machine`), so a node runs there, as arm64
Linux. `just up`, `just init` and `just kubeconfig` only drive `podman`, which talks to the machine, so the single node
runs from a Mac's terminal, with the published arm64 image in place of a local build:

```bash
podman machine init && podman machine start
just IMAGE=docker.io/daveman1010220/tundra-node:1.37.1 up   # the published arm64 image
just init
just kubeconfig
export KUBECONFIG=$(pwd)/kubeconfig
```

Building the images on a Mac needs a Linux builder for Nix (nix-darwin's `linux-builder`, or a remote arm64 builder).
A cluster and the checks don't run from a Mac yet: `cluster.sh` builds the cluster's network with the host's `ip`,
`nft`, `nsenter` and `unshare`, and `tundra-check` reads a node through the host's `/proc`. On a Mac both would have
to run inside the podman machine.

## Quickstart: a single node

```bash
nix build .#node-image -o result-node-image
podman load < result-node-image
just up          # the node container, on its state volumes
just init        # once: the PKI and kubeconfigs, the image preload
just kubeconfig
export KUBECONFIG=$(pwd)/kubeconfig
kubectl get nodes
```

Everything the node keeps is on named podman volumes: `u7s-pki` (the PKI and kubeconfigs), `u7s-etcd`, `u7s-kubelet`,
`u7s-containerd` (images), `u7s-local-path` (persistent volumes' data) and `u7s-audit` (the API server's audit log). The
container itself holds nothing, so it can be removed and created again without losing anything. After a host reboot,
`just up` is enough.

```bash
just restart     # recreate the container on the same state: how a newly loaded image takes effect
just down        # stop and remove the container; the volumes stay
just reset       # stop the node and wipe its state, persistent volumes included
```

A node image whose Kubernetes minor version is more than one ahead of the cluster's needs `reset`, not `restart`: the
control plane and etcd are upgraded one minor version at a time.

## A cluster of nodes

`cluster.dhall` describes a cluster on the same host: one control plane and any number of workers, each its own
container, with labels and taints per node. It runs beside the single node, under its own names (`u7c-*`) and on its
own API server port (7443).

```bash
just build-cluster-images  # the control plane's image and the workers'
nix develop                # cluster.sh needs dhall-to-json, ip, nft, nsenter and unshare
just cluster-up            # the hub, the nodes' network, the nodes
just cluster-init          # once: the control plane's PKI, the workers joined, labels and taints
just cluster-kubeconfig
export KUBECONFIG=$(pwd)/kubeconfig-u7c
kubectl get nodes -o wide
```

- `just cluster-down` stops and removes the nodes, keeping their volumes (`u7c-<node>-pki`, `-kubelet`, ...).
- `just cluster-up` brings them back without another init.
- `just cluster-reset` wipes them.

To add a node, put it at the end of `cluster.dhall`'s list and run `just cluster-up` and `just cluster-init` again; init
skips what is already done.

**Roles.** Each role is an image of its own and carries only the binaries it runs:

| Role | Image | Runs |
|------|-------|------|
| single node | `tundra-node` (`node.dhall`) | everything |
| a cluster's control plane | `tundra-control-plane` (`control-plane.dhall`) | etcd, the API server, the controller manager, the scheduler |
| a cluster's worker | `tundra-worker` (`worker.dhall`) | containerd, the kubelet, kube-proxy, kube-nftpolicy |

A cluster's control plane runs no kubelet. Like a managed cloud's control plane, it is not a Kubernetes node, and no pod
runs beside etcd and the cluster's CAs. CoreDNS is a Deployment on a worker.

**Placement.** The default `cluster.dhall` lays the cluster out in pools, one worker each, for
[Polar](https://github.com/cmu-sei/ace-tops):

| Node | Runs | Label | Taint |
|------|------|-------|-------|
| `cp` | etcd and the control plane; no kubelet | | |
| `core` | Polar's core: the credentials agent, the cert issuer, Cassini | `polar.dev/pool=core` | `polar.dev/pool=core:NoSchedule` |
| `observers` | the observers | `polar.dev/pool=observers` | `polar.dev/pool=observers:NoSchedule` |
| `writers` | what writes the graph | `polar.dev/pool=writers` | `polar.dev/pool=writers:NoSchedule` |
| `services` | everything else, and CoreDNS | `polar.dev/pool=services` | |

A pod goes to a dedicated pool by naming it twice: by the label, and by tolerating the taint. A pod that names no pool
runs on `services`, the one worker without a taint, so a cluster needs at least one such worker. The nodes share the
host's kernel, so a pool separates workloads by where they are scheduled; it is not a security boundary.

**The network.** Rootless podman's bridge networks need iptables extensions or nftables' `inet` family, which a kernel
without IPv6 lacks. So the cluster brings its own network, built inside podman's rootless user namespace with no
privilege beyond what the user already has there:

```
host ──slirp4netns── hub (10.0.2.100)          masquerades the nodes out, their DNS to the host's resolver,
                     └── br0 10.77.0.1/24      the host's :7443 to the control plane's API server
                         ├── veth ── cp    10.77.0.11   (no pods)
                         └── veth ── core  10.77.0.12   pods 10.244.1.0/24
```

Each node's network namespace is kept as a file under `$XDG_RUNTIME_DIR/tundra/<cluster>/netns`, wired to the hub's
bridge before the node starts, so a node that restarts keeps its network. Every node routes each other node's pod
range through that node, so pods reach each other directly, without NAT.

## Security

`tundra-check` checks a running node against DISA's Kubernetes STIG and Tundra's own policy rules. It reads the node
through `/proc` and runs nothing inside it. Today it covers 91 of the STIG's 92 rules and 10 of Tundra's own
(`TUNDRA-001` to `TUNDRA-010`). Each finding is written for a person and for a program: its JSON names what is at fault
(a file's mode or owner, a flag, a setting, a certificate, a cluster object) and who can remedy it (the node, the
cluster, or only a new image), so an agent on the node can report it and propose a fix. A rule the STIG leaves to a person's judgement (V-274883,
sensitive information outside Secrets) is reported `for review`, naming what to look at by name only, never a value. A hardened single node meets
every rule, except 7 that diverge by decisions recorded with the checks (`checks/src/decision.rs`):

- **V-242392, the kubelet's authorization:** `AlwaysAllow`, with no webhook. Anonymous access is off, and the kubelet
  accepts only client certificates from a CA of its own, which issues exactly one certificate: the API server's.
- **V-242403, the audit policy:** every request is recorded with who, when, from where, which verb on which object and
  the result. Its bodies are kept only for the kinds reasoned to carry no secret (`policies/audit-policy.yaml`): roles
  and bindings, Services, nodes, admission policies and the like. Secrets, tokens, ConfigMaps, workloads, Events and
  custom resources are recorded without their bodies, because a record never carries a secret, nor anything that might
  hold one that nobody has reasoned about.
- **V-242451, the PKI owned by root:** every file is, except etcd's own two keys. The STIG contradicts itself here: it
  asks for etcd's files to be etcd's (V-242445) and for the PKI to be root's, which hold together only where etcd runs
  as root. etcd runs as its own user, so the keys it serves with are its own.
- **V-242410 to V-242413, ports and protocols:** every port a node's components listen on is set in one table in the
  flake, which their settings are built from and every image carries (`/etc/tundra/ports.json`); each component listens
  on exactly what it names, and nothing else listens on a node (`TUNDRA-010`). The STIG also asks each port be held to
  DoD's PPSM list, which does not apply to a system under NIST SP 800-171.

**Certificates.** `tundra-pki` makes and keeps the cluster's PKI:
- Five CAs, one per trust domain (the cluster, etcd, the front proxy, the kubelets' clients, the kubelets' serving
  certificates), all ECDSA P-384.
- No certificate is in `system:masters`. The administrator is in `tundra:cluster-admins`. The bootstrap binds that
  group to `cluster-admin` once, with a super-admin credential that lives for one hour in `/run`, and acts as
  `tundra:cluster-bootstrap` from then on.
- Every component certificate lives seven days and is renewed at half its life. Each node's `pki-renew` service runs at
  every start and hourly, and restarts the services that hold a renewed certificate: the API server first, then its
  clients. On a cluster, `just cluster-renew` (run at every `cluster-up`, and hourly by a user timer that lives as long
  as the cluster does) carries the workers' certificates to them.
- CAs live two years and rotate at half their life in three steps: the new CA is trusted; a day later it signs and
  everything is issued again; a day after that, the old CA is dropped.

**Secrets at rest.** Secrets are encrypted in etcd with AES-GCM, under a key `tundra-pki` makes. The key rotates weekly:
a new key is put first, every Secret is rewritten under it, and the old key is dropped. A rewrite that fails is retried
at the next run, with both keys kept meanwhile.

**Cryptography.**
- Every Go binary is built with the CMVP-certified FIPS module (`v1.0.0-c2097c7c`).
- The API server, controller manager, scheduler and kubelet accept TLS 1.3 only, and exchange keys by
  SecP384r1MLKEM1024 or P-384.
- etcd has no curve setting, so the API server's link to it negotiates X25519MLKEM768. That is a written exception,
  because the link never leaves the node: `TUNDRA-009` checks that etcd listens on loopback only.

**The audit log.** The API server writes it to a volume of its own, rotated at 100 MB, with 10 files kept for 30 days.
At idle that holds about two days of records. Shipping the log off the node, for the full 30 days, is a job for the
deployment above Tundra. Before an event leaves the node, `tundra-check`'s library (`redact`) blanks an `exec` or
`attach` command that looks like it carries a password, token, key or certificate (a request's URL is recorded at every
level, and the command is in it), and marks the event. It never drops the event: a record dropped for looking secret
would be a way to act unrecorded.

**Rootless and the STIG.** Why a rootless node meets the intent of the rules written for a cluster run as root, control
by control, for an authorization package: [docs/rootless-and-the-stig.md](docs/rootless-and-the-stig.md).

**Admission.** Every policy runs inside the API server, as CEL; there are no webhooks.
- **Pod Security** enforces `restricted` for every namespace by default, and exempts nothing by name.
  - A namespace that can't meet `restricted` is labelled `pod-security.kubernetes.io/enforce=privileged`. There,
    `tundra-named-extras` holds every pod to `baseline`, and widens only what is named for its namespace and
    ServiceAccount in kube-system's ConfigMap `tundra-pod-security-extras`. A namespace lowered without any named extras
    is at `baseline`.
  - Only those who may write kube-system's ConfigMaps can grant an extra. To give a workload an extra:

    ```bash
    kubectl label namespace my-ns pod-security.kubernetes.io/enforce=privileged \
        pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted
    kubectl -n kube-system patch configmap tundra-pod-security-extras --type merge -p \
        '{"data":{"my-ns.my-sa.capabilities":"IPC_LOCK","my-ns.my-sa.hostPaths":"/var/lib/kubelet/device-plugins"}}'
    ```
- **`tundra-no-secrets-in-env`:** a pod that takes a Secret through `env` or `envFrom` is refused. Mount the Secret as
  a file.
- **`tundra-system-namespaces-empty`:** nothing of a user's goes in `default`, `kube-public` or `kube-node-lease`.
- **`tundra-system-namespace-components`:** only the cluster's own bootstrap and controllers create or change
  workloads in `kube-system`.

**Cluster state.** The cluster-level rules (V-242383, V-242414, V-242415, V-242417) judge what the API answers.
`tundra-check` holds no credential itself: it is given the cluster's state (`--cluster state.json`), which the
collector reads as `tundra:check`, a read-only identity that can never read a Secret.

## Testing

```bash
nix develop -c just check            # a throwaway single node: tundra-check, then the works-tests three times
nix develop -c just check-cluster    # the same for a throwaway three-node cluster (u7t, on port 7543)
nix develop -c just check-cluster 1  # ... keeping it up, for:
nix develop -c just conformance      # Kubernetes's [Conformance] suite against u7t (462 tests, about two hours)
```

The works-tests (`tests/works.sh`) do what a working node must do: run pods, resolve DNS, reach pods and Services,
enforce NetworkPolicy, exec, read logs, port-forward, resize a pod in place, survive a restart, and refuse what the
hardening refuses. They run three times: after the node starts, after every certificate is renewed, and after every CA
and the encryption key are rotated. Findings go to `check-results/`.

## Just targets

| Target | Description |
|--------|-------------|
| `just up` / `down` / `restart` / `reset` | Start, stop, recreate or wipe the single node |
| `just init` | Once: the PKI and kubeconfigs, the image preload |
| `just kubeconfig` | Write the administrator's kubeconfig to `./kubeconfig` |
| `just shell` | A shell inside the node container |
| `just logs [service...]` | The services' logs (kept in memory by vigild: the last 5000 lines of each) |
| `just status` | The services' state, and the node's pods |
| `just render` | Render `node.dhall`, `control-plane.dhall` and `worker.dhall` to `.nix`, after changing what a role runs |
| `just build-cluster-images` | Build and load a cluster's images |
| `just cluster-up` / `cluster-down` / `cluster-reset` | Start, stop or wipe the cluster of `cluster.dhall` |
| `just cluster-init` | Once: the control plane's PKI, the workers joined, labels and taints |
| `just cluster-renew [force]` | The workers' certificates renewed and carried to them (`force`: every certificate now) |
| `just cluster-kubeconfig` / `cluster-status` | Write `./kubeconfig-<cluster>`; show the cluster's containers and nodes |
| `just check` / `check-cluster` / `conformance` | The checks and tests, above |

## Architecture

```
node-common.dhall                                 what nodes are made of
├── packages      (every node's; a pod-running node's: containerd, nftables, ...; the control plane's: etcd)
├── boot steps    (once at each start: delegate the cgroups, sysctls, the pod masquerade, tundra-prepare)
└── services      (vigild's: containerd, etcd, kube-apiserver, ..., pki-renew; each runs /bin/tundra-<service>)
node.dhall           →  just render  →  node.nix            the single node: every service
control-plane.dhall  →  just render  →  control-plane.nix   a cluster's control plane
worker.dhall         →  just render  →  worker.nix          a cluster's worker

flake.nix                                         what those are made of
├── kubernetes          from source, one output per binary, so each image carries only its own
├── tundra-check, tundra-pki   (checks/, pki/: Rust)
├── the services' scripts (/bin/tundra-*), each waiting for what it needs before it starts
├── the API server's configuration: the admission and audit policies, the admission policies the bootstrap applies
└── nodeImage, controlPlaneImage, workerImage   (nix-container-lib's mkContainer)
```

After changing a `.dhall` file, run `just render` and commit the `.nix` files with it.

## Updating Kubernetes

1. Update `k8sVersion` in `flake.nix`, and the image tag in the `Justfile`.
2. Put the new source hash in `k8sSha256`:
   `nix store prefetch-file --json https://github.com/kubernetes/kubernetes/archive/refs/tags/v<version>.tar.gz | jq -r .hash`
3. Check the release's `go.mod` Go version against nixpkgs' `go`, and run `nix flake update` if it is older.
4. Check that the flags in the services' scripts (`*Run` in `flake.nix`) still exist: each binary's `--help` lists them.
5. Run `just check`, `just check-cluster` and `just conformance`.

## License

MIT; see [LICENSE](LICENSE). Tundra began from the [usernetes](https://github.com/rootless-containers/usernetes)
project's idea.
