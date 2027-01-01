# Rootless Tundra and the Kubernetes STIG

**Status: draft, for the authorization package (eMASS).** The record of each divergence stays where it is,
`checks/src/decision.rs`, which `tundra-check` holds every divergent result to. This document states, once and in an
assessor's terms, why Tundra's rootless design meets the intent of the DISA Kubernetes STIG (Version 2 Release 6)
controls whose wording assumes a cluster run as root.

## 1. The design, in one paragraph

A Tundra node is a podman container run by an unprivileged host user, `tundra` (uid 900 on a Tundra machine,
`host/node.nix`), not by root. The node runs in that user's own user namespace. Inside, uid 0 is mapped to host uid 900,
and uids 1 to 65,536 are mapped to the user's subordinate range, 100,000 and up (`host/node.nix:528`). The kubelet runs
with `KubeletInUserNamespace` (`flake.nix:550`). The kubelet, containerd, etcd, the API server and every pod run inside
that namespace. **Nothing in a Tundra node holds host root, or any capability over the host.** What a control calls
"root" is, on the host, the unprivileged user `tundra` or one of its subordinate ids. `tundra-check` reads each file's
owner both inside the node and through the node's uid map, and names the host uid in its evidence (`host.rs:665`,
`kubernetes.rs:282`).

## 2. How to read the rest

Each affected control is placed in one of four classes:

- **Removed:** the outcome the control guards against cannot happen, whatever the configuration, because the actor it
  worries about never holds host privilege. The kernel refuses the action; no setting is being relied on.
- **Equivalent:** the control's intent is met, by a different owner than its wording names.
- **Narrowed:** the risk remains, reduced by controls this document names.
- **Unaffected:** rootless makes no difference; the control is met as written.

Removed is claimed only where the kernel itself refuses the outcome. Where rootless helps but does not decide, the
control is placed under Narrowed.

## 3. The controls

| Control | What it guards against | Rootless Tundra | Class | tundra-check |
|---|---|---|---|---|
| V-242405, V-242406, V-242444, V-242446, V-242448, V-242450, V-242451, V-242453, V-242454, V-242457: "… must be owned by root" | An unprivileged local user altering the manifests, kubelet configuration, kubeconfigs or PKI the cluster trusts | Inside the node the files are uid 0's; on the host they are `tundra`'s, the cluster's one administrator, reached by no workload. An unprivileged local user still cannot change them: the owner is an account they do not hold | Equivalent | `owned()` judges ownership inside the node, with the host uid in the evidence. V-242405, V-242444 and V-242454 do not apply (no static manifests, no kubeadm). V-242451 is a divergence for another reason: etcd owns its keys (`decision.rs`, `etcd-owns-its-keys`) |
| V-242445: "etcd must be owned by etcd" | etcd's data altered by another account | Met as written: etcd runs as its own uid inside the node | Unaffected | Met |
| V-242434: "Kubelet must enable kernel protection" | A kubelet silently changing the host's kernel parameters to suit itself | A kubelet in a user namespace cannot change the host's kernel parameters at all; the kernel refuses the write | Removed (the kernel is set by the machine) | Met on a Tundra machine. A divergence on development hosts whose kernel holds other values (`decision.rs`, `kernel-tunables-the-hosts`) |
| V-242393, V-242394: worker nodes run no sshd | Interactive access to a node | There is no sshd in a node image, and no session to start | Removed | Met |
| V-242397: static pods disabled | Pods started outside the API server's admission | Static pods are off; the path would in any case be writable only by the host user | Unaffected | Met |
| V-242414: no privileged host ports for user pods | A pod binding a privileged port on the host | Host ports are refused by Pod Security in every namespace. A port bound in the node binds in the node's network namespace, and an unprivileged host user cannot bind a privileged host port while the host keeps the kernel's default (`net.ipv4.ip_unprivileged_port_start`, 1024) | Removed, given that default | Met |
| V-254800, V-254801: Pod Security admission configured and enforced | Privileged pods, host namespaces, host paths and capabilities reaching the host | Pod Security enforces `restricted` everywhere; a namespace lowered is held to `baseline` by `tundra-named-extras`. Beyond that, a pod that did obtain "privileged" would hold capabilities over the node's user namespace only, never over the host, and a host path reaches only what the user `tundra` can | Narrowed, twice: admission, then the namespace | Met |
| (no V2R6 rule) The container runtime and kubelet run as root | A compromise of containerd, runc or the kubelet becoming a compromise of the host | A compromise of any of them, or an escape from a container, lands as the unprivileged user `tundra` or a subordinate id, with no capability over the host | Removed (host root); the host user's own reach remains | Not checked; stated here |

## 4. What user namespaces add, and what narrows it

Rootless trades one exposure for another, and the package should say so. An unprivileged user namespace gives the code
inside it "root" there, and with it access to kernel interfaces normally reserved to root: netfilter, mounting some
filesystems, creating network devices. Several recent local privilege escalations needed exactly that to reach the
vulnerable code: CVE-2022-0185 (filesystem context), CVE-2023-32233 and CVE-2024-1086 (netfilter nf_tables; the latter
widely exploited). This is why operating-system STIGs restrict user namespaces, and why Ubuntu 23.10 and later restrict
unprivileged ones by default.

Tundra uses user namespaces to contain, and narrows that kernel surface with:

- **Pod Security `restricted` everywhere**, with `baseline` as the floor where lowered: pods hold no added capabilities,
  cannot escalate privilege, and run under the runtime's seccomp filter, which refuses most of the namespace-reachable
  interfaces above to a process without capabilities.
- **The machine's kernel** (`host/kernel/azure.config`): lockdown in confidentiality mode, module signatures enforced,
  unprivileged BPF off by default, hardened usercopy, memory zeroed on allocation, Landlock and Yama built in.
- **No ptrace at all** (`kernel.yama.ptrace_scope = 3`, `host/node.nix:610`), so root in the node cannot read another
  process, the custodian's keys included.
- **Polar's own confinement**, on top of the node's: every Polar workload installs Landlock and seccomp on itself as it
  starts (polar-lock), each agent's grants taken from its declared settings. Polar's build runner holds each build
  action in user, mount, PID, network, IPC and UTS namespaces of its own, under its own seccomp profile
  (`polar/runner.json`, which the node carries), with Landlock on what the action may write and run.

What remains, stated plainly: `io_uring` is enabled in the machine's kernel (a frequent source of kernel bugs), and the
creation of unprivileged user namespaces is not restricted to the node and the build runner, as Ubuntu's AppArmor
restriction would do. Both are candidates for further narrowing. Any such restriction must keep Polar's build runner
allowed: each build action is made in user namespaces of its own, and a build may make one more inside (nixpkgs' image
builder maps one to run `systemd-repart`), which the runner's profile permits by design.

## 5. A worked example: the /proc masks

Kubernetes' default masks hide parts of each container's `/proc` (`/proc/kcore`, `/proc/keys`, `/proc/timer_list`,
`/proc/interrupts`, `/proc/acpi` and others) and make `/proc/sys`, `/proc/sysrq-trigger` and a few more read-only. Pod
Security's `baseline` requires them, so the Kubernetes STIG reaches them through V-254800.

On a rootless node, most of what they guard is already refused by the kernel. A container's uid 0 is an unprivileged
host id, so writes to `/proc/sys` and `/proc/sysrq-trigger` are refused, and the machine's kernel lockdown refuses
`/proc/kcore` even to root. What the masks add is the hiding of some host-wide information: interrupt counts, host-wide
timers with process names, hardware identity. That information is of use mainly to side channels. Tundra keeps the
masks; their cost is low.

Polar's build runner, which gives each build action its own PID namespace, mounts a partial procfs there
(`subset=pid`): only the action's own processes, and none of the host-wide files at all. It needs no unmasking, and
`tests/host-action-proc.nix` holds it on every node. It has a price, chosen knowingly to keep the masks: the action's
`/proc` holds no system files, so Polar's own code asks the kernel instead (`sysinfo(2)` for memory, `gethostname()` for
the node's name), and another project's build that reads `/proc/meminfo`, `/proc/cpuinfo` or `/proc/stat` fails under
Polar where it would pass under Nix, naming the file.

## 6. Gaps found while writing this

- The README's Security section omits the V-242434 divergence (`kernel-tunables-the-hosts`) and never names the STIG's
  version (V2R6).
- The README counts 91 of 92 rules covered and TUNDRA-001 to 010; the rule not covered is named nowhere, and
  TUNDRA-011 exists.
- `host/node.nix:604-606` calls `net.ipv4.ip_forward = 1` on the machine "a divergence from a STIG rule … to write down
  with the NixOS STIG's". It has no record yet, and no rule id.
- Polar's `docs/plans/node-base/hardening.md` speaks of seventeen rules that assume a root-run cluster, but lists them
  nowhere, and still calls V-242403 "marked for review", though it was decided on 2026-12-13. Polar's to correct; it
  will point to section 3 above.
