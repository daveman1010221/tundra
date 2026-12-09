# The seccomp profile for Polar's build runner (Polar: docs/plans/nix-toolstack/builder-environment.md), a Localhost
# profile at polar/runner.json under the kubelet's seccomp directory. It is the runtime's default, resolved as the runtime
# resolves moby's template for a container with no capabilities on x86_64, and then the calls a runner needs to build
# each build action's own namespaces (user, mount, network, PID, IPC, UTS) and its root allowed outright. Each of them
# acts only inside a user namespace the action makes; chroot, setns, bpf and the rest stay refused as by default.
#
#   python3 polar-runner.py <moby's profiles/seccomp/default.json> <out>
import json
import sys

src, out = sys.argv[1], sys.argv[2]
template = json.load(open(src))
# What the runner container has: no capabilities (it drops ALL), on x86_64. A rule's minimum kernel is taken as met:
# every one in the template is older than any kernel a node runs.
CAPS, ARCH = set(), "amd64"
NEEDED = ["unshare", "clone", "clone3", "mount", "umount2", "pivot_root", "sethostname", "setdomainname"]


def applies(rule):
    inc, exc = rule.get("includes") or {}, rule.get("excludes") or {}
    if inc.get("caps") and not CAPS.intersection(inc["caps"]):
        return False
    if inc.get("arches") and ARCH not in inc["arches"]:
        return False
    if exc.get("caps") and CAPS.intersection(exc["caps"]):
        return False
    if exc.get("arches") and ARCH in exc["arches"]:
        return False
    return True


arches = next(m for m in template["archMap"] if m["architecture"] == "SCMP_ARCH_X86_64")
rules = []
for rule in template["syscalls"]:
    if not applies(rule):
        continue
    # The needed calls are allowed once, below, not under the template's conditions (clone without namespace flags,
    # clone3 refused for want of CAP_SYS_ADMIN).
    names = [n for n in rule["names"] if n not in NEEDED]
    if not names:
        continue
    rule = {k: v for k, v in rule.items() if k not in ("includes", "excludes", "comment")}
    rule["names"] = names
    rules.append(rule)
rules.append({"names": NEEDED, "action": "SCMP_ACT_ALLOW"})
json.dump(
    {
        "defaultAction": template["defaultAction"],
        "defaultErrnoRet": template.get("defaultErrnoRet", 1),
        "architectures": [arches["architecture"]] + arches["subArchitectures"],
        "syscalls": rules,
    },
    open(out, "w"),
    indent=1,
)
