# tests/host-action-proc.nix
#
# A build action's own /proc, on a Tundra node as Polar's build runner meets it: a pod as the runner is (uid 1000, every
# capability dropped, the runner's own seccomp profile, the namespace's default Pod Security and Tundra's admission policy
# in force, so /proc masked as the STIG holds it) makes a new PID namespace and mounts a partial procfs in it (subset=pid):
# only its own processes, and no file the masks hide. A full procfs there is refused by the kernel while the pod's /proc
# is masked, which is why the runner mounts the partial one. Polar's runner relies on this for every build action (the
# maintainer, 2027-01-01, after custodian's tests met the container's /proc in an action's PID namespace): a change to the
# node that breaks it breaks Polar's builds, so it is held here.
{ builds }:
{ lib, ... }:
let host = import ./host-machine.nix; in
{
  name = "host-action-proc";
  nodes.machine = { ... }: {
    imports = [ host.machine ../host/node.nix (host.topology { name = "single-1"; role = "single"; index = 1; }) ];
    tundra.node = { inherit builds; stateDevice = "/dev/disk/by-id/virtio-tundra-state"; };
    virtualisation = {
      emptyDiskImages = [ { size = 16384; driveConfig.deviceExtraOpts.serial = "tundra-state"; } ];
      memorySize = 6144;
      cores = 4;
    };
    # A namespace of its own, at the cluster's default Pod Security (restricted): nothing of the user's is in default
    # (Kubernetes STIG V-242383).
    environment.etc."action-proc/pod.json".text = builtins.toJSON { apiVersion = "v1"; kind = "List"; items = [
      { apiVersion = "v1"; kind = "Namespace"; metadata.name = "action-proc"; }
      {
      apiVersion = "v1";
      kind = "Pod";
      metadata = { name = "runner"; namespace = "action-proc"; };
      spec.containers = [ {
        name = "runner";
        image = "tundra.invalid/action-proc:1";
        imagePullPolicy = "Never";
        command = [ "/bin/sleep" "infinity" ];
        securityContext = {
          runAsUser = 1000;
          runAsGroup = 1000;
          runAsNonRoot = true;
          allowPrivilegeEscalation = false;
          capabilities.drop = [ "ALL" ];
          seccompProfile = { type = "Localhost"; localhostProfile = "polar/runner.json"; };
        };
      } ];
      }
    ]; };
  };
  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) machine; } + ''
    def in_node(command):
      return machine.succeed(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node " + command + "'")
    def in_node_any(command):
      return machine.execute(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node " + command + "' 2>&1")
    kubectl = "kubectl --kubeconfig /etc/kubernetes/admin.conf -n action-proc"

    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds(
      "journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: .* is Ready'", timeout=900)
    with subtest("a pod as the build runner is, admitted as every pod is, runs"):
      machine.wait_until_succeeds(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec -i tundra-node "
        + kubectl + " apply -f -' < /etc/action-proc/pod.json", timeout=300)
      machine.wait_until_succeeds(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node "
        + kubectl + " get pod runner -o jsonpath={.status.phase}' | grep -qx Running", timeout=300)
      assert "/proc/acpi" in in_node(kubectl + " exec runner -- cat /proc/self/mountinfo"), "its /proc is masked"
    # Mounted by mount(2), as the runner mounts it (polar-store-action, libc::mount): the runner's seccomp profile allows
    # mount(2) and, as the runtime's default does without CAP_SYS_ADMIN, refuses the newer fsopen/fsmount that util-linux
    # tries first.
    action = kubectl + " exec runner -- env LIBMOUNT_FORCE_MOUNT2=always unshare -rm --fork --pid /bin/sh -c "
    with subtest("an action's full /proc is refused while the pod's is masked"):
      status, said = in_node_any(action + "\"mount -t proc proc /proc\"")
      assert status != 0 and "ermission" in said, f"a full /proc was mounted, or refused otherwise: {said}"
    with subtest("an action mounts a partial /proc: its own processes, and none of what the masks hide"):
      said = in_node(action + "\"mount -t proc -o subset=pid proc /proc && ls /proc | xargs echo "
                     + "&& echo pid=\\$\\$ self=\\$(readlink /proc/self) "
                     + "&& for p in acpi interrupts kcore keys timer_list sys sysrq-trigger cpuinfo; do "
                     + "test -e /proc/\\$p && echo present \\$p; done; true\"")
      lines = said.strip().splitlines()
      listed = lines[0].split()
      assert all(x.isdigit() or x in ["self", "thread-self"] for x in listed) and "1" in listed, f"/proc: {listed}"
      assert any(l.startswith("pid=1 ") for l in lines), f"not its own PID namespace: {said}"
      assert not any(l.startswith("present ") for l in lines), f"a host-wide file is there: {said}"
  '';
}
