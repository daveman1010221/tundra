# tests/host-node.nix
#
# The machine carries a node (host/node.nix): booted from its own image, with a second disk for the node's state, it
# runs the single node rootless as its user `tundra`, from the image in its own store, with nothing pulled (the test
# machine has no network beyond itself), until the node is Ready and runs its own pods. (Polar's
# docs/plans/node-base.md, part 3.2.)
{ nodeImage }:
{ lib, ... }:
let host = import ./host-machine.nix; in
{
  name = "host-node";
  nodes.machine = { ... }: {
    imports = [ host.machine ../host/node.nix ];
    # Named by its serial, as every disk is named: the kernel's names follow the order disks are found in.
    tundra.node = { image = nodeImage; stateDevice = "/dev/disk/by-id/virtio-tundra-state"; };
    virtualisation = {
      emptyDiskImages = [ { size = 16384; driveConfig.deviceExtraOpts.serial = "tundra-state"; } ];
      memorySize = 6144;
      cores = 4;
    };
  };
  testScript = { nodes, ... }: host.bootFromImage nodes.machine + ''
    machine.wait_for_unit("multi-user.target")
    with subtest("the node's state is on its own disk, the user's"):
      machine.wait_until_succeeds(
        "test \"$(findmnt -no SOURCE /var/lib/tundra)\" = \"$(readlink -f /dev/disk/by-id/virtio-tundra-state)\"",
        timeout=120)
      assert machine.succeed("stat -c %U /var/lib/tundra").strip() == "tundra"
    with subtest("the node runs, rootless, as tundra"):
      machine.wait_until_succeeds("systemctl --user -M tundra@ is-active tundra-node.service", timeout=600)
      owner = machine.succeed("ps -o user= -p $(pgrep -f 'conmon.*tundra-node' | head -1)").strip()
      assert owner == "tundra", f"the node's conmon runs as {owner!r}"
    with subtest("it is Ready, with nothing pulled"):
      machine.wait_until_succeeds(
        "journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: .* is Ready'", timeout=900)
    with subtest("its own pods run: CoreDNS, from the preloaded images"):
      machine.wait_until_succeeds(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node "
        + "kubectl --kubeconfig /etc/kubernetes/admin.conf -n kube-system get pods -l k8s-app=kube-dns' "
        + "| grep -q Running", timeout=600)
  '';
}
