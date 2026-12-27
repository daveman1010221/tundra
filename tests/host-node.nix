# tests/host-node.nix
#
# The machine carries a node (host/node.nix): booted from its own image, with a second disk for the node's state, it
# runs the single node rootless as its user `tundra`, from the image in its own store, with nothing pulled (the test
# machine has no network beyond itself), until the node is Ready and runs its own pods. (Polar's
# docs/plans/node-base.md, part 3.2.)
{ builds }:
{ lib, ... }:
let host = import ./host-machine.nix; in
{
  name = "host-node";
  nodes.machine = { ... }: {
    imports = [ host.machine ../host/node.nix (host.topology { name = "single-1"; role = "single"; index = 1; }) ];
    # Named by its serial, as every disk is named: the kernel's names follow the order disks are found in.
    tundra.node = { inherit builds; stateDevice = "/dev/disk/by-id/virtio-tundra-state"; };
    virtualisation = {
      emptyDiskImages = [ { size = 16384; driveConfig.deviceExtraOpts.serial = "tundra-state"; } ];
      memorySize = 6144;
      cores = 4;
    };
  };
  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) machine; } + ''
    def in_node(command):
      return machine.succeed(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node " + command + "'")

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
    with subtest("the node runs from the machine's store, read-only, with nothing loaded or copied"):
      assert in_node("readlink -f /bin/kubelet").startswith("/nix/store/")
      machine.fail("su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node touch /bin/written'")
      images = machine.succeed("su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman images -q'").strip()
      assert images == "", f"podman holds images: {images!r}"
      # Its scratch space is bounded: /run's tmpfs is 64 MiB, not half the machine's memory.
      assert in_node("df -k --output=size /run").split()[-1] == "65536"
    with subtest("the machine plumbs the node's network: its link, its address, its resolver"):
      machine.wait_until_succeeds("journalctl -u tundra-node-network | grep -q 'the node.s link is up'", timeout=120)
      assert "10.77.1.1/30" in machine.succeed("ip -4 -o addr show dev tundra0")
      assert "10.77.1.2/30" in in_node("ip -4 -o addr show dev eth0")
      # The machine's resolver answers the node at 10.0.2.2, as the images ask: here, for the machine's own name.
      assert in_node("getent hosts machine").strip(), "the node could not resolve through the machine"
      # No pod reaches Azure's metadata service or its platform endpoint through the machine.
      rules = machine.succeed("${nodes.machine.nixpkgs.pkgs.nftables}/bin/nft list table ip tundra-node")
      assert "169.254.169.254" in rules and "168.63.129.16" in rules
    with subtest("it is Ready, with nothing pulled"):
      machine.wait_until_succeeds(
        "journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: .* is Ready'", timeout=900)
    with subtest("its own pods run: CoreDNS, from the preloaded images"):
      machine.wait_until_succeeds(
        "su -s /bin/sh tundra -c 'cd; XDG_RUNTIME_DIR=/run/user/$(id -u) podman exec tundra-node "
        + "kubectl --kubeconfig /etc/kubernetes/admin.conf -n kube-system get pods -l k8s-app=kube-dns -o wide' "
        + "| grep Running | grep -q ' 10.244.1.'", timeout=600)
    with subtest("a composer's own image is there too, and the kubelet never collects one the node carries"):
      import json
      held = json.loads(in_node("crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json"))["images"]
      pinned = {tag: image.get("pinned") for image in held for tag in image["repoTags"]}
      for name in ["tundra.invalid/carried:1", "registry.k8s.io/coredns/coredns:", "registry.k8s.io/pause:"]:
        found = [tag for tag in pinned if tag.startswith(name)]
        assert found and all(pinned[tag] for tag in found), f"{name}: {pinned}"
    with subtest("the node's first process is published for the machine, at /run/tundra/node/pid"):
      machine.wait_until_succeeds("test -s /run/tundra/node/pid", timeout=60)
      pid = machine.succeed("cat /run/tundra/node/pid").strip()
      assert machine.succeed(f"cat /proc/{pid}/comm").strip() == "vigild", "the node's first process is its supervisor"
      assert machine.succeed("stat -c '%U %a' /run/tundra/node").strip() == "tundra 755"
      # Anyone on the machine reads it, and through it the node's own files.
      machine.succeed("su -s /bin/sh nobody -c 'cat /run/tundra/node/pid'")
      machine.succeed(f"test -s /proc/{pid}/root/etc/kubernetes/admin.conf")  # the node's root, read through it
    with subtest("a reader on the machine reads the node's components' logs, and changes nothing"):
      # As Polar's end effector runs: a user that is not the node's, with only what reaching the node's files takes.
      def ask(asked, capabilities="CAP_DAC_READ_SEARCH CAP_SYS_PTRACE"):
        return machine.succeed(
          "systemd-run --quiet --wait --pipe -p User=nobody -p NoNewPrivileges=yes "
          + f"-p 'CapabilityBoundingSet={capabilities}' -p 'AmbientCapabilities={capabilities}' "
          + "${nodes.machine.nixpkgs.pkgs.curl}/bin/curl -sS -m 20 -o - -w ' status=%{http_code}' "
          + f"--unix-socket /proc/{pid}/root/run/vigil/vigild.sock {asked} || true")
      logs = ask("'http://vigild/v1/logs?services=kubelet'")
      assert "status=200" in logs and "kubelet" in logs, f"the reader read no logs: {logs[-400:]}"
      change = ask(
        "-H 'Content-Type: application/json' -d '{\"action\":\"stop\",\"services\":[\"kube-proxy\"]}' "
        + "http://vigild/v1/services")
      assert "status=403" in change or "status=401" in change, f"the reader was let change a service: {change[-400:]}"
      # Without them it does not reach the socket at all.
      assert "status=000" in ask("http://vigild/v1/services", capabilities="")
    with subtest("the machine plumbs only a namespace of the node's user's own"):
      plumbed = "journalctl -u tundra-node-network | grep -c 'link is up'"
      before = machine.succeed(plumbed).strip()
      held = machine.succeed("cat /run/user/900/tundra/netns.pid").strip()
      # Root's own process, and the user's process in the machine's own namespaces: neither is plumbed.
      manager = machine.succeed("systemctl show -p MainPID --value user@900.service").strip()
      for pid in ["1", manager]:
        machine.succeed(f"echo {pid} > /run/user/900/tundra/netns.pid")
        machine.sleep(6)
        assert machine.succeed(plumbed).strip() == before, f"the machine plumbed process {pid}"
      machine.succeed(f"echo {held} > /run/user/900/tundra/netns.pid")
      assert "10.77.1.2/30" in in_node("ip -4 -o addr show dev eth0")
    with subtest("turned off and on again, the machine's root is new and its node's disk is what it was"):
      machine.succeed("touch /var/lib/tundra/kept /etc/not-kept")
      start_again(machine)
      machine.wait_for_unit("multi-user.target")
      machine.wait_until_succeeds("mountpoint -q /var/lib/tundra", timeout=120)
      machine.succeed("test -e /var/lib/tundra/kept")
      machine.fail("test -e /etc/not-kept")
  '';
}
