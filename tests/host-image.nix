# tests/host-image.nix
#
# The machine a Tundra node runs on in Azure (host/azure.nix), booted from its own image in QEMU with UEFI: the store on
# dm-verity, the root a tmpfs, the boot marker on the serial console, and no login. Its report to Azure has no Azure to
# reach here, and fails without holding the boot. (Polar's docs/plans/node-base.md, part 3.2, E1.)
{ lib, ... }:
let host = import ./host-machine.nix; in
{
  name = "host-image";
  nodes.machine = host.machine;
  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) machine; } + ''
    machine.wait_for_unit("multi-user.target")
    with subtest("the store is on dm-verity, and the root is a tmpfs"):
      assert "ACTIVE" in machine.succeed("dmsetup info --target verity usr")
      assert machine.succeed("df --output=source /nix/store | tail -n1").strip() == "/dev/mapper/usr"
      machine.succeed("findmnt --kernel --type tmpfs /")
    with subtest("it says what it is, on the console and in its journal"):
      machine.wait_until_succeeds("journalctl -b -u tundra-host-marker | grep -q 'tundra-host: store: .*ACTIVE'")
      machine.succeed("journalctl -b -u tundra-host-marker | grep -q 'tundra-host: root: tmpfs'")
    with subtest("no way in: no password for root, no SSH"):
      held = machine.succeed("getent shadow root | cut -d: -f2").strip()
      assert held[:1] in ("!", "*"), f"root's password field is {held!r}, not locked"
      machine.fail("systemctl is-active sshd")
  '';
}
