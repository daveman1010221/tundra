# tests/host-image.nix
#
# The machine a Tundra node runs on in Azure (host/azure.nix), booted from its own image in QEMU with UEFI: the store on
# dm-verity, the root a tmpfs, the boot marker on the serial console, and no login. Its report to Azure has no Azure to
# reach here, and fails without holding the boot. (Polar's docs/plans/node-base.md, part 3.2, E1.)
{ lib, ... }:
{
  name = "host-image";
  nodes.machine = { lib, ... }: {
    imports = [ ../host/azure.nix ];
    # The test harness gives root an empty password, for logging in to a test by hand (test-instrumentation.nix); the
    # image has none, and the harness reaches the machine by its own shell, so the machine under test is as the image is.
    users.users.root.hashedPasswordFile = lib.mkForce null;
    virtualisation = {
      fileSystems = lib.mkVMOverride { };
      directBoot.enable = false;
      mountHostNixStore = false;
      useEFIBoot = true;
    };
  };
  testScript = { nodes, ... }: ''
    import os, subprocess, tempfile
    disk = tempfile.NamedTemporaryFile()
    subprocess.run([
      "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img", "create", "-f", "qcow2", "-b",
      "${nodes.machine.system.build.image}/${nodes.machine.image.filePath}", "-F", "raw", disk.name,
    ], check=True)
    os.environ['NIX_DISK_IMAGE'] = disk.name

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
