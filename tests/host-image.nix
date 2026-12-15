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
    with subtest("it says what it is on the serial console"):
      machine.wait_for_console_text("tundra-host: store: .*ACTIVE")
      machine.wait_for_console_text("tundra-host: root: tmpfs")
    with subtest("no way in: no password for root, no SSH"):
      assert machine.succeed("getent shadow root | cut -d: -f2").strip() == "!"
      machine.fail("systemctl is-active sshd")
  '';
}
