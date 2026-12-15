# tests/host-machine.nix
#
# The machine of host/azure.nix as its tests boot it: from its own image, in QEMU with UEFI, so the store is on
# dm-verity and the root a tmpfs as in Azure. Shared by the tests of the machine (host-image.nix, host-node.nix).
{
  # The machine under test, its configuration the image's own.
  machine = { lib, ... }: {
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

  # The test script's start: the machine's disk, a copy-on-write layer over the built image, so it boots from that.
  bootFromImage = machine: ''
    import os, subprocess, tempfile
    disk = tempfile.NamedTemporaryFile()
    subprocess.run([
      "${machine.virtualisation.qemu.package}/bin/qemu-img", "create", "-f", "qcow2", "-b",
      "${machine.system.build.image}/${machine.image.filePath}", "-F", "raw", disk.name,
    ], check=True)
    os.environ['NIX_DISK_IMAGE'] = disk.name
  '';
}
