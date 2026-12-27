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

  # A machine's topology as a test gives it (host/node.nix reads it from `tundra-topology-source`), in place of Azure's
  # user data, which the machine's own source reads.
  topology = t: { lib, pkgs, ... }: {
    systemd.services.tundra-topology-source.serviceConfig.ExecStart = lib.mkForce (pkgs.writeShellScript "tundra-topology-test" ''
      mkdir -p /run/tundra
      cp ${pkgs.writeText "topology.json" (builtins.toJSON t)} /run/tundra/topology.in
    '');
  };

  # The test script's start: each machine's disk, a copy-on-write layer over its built image, and the machine started
  # from it (the disk is named to QEMU at start, so each machine is started as its disk is made).
  bootFromImage = machines: ''
    import os, subprocess, tempfile
    # What each machine was last started from, so that it can be started again from the same.
    started_from = {}
    def start_from_image(machine, qemu_img, image):
      started_from[machine.name] = (qemu_img, image)
      disk = tempfile.NamedTemporaryFile(delete=False)
      subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", image, "-F", "raw", disk.name], check=True)
      os.environ['NIX_DISK_IMAGE'] = disk.name
      machine.start()
    # The machine turned off and on again, as Azure's are: from the image it had, its root new (in memory), its disks kept.
    def start_again(machine):
      machine.shutdown()
      start_from_image(machine, *started_from[machine.name])
  '' + builtins.concatStringsSep "" (builtins.attrValues (builtins.mapAttrs (name: node: ''
    start_from_image(${name}, "${node.virtualisation.qemu.package}/bin/qemu-img",
      "${node.system.build.image}/${node.image.filePath}")
  '') machines));
}
