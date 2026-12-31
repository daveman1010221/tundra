# tests/host-late-disk.nix
#
# A machine's state disk arrives after its boot, as Azure attaches it (only once the machine has reported ready,
# minutes into its first boot; seen on Azure, 2026-12-15): the machine boots without it, its node holds, and when the
# disk is plugged in, the node takes it, formats it the first time, and comes up Ready. As in Azure, where it is the
# second namespace of the NVMe controller the machine boots with (nvme-MSFT_NVMe_Accelerator_v1.0_SN:_00000_2), it
# arrives as a namespace added to a controller the machine has from boot: the NVMe driver takes it, with no PCI
# hotplug, which Azure's bus does not use and the machine's kernel does not build. (host/node.nix; Polar's
# docs/plans/node-base.md, part 3.2.)
{ builds }:
{ lib, ... }:
let host = import ./host-machine.nix; in
{
  name = "host-late-disk";
  nodes.machine = { ... }: {
    imports = [ host.machine ../host/node.nix (host.topology { name = "late-1"; role = "single"; index = 1; }) ];
    tundra.node = { inherit builds; stateDevice = "/dev/disk/by-id/nvme-QEMU_NVMe_Ctrl_tundra-state_2"; };
    virtualisation = {
      memorySize = 6144;
      cores = 4;
      # The NVMe controller the state disk arrives on, with no namespace until it does.
      qemu.options = [ "-device nvme,id=late-nvme,serial=tundra-state" ];
    };
  };
  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) machine; } + ''
    machine.wait_for_unit("multi-user.target")
    with subtest("the machine boots without its state disk, and its node holds"):
      machine.wait_until_succeeds("journalctl -b -u tundra-topology | grep -q 'late-1, single'")
      machine.sleep(20)
      machine.fail("findmnt /var/lib/tundra")
      machine.fail("systemctl is-active user@900.service")
    with subtest("the disk arrives: the node takes it and comes up Ready"):
      late = tempfile.NamedTemporaryFile(delete=False)
      subprocess.run(["${nodes.machine.virtualisation.qemu.package}/bin/qemu-img", "create", "-f", "qcow2", late.name, "16G"],
        check=True)
      print(machine.send_monitor_command(f"drive_add 0 if=none,id=late,format=qcow2,file={late.name}"))
      print(machine.send_monitor_command("device_add nvme-ns,drive=late,bus=late-nvme,nsid=2"))
      machine.wait_until_succeeds("findmnt /var/lib/tundra", timeout=120)
      machine.wait_until_succeeds(
        "journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: late-1 is Ready'", timeout=900)
  '';
}
