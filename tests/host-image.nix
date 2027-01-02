# tests/host-image.nix
#
# The machine a Tundra node runs on in Azure (host/azure.nix), booted from its own image in QEMU with UEFI: the store on
# dm-verity, the root a tmpfs, the boot marker on the serial console, and no login. Its report to Azure has no Azure to
# reach here, and fails without holding the boot. (Polar's docs/plans/node-base.md, part 3.2, E1.)
{ lib, ... }:
let host = import ./host-machine.nix; in
{
  name = "host-image";
  nodes.machine = { lib, pkgs, ... }: {
    imports = [ host.machine ];
    # Azure's clock is Hyper-V's PTP device (host/azure.nix); QEMU's is KVM's, given the same name here, as the topology
    # source is stood in for: chrony reads a PHC either way.
    boot.kernelModules = [ "ptp_kvm" ];
    # Landlock's ABI, as the kernel answers it (landlock_create_ruleset with LANDLOCK_CREATE_RULESET_VERSION).
    environment.systemPackages = [
      (pkgs.writeCBin "landlock-abi" ''
        #include <stdio.h>
        #include <sys/syscall.h>
        #include <unistd.h>
        int main(void) {
          long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, 1U << 0);
          printf("%ld\n", abi);
          return abi < 0;
        }
      '')
      # To ask the machine's resolver itself, as a static program does.
      pkgs.dnsutils
    ];
    services.udev.extraRules = lib.mkAfter ''
      SUBSYSTEM=="ptp", ATTR{clock_name}=="KVM virtual PTP", SYMLINK += "ptp_hyperv"
    '';
  };
  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) machine; } + ''
    machine.wait_for_unit("multi-user.target")
    with subtest("its kernel is the hardened one: Landlock's current ABI, lockdown, signed modules, LoadPin, no IPv6"):
      # Polar's agents need Landlock's restriction of connecting to Unix sockets, ABI 9 (the enclave, 2026-12-30).
      abi = int(machine.succeed("landlock-abi").strip())
      assert abi >= 9, f"Landlock ABI {abi}"
      lsm = machine.succeed("cat /sys/kernel/security/lsm").strip()
      assert "landlock" in lsm.split(",") and "loadpin" in lsm.split(","), lsm
      assert "[confidentiality]" in machine.succeed("cat /sys/kernel/security/lockdown")
      assert machine.succeed("cat /sys/module/module/parameters/sig_enforce").strip() == "Y"
      assert machine.succeed("cat /proc/sys/kernel/loadpin/enforce").strip() == "1"
      assert machine.succeed("cat /proc/sys/crypto/fips_enabled").strip() == "1"
      machine.fail("test -e /proc/sys/net/ipv6")
      # A CPU limit holds (cpu.max, as Kubernetes sets it): a busy loop at a 10% quota for 4 seconds is given about 0.4
      # seconds of CPU, never all of it (on the maintainer's whitey, which builds no CFS bandwidth, it took 4).
      machine.execute("systemd-run --wait -q --unit cpu-limit-probe -p CPUQuota=10% -p RemainAfterExit=yes "
                      "-- timeout 4 sh -c 'while :; do :; done'")
      cpu = int(machine.succeed("systemctl show -P CPUUsageNSec cpu-limit-probe").strip()) / 1e9
      assert cpu < 1.5, f"a busy loop at a 10% quota used {cpu:.2f} s of CPU in 4 s"
      # LoadPin pinned the store, the dm-verity device, and refused nothing: the initrd loads no module of its own, or
      # LoadPin would pin it and refuse the store once it is gone.
      kernel = machine.succeed("journalctl -k -b --no-pager -o cat")
      pinned = [l for l in kernel.splitlines() if "LoadPin:" in l and " pinned obj=" in l]
      assert pinned and "-modules/lib/modules/" in pinned[0] and "-shrunk/" not in pinned[0], pinned
      assert not [l for l in kernel.splitlines() if "LoadPin:" in l and " denied " in l], kernel
    with subtest("its firewall is nftables' IPv4 family, and nothing goes through iptables"):
      machine.wait_for_unit("nftables.service")
      rules = machine.succeed("nft list ruleset")
      assert "table ip tundra-fw" in rules and "table inet" not in rules, rules
      assert "x_tables" not in machine.succeed("cat /proc/modules")
    with subtest("its own resolver answers a lookup over the loopback, which its firewall trusts as NixOS's does"):
      # A static program (Polar's, with musl) asks the stub systemd-resolved listens on, as /etc/resolv.conf names it:
      # a new connection on the loopback, refused by the firewall's input chain unless the loopback is trusted.
      machine.wait_for_unit("systemd-resolved.service")
      answer = machine.succeed("dig +short +time=3 +tries=1 @127.0.0.53 localhost").strip()
      assert answer == "127.0.0.1", answer
    with subtest("the store is on dm-verity, and the root is a tmpfs"):
      assert "ACTIVE" in machine.succeed("dmsetup info --target verity usr")
      assert machine.succeed("df --output=source /nix/store | tail -n1").strip() == "/dev/mapper/usr"
      machine.succeed("findmnt --kernel --type tmpfs /")
    with subtest("it says what it is, on the console and in its journal"):
      machine.wait_until_succeeds("journalctl -b -u tundra-host-marker | grep -q 'tundra-host: store: .*ACTIVE'")
      machine.succeed("journalctl -b -u tundra-host-marker | grep -q 'tundra-host: root: tmpfs'")
    with subtest("its audit is on from boot and locked, with the NixOS STIG's rules, and never halts the machine"):
      cmdline = machine.succeed("cat /proc/cmdline")
      assert "audit=1" in cmdline and "audit_backlog_limit=8192" in cmdline, cmdline
      machine.wait_for_unit("auditd.service")
      # The rules loaded, and where not, the loader's own words.
      machine.wait_until_succeeds("systemctl show -p ActiveState --value audit-rules-nixos.service | grep -qxE 'active|failed'")
      state = machine.succeed("systemctl show -p ActiveState --value audit-rules-nixos.service").strip()
      assert state == "active", machine.succeed("journalctl -b -u audit-rules-nixos.service --no-pager -o cat")
      status = machine.succeed("auditctl -s")
      for want in ["enabled 2", "backlog_limit 8192", "loginuid_immutable 1 locked"]:
        assert want in status, f"{want} in {status}"
      rules = machine.succeed("auditctl -l")
      for key in ["execpriv", "privileged-mount", "delete", "module_chng", "access", "perm_mod", "identity", "logins",
                  "privileged-usermod", "privileged-chage"]:
        assert f"key={key}" in rules or f"-k {key}" in rules, f"{key} in {rules}"
      conf = machine.succeed("cat /etc/audit/auditd.conf")
      # Availability is the overriding concern (the maintainer, 2026-12-21: fight through an incident, never halt), as
      # V-268105 and V-268106 allow: a full or failing audit disk is said to the system's log, never a halt.
      for want in ["disk_full_action = SYSLOG", "disk_error_action = SYSLOG", "space_left = 25%",
                   "admin_space_left = 10%", "space_left_action = syslog", "admin_space_left_action = syslog",
                   "log_group = root"]:
        assert want in conf, f"{want} in auditd.conf"
      machine.wait_until_succeeds("grep -q DAEMON_START /var/log/audit/audit.log")
      assert machine.succeed("stat -c %a /var/log/audit").strip() == "700"
    with subtest("its clock follows the platform's, and nothing else"):
      machine.wait_until_succeeds("chronyc -n sources | grep -E '^#\\* PHC0'", timeout=120)
      assert "Leap status     : Normal" in machine.succeed("chronyc -n tracking")
      assert "^" not in machine.succeed("chronyc -n sources | tail -n +3"), "a network time server"
    with subtest("no way in: no password for root, no SSH"):
      held = machine.succeed("getent shadow root | cut -d: -f2").strip()
      assert held[:1] in ("!", "*"), f"root's password field is {held!r}, not locked"
      machine.fail("systemctl is-active sshd")
  '';
}
