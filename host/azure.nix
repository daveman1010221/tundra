# host/azure.nix
#
# The machine a Tundra node runs on in Azure: its first experiment (Polar's docs/plans/node-base.md, part 3.2, E1).
# Whether NixOS boots as an Azure Government confidential VM (AMD SEV-SNP), Secure Boot off, from an image of our own,
# reporting itself ready with no Azure agent. The shape is the plan's from the start: the Nix store on a dm-verity
# partition, read-only and checked as it is read; a tmpfs root; one kernel image (a UKI, kernel, initrd and command
# line together, the command line carrying the store's root hash) booted directly as the EFI boot file. It runs no
# node yet, takes no login (no password, no SSH), and says what it is on the serial console, which is all a test
# reads.
{ config, lib, pkgs, modulesPath, ... }:
let
  inherit (config.image.repart.verityStore) partitionIds;

  # Azure's platform endpoint, where a VM reports itself ready; an image without Microsoft's agent does it itself, as
  # Azure documents ("Create generalized images without a provisioning agent"). It is Azure's own address for this, not
  # a rule of ours.
  wireserver = "168.63.129.16";

  reportReady = pkgs.writeShellApplication {
    name = "tundra-host-report-ready";
    runtimeInputs = [ pkgs.curl pkgs.gnugrep pkgs.gnused ];
    text = ''
      goal=$(curl -fsS --retry 30 --retry-delay 2 --retry-all-errors -m 10 \
        -H 'x-ms-version: 2012-11-30' "http://${wireserver}/machine/?comp=goalstate")
      field() { echo "$goal" | grep -o "<$1>[^<]*</$1>" | head -1 | sed -E "s#</?$1>##g"; }
      incarnation=$(field Incarnation)
      container=$(field ContainerId)
      instance=$(field InstanceId)
      curl -fsS -m 10 -X POST -H 'x-ms-version: 2012-11-30' -H 'Content-Type: text/xml;charset=utf-8' \
        --data-binary @- "http://${wireserver}/machine/?comp=health" <<XML
      <?xml version="1.0" encoding="utf-8"?>
      <Health xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
        <GoalStateIncarnation>$incarnation</GoalStateIncarnation>
        <Container>
          <ContainerId>$container</ContainerId>
          <RoleInstanceList><Role><InstanceId>$instance</InstanceId><Health><State>Ready</State></Health></Role></RoleInstanceList>
        </Container>
      </Health>
      XML
      echo "tundra-host: reported ready to Azure (incarnation $incarnation)"
    '';
  };

  # What the machine is, on the serial console: whether its memory is encrypted, as the kernel says, and its store's
  # verity.
  marker = pkgs.writeShellApplication {
    name = "tundra-host-marker";
    runtimeInputs = [ pkgs.util-linux pkgs.lvm2 pkgs.gnugrep pkgs.coreutils pkgs.findutils ];
    text = ''
      {
        echo "tundra-host: booted $(uname -r)"
        echo "tundra-host: memory encryption: $(dmesg | grep -iE 'Memory Encryption Features active|isolation type|SEV-SNP' | head -3 | tr '\n' ';' || true)"
        echo "tundra-host: store: $(dmsetup info --target verity usr 2>&1 | grep -E 'State' | tr -s ' ')"
        echo "tundra-host: root: $(findmnt --noheadings --output FSTYPE /)"
        for d in /sys/block/nvme*; do
          [ -e "$d/nsid" ] || continue
          echo "tundra-host: disk $(basename "$d"): namespace $(cat "$d/nsid"), $(find "$d/" -maxdepth 1 -name 'nvme*p*' | wc -l) partitions"
        done
        echo "tundra-host: disks by id: $(find /dev/disk/by-id -mindepth 1 -name 'nvme-*' -printf '%f ' 2>/dev/null || true)"
      } | tee /dev/ttyS0
    '';
  };
in
{
  imports = [ "${modulesPath}/image/repart.nix" ./audit.nix ./firewall.nix ./kernel/module-key.nix ];

  # The machine's kernel: a hardened one of our own (host/kernel; Polar's docs/plans/node-base/kernel.md). Its modules
  # are signed by Polar's module key, which Polar's build runner shows its build alone (host/kernel/module-key.nix);
  # Tundra's own tests sign them with kbuild's throwaway key, and an image made so is a test's, never published.
  boot.kernelPackages = import ./kernel/kernel.nix {
    inherit pkgs;
    configfile = ./kernel/azure.config;
    moduleKey = config.tundra.host.moduleKey;
  };
  # Only what this kernel builds, as the maintainer's hosts have it: NixOS's default initrd modules name drivers it
  # does not build.
  boot.initrd.includeDefaultModules = false;
  # LoadPin among the security modules NixOS starts (security.lsm, which it gives the kernel as lsm=, in place of the
  # build's own list): the kernel builds it, enforcing, and pins modules and firmware to the verified store.
  security.lsm = [ "loadpin" ];

  system.stateVersion = "26.05";
  system.image.id = "tundra-host";
  system.image.version = "0";

  boot.loader.grub.enable = false;
  # Hyper-V's devices, as nixpkgs' Azure image has them; and its virtual PCI bus with the NVMe disk on it, which is how
  # Azure's v6 sizes (the confidential ones among them) give a machine its disk: without pci_hyperv the initrd never
  # sees the disk (found on Azure, 2026-12-14). MANA, the v6 sizes' network adapter, is on that bus too. The console where
  # Azure's serial console reads, its kernel messages shown while this is an experiment.
  boot.initrd.kernelModules = [ "hv_vmbus" "hv_netvsc" "hv_utils" "hv_storvsc" "pci_hyperv" "nvme" ];
  boot.initrd.availableKernelModules = [ "mana" ];
  boot.consoleLogLevel = 7;
  # FIPS mode, as the maintainer's hosts boot.
  boot.kernelParams = [ "console=ttyS0,115200" "earlyprintk=ttyS0" "fips=1" ];
  virtualisation.hypervGuest.enable = true;

  fileSystems."/" = {
    fsType = "tmpfs";
    options = [ "mode=0755" ];
  };

  image.repart = {
    enable = true;
    name = "tundra-host";
    verityStore = {
      enable = true;
      ukiPath = "/EFI/BOOT/BOOT${lib.toUpper config.nixpkgs.hostPlatform.efiArch}.EFI";
    };
    partitions.${partitionIds.esp}.repartConfig = {
      Type = "esp";
      Format = "vfat";
      SizeMinBytes = "96M";
    };
  };
  # A read-only /usr would need more for /usr/bin/env; nothing here needs it.
  system.activationScripts.usrbinenv = lib.mkForce "";

  networking.enableIPv6 = false;
  networking.useNetworkd = true;
  networking.useDHCP = false;
  # One interface up is enough to call the network online (a test machine has two).
  systemd.network.wait-online.anyInterface = true;
  systemd.network.networks."10-uplink" = {
    matchConfig.Name = "eth* en*";
    networkConfig.DHCP = "ipv4";
  };

  # Time from the platform's own clock: Hyper-V's PTP device, which Azure keeps to its hosts' time and recommends for its
  # Linux machines, read by chrony with no network time server (a divergence from the NixOS STIG's V-268149 to V-268151,
  # which name network servers and timesyncd; decided by the maintainer, 2026-12-21, for 800-171 3.3.7's authoritative
  # source). It steps the clock whenever it is more than a second out, as V-268150 asks.
  services.udev.extraRules = ''
    SUBSYSTEM=="ptp", ATTR{clock_name}=="hyperv", SYMLINK += "ptp_hyperv"
  '';
  services.timesyncd.enable = false;
  services.chrony = {
    enable = true;
    servers = [ ];
    extraConfig = ''
      refclock PHC /dev/ptp_hyperv poll 3 dpoll -2 offset 0 stratum 2
      makestep 1.0 -1
    '';
  };

  # No way in: no password, no SSH. What it is, it says on the serial console.
  users.mutableUsers = false;
  # A group with no number of its own is numbered as the image is built, by its place among the others, so one group more
  # in the next image gives it another; and what it owns on a disk that outlives the image is then nobody's. (A node's
  # container could no longer write its own files, and died at every start: Azure, 2026-12-23.) So a user whose number is
  # fixed has a group whose number is.
  assertions = lib.mapAttrsToList (name: user: {
    assertion = user.uid == null || !(config.users.groups ? ${user.group}) || config.users.groups.${user.group}.gid != null;
    message = "The user ${name} has a fixed number (${toString user.uid}), but its group ${user.group} has none: give it one (users.groups.${user.group}.gid).";
  }) config.users.users;
  # NixOS numbers this user and not its group.
  users.groups.systemd-coredump.gid = config.users.users.systemd-coredump.uid;
  users.users.root.hashedPassword = "!";
  users.allowNoPasswordLogin = true;
  services.openssh.enable = false;

  systemd.services.tundra-host-marker = {
    wantedBy = [ "multi-user.target" ];
    after = [ "local-fs.target" ];
    serviceConfig = { Type = "oneshot"; ExecStart = lib.getExe marker; };
  };
  # The machine's topology (host/node.nix), from its user data, which OpenTofu sets (Polar's node-base, part 3.3): read
  # from Azure's metadata service, which only the machine itself reaches (its node's traffic to it is dropped). Not
  # signed yet: the operator's signature, checked before the topology is believed, comes with the overlay.
  systemd.services.tundra-topology-source = {
    description = "The machine's topology, from its Azure user data";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = lib.getExe (pkgs.writeShellApplication {
        name = "tundra-topology-azure";
        runtimeInputs = [ pkgs.curl pkgs.coreutils ];
        text = ''
          mkdir -p /run/tundra
          curl -fsS --noproxy '*' --retry 30 --retry-delay 2 --retry-all-errors -m 10 -H 'Metadata: true' \
            "http://169.254.169.254/metadata/instance/compute/userData?api-version=2021-01-01&format=text" \
            | base64 -d > /run/tundra/topology.in.partial
          mv /run/tundra/topology.in.partial /run/tundra/topology.in
        '';
      });
    };
  };

  systemd.services.tundra-host-report-ready = {
    wantedBy = [ "multi-user.target" ];
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    # Started, not waited for: the boot does not hang on Azure's answer, and where there is no Azure it fails alone.
    serviceConfig = { Type = "exec"; ExecStart = lib.getExe reportReady; StandardOutput = "journal+console"; };
  };
}
