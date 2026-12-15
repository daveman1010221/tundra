# host/node.nix
#
# A machine that carries one Tundra node, rootless, as the development hosts carry theirs (Polar's
# docs/plans/node-base.md, part 3.2): the node is a podman container run by an unprivileged user, `tundra`, and holds
# rights over its own user and network namespaces and nothing else. What it needs from the machine, the machine gives
# it here, as a development host's configuration does (the README's Requirements):
#   - the user, its subordinate IDs, and a user manager that runs without a login (lingering);
#   - the cgroup controllers a kubelet in a user namespace needs, delegated to that user;
#   - the kernel modules its pods' networking uses, loaded, since a rootless node cannot load them;
#   - the kernel key quota raised, since every container on the node draws on the user's;
#   - its state on a disk of its own, the machine's root being in memory.
# The node's image is in the machine's own store, loaded by the node's service: nothing is pulled.
#
# This first form runs the single node (`tundra-node`) on podman's own user-mode network, as `just up` does; the host's
# own plumbing of the node's network (part 3.3) replaces it next.
{ config, lib, pkgs, ... }:
let
  cfg = config.tundra.node;
  uid = 900;
  podman = config.virtualisation.podman.package;
  container = "tundra-node";
  # What `just up` names its volumes, and where the node keeps each (the image's own Volumes).
  volumes = {
    pki = "/etc/kubernetes";
    etcd = "/var/lib/etcd";
    kubelet = "/var/lib/kubelet";
    containerd = "/var/lib/containerd";
    local-path = "/opt/local-path-provisioner";
    audit = "/var/log/kubernetes/audit";
  };

  # The node's container, as `just up` runs it, in the foreground under its service: systemd supervises conmon, and
  # hears from it once the container runs. Its network is pasta's, laid out as slirp4netns lays out `just up`'s, which
  # the single node's image expects (its address on tap0, 10.0.2.100; the host at 10.0.2.2, where pasta maps the
  # host's loopback): this host's podman has dropped slirp4netns.
  run = pkgs.writeShellApplication {
    name = "tundra-node-run";
    runtimeInputs = [ podman pkgs.jq ];
    text = ''
      podman image exists ${cfg.imageName} || podman load --input ${cfg.image}
      # Without the service's notify socket: this container's readiness is not the node's (systemd took its exit for
      # the service's failure).
      api=$(env -u NOTIFY_SOCKET podman run --rm --entrypoint cat ${cfg.imageName} /etc/tundra/ports.json \
        | jq -r '."kube-apiserver".api.port')
      exec podman run \
        --name ${container} --replace --rm \
        --sdnotify=conmon --cgroups=split \
        --hostname ${config.networking.hostName} \
        --network pasta:-I,tap0,-a,10.0.2.100,-n,24,-g,10.0.2.2 \
        --dns 10.0.2.2 --dns-search=. \
        --privileged \
        --pids-limit -1 \
        --cgroupns=private \
        --ipc=host \
        --security-opt seccomp=unconfined \
        --security-opt apparmor=unconfined \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
        --publish "127.0.0.1:${toString cfg.apiPort}:$api" \
        --volume /run/booted-system/kernel-modules/lib/modules:/lib/modules:ro \
        ${lib.concatStringsSep " " (lib.mapAttrsToList (v: path: "--volume tundra-${v}:${path}") volumes)} \
        --env NODE_NAME=${config.networking.hostName} \
        ${cfg.imageName}
    '';
  };

  # Once, and again harmlessly: the node's PKI (`just init`'s _gen-pki), then the single node untainted once it is
  # Ready (_untaint), so its own pods schedule.
  init = pkgs.writeShellApplication {
    name = "tundra-node-init";
    runtimeInputs = [ podman pkgs.coreutils pkgs.gnugrep ];
    text = ''
      ip=$(podman exec ${container} tundra-node-ip)
      podman exec ${container} tundra-pki init --role single --node ${config.networking.hostName} --ip "$ip"
      k() { podman exec ${container} kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
      until k get nodes 2>/dev/null | grep -q ' Ready'; do sleep 3; done
      k taint nodes --all node-role.kubernetes.io/control-plane- 2>/dev/null || true
      echo "tundra-node: ${config.networking.hostName} is Ready"
    '';
  };
in
{
  options.tundra.node = {
    image = lib.mkOption {
      type = lib.types.package;
      description = "The node's image, as the flake builds it (a docker archive, `podman load`'s input).";
    };
    imageName = lib.mkOption {
      type = lib.types.str;
      default = "localhost/tundra-node:1.37.1";
      description = "The name the image carries once loaded.";
    };
    stateDevice = lib.mkOption {
      type = lib.types.str;
      description = "The disk the node's state is kept on, given a filesystem the first time it is used.";
    };
    apiPort = lib.mkOption {
      type = lib.types.port;
      default = 6443;
      description = "Where the machine itself reaches the node's API server, on its loopback only.";
    };
  };

  config = {
    users.groups.tundra = { };
    users.users.tundra = {
      isSystemUser = true;
      # Fixed, so that its user manager's unit (user@900) can be named below.
      uid = uid;
      group = "tundra";
      home = "/var/lib/tundra";
      # Its user manager runs from boot, with no login: the node's service is one of its units.
      linger = true;
      # As a development host's user has (`/etc/subuid`): the node's root and its pods' users map into this range.
      subUidRanges = [ { startUid = 100000; count = 65536; } ];
      subGidRanges = [ { startGid = 100000; count = 65536; } ];
    };

    # The node's state, on its own disk, which is the user's home; the first boot gives it a filesystem. A machine
    # without the disk still boots (`nofail`), and the node does not start.
    fileSystems."/var/lib/tundra" = {
      device = cfg.stateDevice;
      fsType = "ext4";
      autoFormat = true;
      options = [ "nofail" "x-systemd.device-timeout=30s" ];
    };
    # In order, since the boot does not wait for a `nofail` disk: the disk mounted, its root made the user's, and only
    # then the user's manager, so the node starts in a home of its own. (A rule run at boot instead found the directory
    # before the disk was mounted over it, and podman, in a home owned by root, could not make its configuration.)
    systemd.services.tundra-home = {
      description = "The Tundra node's state disk, its user's";
      unitConfig.RequiresMountsFor = "/var/lib/tundra";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = [
          "${pkgs.coreutils}/bin/chown tundra:tundra /var/lib/tundra"
          "${pkgs.coreutils}/bin/chmod 0700 /var/lib/tundra"
        ];
      };
    };
    systemd.services."user@${toString uid}" = {
      overrideStrategy = "asDropin";
      requires = [ "tundra-home.service" ];
      after = [ "tundra-home.service" ];
    };

    virtualisation.podman.enable = true;

    # What a kubelet in a user namespace needs of the cgroup tree, as a development host delegates it.
    systemd.services."user@".serviceConfig.Delegate = "cpu cpuset io memory pids";

    # The modules the node's networking uses (kube-proxy and kube-nftpolicy in nftables mode, the pods' bridge and
    # veth pairs, the container's overlay filesystem), as a development host has them loaded.
    boot.kernelModules = [
      "overlay" "bridge" "veth" "tun"
      "nf_tables" "nft_chain_nat" "nft_compat" "nft_ct" "nft_fib" "nft_fib_ipv4" "nft_limit" "nft_log" "nft_masq"
      "nft_nat" "nft_numgen" "nft_reject" "nft_reject_ipv4" "nf_reject_ipv4" "nf_log_syslog"
    ];
    # Every container on a rootless node is the host user, drawing on one key quota (the README's Requirements).
    boot.kernel.sysctl = {
      "kernel.keys.maxkeys" = 20000;
      "kernel.keys.maxbytes" = 2000000;
    };

    systemd.user.services.tundra-node = {
      description = "The Tundra node";
      wantedBy = [ "default.target" ];
      unitConfig = {
        ConditionUser = "tundra";
        RequiresMountsFor = "/var/lib/tundra";
      };
      path = [ "/run/wrappers" ];
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "all";
        Delegate = true;
        KillMode = "mixed";
        ExecStart = lib.getExe run;
        ExecStop = "${lib.getExe podman} stop --time 30 ${container}";
        Restart = "always";
        RestartSec = 10;
        TimeoutStartSec = 300;
      };
    };
    # The node's progress on the machine's console, the only place a machine with no login is read from: what its
    # init says, as it says it.
    systemd.services.tundra-node-console = {
      description = "The Tundra node's init, on the console";
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "exec";
        ExecStart = "${config.systemd.package}/bin/journalctl --boot --follow --output=cat _UID=${toString uid} _SYSTEMD_USER_UNIT=tundra-node-init.service";
        StandardOutput = "tty";
        TTYPath = "/dev/console";
      };
    };
    systemd.user.services.tundra-node-init = {
      description = "The Tundra node's PKI, and its taint removed once Ready";
      wantedBy = [ "default.target" ];
      after = [ "tundra-node.service" ];
      requires = [ "tundra-node.service" ];
      unitConfig.ConditionUser = "tundra";
      path = [ "/run/wrappers" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = lib.getExe init;
        TimeoutStartSec = 900;
      };
    };
  };
}
