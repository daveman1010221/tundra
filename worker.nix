{
  agentPassEnvGlob = [ "*" ];
  ai = null;
  entrypoint = null;
  extraEnv = [
    {
      name = "KUBECONFIG";
      placement = u:
        u.BuildTime;
      value = "/etc/kubernetes/admin.conf";
    }
    { name = "VIGIL_LOG_BUFFER"; placement = u: u.BuildTime; value = "5000"; }
  ];
  mode = u:
    u.System;
  name = "tundra-worker";
  nix = {
    buildUserCount = u:
      u.Dynamic;
    enableDaemon = false;
    sandboxPolicy = u:
      u.Auto;
    trustedUsers = [ "root" ];
  };
  packageLayers = [
    (u:
      u.Micro)
    (u:
      u.Custom {
        name = "tundra-worker";
        packages = [
          { attrPath = "bash"; flakeInput = null; }
          { attrPath = "curl"; flakeInput = null; }
          { attrPath = "findutils"; flakeInput = null; }
          { attrPath = "gnugrep"; flakeInput = null; }
          { attrPath = "gnused"; flakeInput = null; }
          { attrPath = "iproute2"; flakeInput = null; }
          { attrPath = "jq"; flakeInput = null; }
          { attrPath = "openssl"; flakeInput = null; }
          { attrPath = "procps"; flakeInput = null; }
          { attrPath = "util-linux"; flakeInput = null; }
          { attrPath = "conntrack-tools"; flakeInput = null; }
          { attrPath = "containerd"; flakeInput = null; }
          { attrPath = "cri-tools"; flakeInput = null; }
          { attrPath = "ethtool"; flakeInput = null; }
          { attrPath = "iptables"; flakeInput = null; }
          { attrPath = "kmod"; flakeInput = null; }
          { attrPath = "nftables"; flakeInput = null; }
          { attrPath = "runc"; flakeInput = null; }
          { attrPath = "socat"; flakeInput = null; }
        ];
      })
  ];
  pipeline = null;
  services = [
    {
      after = [];
      command = "/bin/tundra-containerd";
      enabled = true;
      environment = [];
      killDelay = "10s";
      logs = u:
        u.Disabled;
      name = "containerd";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Restart;
      passEnv = false;
      passEnvGlob = [
        "NODE_NAME"
        "NODE_IP"
        "NODE_LABELS"
        "NODE_TAINTS"
        "POD_CIDR"
        "KUBECONFIG"
      ];
      passEnvRegex = [];
      runTimeout = null;
      summary = "containerd container runtime";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "containerd" ];
      command = "/bin/tundra-image-preload";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "image-preload";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Ignore;
      passEnv = false;
      passEnvGlob = [
        "NODE_NAME"
        "NODE_IP"
        "NODE_LABELS"
        "NODE_TAINTS"
        "POD_CIDR"
        "KUBECONFIG"
      ];
      passEnvRegex = [];
      runTimeout = null;
      summary = "import the bundled images into containerd";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "containerd" "image-preload" ];
      command = "/bin/tundra-kubelet";
      enabled = true;
      environment = [];
      killDelay = "20s";
      logs = u:
        u.Disabled;
      name = "kubelet";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Restart;
      passEnv = false;
      passEnvGlob = [
        "NODE_NAME"
        "NODE_IP"
        "NODE_LABELS"
        "NODE_TAINTS"
        "POD_CIDR"
        "KUBECONFIG"
      ];
      passEnvRegex = [];
      runTimeout = null;
      summary = "kubelet";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [];
      command = "/bin/tundra-kube-proxy";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "kube-proxy";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Restart;
      passEnv = false;
      passEnvGlob = [
        "NODE_NAME"
        "NODE_IP"
        "NODE_LABELS"
        "NODE_TAINTS"
        "POD_CIDR"
        "KUBECONFIG"
      ];
      passEnvRegex = [];
      runTimeout = null;
      summary = "kube-proxy";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [];
      command = "/bin/tundra-custodian";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "custodian";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Restart;
      passEnv = false;
      passEnvGlob = [];
      passEnvRegex = [];
      runTimeout = null;
      summary = "the node's keys, in locked memory; the kubelet, kube-proxy and kube-nftpolicy sign through it";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [];
      command = "/bin/tundra-kube-nftpolicy";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "kube-nftpolicy";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Restart;
      passEnv = false;
      passEnvGlob = [
        "NODE_NAME"
        "NODE_IP"
        "NODE_LABELS"
        "NODE_TAINTS"
        "POD_CIDR"
        "KUBECONFIG"
      ];
      passEnvRegex = [];
      runTimeout = null;
      summary = "NetworkPolicy, enforced in nftables";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "kubelet" ];
      command = "/bin/tundra-device-plugins";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "device-plugins";
      onBackoffLimit = u:
        u.Restart;
      onFailure = u:
        u.Restart;
      onSuccess = u:
        u.Restart;
      passEnv = false;
      passEnvGlob = [
        "NODE_NAME"
        "NODE_IP"
        "NODE_LABELS"
        "NODE_TAINTS"
        "POD_CIDR"
        "KUBECONFIG"
      ];
      passEnvRegex = [];
      runTimeout = null;
      summary = "the device-plugin directory, writable by the gpu group on the gpu pool's node";
      type = u:
        u.Simple;
      user = null;
    }
  ];
  shell = null;
  ssh = null;
  startup = {
    boot = [
      (u:
        u.DelegateCgroups)
      (u:
        u.Sysctls "/etc/sysctl.d/99-tundra.conf")
      (u:
        u.NftRuleset "/etc/tundra/masquerade.nft")
      (u:
        u.Script {
          command = "/bin/tundra-prepare";
          name = "prepare";
          required = true;
        })
    ];
    launch = u:
      u.System;
    session = u:
      u.None;
  };
  staticGid = null;
  staticUid = null;
  tls = null;
  user = {
    createUser = false;
    defaultShell = "/bin/fish";
    skeletonPath = "/etc/container-skel";
    supplementalGroups = [];
  };
}
