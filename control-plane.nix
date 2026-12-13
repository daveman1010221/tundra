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
  name = "tundra-control-plane";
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
        name = "tundra-control-plane";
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
          { attrPath = "etcd"; flakeInput = null; }
          { attrPath = "kubernetes-helm"; flakeInput = null; }
        ];
      })
  ];
  pipeline = null;
  services = [
    {
      after = [];
      command = "/bin/tundra-etcd";
      enabled = true;
      environment = [];
      killDelay = "10s";
      logs = u:
        u.Disabled;
      name = "etcd";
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
      summary = "etcd key-value store";
      type = u:
        u.Simple;
      user = { gid = 970; name = "etcd"; uid = 970; };
    }
    {
      after = [ "etcd" ];
      command = "/bin/tundra-kube-apiserver";
      enabled = true;
      environment = [];
      killDelay = "10s";
      logs = u:
        u.Disabled;
      name = "kube-apiserver";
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
      summary = "Kubernetes API server";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "kube-apiserver" ];
      command = "/bin/tundra-kube-controller-manager";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "kube-controller-manager";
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
      summary = "Kubernetes controller manager";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "kube-apiserver" ];
      command = "/bin/tundra-kube-scheduler";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "kube-scheduler";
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
      summary = "Kubernetes scheduler";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "kube-apiserver" ];
      command = "/bin/tundra-cluster-bootstrap";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "cluster-bootstrap";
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
      summary = "apply the cluster's own resources (kube-dns, and a cluster's CoreDNS)";
      type = u:
        u.Simple;
      user = null;
    }
    {
      after = [ "kube-apiserver" ];
      command = "/bin/tundra-pki-renew";
      enabled = true;
      environment = [];
      killDelay = null;
      logs = u:
        u.Disabled;
      name = "pki-renew";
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
      summary = "renew the node's certificates at half their life";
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
