# tests/host-cluster.nix
#
# Two machines, a cluster: one carries the control plane's node, the other a worker's (host/node.nix), each booted from
# its own image, each node rootless and read-only from its machine's store, its network plumbed by its machine, the
# machines routing each other's nodes and pods through their own addresses. The worker joins as cluster.sh joins it on a
# development host: its custodian makes its keys and requests, the control plane's tundra-pki signs them, and its
# kubeconfigs name the custodian's slots, so no key of the worker's is ever a file, and the requests and certificates
# are carried by this test; how a worker is joined across machines, on its own evidence, is a composer's (Polar's
# overlay, docs/plans/node-base/joining.md). What this shows is the rest: both roles on machines, the API server reaching a kubelet on another machine
# at its node's own address, and pods running on the worker. (Polar's docs/plans/node-base.md, part 3.2, step 3a.)
#
# A composer runs it over its own machine (lib.hostClusterTest): `topology` gives each machine its topology in place of
# the test's own (Polar's, signed), `extra` adds the composer's modules to both machines (Polar's overlay, carrying the
# peers in place of the plain routes), `join` brings the worker its credentials in place of this test's carrying (Polar's:
# keys made and held by a custodian in the worker's node), and `script` follows the test's own. A `join` has the test's
# helpers (as_tundra, in_node, and pki, a file of the control plane's PKI in base64) and writes the worker's kubeconfigs,
# the kubelet's last.
{ builds, topology ? null, extra ? [ ], join ? null, script ? "" }:
{ lib, ... }:
let
  host = import ./host-machine.nix;
  topologyOf = if topology == null then host.topology else topology;
  # A machine of the cluster: the same image for both (every role's node), its topology saying which it is.
  machine = { name, role, index, peer, peerIndex }: { nodes, ... }: {
    imports = [
      host.machine ../host/node.nix
      (topologyOf {
        inherit name role index;
        peers = [ { index = peerIndex; address = nodes.${peer}.networking.primaryIPAddress; } ];
      })
    ] ++ extra;
    tundra.node = { inherit builds; stateDevice = "/dev/disk/by-id/virtio-tundra-state"; };
    # The machine's uplink is its first interface; the test's network between machines is the second, which the test
    # framework addresses itself.
    systemd.network.networks."10-uplink".matchConfig.Name = lib.mkForce "eth0";
    virtualisation = {
      emptyDiskImages = [ { size = 16384; driveConfig.deviceExtraOpts.serial = "tundra-state"; } ];
      memorySize = 4096;
      cores = 2;
    };
  };
in
{
  name = "host-cluster";
  nodes.control = machine { name = "control"; role = "control-plane"; index = 1; peer = "w1"; peerIndex = 2; };
  nodes.w1 = machine { name = "w1"; role = "worker"; index = 2; peer = "control"; peerIndex = 1; };

  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) control w1; } + ''
    import base64, json, shlex

    def as_tundra(m, command, stdin=None):
      line = "runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra sh -c " + shlex.quote(command)
      if stdin is not None:
        line = "echo " + shlex.quote(stdin) + " | base64 -d | " + line
      return m.succeed(line)

    def in_node(m, command):
      return as_tundra(m, "podman exec tundra-node " + command)

    for m in (control, w1):
      m.wait_for_unit("multi-user.target")

    with subtest("the control plane comes up on its machine, with no kubelet"):
      control.wait_until_succeeds("journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'the control plane, answers'",
        timeout=900)
      in_node(control, "true")
      control.fail("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec tundra-node pgrep -x kubelet")

    def pki(path):
      return in_node(control, f"base64 -w0 /etc/kubernetes/pki/{path}").strip()

    ${if join == null then ''
    with subtest("the worker joins as cluster.sh joins it: its keys made and kept in its custodian, none carried"):
      api = json.loads(in_node(control, "cat /etc/tundra/ports.json"))["kube-apiserver"]["api"]["port"]
      server = f"https://10.77.1.2:{api}"
      w1.wait_until_succeeds("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra "
        + "podman exec tundra-node test -S /run/custodian/custodian.sock", timeout=900)
      def b64(text):
        return base64.b64encode(text.encode()).decode()
      def text(content_b64):
        return base64.b64decode(content_b64).decode()
      # The join's commands, as the join's UID: the custodian's installer, which the node's root is not.
      def custody(command, stdin=None):
        exec_ = "podman exec --user 971:971" + (" -i" if stdin is not None else "")
        return as_tundra(w1, f"{exec_} tundra-node custodian --socket /run/custodian/custodian.sock {command}", stdin=stdin)
      def write(dest, mode, content_b64):
        as_tundra(w1, f"podman exec -i tundra-node sh -c 'umask 077; cat > {dest}.partial && chmod {mode} {dest}.partial && mv {dest}.partial {dest}'",
          stdin=content_b64)

      ca = pki("ca.crt")
      custody("anchors", stdin=b64(text(ca) + text(pki("kubelet-serving-ca.crt"))))
      certificates = {}
      for slot, common_name, organization in (
          ("kubelet-client", "system:node:w1", "system:nodes"),
          ("kubelet-serving", "system:node:w1", None),
          ("kube-proxy", "system:kube-proxy", None),
          ("kube-nftpolicy", "system:kube-nftpolicy", None)):
        asked = f"request --slot {slot} --common-name {common_name}"
        if organization:
          asked += f" --organization {organization}"
        request = custody(asked)
        assert "PRIVATE KEY" not in request
        certificate = in_node(control, f"sh -c 'echo {b64(request)} | base64 -d | tundra-pki sign --node w1 --ip 10.77.2.2 --leaf {slot}'")
        custody(f"install --slot {slot}", stdin=b64(certificate))
        certificates[slot] = certificate

      write("/etc/kubernetes/pki/ca.crt", "644", ca)
      write("/etc/kubernetes/pki/kubelet-client-ca.crt", "644", pki("kubelet-client-ca.crt"))
      write("/etc/kubernetes/pki/kubelet-serving.crt", "644", b64(certificates["kubelet-serving"]))
      # Where the kubelet's serving key would be: the custodian's slot that holds it.
      write("/etc/kubernetes/pki/kubelet-serving.key", "600", b64("custodian:kubelet-serving\n"))
      def kubeconfig(user, slot):
        config = f"""apiVersion: v1
    kind: Config
    clusters:
    - cluster:
        certificate-authority-data: {ca}
        server: {server}
      name: kubernetes
    contexts:
    - context:
        cluster: kubernetes
        user: {user}
      name: {user}@kubernetes
    current-context: {user}@kubernetes
    users:
    - name: {user}
      user:
        client-certificate-data: {b64(certificates[slot])}
        client-key-data: {b64(f"custodian:{slot}\n")}
    """
        return b64(config)
      write("/etc/kubernetes/kube-nftpolicy.conf", "600", kubeconfig("system:kube-nftpolicy", "kube-nftpolicy"))
      write("/etc/kubernetes/kube-proxy.conf", "600", kubeconfig("system:kube-proxy", "kube-proxy"))
      # The kubelet's last: a joining worker's kubelet starts as soon as its kubeconfig is there.
      write("/etc/kubernetes/kubelet.conf", "600", kubeconfig("system:node:w1", "kubelet-client"))

    '' else join}
    def k(command):
      return in_node(control, "kubectl --kubeconfig /etc/kubernetes/admin.conf " + command)

    with subtest("the worker joins, Ready, at its node's own address"):
      w1.wait_until_succeeds("journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: w1, joined'",
        timeout=900)
      control.wait_until_succeeds(
        "runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec tundra-node "
        + "kubectl --kubeconfig /etc/kubernetes/admin.conf get node w1 | grep -q ' Ready'", timeout=600)
      addresses = k("get node w1 -o jsonpath='{.status.addresses[?(@.type==\"InternalIP\")].address}'").strip()
      assert addresses == "10.77.2.2", f"w1's address is {addresses!r}"

    with subtest("CoreDNS runs on the worker, at a pod address of its range"):
      control.wait_until_succeeds(
        "runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec tundra-node "
        + "kubectl --kubeconfig /etc/kubernetes/admin.conf -n kube-system get pods -l k8s-app=kube-dns -o wide "
        + "| grep Running | grep -q ' 10.244.2.'", timeout=600)

    with subtest("the API server reaches the worker's kubelet on the other machine"):
      pod = k("-n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].metadata.name}'").strip()
      k(f"-n kube-system logs {pod} --tail=1")
  '' + (if join == null then ''
    with subtest("no key is anywhere in the worker's node, and none of its slots answers another program"):
      def node_file(path):
        return as_tundra(w1, f"podman exec tundra-node cat {path}")
      def key_of(config_file):
        line = next(l for l in node_file(config_file).splitlines() if "client-key-data:" in l)
        return base64.b64decode(line.split()[1]).decode()
      for config_file, slot in (("kubelet.conf", "kubelet-client"), ("kube-proxy.conf", "kube-proxy"),
                                ("kube-nftpolicy.conf", "kube-nftpolicy")):
        assert key_of(f"/etc/kubernetes/{config_file}").strip() == f"custodian:{slot}"
      assert node_file("/etc/kubernetes/pki/kubelet-serving.key").strip() == "custodian:kubelet-serving"
      held = as_tundra(w1, "podman exec tundra-node sh -c "
        + "'grep -rl \"PRIVATE KEY\" /etc/kubernetes /var/lib/kubelet || true'").split()
      assert held == [], f"keys in the node: {held}"
      # Root in the node, a shell rather than the kubelet, reads none of the slots and pins nothing.
      refused = w1.fail("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec "
        + "tundra-node custodian --socket /run/custodian/custodian.sock certificate --slot kubelet-client 2>&1")
      assert "NotPermitted" in refused, refused
    with subtest("the custodian runs in the worker's node, its memory locked, and nothing on the machine may ptrace it"):
      assert w1.succeed("cat /proc/sys/kernel/yama/ptrace_scope").strip() == "3"
      status = as_tundra(w1, "podman exec tundra-node sh -c 'cat /proc/$(pgrep -x custodian)/status'")
      fields = dict(l.split(":", 1) for l in status.splitlines() if ":" in l)
      assert int(fields["VmLck"].split()[0]) > 0, f"its memory is not locked: {fields['VmLck']}"
      assert fields["Seccomp"].strip() == "2" and fields["NoNewPrivs"].strip() == "1"
    with subtest("kube-proxy and kube-nftpolicy read the cluster with the custodian's keys"):
      w1.wait_until_succeeds("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra "
        + "podman exec tundra-node sh -c 'nft list table ip kube-proxy | grep -q 10.96.0.1'", timeout=300)
      # Its table, which it writes only once its watches of the API are in step.
      w1.wait_until_succeeds("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra "
        + "podman exec tundra-node sh -c 'nft list table ip kube_nftpolicy >/dev/null'", timeout=300)
  '' else "") + script;
}
