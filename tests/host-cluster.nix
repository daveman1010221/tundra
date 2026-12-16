# tests/host-cluster.nix
#
# Two machines, a cluster: one carries the control plane's node, the other a worker's (host/node.nix), each booted from
# its own image, each node rootless and read-only from its machine's store, its network plumbed by its machine, the
# machines routing each other's nodes and pods through their own addresses. The worker's credentials are carried to it
# by this test, from the control plane's PKI, as cluster.sh carries them on a development host: how a worker is joined
# across machines, on its own evidence, is the identity work's (Polar's docs/plans/node-base.md, part 3.7), and not
# built yet. What this shows is the rest: both roles on machines, the API server reaching a kubelet on another machine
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
    with subtest("the worker's credentials, carried from the control plane, as cluster.sh carries them"):
      in_node(control, "tundra-pki node --node w1 --ip 10.77.2.2")
      api = json.loads(in_node(control, "cat /etc/tundra/ports.json"))["kube-apiserver"]["api"]["port"]
      server = f"https://10.77.1.2:{api}"
      def write(dest, mode, content_b64):
        as_tundra(w1, f"podman exec -i tundra-node sh -c 'umask 077; cat > {dest}.partial && chmod {mode} {dest}.partial && mv {dest}.partial {dest}'",
          stdin=content_b64)
      w1.wait_until_succeeds("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec tundra-node true",
        timeout=600)
      ca = pki("ca.crt")
      write("/etc/kubernetes/pki/ca.crt", "644", ca)
      write("/etc/kubernetes/pki/kubelet-client-ca.crt", "644", pki("kubelet-client-ca.crt"))
      write("/etc/kubernetes/pki/kubelet-serving.crt", "644", pki("nodes/w1/kubelet-serving.crt"))
      write("/etc/kubernetes/pki/kubelet-serving.key", "600", pki("nodes/w1/kubelet-serving.key"))
      def kubeconfig(user, name):
        cert, key = pki(f"nodes/w1/{name}.crt"), pki(f"nodes/w1/{name}.key")
        text = f"""apiVersion: v1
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
        client-certificate-data: {cert}
        client-key-data: {key}
    """
        return base64.b64encode(text.encode()).decode()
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
  '' + script;
}
