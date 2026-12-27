# tests/host-cluster.nix
#
# Two machines, a cluster: one carries the control plane's node, the other a worker's (host/node.nix), each booted from
# its own image, each node rootless and read-only from its machine's store, its network plumbed by its machine, the
# machines routing each other's nodes and pods through their own addresses. The worker joins through the machines' join
# service (host/node.nix, tundra-join): its custodian makes its keys and requests, the control plane's tundra-pki signs
# them, and its kubeconfigs name the custodian's slots, so no key of the worker's is ever a file. This test carries the
# requests and certificates between the machines; across machines, on the worker's own evidence, a composer does (Polar's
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
  machine = { name, role, index, peer, peerIndex, pool ? null }: { nodes, extendModules, ... }: {
    imports = [
      host.machine ../host/node.nix
      (topologyOf ({
        inherit name role index;
        peers = [ { index = peerIndex; address = nodes.${peer}.networking.primaryIPAddress; } ];
      } // lib.optionalAttrs (pool != null) pool))
      # What the test asks each machine's sockets with, and makes a person's key with.
      ({ pkgs, ... }: { environment.systemPackages = [ pkgs.socat pkgs.openssl ]; })
    ] ++ extra;
    # The same machine from a later image, one with a group more, named before every other: what a new release is to a
    # machine that keeps its disk.
    system.build.laterImage = (extendModules { modules = [ { users.groups."a-later-group" = { }; } ]; }).config.system.build.image;
    # What the machine puts on its console, where the test reads it: Azure's console is the serial port, the harness's is
    # its screen.
    systemd.services.tundra-node-console.serviceConfig.TTYPath = lib.mkForce "/dev/ttyS0";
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
  # The worker's pool is an open one, labelled and not tainted, so that the test's own pods still run there.
  nodes.w1 = machine {
    name = "w1"; role = "worker"; index = 2; peer = "control"; peerIndex = 1;
    pool = { pool = "services"; dedicated = false; };
  };

  testScript = { nodes, ... }: host.bootFromImage { inherit (nodes) control w1; } + ''
    import base64, json, shlex

    # One request to one of a machine's sockets, one reply, as what carries it between the machines asks.
    def ask(m, request, socket="join"):
      reply = m.succeed("echo " + shlex.quote(json.dumps(request))
        + f" | socat -t 120 - UNIX-CONNECT:/run/tundra/{socket}.sock")
      return json.loads(reply)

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
    with subtest("the worker joins through the machines' join service: its keys made and kept in its custodian"):
      # The test carries the join between the machines, as Polar's overlay does.
      w1.wait_until_succeeds("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra "
        + "podman exec tundra-node test -S /run/custodian/custodian.sock", timeout=900)
      need = ask(w1, {"op": "need"})
      assert sorted(need["requests"]) == ["kube-nftpolicy", "kube-proxy", "kubelet-client", "kubelet-serving"], need
      assert not any("PRIVATE KEY" in csr for csr in need["requests"].values())
      signed = ask(control, {"op": "sign", "node": "w1", "ip": "10.77.2.2", "requests": need["requests"]})
      assert "refused" not in signed, signed
      installed = ask(w1, {"op": "install", **signed})
      assert installed == {"done": True}, installed
      # Joined: nothing more is due until its certificates pass half their life.
      assert ask(w1, {"op": "need"}) == {"requests": None}
      # Renewed past half its certificates' life (seven days): with the worker's clock moved four days on, a join is
      # due, and its custodian makes new keys; joined again with the clock put back, the kubelet's key is new.
      def kubelet_key():
        return w1.succeed("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra sh -c "
          + "'podman exec --user 971:971 tundra-node custodian --socket /run/custodian/custodian.sock "
          + "certificate --slot kubelet-client | podman exec -i tundra-node openssl x509 -noout -pubkey'")
      before = kubelet_key()
      w1.succeed("date -s '+4 days'")
      renewal = ask(w1, {"op": "need"})
      w1.succeed("date -s '-4 days'")
      assert renewal["requests"] is not None, renewal
      signed = ask(control, {"op": "sign", "node": "w1", "ip": "10.77.2.2", "requests": renewal["requests"]})
      assert ask(w1, {"op": "install", **signed}) == {"done": True}
      assert kubelet_key() != before, "the kubelet's key was not made anew"
      assert ask(w1, {"op": "need"}) == {"requests": None}
      # A control plane signs, a worker asks: neither answers the other's question.
      assert "refused" in ask(w1, {"op": "sign", "node": "w1", "ip": "10.77.2.2", "requests": {}})
      assert "refused" in ask(control, {"op": "need"})

    '' else join}
    def k(command):
      return in_node(control, "kubectl --kubeconfig /etc/kubernetes/admin.conf " + command)

    with subtest("a person administers the cluster with a certificate of their own, for a key they made and kept"):
      # The key is made on w1, standing for the person's own machine; only its request leaves it.
      w1.succeed("openssl req -new -sha384 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -subj /CN=anyone "
        + "-keyout /tmp/person.key -out /tmp/person.csr 2>&1")
      csr = w1.succeed("cat /tmp/person.csr")
      until = int(control.succeed("date +%s")) + 900
      asked = {"name": "alice", "until": until, "request": csr}
      signed = ask(control, asked, "administrator")
      assert "refused" not in signed, signed
      assert signed["server"].startswith("https://10.77.1.2:"), signed["server"]
      for name in ("certificate", "ca"):
        w1.succeed(f"echo {shlex.quote(signed[name])} > /tmp/person.{name}")
      ends = w1.succeed("date +%s -d \"$(openssl x509 -in /tmp/person.certificate -noout -enddate | cut -d= -f2)\"")
      assert int(ends) == until, f"it ends at {ends}, not {until}"
      # Reached from the node's namespace, whose kubectl speaks for them with their key alone.
      for name in ("key", "certificate", "ca"):
        content = base64.b64encode(w1.succeed(f"cat /tmp/person.{name}").encode()).decode()
        as_tundra(control, f"podman exec -i tundra-node sh -c 'umask 077; cat > /tmp/person.{name}'", content)
      person = (f"kubectl --kubeconfig /dev/null --server {signed['server']} --certificate-authority /tmp/person.ca "
        + "--client-certificate /tmp/person.certificate --client-key /tmp/person.key ")
      who = json.loads(in_node(control, person + "auth whoami -o json"))["status"]["userInfo"]
      assert who["username"] == "person:alice" and "tundra:cluster-admins" in who["groups"], who
      assert in_node(control, person + "auth can-i '*' '*' --all-namespaces").strip() == "yes"
      # Refused, and nothing signed: a name no person has, an end past or too far, no request, a flag for a name.
      for wrong in ({"name": "system:masters"}, {"name": "--help"}, {"until": until - 86400}, {"until": until + 86400},
                    {"until": "soon"}, {"request": "none"}, {"name": None}):
        reply = ask(control, {**asked, **wrong}, "administrator")
        assert "refused" in reply and "certificate" not in reply, (wrong, reply)
      # A worker's machine signs none, the join's socket makes no administrator, and only root and the socket's own
      # group reach it.
      assert "refused" in ask(w1, asked, "administrator")
      assert "refused" in ask(control, {"op": "administrator", **asked})
      assert control.succeed("stat -c '%a %U' /run/tundra/administrator.sock").strip() == "660 root"
      control.fail("runuser -u nobody -- socat - UNIX-CONNECT:/run/tundra/administrator.sock </dev/null")

    with subtest("the worker joins, Ready, at its node's own address"):
      w1.wait_until_succeeds("journalctl _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: w1, joined'",
        timeout=900)
      control.wait_until_succeeds(
        "runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec tundra-node "
        + "kubectl --kubeconfig /etc/kubernetes/admin.conf get node w1 | grep -q ' Ready'", timeout=600)
      addresses = k("get node w1 -o jsonpath='{.status.addresses[?(@.type==\"InternalIP\")].address}'").strip()
      assert addresses == "10.77.2.2", f"w1's address is {addresses!r}"
      # Its topology's pool, as a composer's placement reads it (Polar's polar.dev/pool): open, so labelled and not tainted.
      pool = k("get node w1 -o jsonpath='{.metadata.labels.polar\\.dev/pool}'").strip()
      assert pool == "services", f"w1's pool is {pool!r}"
      assert k("get node w1 -o jsonpath='{.spec.taints}'").strip() == "", "an open pool's node is tainted"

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
  '' else "") + ''
    with subtest("the worker's machine starts from a later image on the disk it had, and its node comes back by itself"):
      # Found on Azure, 2026-12-23: a worker's machine started from a new image on the disk an older one had left, and
      # its container died within seconds of every start, over and over. The new image had more groups, so the node's
      # group had another number, and the node could no longer write its own files. No test had started a worker twice,
      # nor from a second image.
      w1.shutdown()
      start_from_image(w1, "${nodes.w1.virtualisation.qemu.package}/bin/qemu-img",
        "${nodes.w1.system.build.laterImage}/${nodes.w1.image.filePath}")
      w1.wait_for_unit("multi-user.target")
      ran = "journalctl -b _SYSTEMD_USER_UNIT=tundra-node.service --no-pager -o cat"
      try:
        w1.wait_until_succeeds("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra "
          + "podman exec tundra-node test -S /run/custodian/custodian.sock", timeout=300)
        # It stays up: the same first process a minute and a half later.
        first = w1.succeed("cat /run/tundra/node/pid")
        w1.sleep(90)
        assert w1.succeed("cat /run/tundra/node/pid") == first, "the node's container did not stay up"
        # What the container said as it started is on the machine's console too, as it said it (no journal's prefix): on
        # a machine with no login, a node that ends as it starts says why there or nowhere.
        said = [line for line in w1.get_console_log().splitlines() if "vigild starting" in line and "]: " not in line]
        assert len(said) == 1, said
      except Exception:
        print(w1.succeed(ran + " | tail -n 150"))
        raise
  '' + (if join == null then ''
    with subtest("the worker joins again as it joined first: its kubelet starts once, when its keys are there"):
      # Found on Polar's development cluster, 2026-12-24: the custodian's keys had gone with the node's last start, but
      # the kubeconfigs naming them had not, so the kubelet started on keys nobody held, and the join, moments later,
      # restarted it while containerd was creating a container. That container was left created and never started, its
      # pod could not remove it, and an hour later, when the pod's containers were next started again, two of the
      # cluster's services stopped for good.
      w1.fail("runuser -u tundra -- env XDG_RUNTIME_DIR=/run/user/900 HOME=/var/lib/tundra podman exec tundra-node "
        + "pgrep -x kubelet")
      need = ask(w1, {"op": "need"})
      assert need["requests"] is not None, need
      signed = ask(control, {"op": "sign", "node": "w1", "ip": "10.77.2.2", "requests": need["requests"]})
      assert ask(w1, {"op": "install", **signed}) == {"done": True}
      w1.wait_until_succeeds("journalctl -b _SYSTEMD_USER_UNIT=tundra-node-init.service | grep -q 'tundra-node: w1, joined'",
        timeout=300)
      # Its supervisor has seen it stop never: the last column, its last exit, is empty.
      kubelet = next(l for l in in_node(w1, "vigil services list").splitlines() if l.startswith("kubelet ")).split()
      assert kubelet[2] == "active" and kubelet[-1] == "-", kubelet
  '' else "") + script;
}
