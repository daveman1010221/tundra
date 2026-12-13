{
  description = "tundra — Nix-native rootless Kubernetes node image (kindest/node replacement)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # vigild is the node's PID 1 and supervises its services; vigil is its CLI (`vigil services list`, `vigil logs`).
    vigil-rs.url = "github:daveman1010221/vigil-rs-nix";
    vigil-rs.inputs.nixpkgs.follows = "nixpkgs";
    vigil-rs.inputs.flake-utils.follows = "flake-utils";
    # The node is a nix-container-lib System container (node.dhall), with the vigil-rs above.
    nix-container-lib.url = "github:daveman1010221/nix-container-lib";
    nix-container-lib.inputs.nixpkgs.follows = "nixpkgs";
    nix-container-lib.inputs.flake-utils.follows = "flake-utils";
    nix-container-lib.inputs.vigil-rs.follows = "vigil-rs";
    # NetworkPolicy, enforced on each node in nftables, IPv4 only: a node service on every node that runs pods.
    kube-nftpolicy.url = "github:daveman1010221/kube-nftpolicy";
    kube-nftpolicy.inputs.nixpkgs.follows = "nixpkgs";
    kube-nftpolicy.inputs.flake-utils.follows = "flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils, vigil-rs, nix-container-lib, kube-nftpolicy }:
    # x86_64 Linux, and aarch64 Linux: an Apple-silicon Mac's podman machine, or an arm64 server.
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          config.allowUnfree = false;
          overlays = [ fips ];
        };

        # ── the Go programs the node runs, FIPS 140-3 ─────────────────────────
        # Built with Go's CMVP-certified FIPS 140-3 module (GOFIPS140; Go lists it in lib/fips140/certified.txt), which
        # also makes FIPS mode their default (fips140=on): only approved algorithms, TLS 1.2 and 1.3 with AES-GCM.
        # Kubernetes's own build sets it below; nixpkgs's etcd, containerd and runc, built with the same Go, are
        # replaced here, so that the images, the scripts and everything else name the one build. tundra-check reads it back
        # from each running binary (TUNDRA-007).
        fipsModule = "v1.0.0-c2097c7c";
        fips = final: prev:
          let withFips = p: p.overrideAttrs (o: { env = (o.env or { }) // { GOFIPS140 = fipsModule; }; });
          in {
            etcd       = withFips prev.etcd;
            containerd = withFips prev.containerd;
            runc       = withFips prev.runc;
          };

        # ── versioning ────────────────────────────────────────────────────────
        # Kubernetes vendors cAdvisor, which only reports filesystems of a type
        # it knows. Up to 1.35 (cAdvisor v0.53.0) f2fs was not one of them and
        # the kubelet failed on f2fs hosts, so this flake swapped in a patched
        # fork; since 1.36 (cAdvisor v0.56.2) its VFS plugin handles f2fs.
        k8sVersion     = "1.37.1";
        k8sTag         = "v${k8sVersion}";
        k8sMinor       = builtins.elemAt (pkgs.lib.splitString "." k8sVersion) 1;
        k8sSha256      = "sha256-iSlaw3XrD9/migaW2BvmFXcdayfHrZu2ddxv/Q0s5fM=";
        coreDNSVersion = "1.14.6";

        # ── CoreDNS OCI image ─────────────────────────────────────────────────
        # Fetched by Nix at build time and bundled into the node image.
        # The image-preload service imports it into containerd before
        # kubelet starts, so CoreDNS is available without any network access
        # at cluster init time.
        #
        # To update: set sha256 = pkgs.lib.fakeHash, run `nix build`, copy
        # the correct hash from the error output, replace fakeHash with it.
        coreDNSImage = pkgs.dockerTools.pullImage {
          imageName      = "registry.k8s.io/coredns/coredns";
          imageDigest    = "sha256:900f9c109f7a33545d3c811516e8376df9019147b750f5ce3e254468769176ea";
          # The digest names the image for every architecture; what is fetched is this system's, so its hash is too.
          sha256         = {
            x86_64-linux  = "sha256-FBp3wbQ9tkw9nf5w1tgs6ysx8UBBHaHxUHL7TJYK9L0=";
            aarch64-linux = "sha256-w7qlO6fLE8JCVxIBBokc32nNL6yioP8fijgYUxyhHp0=";
          }.${system};
          finalImageName = "registry.k8s.io/coredns/coredns";
          finalImageTag  = "v${coreDNSVersion}";
        };

        # ── packages from nixpkgs ─────────────────────────────────────────────
        inherit (pkgs)
          go
          bash
          coreutils
          util-linux
          findutils
          gnugrep
          iproute2
          iptables
          kmod
          procps
          containerd
          runc
          cri-tools
          etcd
          flannel
          kubernetes-helm
          openssl
          jq
          curl
          socat
          conntrack-tools
          ethtool
          ;

        cniPlugins = pkgs.cni-plugins;

        # ── Kubernetes source ─────────────────────────────────────────────────
        kubernetesSrc = pkgs.fetchurl {
          url    = "https://github.com/kubernetes/kubernetes/archive/refs/tags/${k8sTag}.tar.gz";
          sha256 = k8sSha256;
        };

        # ── kubelet (+ friends) built from source ─────────────────────────────
        # One build, one output per binary, so that each image carries only the binaries its role runs: `out` is
        # kubectl, the others kubernetes.kubelet, kubernetes.proxy, kubernetes.apiserver, ...
        kubernetes = pkgs.stdenv.mkDerivation rec {
          pname   = "kubernetes";
          version = k8sVersion;
          outputs = [ "out" "kubelet" "proxy" "apiserver" "controllerManager" "scheduler" ];

          src = kubernetesSrc;

          nativeBuildInputs = [
            go
            pkgs.git
            pkgs.bash
            pkgs.coreutils
            pkgs.findutils
            pkgs.gnumake
            pkgs.rsync
            pkgs.which
          ];

          # CGO_ENABLED=0: fully static binaries, no C library deps, no Nix
          # store path references in the output. This is the correct approach
          # for a regular (input-addressed) derivation building container
          # binaries. kubelet's seccomp support has a pure-Go fallback path.
          #
          # Do NOT use outputHash/outputHashMode here — those are for FODs
          # (fetching external content). FODs cannot reference store paths,
          # which compiled binaries inherently do when CGO is enabled.
          buildInputs = [];

          HOME         = "/build/go-home";
          GOFLAGS      = "-mod=vendor";
          GONOSUMCHECK = "*";
          GONOSUMDB    = "*";
          GOPROXY      = "off";
          GOPATH       = "/build/gopath";
          CGO_ENABLED  = "0";
          GOFIPS140    = fipsModule;

          KUBE_GIT_VERSION    = k8sTag;
          KUBE_GIT_MAJOR      = "1";
          KUBE_GIT_MINOR      = k8sMinor;
          KUBE_GIT_COMMIT     = "tundra";
          KUBE_GIT_TREE_STATE = "clean";

          configurePhase = ''
            runHook preConfigure
            mkdir -p "$HOME" "$GOPATH"
            runHook postConfigure
          '';

          buildPhase = ''
            runHook preBuild

            TARGETS=(
              cmd/kubelet
              cmd/kube-apiserver
              cmd/kube-controller-manager
              cmd/kube-scheduler
              cmd/kubectl
              cmd/kube-proxy
            )

            for target in "''${TARGETS[@]}"; do
              echo "Building $target..."
              go build \
                -mod=vendor \
                -trimpath \
                -ldflags "
                  -X k8s.io/client-go/pkg/version.gitVersion=${k8sTag}
                  -X k8s.io/client-go/pkg/version.gitMajor=1
                  -X k8s.io/client-go/pkg/version.gitMinor=${k8sMinor}
                  -X k8s.io/client-go/pkg/version.gitCommit=tundra
                  -X k8s.io/client-go/pkg/version.gitTreeState=clean
                  -X k8s.io/component-base/version.gitVersion=${k8sTag}
                  -X k8s.io/component-base/version.gitMajor=1
                  -X k8s.io/component-base/version.gitMinor=${k8sMinor}
                  -X k8s.io/component-base/version.gitCommit=tundra
                  -X k8s.io/component-base/version.gitTreeState=clean
                  -w -s
                " \
                -o "_output/bin/$(basename $target)" \
                "./$target"
            done

            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            install -Dm755 _output/bin/kubectl                 "$out/bin/kubectl"
            install -Dm755 _output/bin/kubelet                 "$kubelet/bin/kubelet"
            install -Dm755 _output/bin/kube-proxy              "$proxy/bin/kube-proxy"
            install -Dm755 _output/bin/kube-apiserver          "$apiserver/bin/kube-apiserver"
            install -Dm755 _output/bin/kube-controller-manager "$controllerManager/bin/kube-controller-manager"
            install -Dm755 _output/bin/kube-scheduler          "$scheduler/bin/kube-scheduler"
            runHook postInstall
          '';

          meta = {
            description = "Kubernetes binaries, built statically from source";
            platforms   = [ "x86_64-linux" "aarch64-linux" ];
          };
        };

        # Kubernetes's end-to-end suite, from the same source and Go as the components it tests: `just conformance` runs its
        # [Conformance] tests against a throwaway cluster, to show that what the hardening took away (anonymous access,
        # bootstrap tokens, kubelet webhooks, system:masters) broke nothing Kubernetes promises.
        e2eTest = kubernetes.overrideAttrs (old: {
          pname   = "kubernetes-e2e";
          outputs = [ "out" ];
          buildPhase = ''
            runHook preBuild
            go test -c -mod=vendor -trimpath \
              -ldflags "
                -X k8s.io/client-go/pkg/version.gitVersion=${k8sTag}
                -X k8s.io/component-base/version.gitVersion=${k8sTag}
                -X k8s.io/component-base/version.gitMajor=1
                -X k8s.io/component-base/version.gitMinor=${k8sMinor}
                -w -s
              " \
              -o _output/bin/e2e.test ./test/e2e
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm755 _output/bin/e2e.test "$out/bin/e2e.test"
            runHook postInstall
          '';
          meta.description = "Kubernetes's end-to-end tests (e2e.test), built from the same source";
        });

        # ── node services' scripts ────────────────────────────────────────────
        # Each service in node.dhall runs one of these, as /bin/tundra-<service>. vigild starts a service once those it is
        # ordered `after` are running, not once they have done anything, so what a service needs before it can start
        # (its certificates, its kubeconfig, the preloaded images) it waits for itself, here.
        servicePath = "/bin:/sbin:/usr/bin:/usr/sbin";
        waitFor = path: ''until [ -e ${path} ]; do sleep 2; done'';

        # The node's address, in NODE_IP: a cluster's node is given its own (cluster.sh, its veth on the hub's bridge);
        # the single node of `just up` has the one slirp4netns gives it on tap0 (10.0.2.100), read at every start, so
        # nothing about it is kept in the container.
        nodeIp = ''
          if [ -z "''${NODE_IP:-}" ]; then
            for _ in $(seq 1 30); do
              set -- $(ip -4 -o addr show dev tap0 2>/dev/null)
              if [ -n "''${4:-}" ]; then NODE_IP=''${4%/*}; break; fi
              sleep 1
            done
          fi
          if [ -z "''${NODE_IP:-}" ]; then echo "$0: no NODE_IP given, and tap0 has no IPv4 address" >&2; exit 1; fi
        '';

        containerdRun = pkgs.writeShellScriptBin "tundra-containerd" ''
          export PATH=${servicePath}:${containerd}/bin:${runc}/bin:${cri-tools}/bin:${pkgs.rootlesskit}/bin:${pkgs.slirp4netns}/bin
          modprobe overlay 2>/dev/null || true
          exec ${containerd}/bin/containerd
        '';

        etcdRun = pkgs.writeShellScriptBin "tundra-etcd" ''
          export PATH=${servicePath}
          ${waitFor "/etc/kubernetes/pki/etcd/server.crt"}
          exec ${etcd}/bin/etcd \
            --data-dir=/var/lib/etcd \
            --listen-client-urls=https://127.0.0.1:2379 \
            --advertise-client-urls=https://127.0.0.1:2379 \
            --listen-peer-urls=https://127.0.0.1:2380 \
            --initial-advertise-peer-urls=https://127.0.0.1:2380 \
            --initial-cluster=default=https://127.0.0.1:2380 \
            --cert-file=/etc/kubernetes/pki/etcd/server.crt \
            --key-file=/etc/kubernetes/pki/etcd/server.key \
            --client-cert-auth=true \
            --trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt \
            --peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt \
            --peer-key-file=/etc/kubernetes/pki/etcd/peer.key \
            --peer-client-cert-auth=true \
            --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt \
            --auto-tls=false \
            --peer-auto-tls=false \
            --tls-min-version=TLS1.3 \
            --snapshot-count=10000
        '';

        # The apiserver advertises the node's address, so a node that is removed and created again (`just restart`, or
        # by hand) starts as it did. It reaches an aggregated API's or a webhook's Service at the address of a pod behind
        # it, not at its cluster IP (--enable-aggregator-routing): a cluster's control plane runs no kube-proxy, so no
        # cluster IP answers there, while every pod's address does (cluster.sh routes the pod ranges).
        apiserverRun = pkgs.writeShellScriptBin "tundra-kube-apiserver" ''
          export PATH=${servicePath}
          ${waitFor "/etc/kubernetes/pki/apiserver.crt"}
          ${waitFor "/etc/kubernetes/pki/encryption.yaml"}
          ${nodeIp}
          exec ${kubernetes.apiserver}/bin/kube-apiserver \
            --advertise-address="$NODE_IP" \
            --bind-address=0.0.0.0 \
            --allow-privileged=true \
            --anonymous-auth=false \
            --authorization-mode=Node,RBAC \
            --client-ca-file=/etc/kubernetes/pki/ca.crt \
            --enable-admission-plugins=NodeRestriction \
            --enable-aggregator-routing=true \
            --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt \
            --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt \
            --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key \
            --etcd-servers=https://127.0.0.1:2379 \
            --encryption-provider-config=/etc/kubernetes/pki/encryption.yaml \
            --admission-control-config-file=/etc/tundra/admission.yaml \
            --tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 \
            --audit-policy-file=/etc/tundra/audit-policy.yaml \
            --audit-log-path=/var/log/kubernetes/audit/audit.log \
            --audit-log-maxage=30 \
            --audit-log-maxbackup=10 \
            --audit-log-maxsize=100 \
            --kubelet-certificate-authority=/etc/kubernetes/pki/kubelet-serving-ca.crt \
            --kubelet-client-certificate=/etc/kubernetes/pki/apiserver-kubelet-client.crt \
            --kubelet-client-key=/etc/kubernetes/pki/apiserver-kubelet-client.key \
            --kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname \
            --proxy-client-cert-file=/etc/kubernetes/pki/front-proxy-client.crt \
            --proxy-client-key-file=/etc/kubernetes/pki/front-proxy-client.key \
            --requestheader-allowed-names=front-proxy-client \
            --requestheader-client-ca-file=/etc/kubernetes/pki/front-proxy-ca.crt \
            --requestheader-extra-headers-prefix=X-Remote-Extra- \
            --requestheader-group-headers=X-Remote-Group \
            --requestheader-username-headers=X-Remote-User \
            --secure-port=6443 \
            --service-account-issuer=https://kubernetes.default.svc.cluster.local \
            --service-account-key-file=/etc/kubernetes/pki/sa.pub \
            --service-account-signing-key-file=/etc/kubernetes/pki/sa.key \
            --service-cluster-ip-range=10.96.0.0/16 \
            --profiling=false \
            --request-timeout=60s \
            --tls-cert-file=/etc/kubernetes/pki/apiserver.crt \
            --tls-curve-preferences=4589,24 \
            --tls-min-version=VersionTLS13 \
            --tls-private-key-file=/etc/kubernetes/pki/apiserver.key
        '';

        controllerManagerRun = pkgs.writeShellScriptBin "tundra-kube-controller-manager" ''
          export PATH=${servicePath}
          ${waitFor "/etc/kubernetes/controller-manager.conf"}
          # Each node's pod range is given to it (POD_CIDR, read by tundra-prepare into CNI's host-local IPAM), so none is
          # allocated here: one allocated in the order nodes register would not be the range the node uses.
          exec ${kubernetes.controllerManager}/bin/kube-controller-manager \
            --allocate-node-cidrs=false \
            --bind-address=127.0.0.1 \
            --cluster-cidr=${clusterCidr} \
            --cluster-name=kubernetes \
            --kubeconfig=/etc/kubernetes/controller-manager.conf \
            --leader-elect=false \
            --profiling=false \
            --root-ca-file=/etc/kubernetes/pki/ca.crt \
            --service-account-private-key-file=/etc/kubernetes/pki/sa.key \
            --service-cluster-ip-range=10.96.0.0/16 \
            --tls-curve-preferences=4589,24 \
            --tls-min-version=VersionTLS13 \
            --use-service-account-credentials=true
        '';

        schedulerRun = pkgs.writeShellScriptBin "tundra-kube-scheduler" ''
          export PATH=${servicePath}
          ${waitFor "/etc/kubernetes/scheduler.conf"}
          exec ${kubernetes.scheduler}/bin/kube-scheduler \
            --bind-address=127.0.0.1 \
            --kubeconfig=/etc/kubernetes/scheduler.conf \
            --leader-elect=false \
            --profiling=false \
            --tls-curve-preferences=4589,24 \
            --tls-min-version=VersionTLS13
        '';

        # The kubelet waits for image-preload to have imported CoreDNS into containerd, before it reads the static pod
        # manifest directory. A cluster's worker registers with its labels and taints (NODE_LABELS, NODE_TAINTS, from
        # cluster.dhall), so it is never Ready without them, and nothing is scheduled there that they would keep out.
        kubeletRun = pkgs.writeShellScriptBin "tundra-kubelet" ''
          export PATH=${servicePath}:${kubernetes.kubelet}/bin:${containerd}/bin:${runc}/bin:${cri-tools}/bin
          ${waitFor "/etc/kubernetes/kubelet.conf"}
          ${waitFor "/run/tundra/images-preloaded"}
          ${nodeIp}
          set --
          [ -n "''${NODE_LABELS:-}" ] && set -- "$@" --node-labels="$NODE_LABELS"
          [ -n "''${NODE_TAINTS:-}" ] && set -- "$@" --register-with-taints="$NODE_TAINTS"
          exec ${kubernetes.kubelet}/bin/kubelet \
            --config=/etc/kubelet/kubelet-config.yaml \
            --kubeconfig=/etc/kubernetes/kubelet.conf \
            --node-ip="$NODE_IP" \
            --v=2 \
            "$@"
        '';

        # A worker has its own kubeconfig (kube-proxy.conf, written by `just cluster-init`); the control plane uses the
        # admin's, as the single node always has.
        kubeProxyRun = pkgs.writeShellScriptBin "tundra-kube-proxy" ''
          export PATH=${servicePath}:${kubernetes.proxy}/bin:${pkgs.nftables}/bin
          until [ -e /etc/kubernetes/kube-proxy.conf ] || [ -e /etc/kubernetes/admin.conf ]; do sleep 2; done
          config=/etc/kubernetes/admin.conf
          [ -e /etc/kubernetes/kube-proxy.conf ] && config=/etc/kubernetes/kube-proxy.conf
          exec ${kubernetes.proxy}/bin/kube-proxy \
            --kubeconfig="$config" \
            --proxy-mode=nftables \
            --cluster-cidr=${clusterCidr} \
            --conntrack-max-per-core=0
        '';

        # NetworkPolicy, enforced on the node by kube-nftpolicy (its own flake), for the node's pods, in an nftables table
        # of the `ip` family. A worker has its own kubeconfig (kube-nftpolicy.conf, written by `just cluster-init`),
        # whose user reads pods, namespaces and NetworkPolicies (its rbac.yaml, applied by cluster-bootstrap); the
        # single node uses the admin's. Its pod range is the node's (POD_CIDR, as tundra-prepare reads it), so that a new pod
        # is isolated before the API reports its address.
        kubeNftpolicy = kube-nftpolicy.packages.${system}.default;
        kubeNftpolicyRun = pkgs.writeShellScriptBin "tundra-kube-nftpolicy" ''
          export PATH=${servicePath}
          until [ -e /etc/kubernetes/kube-nftpolicy.conf ] || [ -e /etc/kubernetes/admin.conf ]; do sleep 2; done
          config=/etc/kubernetes/admin.conf
          [ -e /etc/kubernetes/kube-nftpolicy.conf ] && config=/etc/kubernetes/kube-nftpolicy.conf
          exec ${kubeNftpolicy}/bin/kube-nftpolicy --kubeconfig="$config" --node-name="''${NODE_NAME:-$(cat /etc/hostname)}" \
            --pod-cidr="''${POD_CIDR:-10.244.0.0/24}"
        '';

        # ── kubelet configuration ─────────────────────────────────────────────
        # clusterDNS points at the kube-dns Service IP (10.96.0.10).
        # This is the well-known convention: the 10th address in the service
        # CIDR (10.96.0.0/16 → 10.96.0.10) is reserved for kube-dns.
        # The kube-dns Service is applied by the cluster-bootstrap service after
        # the apiserver becomes ready.
        kubeletConfig = pkgs.writeText "kubelet-config.yaml" ''
          apiVersion: kubelet.config.k8s.io/v1beta1
          kind: KubeletConfiguration
          featureGates:
            KubeletInUserNamespace: true
          failSwapOn: false
          cgroupDriver: cgroupfs
          # Each pod in a cgroup of its own, under its QoS class's, in the node's delegated cgroup tree (every controller
          # is delegated to it at boot): what pod-level limits, in-place resize and eviction act on. Without them the
          # kubelet has no pod cgroup to read, and 1.37's in-place resize dereferences the CPU quota it never read.
          cgroupsPerQOS: true
          enforceNodeAllocatable: [pods]
          # The kubelet limits registry requests to 5 a second with a burst of 10, and a pull policy of Always makes one for every container
          # that starts: 24 pods at once are throttled ("pull QPS exceeded"), retried with a backoff, and take 18 s to run instead of 1.3 s.
          # This node pulls from a registry on its own host, so there is nothing to protect: 0 is no limit.
          registryPullQPS: 0
          # The node's filesystem is the host's /home (the node's volumes), shared with everything else on it. The
          # kubelet's defaults are shares of it (imagefs.available<15%, nodefs.available<10%, and image GC from 85%
          # used): on a 500 GB /home, it evicted every pod (about 250, 2026-10-26) with 75 GB still free, for files that
          # were not the cluster's. A node evicts when it is really short of space, a few GiB, and collects unused
          # images only near that. Every signal is given: depending on the version, one left out keeps no default.
          evictionHard:
            memory.available: "100Mi"
            nodefs.available: "5Gi"
            imagefs.available: "5Gi"
            nodefs.inodesFree: "5%"
            imagefs.inodesFree: "5%"
          imageGCHighThresholdPercent: 98
          imageGCLowThresholdPercent: 95
          containerRuntimeEndpoint: "unix:///run/containerd/containerd.sock"
          clusterDNS:
            - 10.96.0.10
          clusterDomain: cluster.local
          # No static pods (Kubernetes STIG V-242397), and no read-only port (V-242387), said rather than defaulted.
          readOnlyPort: 0
          # As the control plane's servers: TLS 1.3, and key exchange by SecP384r1MLKEM1024 (4589), else P-384 (24), the
          # groups Polar's own provider offers too; never X25519 or X25519MLKEM768, which Go's FIPS mode would put first.
          tlsMinVersion: VersionTLS13
          tlsCurvePreferences: [4589, 24]
          # An idle exec, attach or port-forward stream is closed after five minutes (V-245541).
          streamingConnectionIdleTimeout: 5m
          # Callers are authenticated by client certificate alone, from a CA of the kubelet's own that issues one
          # certificate, the API server's (`just init`): the API server is the only caller that can authenticate, and
          # who may exec, read logs or port-forward is decided by RBAC there. No anonymous access (V-242391) and no
          # webhook. Authorization stays AlwaysAllow: a written divergence from V-242392, which this CA is what makes
          # safe; tundra-check verifies the CA is not the cluster's.
          authentication:
            anonymous:
              enabled: false
            webhook:
              enabled: false
            x509:
              clientCAFile: /etc/kubernetes/pki/kubelet-client-ca.crt
          authorization:
            mode: AlwaysAllow
          # The kubelet serves with a certificate from the kubelet-serving CA (`tundra-pki`), naming the node and its
          # address, which the API server verifies (Kubernetes STIG V-242424, V-242425): the single node's is made in its
          # PKI, a worker's on the control plane and carried to it (cluster.sh).
          tlsCertFile: /etc/kubernetes/pki/kubelet-serving.crt
          tlsPrivateKeyFile: /etc/kubernetes/pki/kubelet-serving.key
          logging:
            verbosity: 2
        '';

        containerdConfig = pkgs.writeText "containerd-config.toml" ''
          version = 4
          [plugins."io.containerd.cri.v1.runtime"]
            restrict_oom_score_adj = true
            [plugins."io.containerd.cri.v1.runtime".cni]
              bin_dirs = ["/opt/cni/bin"]
              conf_dir = "/etc/cni/net.d"
            [plugins."io.containerd.cri.v1.runtime".containerd]
              default_runtime_name = "runc"
              [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc]
                runtime_type = "io.containerd.runc.v2"
                [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc.options]
                  SystemdCgroup = false
                  NoPivotRoot = true
                  # No session keyring of its own for each container: on a rootless node every container is the host
                  # user, so they share its keyrings regardless, and one each draws the user's kernel key quota down,
                  # every cluster's containers together (README, Requirements; found 2026-12-10).
                  NoNewKeyring = true
          # The pause image, which _prepull-images in the Justfile loads.
          [plugins."io.containerd.cri.v1.images".pinned_images]
            sandbox = "registry.k8s.io/pause:3.10.2"
          [plugins."io.containerd.cri.v1.images".registry]
            config_path = "/etc/containerd/certs.d"
        '';

        # hosts.toml for the local dev registry (polar-registry, run on the
        # host via `just registry-up`). u7s reaches the host through its
        # slirp4netns gateway at 10.0.2.2 -- this tells containerd that
        # endpoint is a plain-HTTP registry, not a misconfigured HTTPS one.
        localRegistryHostsToml = pkgs.writeText "hosts.toml" ''
          server = "http://10.0.2.2:5000"

          [host."http://10.0.2.2:5000"]
            capabilities = ["pull", "resolve"]
        '';

        # hosts.toml for a registry kept in the cluster (Polar's sandbox-local),
        # which the node pulls from as localhost:30500, a NodePort. kube-proxy's
        # nftables mode serves NodePorts on the node's addresses but not on
        # 127.0.0.1 (iptables mode did, through route_localnet), so containerd
        # sends those pulls to the same NodePort on the node's own address.
        # A template: tundra-prepare writes it with the node's address at every start.
        inClusterRegistryHostsToml = pkgs.writeText "hosts.toml.in" ''
          server = "http://@NODE_IP@:30500"

          [host."http://@NODE_IP@:30500"]
            capabilities = ["pull", "resolve"]
        '';

        sysctlConfig = pkgs.writeText "99-tundra.conf" ''
          net.ipv4.conf.default.arp_notify=1
          net.ipv4.conf.default.arp_accept=1
          net.ipv4.conf.all.arp_ignore=0
          net.ipv4.ip_forward=1
        '';

        # ── pod networking, all in nftables ───────────────────────────────────
        # Nothing here goes through iptables: iptables-nft needs the kernel's
        # xt_* extensions (xt_comment, xt_nat, xt_statistic, ...), which a
        # minimal host kernel may not build. kube-proxy runs in nftables mode
        # and portmap uses its nftables backend, both with `ip`-family tables.
        # Pods are masqueraded by a table a boot step loads rather than by ptp's
        # ipMasq: its nftables backend needs the `inet` family, which a kernel
        # without IPv6 does not have.
        #
        # Every node has its own /24 of the cluster's range (POD_CIDR; the single
        # node's is the first), and reaches the others' through their nodes
        # (routes cluster.sh adds), so traffic between pods is never masqueraded.
        clusterCidr = "10.244.0.0/16";

        # The seccomp profile Polar's build runner runs under, as a Localhost profile (seccomp/polar-runner.py): the
        # runtime's default and the calls that build a build action's namespaces. tundra-prepare puts it in the kubelet's
        # seccomp directory at every start, since /var/lib/kubelet is a volume.
        polarRunnerSeccomp = pkgs.runCommand "polar-runner-seccomp.json" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          python3 ${./seccomp/polar-runner.py} \
            ${pkgs.docker.moby-src}/vendor/github.com/moby/profiles/seccomp/default.json $out
        '';

        masqueradeRules = pkgs.writeText "tundra-masquerade.nft" ''
          table ip tundra-masquerade {
            chain postrouting {
              type nat hook postrouting priority srcnat; policy accept;
              ip saddr ${clusterCidr} ip daddr != { ${clusterCidr}, 224.0.0.0/4 } masquerade
            }
          }
        '';

        # The single node's resolver is the host's (10.0.2.2, as slirp4netns presents it; `just up`'s --dns), on the
        # port where it listens for the node, 5300, as CoreDNS's is: a resolv.conf names no port, so this table sends
        # DNS for 10.0.2.2 there, from the node's own processes (output) and from pods with dnsPolicy Default
        # (prerouting). Not the servers podman would list by default: slirp4netns's own 10.0.2.3 does not answer, and
        # behind a VPN the host's other servers are blocked as leaks, while glibc tries only the first three, so with
        # Mullvad connected the node resolved nothing (2026-10-26). A cluster's nodes reach the same resolver through
        # the hub (cluster.sh).
        hostDnsRules = pkgs.writeText "tundra-host-dns.nft" ''
          table ip tundra-host-dns {
            chain output {
              type nat hook output priority dstnat; policy accept;
              ip daddr 10.0.2.2 udp dport 53 dnat to 10.0.2.2:5300
              ip daddr 10.0.2.2 tcp dport 53 dnat to 10.0.2.2:5300
            }
            chain prerouting {
              type nat hook prerouting priority dstnat; policy accept;
              ip daddr 10.0.2.2 udp dport 53 dnat to 10.0.2.2:5300
              ip daddr 10.0.2.2 tcp dport 53 dnat to 10.0.2.2:5300
            }
          }
        '';

        # A template: tundra-prepare writes it with the node's pod range at every start.
        # The API server's audit policy (V-242403, V-242461): every request recorded with its request and response bodies,
        # but Secrets, service-account tokens and token reviews at Metadata (who, what, when, the result), since their
        # bodies would carry the secret into the record: a written divergence from the STIG's one RequestResponse rule.
        # Carried in /etc/tundra, outside the /etc/kubernetes volume, so a new image's policy is the one read.
        auditPolicy = pkgs.writeText "audit-policy.yaml" ''
          apiVersion: audit.k8s.io/v1
          kind: Policy
          rules:
            - level: Metadata
              resources:
                - group: ""
                  resources: [secrets, serviceaccounts/token]
                - group: authentication.k8s.io
                  resources: [tokenreviews]
            - level: RequestResponse
        '';

        # Pod Security (V-254800): restricted enforced, audited and warned for every namespace that does not say
        # otherwise, nothing exempted by name. A namespace that cannot meet restricted is lowered by its own label, a
        # written divergence; one lowered to privileged gets baseline and its named extras only (podSecurityExtras).
        admissionConfig = pkgs.writeText "admission.yaml" ''
          apiVersion: apiserver.config.k8s.io/v1
          kind: AdmissionConfiguration
          plugins:
            - name: PodSecurity
              configuration:
                apiVersion: pod-security.admission.config.k8s.io/v1
                kind: PodSecurityConfiguration
                defaults:
                  enforce: restricted
                  enforce-version: latest
                  audit: restricted
                  audit-version: latest
                  warn: restricted
                  warn-version: latest
                exemptions:
                  usernames: []
                  runtimeClasses: []
                  namespaces: []
        '';

        # Named extras: in a namespace lowered to Pod Security's privileged, a pod gets baseline and no more, but for the
        # extras kube-system's tundra-pod-security-extras names for its namespace and ServiceAccount
        # (`<namespace>.<serviceaccount>.capabilities` and `.hostPaths`, comma-separated). A ValidatingAdmissionPolicy:
        # CEL in the API server, no webhook. Only those who may write kube-system's ConfigMaps grant an extra; a namespace
        # lowered without any is baseline. Every control baseline holds is held here, the capabilities and host paths
        # widened only by name.
        podSecurityExtras = pkgs.writeText "pod-security-extras.yaml" ''
          apiVersion: v1
          kind: ConfigMap
          metadata: { name: tundra-pod-security-extras, namespace: kube-system }
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicy
          metadata: { name: tundra-named-extras }
          spec:
            failurePolicy: Fail
            paramKind: { apiVersion: v1, kind: ConfigMap }
            matchConstraints:
              resourceRules:
                - apiGroups: [""]
                  apiVersions: [v1]
                  operations: [CREATE, UPDATE]
                  resources: [pods, pods/ephemeralcontainers]
            variables:
              - name: ctrs
                expression: "object.spec.containers + (has(object.spec.initContainers) ? object.spec.initContainers : [])"
              - name: scs
                expression: >-
                  variables.ctrs.filter(c, has(c.securityContext)).map(c, c.securityContext)
                  + (has(object.spec.ephemeralContainers)
                     ? object.spec.ephemeralContainers.filter(c, has(c.securityContext)).map(c, c.securityContext)
                     : [])
              - name: psc
                expression: "has(object.spec.securityContext) ? object.spec.securityContext : null"
              - name: key
                expression: >-
                  request.namespace + '.' + (has(object.spec.serviceAccountName) && object.spec.serviceAccountName != ""
                  ? object.spec.serviceAccountName : 'default')
              - name: extraCaps
                expression: >-
                  has(params.data) && (variables.key + '.capabilities') in params.data
                  ? params.data[variables.key + '.capabilities'].split(',') : []
              - name: extraPaths
                expression: >-
                  has(params.data) && (variables.key + '.hostPaths') in params.data
                  ? params.data[variables.key + '.hostPaths'].split(',') : []
              - name: baselineCaps
                expression: >-
                  ['AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD', 'NET_BIND_SERVICE',
                   'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT']
            validations:
              - expression: "variables.scs.all(sc, !has(sc.privileged) || !sc.privileged)"
                message: "privileged containers are refused"
              - expression: >-
                  !(has(object.spec.hostNetwork) && object.spec.hostNetwork) && !(has(object.spec.hostPID) && object.spec.hostPID)
                  && !(has(object.spec.hostIPC) && object.spec.hostIPC)
                message: "the host's network, PID and IPC namespaces are refused"
              - expression: "variables.ctrs.all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0))"
                message: "host ports are refused"
              - expression: >-
                  variables.scs.all(sc, !has(sc.capabilities) || !has(sc.capabilities.add)
                  || sc.capabilities.add.all(cap, cap in variables.baselineCaps || cap in variables.extraCaps))
                messageExpression: "'capabilities past baseline are refused but those named for ' + variables.key + ': ' + variables.extraCaps.join(',')"
              - expression: "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath) || v.hostPath.path in variables.extraPaths)"
                messageExpression: "'host paths are refused but those named for ' + variables.key + ': ' + variables.extraPaths.join(',')"
              - expression: "variables.scs.all(sc, !has(sc.procMount) || sc.procMount == 'Default')"
                message: "a proc mount other than Default is refused"
              - expression: >-
                  (variables.psc == null || !has(variables.psc.seccompProfile) || variables.psc.seccompProfile.type != 'Unconfined')
                  && variables.scs.all(sc, !has(sc.seccompProfile) || sc.seccompProfile.type != 'Unconfined')
                message: "an Unconfined seccomp profile is refused"
              - expression: >-
                  (variables.psc == null || !has(variables.psc.appArmorProfile) || variables.psc.appArmorProfile.type != 'Unconfined')
                  && variables.scs.all(sc, !has(sc.appArmorProfile) || sc.appArmorProfile.type != 'Unconfined')
                message: "an Unconfined AppArmor profile is refused"
              - expression: >-
                  (variables.psc == null || !has(variables.psc.seLinuxOptions) || (!has(variables.psc.seLinuxOptions.user)
                   && !has(variables.psc.seLinuxOptions.role) && (!has(variables.psc.seLinuxOptions.type)
                   || variables.psc.seLinuxOptions.type in [''', 'container_t', 'container_init_t', 'container_kvm_t', 'container_engine_t'])))
                  && variables.scs.all(sc, !has(sc.seLinuxOptions) || (!has(sc.seLinuxOptions.user) && !has(sc.seLinuxOptions.role)
                   && (!has(sc.seLinuxOptions.type)
                   || sc.seLinuxOptions.type in [''', 'container_t', 'container_init_t', 'container_kvm_t', 'container_engine_t'])))
                message: "SELinux users, roles and types past the container types are refused"
              - expression: >-
                  variables.psc == null || !has(variables.psc.sysctls) || variables.psc.sysctls.all(x, x.name in
                  ['kernel.shm_rmid_forced', 'net.ipv4.ip_local_port_range', 'net.ipv4.ip_unprivileged_port_start',
                   'net.ipv4.tcp_syncookies', 'net.ipv4.ping_group_range', 'net.ipv4.ip_local_reserved_ports',
                   'net.ipv4.tcp_keepalive_time', 'net.ipv4.tcp_fin_timeout', 'net.ipv4.tcp_keepalive_intvl',
                   'net.ipv4.tcp_keepalive_probes'])
                message: "sysctls past the safe set are refused"
              - expression: >-
                  variables.scs.all(sc, !has(sc.windowsOptions) || !has(sc.windowsOptions.hostProcess) || !sc.windowsOptions.hostProcess)
                message: "Windows host processes are refused"
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicyBinding
          metadata: { name: tundra-named-extras }
          spec:
            policyName: tundra-named-extras
            validationActions: [Deny]
            paramRef:
              name: tundra-pod-security-extras
              namespace: kube-system
              parameterNotFoundAction: Deny
            matchResources:
              namespaceSelector:
                matchLabels: { pod-security.kubernetes.io/enforce: privileged }
        '';

        # The cluster's other admission policies (Kubernetes STIG), CEL in the API server, no webhook:
        # - no Secret through a container's environment, in any namespace (V-242415): a Secret is mounted as a file;
        # - nothing of the user's in default, kube-public or kube-node-lease (V-242383), but the API server's own
        #   kubernetes Service;
        # - only the cluster's own bootstrap (tundra:cluster-bootstrap) and controllers (kube-system's service accounts,
        #   the controller manager acting as each) create or change workloads in kube-system (V-242417).
        # A privileged host port (V-242414) needs no policy of its own: Pod Security refuses every host port, restricted
        # and the named extras alike.
        systemNamespacesPolicies = pkgs.writeText "system-namespaces.yaml" ''
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicy
          metadata: { name: tundra-no-secrets-in-env }
          spec:
            failurePolicy: Fail
            matchConstraints:
              resourceRules:
                - apiGroups: [""]
                  apiVersions: [v1]
                  operations: [CREATE, UPDATE]
                  resources: [pods, pods/ephemeralcontainers]
            validations:
              # Each list on its own: the API server types containers, init and ephemeral containers apart, and a
              # list of one joined to another does not type-check.
              - expression: >-
                  object.spec.containers.all(c, (!has(c.env) || c.env.all(e, !has(e.valueFrom) || !has(e.valueFrom.secretKeyRef))) && (!has(c.envFrom) || c.envFrom.all(f, !has(f.secretRef))))
                  && (!has(object.spec.initContainers) || object.spec.initContainers.all(c, (!has(c.env) || c.env.all(e, !has(e.valueFrom) || !has(e.valueFrom.secretKeyRef))) && (!has(c.envFrom) || c.envFrom.all(f, !has(f.secretRef)))))
                  && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, (!has(c.env) || c.env.all(e, !has(e.valueFrom) || !has(e.valueFrom.secretKeyRef))) && (!has(c.envFrom) || c.envFrom.all(f, !has(f.secretRef)))))
                message: "tundra-no-secrets-in-env: a Secret through a container's environment is refused (Kubernetes STIG V-242415); mount it as a file"
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicyBinding
          metadata: { name: tundra-no-secrets-in-env }
          spec: { policyName: tundra-no-secrets-in-env, validationActions: [Deny] }
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicy
          metadata: { name: tundra-system-namespaces-empty }
          spec:
            failurePolicy: Fail
            matchConstraints:
              namespaceSelector:
                matchExpressions:
                  - { key: kubernetes.io/metadata.name, operator: In, values: [default, kube-public, kube-node-lease] }
              resourceRules:
                - { apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods, services, replicationcontrollers] }
                - { apiGroups: [apps], apiVersions: [v1], operations: [CREATE], resources: [deployments, daemonsets, statefulsets, replicasets] }
                - { apiGroups: [batch], apiVersions: [v1], operations: [CREATE], resources: [jobs, cronjobs] }
                - { apiGroups: [autoscaling], apiVersions: ["*"], operations: [CREATE], resources: [horizontalpodautoscalers] }
            validations:
              - expression: "request.namespace == 'default' && request.kind.kind == 'Service' && object.metadata.name == 'kubernetes'"
                messageExpression: >-
                  'tundra-system-namespaces-empty: nothing of the user\'s in ' + request.namespace
                  + ' (Kubernetes STIG V-242383); give it a namespace of its own'
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicyBinding
          metadata: { name: tundra-system-namespaces-empty }
          spec: { policyName: tundra-system-namespaces-empty, validationActions: [Deny] }
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicy
          metadata: { name: tundra-system-namespace-components }
          spec:
            failurePolicy: Fail
            matchConstraints:
              namespaceSelector:
                matchExpressions:
                  - { key: kubernetes.io/metadata.name, operator: In, values: [kube-system] }
              resourceRules:
                - { apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods, replicationcontrollers] }
                - { apiGroups: [apps], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [deployments, daemonsets, statefulsets, replicasets] }
                - { apiGroups: [batch], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [jobs, cronjobs] }
            validations:
              - expression: >-
                  request.userInfo.username == 'tundra:cluster-bootstrap'
                  || request.userInfo.username.startsWith('system:serviceaccount:kube-system:')
                messageExpression: >-
                  'tundra-system-namespace-components: only the cluster\'s own components go into kube-system (Kubernetes STIG
                  V-242417), not ' + request.userInfo.username + '\'s'
          ---
          apiVersion: admissionregistration.k8s.io/v1
          kind: ValidatingAdmissionPolicyBinding
          metadata: { name: tundra-system-namespace-components }
          spec: { policyName: tundra-system-namespace-components, validationActions: [Deny] }
        '';

        cniConfig = pkgs.writeText "10-tundra.conflist.in" ''
          {
            "cniVersion": "1.0.0",
            "name": "tundra",
            "plugins": [
              {
                "type": "ptp",
                "ipMasq": false,
                "ipam": {
                  "type": "host-local",
                  "ranges": [[{ "subnet": "@POD_CIDR@" }]],
                  "routes": [{ "dst": "0.0.0.0/0" }]
                }
              },
              {
                "type": "tuning",
                "sysctl": {
                  "net.ipv4.conf.IFNAME.arp_notify": "1",
                  "net.ipv4.conf.IFNAME.arp_accept": "1"
                }
              },
              {
                "type": "portmap",
                "backend": "nftables",
                "capabilities": { "portMappings": true }
              }
            ]
          }
        '';

        # ── CoreDNS Corefile ──────────────────────────────────────────────────
        # The single node's is mounted as a hostPath volume by the CoreDNS static pod, which reaches the apiserver with
        # a kubeconfig; a cluster's is in a ConfigMap, for a Deployment that reaches it as its service account.
        # Forwards upstream DNS to 10.0.2.2:5300: 10.0.2.2 is the host, as
        # slirp4netns presents it (its gateway), so this is the host's
        # 127.0.0.1:5300, a second listener of systemd-resolved
        # (services.resolved.settings.Resolve.DNSStubListenerExtra on the host).
        # The cluster therefore asks the host's own resolver, and follows it
        # when the VPN, the network or the upstream changes, without leaking
        # queries to a resolver of our choosing.
        #
        # Not slirp4netns's built-in DNS at 10.0.2.3: it did not answer from
        # inside the node (no reply to a query sent from the node container,
        # while the host's resolvers answered), so nothing resolved names
        # outside the cluster.
        coreDNSCorefileText = kubernetesAccess: ''
          .:53 {
              errors
              health {
                  lameduck 5s
              }
              ready
              kubernetes cluster.local in-addr.arpa ip6.arpa {
                  pods insecure
                  fallthrough in-addr.arpa ip6.arpa
                  ttl 30
                  ${kubernetesAccess}
              }
              forward . 10.0.2.2:5300
              cache 30
              loop
              reload
              loadbalance
          }
        '';

        # ── a cluster's CoreDNS ───────────────────────────────────────────────
        # A cluster's control plane runs no kubelet, so its CoreDNS is a Deployment, which its cluster-bootstrap
        # applies, on a worker: on one with no taint (it tolerates none of a pool's, cluster.dhall), from the image
        # every worker carries (imagePullPolicy: Never). It reaches the apiserver as its service account, with the
        # permissions of upstream's system:coredns, and the host's resolver as the single node's does (10.0.2.2:5300,
        # through the hub). As JSON: the Corefile in its ConfigMap is a string, with no indentation to keep.
        coreDNSClusterManifest = pkgs.writeText "coredns.json" (builtins.toJSON {
          apiVersion = "v1";
          kind = "List";
          items = [
            {
              apiVersion = "v1";
              kind = "ServiceAccount";
              metadata = { name = "coredns"; namespace = "kube-system"; };
            }
            {
              apiVersion = "rbac.authorization.k8s.io/v1";
              kind = "ClusterRole";
              metadata.name = "system:coredns";
              rules = [
                { apiGroups = [ "" ]; resources = [ "endpoints" "services" "pods" "namespaces" ]; verbs = [ "list" "watch" ]; }
                { apiGroups = [ "discovery.k8s.io" ]; resources = [ "endpointslices" ]; verbs = [ "list" "watch" ]; }
              ];
            }
            {
              apiVersion = "rbac.authorization.k8s.io/v1";
              kind = "ClusterRoleBinding";
              metadata.name = "system:coredns";
              roleRef = { apiGroup = "rbac.authorization.k8s.io"; kind = "ClusterRole"; name = "system:coredns"; };
              subjects = [ { kind = "ServiceAccount"; name = "coredns"; namespace = "kube-system"; } ];
            }
            {
              apiVersion = "v1";
              kind = "ConfigMap";
              metadata = { name = "coredns"; namespace = "kube-system"; };
              data.Corefile = coreDNSCorefileText "";
            }
            {
              apiVersion = "apps/v1";
              kind = "Deployment";
              metadata = { name = "coredns"; namespace = "kube-system"; labels.k8s-app = "kube-dns"; };
              spec = {
                replicas = 1;
                selector.matchLabels.k8s-app = "kube-dns";
                template = {
                  metadata.labels.k8s-app = "kube-dns";
                  spec = {
                    serviceAccountName = "coredns";
                    priorityClassName = "system-cluster-critical";
                    # Pod Security restricted, the cluster's default: not root, the runtime's seccomp profile.
                    securityContext = {
                      runAsNonRoot = true;
                      runAsUser = 65532;
                      runAsGroup = 65532;
                      seccompProfile = { type = "RuntimeDefault"; };
                    };
                    tolerations = [ { key = "CriticalAddonsOnly"; operator = "Exists"; } ];
                    dnsPolicy = "Default";
                    containers = [ {
                      name = "coredns";
                      image = "registry.k8s.io/coredns/coredns:v${coreDNSVersion}";
                      imagePullPolicy = "Never";
                      args = [ "-conf" "/etc/coredns/Corefile" ];
                      volumeMounts = [ { name = "config-volume"; mountPath = "/etc/coredns"; readOnly = true; } ];
                      ports = [
                        { containerPort = 53; name = "dns"; protocol = "UDP"; }
                        { containerPort = 53; name = "dns-tcp"; protocol = "TCP"; }
                        { containerPort = 9153; name = "metrics"; protocol = "TCP"; }
                      ];
                      livenessProbe = {
                        httpGet = { path = "/health"; port = 8080; scheme = "HTTP"; };
                        initialDelaySeconds = 60; timeoutSeconds = 5; successThreshold = 1; failureThreshold = 5;
                      };
                      readinessProbe.httpGet = { path = "/ready"; port = 8181; scheme = "HTTP"; };
                      securityContext = {
                        allowPrivilegeEscalation = false;
                        capabilities = { add = [ "NET_BIND_SERVICE" ]; drop = [ "ALL" ]; };
                        readOnlyRootFilesystem = true;
                      };
                    } ];
                    volumes = [ { name = "config-volume"; configMap.name = "coredns"; } ];
                  };
                };
              };
            }
          ];
        });

        # ── kube-dns Service manifest ─────────────────────────────────────────
        # Applied by the cluster-bootstrap service after the apiserver is ready.
        # Gives CoreDNS its well-known cluster IP (10.96.0.10) so that
        # kubelet's clusterDNS setting resolves correctly. Static pods cannot
        # self-register a Service — this is the one resource that requires a
        # live apiserver.
        kubeDNSServiceManifest = pkgs.writeText "kube-dns-service.yaml" ''
          apiVersion: v1
          kind: Service
          metadata:
            name: kube-dns
            namespace: kube-system
            labels:
              k8s-app: kube-dns
              kubernetes.io/cluster-service: "true"
              kubernetes.io/name: CoreDNS
            annotations:
              prometheus.io/port: "9153"
              prometheus.io/scrape: "true"
          spec:
            clusterIP: 10.96.0.10
            selector:
              k8s-app: kube-dns
            ports:
              - name: dns
                port: 53
                protocol: UDP
                targetPort: 53
              - name: dns-tcp
                port: 53
                protocol: TCP
                targetPort: 53
              - name: metrics
                port: 9153
                protocol: TCP
                targetPort: 9153
        '';

        # ── image preload ─────────────────────────────────────────────────────
        # A one-shot service: once containerd answers, it imports every OCI tarball in /var/lib/preload-images/ into
        # containerd's k8s.io namespace, so static pod images are there without any network access at cluster init,
        # and leaves /run/tundra/images-preloaded for the kubelet, which waits for it.
        imagePreloadRun = pkgs.writeShellScriptBin "tundra-image-preload" ''
          export PATH=${servicePath}:${containerd}/bin
          until ctr version >/dev/null 2>&1; do sleep 1; done
          sh ${imagePreloadScript}
          touch /run/tundra/images-preloaded
        '';

        imagePreloadScript = pkgs.writeText "preload-images.sh" ''
          #!/bin/sh
          set -eu
          PRELOAD_DIR=/var/lib/preload-images

          if [ ! -d "$PRELOAD_DIR" ]; then
            echo "image-preload: no preload directory found, skipping."
            exit 0
          fi

          for tarball in "$PRELOAD_DIR"/*.tar; do
            [ -f "$tarball" ] || continue
            echo "image-preload: importing $tarball into containerd k8s.io namespace..."
            ctr -n k8s.io images import "$tarball" \
              && echo "image-preload: OK $tarball" \
              || echo "image-preload: WARN failed to import $tarball"
          done
        '';

        # ── cluster bootstrap ─────────────────────────────────────────────────
        # A one-shot service: it waits for /etc/kubernetes/admin.conf (written by just init's _gen-configs step) and a
        # live apiserver, then applies what the image carries in /var/lib/cluster-bootstrap: the kube-dns Service,
        # kube-nftpolicy's read access, and a cluster's control plane also its CoreDNS. It runs at every start; kubectl apply is idempotent.
        # The node renews its own certificates (tundra-pki renew): at start, so that one left off past their life comes back
        # with new ones, and then hourly, each once half its seven days have gone, restarting the services that hold
        # them. A cluster's workers' are renewed and carried to them by `cluster.sh renew`.
        pkiRenewRun = pkgs.writeShellScriptBin "tundra-pki-renew" ''
          export PATH=${servicePath}:${tundraPki}/bin
          ${waitFor "/etc/kubernetes/pki/issued.json"}
          while true; do
            tundra-pki renew --restart || echo "tundra-pki-renew: the renewal failed; it is tried again in an hour"
            sleep 3600
          done
        '';

        # The administrators' group, bound to cluster-admin: the one binding that needs system:masters to make, made with
        # a kubeconfig tundra-pki issues for an hour, kept in /run and removed after.
        clusterAdminsBinding = pkgs.writeText "cluster-admins.yaml" ''
          apiVersion: rbac.authorization.k8s.io/v1
          kind: ClusterRoleBinding
          metadata:
            name: tundra:cluster-admins
          roleRef:
            apiGroup: rbac.authorization.k8s.io
            kind: ClusterRole
            name: cluster-admin
          subjects:
            - apiGroup: rbac.authorization.k8s.io
              kind: Group
              name: tundra:cluster-admins
        '';
        # Who may read the cluster's state for its checks (tundra-pki's tundra:check, in tundra:auditors): pods, workloads,
        # Services and admission policies, never a Secret.
        auditorRole = pkgs.writeText "auditor.yaml" ''
          apiVersion: rbac.authorization.k8s.io/v1
          kind: ClusterRole
          metadata: { name: "tundra:auditor" }
          rules:
            - apiGroups: [""]
              resources: [pods, services, replicationcontrollers, namespaces]
              verbs: [get, list]
            - apiGroups: [apps]
              resources: [deployments, daemonsets, statefulsets, replicasets]
              verbs: [get, list]
            - apiGroups: [batch]
              resources: [jobs, cronjobs]
              verbs: [get, list]
            - apiGroups: [autoscaling]
              resources: [horizontalpodautoscalers]
              verbs: [get, list]
            - apiGroups: [admissionregistration.k8s.io]
              resources: [validatingadmissionpolicies, validatingadmissionpolicybindings]
              verbs: [get, list]
            # Who may read Secrets (V-274884), and ConfigMaps' keys (V-274883); never a Secret itself.
            - apiGroups: [""]
              resources: [configmaps]
              verbs: [get, list]
            - apiGroups: [rbac.authorization.k8s.io]
              resources: [clusterroles, clusterrolebindings]
              verbs: [get, list]
          ---
          apiVersion: rbac.authorization.k8s.io/v1
          kind: ClusterRoleBinding
          metadata: { name: "tundra:auditors" }
          roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "tundra:auditor" }
          subjects:
            - { apiGroup: rbac.authorization.k8s.io, kind: Group, name: "tundra:auditors" }
        '';

        clusterBootstrapRun = pkgs.writeShellScriptBin "tundra-cluster-bootstrap" ''
          export PATH=${servicePath}:${kubernetes}/bin:${tundraPki}/bin
          ${waitFor "/etc/kubernetes/admin.conf"}
          super=/run/tundra/super-admin.conf
          trap 'rm -f "$super"' EXIT
          tundra-pki super-admin --server https://127.0.0.1:6443 --out "$super" --hours 1
          until kubectl --kubeconfig "$super" get --raw /readyz >/dev/null 2>&1; do
            echo "cluster-bootstrap: waiting for apiserver..."
            sleep 3
          done
          kubectl --kubeconfig "$super" apply -f ${clusterAdminsBinding}
          rm -f "$super"
          # As the cluster's own bootstrap, not its administrator: the one name that may put components into kube-system.
          ${waitFor "/etc/kubernetes/cluster-bootstrap.conf"}
          kubectl --kubeconfig /etc/kubernetes/cluster-bootstrap.conf apply -f /var/lib/cluster-bootstrap/
        '';

        # ── boot step: prepare ────────────────────────────────────────────────
        # node-common.dhall's boot steps run once, at each start, before vigild: the cgroup delegation, the sysctls and
        # the pod masquerade come from nix-container-lib; this does the rest. podman writes /etc/hosts at every start,
        # and the node's name resolves to itself (the control plane's kubeconfigs use it). The files that hold the
        # node's address and pod range are written from their templates, on a node that runs pods (a cluster's control
        # plane has neither). /run (a tmpfs) holds what the services hand each other.
        # The group a pod is given to use the host's graphics card through Polar's device plugin, without root: it may
        # write the kubelet's device-plugin directory and its socket on the gpu pool's node (tundra-device-plugins). Fixed,
        # so a target's configuration can name it; inside the range the node's user namespace maps.
        gpuGid = "2810";

        nodePrepare = pkgs.writeShellScriptBin "tundra-prepare" ''
          export PATH=${servicePath}
          set -eu
          name=''${NODE_NAME:-u7s-node}
          grep -qw "$name" /etc/hosts || echo "127.0.0.1 $name" >> /etc/hosts
          grep -q '^gpu:' /etc/group || echo "gpu:x:${gpuGid}:" >> /etc/group
          ${nodeIp}
          if [ -e /etc/tundra/10-tundra.conflist.in ]; then
            sed "s|@POD_CIDR@|''${POD_CIDR:-10.244.0.0/24}|" /etc/tundra/10-tundra.conflist.in > /etc/cni/net.d/10-tundra.conflist
            sed "s|@NODE_IP@|$NODE_IP|" /etc/tundra/registry-hosts.toml.in > /etc/containerd/certs.d/localhost:30500/hosts.toml
          fi
          mkdir -p /run/tundra
          # etcd's data and keys are etcd's, where the node runs it as its own user (node-common.dhall): its data
          # directory, and the keys tundra-pki wrote before etcd had a user (it writes new ones to etcd).
          if grep -q '^etcd:' /etc/passwd; then
            mkdir -p /var/lib/etcd
            chown -R etcd:etcd /var/lib/etcd
            chmod 700 /var/lib/etcd
            if [ -e /etc/kubernetes/pki/issued.json ]; then
              ${tundraPki}/bin/tundra-pki own
            fi
          fi
          # Polar's runner profile, for the kubelet: only a node that runs pods carries it (a cluster's control plane
          # has no kubelet, and failed this step when the copy was unconditional).
          if [ -e /etc/tundra/seccomp/polar-runner.json ]; then
            mkdir -p /var/lib/kubelet/seccomp/polar
            cp /etc/tundra/seccomp/polar-runner.json /var/lib/kubelet/seccomp/polar/runner.json
          fi
        '';

        # The node's address, for `just` (the apiserver's certificate).
        nodeIpRun = pkgs.writeShellScriptBin "tundra-node-ip" ''
          export PATH=${servicePath}
          ${nodeIp}
          echo "$NODE_IP"
        '';

        # Each role's scripts: a node that runs pods, one that runs the control plane, the single node both.
        # On the gpu pool's node, the kubelet's device-plugin directory and its socket kept writable by the gpu group, so
        # Polar's device plugin registers without root: the directory root:gpu, the group kept by what is made in it and
        # only its owner able to remove a file (3775: setgid and sticky, so no member of the group can delete or replace
        # the kubelet's socket or another plugin's); the kubelet's socket group-writable (a Unix socket is connected to by
        # writing it). The kubelet empties
        # the directory and makes its socket again at every start, so this keeps them so, every two seconds. On any other
        # node it does nothing, and stays up so it is not restarted.
        devicePluginsRun = pkgs.writeShellScriptBin "tundra-device-plugins" ''
          export PATH=${servicePath}
          set -u
          case ",''${NODE_LABELS:-}," in
            *,polar.dev/pool=gpu,*) ;;
            *) exec sleep infinity ;;
          esac
          dir=/var/lib/kubelet/device-plugins
          while true; do
            mkdir -p "$dir"
            chgrp gpu "$dir" && chmod 3775 "$dir"
            if [ -S "$dir/kubelet.sock" ]; then
              chgrp gpu "$dir/kubelet.sock" && chmod g+w "$dir/kubelet.sock"
            fi
            sleep 2
          done
        '';

        commonScripts       = [ nodeIpRun nodePrepare ];
        podScripts          = [ containerdRun imagePreloadRun kubeletRun kubeProxyRun kubeNftpolicyRun devicePluginsRun ];
        controlPlaneScripts = [ etcdRun apiserverRun controllerManagerRun schedulerRun clusterBootstrapRun tundraPki pkiRenewRun ];

        # ── OCI images ────────────────────────────────────────────────────────
        # nix-container-lib System containers, one per role, from node.dhall, control-plane.dhall and worker.dhall
        # (rendered to .nix). The library makes start.nu, which runs the boot steps, writes vigild's layer from the
        # services, and execs vigild as PID 1; this adds what a node is made of:
        #   single        — u7s: the control plane and the pods
        #   control-plane — a cluster's: etcd and the control plane, CoreDNS as a Deployment it applies; no kubelet
        #   worker        — a cluster's: containerd, the kubelet and kube-proxy, and the CoreDNS image
        mkNode = { configNixPath, role }:
          let
            runsPods         = role != "control-plane";
            runsControlPlane = role != "worker";
            description = {
              single          = "Rootless Kubernetes for developer workstations: a single node";
              "control-plane" = "Rootless Kubernetes for developer workstations: a cluster's control plane";
              worker          = "Rootless Kubernetes for developer workstations: a cluster's worker node";
            }.${role};
          in nix-container-lib.lib.${system}.mkContainer {
          inherit system pkgs configNixPath;
          inputs        = { inherit vigil-rs; };
          tag           = k8sVersion;

          extraDerivations =
            [ (pkgs.symlinkJoin {
                name  = "tundra-${role}-scripts";
                paths = commonScripts
                  ++ pkgs.lib.optionals runsPods podScripts
                  ++ pkgs.lib.optionals runsControlPlane controlPlaneScripts;
              })
              # `vigil services list`, `vigil logs` (just status, just logs)
              vigil-rs.packages.${system}.vigil
              # GNU coreutils over the library's (a subset: no seq, cut, wc, head, du, ...), which the scripts and
              # `just init` use. start.nu keeps the library's: it puts them first on its own PATH.
              (pkgs.lib.hiPrio coreutils)
            ]
            # The role's own binaries, on PATH as well as in its scripts
            ++ pkgs.lib.optionals runsPods [ kubernetes.kubelet kubernetes.proxy ]
            ++ pkgs.lib.optionals runsControlPlane [
              kubernetes.out kubernetes.apiserver kubernetes.controllerManager kubernetes.scheduler
            ];

          # Files the node carries as files: a volume mounted over one of these directories (tundra-pki over
          # /etc/kubernetes) is filled from the image when it is created, and keeps what it was filled with.
          extraCommands = ''
            # tools that look in /sbin find them in /bin (every package here has its sbin tools in bin too)
            [ -e sbin ] || ln -s bin sbin

            # /etc/kubernetes is populated at runtime by just init
            mkdir -p etc/kubernetes/pki
          '' + pkgs.lib.optionalString runsPods ''

            # containerd config
            mkdir -p etc/containerd
            cp ${containerdConfig} etc/containerd/config.toml
            mkdir -p etc/containerd/certs.d/10.0.2.2:5000
            cp ${localRegistryHostsToml} etc/containerd/certs.d/10.0.2.2:5000/hosts.toml
            # written by tundra-prepare from the template, with the node's address
            mkdir -p etc/containerd/certs.d/localhost:30500

            # boot steps' files (node-common.dhall)
            mkdir -p etc/sysctl.d etc/tundra
            cp ${sysctlConfig} etc/sysctl.d/99-tundra.conf
            cp ${masqueradeRules} etc/tundra/masquerade.nft
            cp ${inClusterRegistryHostsToml} etc/tundra/registry-hosts.toml.in
            # copied into the kubelet's seccomp directory by tundra-prepare
            mkdir -p etc/tundra/seccomp
            cp ${polarRunnerSeccomp} etc/tundra/seccomp/polar-runner.json

            # CNI binaries
            mkdir -p opt/cni/bin
            for f in ${cniPlugins}/bin/*; do
              ln -sf "$f" opt/cni/bin/$(basename "$f")
            done

            # CNI config: written by tundra-prepare from the template, with the node's pod range
            mkdir -p etc/cni/net.d
            cp ${cniConfig} etc/tundra/10-tundra.conflist.in

            # kubelet config — kept outside /etc/kubernetes so the tundra-pki
            # volume mount doesn't shadow it
            mkdir -p etc/kubelet
            cp ${kubeletConfig} etc/kubelet/kubelet-config.yaml

            # The CoreDNS image, imported by the image-preload service, for the Deployment cluster-bootstrap applies:
            # on the single node itself, or on whichever of a cluster's workers it is scheduled
            mkdir -p var/lib/preload-images
            cp ${coreDNSImage} var/lib/preload-images/coredns.tar

            mkdir -p var/lib/kubelet run/containerd run/kubernetes lib/modules
          '' + pkgs.lib.optionalString runsControlPlane ''
            # the API server's audit policy (auditPolicy) and admission configuration (admissionConfig)
            mkdir -p etc/tundra
            cp ${auditPolicy} etc/tundra/audit-policy.yaml
            cp ${admissionConfig} etc/tundra/admission.yaml

            # ── Cluster bootstrap resources ────────────────────────────────────
            # Applied by the cluster-bootstrap service after apiserver is ready.
            mkdir -p var/lib/cluster-bootstrap var/lib/etcd
            cp ${kubeDNSServiceManifest} var/lib/cluster-bootstrap/kube-dns-service.yaml
            cp ${podSecurityExtras} var/lib/cluster-bootstrap/pod-security-extras.yaml
            cp ${systemNamespacesPolicies} var/lib/cluster-bootstrap/system-namespaces.yaml
            cp ${auditorRole} var/lib/cluster-bootstrap/auditor.yaml
            cp ${kubeNftpolicy}/share/kube-nftpolicy/rbac.yaml var/lib/cluster-bootstrap/kube-nftpolicy-rbac.yaml

            # ── CoreDNS, a Deployment ──────────────────────────────────────────
            # No static pod: a static pod is never seen by admission, and could hold no service account, so the single
            # node's ran with the administrator's key (Kubernetes STIG V-242397, V-274883).
            cp ${coreDNSClusterManifest} var/lib/cluster-bootstrap/coredns.json
          '' + pkgs.lib.optionalString (role == "single") ''

            # CoreDNS's DNS, to the host's resolver (node.dhall's boot steps)
            cp ${hostDnsRules} etc/tundra/host-dns.nft
          '' + ''

            touch etc/resolv.conf
            echo "u7s-node" > etc/hostname
          '';

          extraConfig = {
            # The node's state. Not /sys/fs/cgroup, /lib/modules or /run, which `just up` mounts (the cgroup filesystem,
            # the host's modules, a tmpfs): as image volumes each was also an anonymous volume, a new one at every
            # `podman run` and left behind by `podman rm`.
            Volumes = {
              "/etc/kubernetes"       = {};
            } // pkgs.lib.optionalAttrs runsPods {
              "/var/lib/kubelet"      = {};
              "/var/lib/containerd"   = {};
              "/opt/local-path-provisioner" = {};
            } // pkgs.lib.optionalAttrs runsControlPlane {
              "/var/lib/etcd"         = {};
              # The API server's audit log: 11 files of 100 MB at most (V-242462, V-242463).
              "/var/log/kubernetes/audit" = {};
            };
            Labels = {
              "org.opencontainers.image.description" = description;
              "org.opencontainers.image.version"     = k8sVersion;
            };
          };
        };

        nodeImage         = (mkNode { configNixPath = ./node.nix;          role = "single";        }).image;
        controlPlaneImage = (mkNode { configNixPath = ./control-plane.nix; role = "control-plane"; }).image;
        workerImage       = (mkNode { configNixPath = ./worker.nix;        role = "worker";        }).image;

        debugScript = pkgs.writeTextFile {
          name = "tundra-debug";
          executable = true;
          destination = "/usr/local/bin/tundra-debug";
          text = ''
            #!/usr/bin/env nu

            def section [title: string] {
              print $"\n(ansi green_bold)══ ($title) ══(ansi reset)"
            }

            def main [] {
              section "Interfaces & Addresses"
              ip addr show

              section "Routing Tables"
              ip route show table all

              section "ARP / Neighbor Table"
              ip neigh show

              section "iptables NAT PREROUTING"
              iptables -t nat -L PREROUTING -n -v

              section "iptables NAT POSTROUTING"
              iptables -t nat -L POSTROUTING -n -v

              section "nftables kube-proxy table"
              nft list table ip kube-proxy

              section "nftables pod masquerade table"
              nft list table ip tundra-masquerade

              section "nftables ruleset (nat table)"
              nft list table ip nat

              section "nftables ruleset (filter table)"
              nft list table ip filter

              section "Conntrack table (first 20)"
              conntrack -L 2>/dev/null | head -20

              section "Interface packet counters"
              cat /proc/net/dev

              section "Connectivity: apiserver (10.96.0.1:443)"
              curl --max-time 3 -sk https://10.96.0.1:443 | from json | get kind

              section "Connectivity: internet (1.1.1.1)"
              let result = (curl --max-time 3 -sI http://1.1.1.1 | lines | first)
              print $result

              section "Pod CIDR routes"
              ip route show | where ($it | str contains "10.244")

              section "Done"
            }
          '';
        };

        debugEtc = pkgs.runCommand "debug-etc" {} ''
          mkdir -p $out/etc
          echo "root:x:0:0:root:/root:/bin/sh" > $out/etc/passwd
          echo "root:x:0:" > $out/etc/group
          echo "root:!:19000:0:99999:7:::" > $out/etc/shadow
          mkdir -p $out/root
        '';

        # The image the node's works-tests run their pods from (tests/works.sh): a shell, socat to serve and connect,
        # getent to resolve names, and nothing else. Loaded into the node's containerd by `just check`, so no test pulls.
        testImage = pkgs.dockerTools.buildLayeredImage {
          name = "tundra-test";
          tag  = "latest";
          contents = [ bash pkgs.coreutils socat pkgs.getent ];
          extraCommands = ''
            mkdir -p bin
            ln -sf ${bash}/bin/bash bin/sh
          '';
          config.Entrypoint = [ "${bash}/bin/bash" ];
        };

        debugImage = pkgs.dockerTools.buildLayeredImage {
          name = "tundra-debug";
          tag  = "latest";
          contents = pkgs.lib.flatten [
            bash
            pkgs.nushell
            pkgs.vim
            pkgs.strace
            pkgs.tcpdump
            conntrack-tools
            iproute2
            iptables
            pkgs.nftables
            pkgs.iputils
            curl
            socat
            jq
            procps
            pkgs.cacert
            debugEtc
          ];
          extraCommands = ''
            mkdir -p usr/local/bin etc root
            cp ${debugScript}/usr/local/bin/tundra-debug usr/local/bin/tundra-debug
            mkdir -p etc/ssl/certs
            ln -sf ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt etc/ssl/certs/ca-certificates.crt
            # Replace absolute symlinks with relative ones to work around containerd 2.2.x bug
            # https://github.com/containerd/containerd/issues/12683
            for f in etc/passwd etc/group etc/shadow; do
              if [ -L "$f" ]; then
                target=$(readlink "$f")
                reltarget=$(echo "$target" | sed 's|^/|../../|')
                rm "$f"
                ln -sf "$reltarget" "$f"
              fi
            done
          '';
          config = {
            Cmd = [ "/usr/local/bin/tundra-debug" ];
            Entrypoint = [ "${pkgs.nushell}/bin/nu" ];
            Env = [
              "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
              "PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin"
            ];
          };
        };

        # The checks of a node against DISA's Kubernetes STIG (checks/): they read a running node's state through /proc,
        # run nothing in it, and change nothing. Its tests run as part of the build.
        rustSrc = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./checks ./pki ];
        };
        tundraCheck = pkgs.rustPlatform.buildRustPackage {
          pname = "tundra-check";
          version = "0.1.0";
          src = rustSrc;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "tundra-check" ];
          cargoTestFlags = [ "-p" "tundra-check" ];
          meta.mainProgram = "tundra-check";
        };
        # The cluster's PKI (pki/): its CAs, one per trust domain, each component's certificate (none in
        # system:masters), and the kubeconfigs that name them. Run in the control plane, where its CAs are.
        tundraPki = pkgs.rustPlatform.buildRustPackage {
          pname = "tundra-pki";
          version = "0.1.0";
          src = rustSrc;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "tundra-pki" ];
          cargoTestFlags = [ "-p" "tundra-pki" ];
          meta.mainProgram = "tundra-pki";
        };

      in {
        checks.tundra-check = tundraCheck;
        checks.tundra-pki = tundraPki;

        packages = {
          kubernetes  = kubernetes;
          e2e-test    = e2eTest;
          tundra-check   = tundraCheck;
          tundra-pki     = tundraPki;
          node-image          = nodeImage;
          control-plane-image = controlPlaneImage;
          worker-image        = workerImage;
          debug-image  = debugImage;
          test-image   = testImage;
          default     = nodeImage;
        };

        devShells.default = pkgs.mkShell {
          name = "tundra-dev";
          packages = [
            go
            # the Rust tools (checks/)
            pkgs.cargo
            pkgs.rustc
            pkgs.clippy
            pkgs.rustfmt
            pkgs.git
            pkgs.gnumake
            containerd
            cri-tools
            kubernetes-helm
            pkgs.kubectl
            pkgs.just
            openssl
            jq
            curl
            pkgs.skopeo
            pkgs.dhall-nix
            # cluster.sh reads cluster.dhall as JSON, and wires the nodes' network namespaces to the hub's bridge
            pkgs.dhall-json
            iproute2
            pkgs.nftables
            util-linux
          ];
          shellHook = ''
            echo "tundra dev shell"
            echo ""
            echo "  nix build .#node-image -o result-node-image   — build the single node's image"
            echo "  just load-node-image                          — load image into podman"
            echo "  just build-cluster-images                     — build and load a cluster's (control plane, worker)"
            echo "  just reset && just up && just init            — cycle the cluster"
            echo "  just kubeconfig                               — write kubeconfig"
            echo ""
            echo "  nix build .#kubernetes    — build K8s binaries only"
            echo "  nix build .#debug-image   — build debug image"
          '';
        };
      }
    );
}
