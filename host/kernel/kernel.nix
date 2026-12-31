# The Azure machine's kernel: the maintainer's shared custom-kernel.nix (/etc/nixos/flakes/kernel/custom-kernel.nix, at
# 1b90690), copied and made a function of its configuration (azure.config here) in place of a host's overlay, so the
# image is its own and nothing in a developer's machine moves beneath it (Polar's docs/plans/node-base.md, part 3.2).
# What it does is theirs, unchanged: a clang-built kernel from a whole .config, used as it is, its modules signed by
# kbuild with the key the config's MODULE_SIG_KEY names, in place of nixpkgs' kmodigest.
#
# `moduleKey`, the key its modules are signed with, as CONFIG_MODULE_SIG_KEY names it (host/kernel/module-key.nix): a
# path, Polar's held key where Polar's build runner shows it (Polar's docs/plans/node-base/kernel.md, step 2); or
# "throwaway", kbuild's own key, made inside the build and gone with it; or none, the config's own. The config is
# rewritten at evaluation (builtins.toFile, no derivation), so nixpkgs reads it with nothing imported from a build.
{ pkgs, configfile, moduleKey ? null }:


let
  lib = pkgs.lib;
  llvm = pkgs.llvmPackages;

  # Source, version and upstream patches (bridge-stp-helper,
  # request-key-helper, ...) come from the nixpkgs kernel we track.
  base = pkgs.linuxKernel.kernels.${"linux_7_3"};

  # nixpkgs replaces kbuild's module signing with kmodigest by passing
  # cmd_sign= on the make command line. Drop it so kbuild signs with the key
  # named by CONFIG_MODULE_SIG_KEY in our .config.
  dropKmodigest = lib.filter (f: !(lib.hasPrefix "cmd_sign=" f));

  # nixpkgs' postInstall concatenates the per-module kmodigest certificates
  # into modules.cer. kbuild signing produces none, so leave an empty
  # modules.cer for the module aggregator instead.
  kmodigestCat = "sed 's/$/\\.cer/' modules.order | xargs -d'\\n' cat > modules.cer";
  kmodigestRm = "sed 's/$/\\.cer/' modules.order | xargs -d'\\n' rm";

  # The kept-files list in nixpkgs' postInstall, and the same list with the signing certificate.
  keepConfig = "  \"$buildRoot/.config\"\n";
  keepConfigAndCert = keepConfig + "  \"$buildRoot/certs/signing_key.x509\"\n";

  # What NixOS modules ask of a kernel (kernel.features): a stock nixpkgs kernel declares these, and
  # linuxManualConfig leaves them empty, so they are read from the config itself. graphics.nix asserts
  # ia32Emulation for hardware.graphics.enable32Bit; the iptables firewall reads netfilterRPFilter.
  keyPath = if moduleKey == "throwaway" then "certs/signing_key.pem" else moduleKey;
  keyLine = line:
    if lib.hasPrefix "CONFIG_MODULE_SIG_KEY=" line then "CONFIG_MODULE_SIG_KEY=\"${keyPath}\"" else line;
  myConfig =
    if moduleKey == null then configfile
    else builtins.toFile "azure-kernel.config"
      (lib.concatMapStringsSep "\n" keyLine (lib.splitString "\n" (builtins.readFile configfile)));
  configText = builtins.readFile myConfig;
  builds = sym: lib.any (v: lib.hasInfix "\nCONFIG_${sym}=${v}\n" configText) [ "y" "m" ];

  # Used verbatim: no generate-config.pl, no common-config.nix.
  manual = pkgs.linuxManualConfig {
    inherit (base) src version modDirVersion kernelPatches;
    configfile = myConfig;
    # nixpkgs reads a config (for whether the kernel has modules) only from a Nix path or where this is set; ours, a
    # file builtins.toFile made at evaluation, is a store path's string, read with nothing built, so it is set for it.
    # Nix's own allow-import-from-derivation stays off: no derivation is built to evaluate this.
    allowImportFromDerivation = moduleKey != null;
    features = {
      ia32Emulation = builds "IA32_EMULATION";
      efiBootStub = builds "EFI_STUB";
      netfilterRPFilter = builds "IP_NF_MATCH_RPFILTER";
    };
    stdenv = llvm.stdenv;
    extraMakeFlags = [
      "LLVM=1"
      "LLVM_IAS=1"
      "LD=${llvm.lld}/bin/ld.lld"
      "AR=${llvm.llvm}/bin/llvm-ar"
      "NM=${llvm.llvm}/bin/llvm-nm"
      "OBJCOPY=${llvm.llvm}/bin/llvm-objcopy"
      "OBJDUMP=${llvm.llvm}/bin/llvm-objdump"
      "STRIP=${llvm.llvm}/bin/llvm-strip"
      "READELF=${llvm.llvm}/bin/llvm-readelf"
      # LLVM=1 makes kbuild link host programs with -fuse-ld=lld, bypassing
      # Nix's ld wrapper: sign-file, objtool etc. would get no RUNPATH.
      "HOSTLDFLAGS=-fuse-ld=bfd"
    ];
  };

  hardenedKernel = manual.overrideAttrs (old: {
    makeFlags = dropKmodigest old.makeFlags;

    # Two changes to nixpkgs' postInstall. The kmodigest step goes (above). And the dev output keeps the signing
    # certificate, certs/signing_key.x509: kbuild's modules_install signs an out-of-tree module (NVIDIA's) with
    # CONFIG_MODULE_SIG_KEY and that certificate, and without it sign-file fails, which kbuild does not treat as
    # fatal, so the module installs unsigned. The certificate is public; the kernel embeds it.
    postInstall =
      if lib.hasInfix kmodigestCat old.postInstall && lib.hasInfix kmodigestRm old.postInstall
         && lib.hasInfix keepConfig old.postInstall then
        lib.replaceStrings [ kmodigestCat kmodigestRm keepConfig ] [ ": > modules.cer" ":" keepConfigAndCert ]
          old.postInstall
      else
        throw "custom-kernel.nix: nixpkgs' kernel postInstall no longer matches what this overlay changes (the kmodigest step, the kept .config); revisit it";

    # Out-of-tree modules build with these flags too.
    passthru = old.passthru // {
      commonMakeFlags = dropKmodigest old.passthru.commonMakeFlags;
      # Every module this kernel loads must carry a signature by the host's key (MODULE_SIG_FORCE);
      # flakes/modules/kernel-module-signatures.nix checks it for the whole system.
      signsWithHostKey = true;
    };
  });
  # nixpkgs' module aggregation (the system's modules tree) merges each out-of-tree module's kmodigest certificate,
  # <module>.ko.cer, into modules.cer. Modules signed by kbuild with the host's key have none, so for NVIDIA's the
  # merge's cat fails the build. The merge goes; modules.cer stays the kernel's (empty, above).
  mergeExternalCerts = "| xargs -d'\\n' cat >> modules.cer";
in
pkgs.linuxPackagesFor hardenedKernel
