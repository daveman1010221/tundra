#!/usr/bin/env bash
# Makes azure.config and azure.defconfig from whitey.defconfig and azure.fragment, in the kernel derivation's own build
# environment and with its own toolchain flags (its clang, ld.lld, llvm tools, pahole), so that what Kconfig finds of
# the toolchain is what the build finds: made anywhere else, it found no pahole and quietly dropped DEBUG_INFO_BTF and
# what rests on it, and an lld of another version dropped full LTO. Then checks that every line of the fragment holds.
# Against nixpkgs-host, the machine's own nixpkgs, which the image builds its kernel from.
# Run from Tundra's root: host/kernel/make-config.sh
set -euo pipefail
root=$(pwd)
here=$root/host/kernel
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
kernel="let p = (builtins.getFlake \"$root\").inputs.nixpkgs-host.legacyPackages.x86_64-linux; in
  (import $here/kernel.nix { pkgs = p; configfile = $here/azure.config; }).kernel"
src=$(nix build --impure --no-link --print-out-paths --expr "
  let p = (builtins.getFlake \"$root\").inputs.nixpkgs-host.legacyPackages.x86_64-linux; k = p.linux_7_3;
      patches = p.lib.concatMapStringsSep \" \" (x: \"\${x.patch}\") k.kernelPatches; in
  p.runCommand \"linux-src-patched\" { nativeBuildInputs = [ p.patch ]; } ''
    tar -xf \${k.src}; cd linux-*; for f in \${patches}; do patch -p1 < \$f; done; mkdir -p \$out; cp -r . \$out
  ''")
flags=$(nix eval --impure --raw --expr "let k = $kernel; in builtins.concatStringsSep \" \" (builtins.filter
  (f: builtins.match
    \"(LLVM|LLVM_IAS|LD|AR|NM|OBJCOPY|OBJDUMP|STRIP|READELF|HOSTLDFLAGS|CC|HOSTCC|HOSTCXX|ARCH)=.*\" f != null)
  k.makeFlags)")
cat "$here/whitey.defconfig" "$here/azure.fragment" > "$work/.config"
# The build's environment alone: nothing of this machine's own toolchains (its rustc, its profiles) on the path.
nix develop --impure --expr "$kernel" -c bash -c "
  export PATH=\$(echo \$PATH | tr ':' '\n' \\
    | grep -v -E 'current-system|rust|cargo|\.nix-profile|/etc/profiles|/home/' | paste -sd:)
  make -s -C $src O=$work $flags olddefconfig 2>/dev/null
  make -s -C $src O=$work $flags savedefconfig"
cp "$work/.config" "$here/azure.config"
cp "$work/defconfig" "$here/azure.defconfig"
python3 -I - "$here/azure.config" "$here/azure.fragment" <<'PY'
import re, sys
cfg = {}
for l in open(sys.argv[1]):
    if m := re.match(r'(CONFIG_\w+)=(.*)', l): cfg[m[1]] = m[2]
    if m := re.match(r'# (CONFIG_\w+) is not set', l): cfg[m[1]] = 'n'
bad = []
for l in open(sys.argv[2]):
    if (m := re.match(r'(CONFIG_\w+)=(.*)', l)) and cfg.get(m[1], 'n') != m[2]: bad.append(m[1])
    if (m := re.match(r'# (CONFIG_\w+) is not set', l)) and cfg.get(m[1], 'n') != 'n': bad.append(m[1])
if bad: sys.exit("these lines of the fragment do not hold: " + " ".join(bad))
print("azure.config made; every line of the fragment holds")
PY
