# host/kernel/module-key.nix
#
# Which key the machine's kernel signs its modules with (Polar's docs/plans/node-base/kernel.md, step 2): the module key
# Polar holds, which Polar's build runner shows the kernel's build alone, at the one place it is always found; or, for a
# build that is no image's to publish (Tundra's own tests), kbuild's throwaway key, made inside the build and gone with
# it. The place is fixed, so the kernel's derivation, which a person's signed grant names, is the same every build.
{ lib, ... }:
{
  options.tundra.host.moduleKey = lib.mkOption {
    type = lib.types.str;
    default = "/run/polar-given/secret";
    description = ''
      The module signing key's path in the kernel's build, which its config names as CONFIG_MODULE_SIG_KEY: Polar's
      held key where Polar's build runner shows it (the default), or "throwaway" for kbuild's own key. An image built
      anywhere else than in a Polar build pod given the key fails its kernel's build, so no image signed otherwise is
      made by mistake.
    '';
  };
}
