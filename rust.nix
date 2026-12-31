# rust.nix
#
# Tundra's Rust workspace (checks/, pki/), built crate by crate from its plans with cargo-nix-plans
# (github.com/daveman1010221/cargo-nix-plans): each program's build as Cargo would make it, recorded once and checked
# against Cargo's unit graph, then one derivation per crate, so a change to one crate rebuilds it and what depends on it.
# What Polar's build pods build with: a build's plan step records `plans`, checks them against `unitGraphs`
# (`planValidations`), and compares `inventory` with its base build's.
{ pkgs, lib, cargoNixPlans, system }:
let
  # Cargo's unit graph, which a plan is checked against, is nightly's.
  toolchain = pkgs.rust-bin.nightly.latest.default.override { extensions = [ "rust-src" "rust-std" ]; };
  # Each crate's build sees its own crates and what they read beside them: the checks read the cluster's policies.
  narrowing = cargoNixPlans.lib.narrow { inherit lib; root = ./.; place = ""; extras = [ ./policies ]; };
  debugSplit = cargoNixPlans.lib.debugSplit { inherit pkgs; };
  vendor = cargoNixPlans.lib.vendor { inherit pkgs lib; lockFile = ./Cargo.lock; gitOutputHashes = { }; };
  buildPlan = cargoNixPlans.lib.buildPlan {
    inherit pkgs lib toolchain narrowing debugSplit vendor;
    recorder = cargoNixPlans.packages.${system}.default;
    # The build ID a program's debug file is split by (debug-split.nix), and line tables worth keeping in it.
    settings = {
      CARGO_BUILD_RUSTFLAGS = "-C link-arg=-Wl,--build-id=0x${debugSplit.placeholder}";
      CARGO_PROFILE_RELEASE_DEBUG = "line-tables-only";
      CARGO_PROFILE_RELEASE_STRIP = "none";
    };
    tools = [ ];
  };
  program = name:
    let args = narrowing.narrow { cargoExtraArgs = "-p ${name} --bin ${name} --locked"; };
    in buildPlan.package {
      inherit name;
      crates = narrowing.built args;
      cargoArgs = args.cargoExtraArgs;
      version = (builtins.fromTOML (builtins.readFile ./${if name == "tundra-pki" then "pki" else "checks"}/Cargo.toml)).package.version;
    };
  programs = {
    tundra-check = program "tundra-check";
    tundra-pki = program "tundra-pki";
  };
  # What a later build's plan step takes from Polar's registry by digest, as Polar's are: a linkFarm is not, unless so.
  substitutable = d: d.overrideAttrs { allowSubstitutes = true; preferLocalBuild = false; };
  each = f: lib.mapAttrsToList (name: p: { inherit name; path = f p; }) programs;
in
{
  inherit programs;
  plans = substitutable (pkgs.linkFarm "tundra-plans" (each (p: p.recorded)));
  planValidations = pkgs.linkFarm "tundra-plan-validations" (each (p: p.validated));
  unitGraphs = substitutable (pkgs.linkFarm "tundra-unit-graphs" (each (p: p.validated.unitGraph)));
  inventory = substitutable (pkgs.writeText "tundra-inventory.json"
    (builtins.toJSON (lib.mapAttrs (_: p: p.inventory) programs)));
}
