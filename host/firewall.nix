# host/firewall.nix
#
# The machine's firewall, in nftables' IPv4 family. Its kernel has no IPv6 (host/kernel), so no `inet` family, which
# NixOS's own nftables firewall writes its table in; and nothing here goes through iptables, which NixOS's default
# firewall does and which the kernel does not build. So NixOS's firewall is off, and this renders its options, as every
# module of the machine declares them (Tundra's, Polar's), into `table ip tundra-fw`: NixOS's nftables firewall
# (nixos/modules/services/networking/firewall-nftables.nix, in the host's nixpkgs), rule for rule, less its IPv6 lines
# and its forward chain, which NixOS writes only when asked (filterForward) and nothing here asks.
{ config, lib, ... }:
let
  cfg = config.networking.firewall;
  ifaceSet = lib.concatStringsSep ", " (map (x: ''"${x}"'') cfg.trustedInterfaces);
  pingLimit = lib.optionalString (cfg.pingLimit != null) "limit rate ${cfg.pingLimit}";
  portsToNftSet = ports: portRanges: lib.concatStringsSep ", " (
    map toString ports ++ map (x: "${toString x.from}-${toString x.to}") portRanges);
in
{
  networking.firewall.enable = false;
  # The loopback, trusted as NixOS's firewall trusts it, but only while it is on (firewall.nix sets this under
  # `cfg.enable`): untrusted, a new connection on it is refused, a lookup sent to systemd-resolved's stub among them.
  networking.firewall.trustedInterfaces = [ "lo" ];
  networking.nftables.enable = true;
  networking.nftables.tables."tundra-fw" = {
    family = "ip";
    content = ''
      set temp-ports {
        comment "Temporarily opened ports"
        type inet_proto . inet_service
        flags interval
        auto-merge
      }
      ${lib.optionalString (cfg.checkReversePath != false) ''
        chain rpfilter {
          type filter hook prerouting priority mangle + 10; policy drop;
          udp sport . udp dport { 67 . 68, 68 . 67 } accept comment "DHCPv4 client/server"
          fib saddr . mark ${lib.optionalString (cfg.checkReversePath != "loose") ". iif"} oif exists accept
          jump rpfilter-allow
          ${lib.optionalString cfg.logReversePathDrops ''log level info prefix "rpfilter drop: "''}
        }
      ''}
      chain rpfilter-allow {
        ${cfg.extraReversePathFilterRules}
      }
      chain input {
        type filter hook input priority filter; policy drop;
        ${lib.optionalString (ifaceSet != "") ''iifname { ${ifaceSet} } accept comment "trusted interfaces"''}
        ct state vmap {
          invalid : drop,
          established : accept,
          related : accept,
          new : jump input-allow,
          untracked: jump input-allow,
        }
        ${lib.optionalString cfg.logRefusedConnections ''
          tcp flags syn / fin,syn,rst,ack log level info prefix "refused connection: "
        ''}
        ${lib.optionalString (cfg.logRefusedPackets && !cfg.logRefusedUnicastsOnly) ''
          pkttype broadcast log level info prefix "refused broadcast: "
          pkttype multicast log level info prefix "refused multicast: "
        ''}
        ${lib.optionalString cfg.logRefusedPackets ''pkttype host log level info prefix "refused packet: "''}
        ${lib.optionalString cfg.rejectPackets ''
          meta l4proto tcp reject with tcp reset
          reject
        ''}
      }
      chain input-allow {
        ${lib.concatStrings (lib.mapAttrsToList (iface: c:
          let
            ifaceExpr = lib.optionalString (iface != "default") "iifname ${iface}";
            tcpSet = portsToNftSet c.allowedTCPPorts c.allowedTCPPortRanges;
            udpSet = portsToNftSet c.allowedUDPPorts c.allowedUDPPortRanges;
          in ''
            ${lib.optionalString (tcpSet != "") "${ifaceExpr} tcp dport { ${tcpSet} } accept"}
            ${lib.optionalString (udpSet != "") "${ifaceExpr} udp dport { ${udpSet} } accept"}
          '') cfg.allInterfaces)}
        meta l4proto . th dport @temp-ports accept
        ${lib.optionalString cfg.allowPing ''icmp type echo-request ${pingLimit} accept comment "allow ping"''}
        ${cfg.extraInputRules}
      }
    '';
  };
}
