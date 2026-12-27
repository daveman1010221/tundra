# host/topology.jq
#
# A machine's topology is well formed (host/node.nix's tundra-topology, and checks.host-topology): a name a node may
# have (a DNS label, lower case), one of the roles, an index in range, and peers each with an index in range, an IPv4
# address, none the machine's own index, none twice.
def index: type == "number" and . == floor and . >= 1 and . <= 200;
def ipv4: type == "string"
  and test("^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$");
(.name | type == "string" and test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"))
and (.role | IN("single", "control-plane", "worker"))
and (.index | index)
and ((.peers // []) | type == "array")
and ([(.peers // [])[] | (.index | index) and (.address | ipv4)] | all)
and (.index as $own | [(.peers // [])[].index] | (index($own) == null) and (length == (unique | length)))
and ((.pool // null) == null
  or (.role == "worker" and (.pool | type == "string" and test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"))))
and ((.dedicated // null) == null or ((.dedicated | type == "boolean") and (.pool // null) != null))
