# Puts the custodian's Go client (github.com/daveman1010221/custodian/go) into a Kubernetes tree as a vendored module,
# as `go mod vendor` would: its packages under vendor/, a requirement in go.mod, and its entry in vendor/modules.txt.
# Its one dependency, google.golang.org/protobuf, Kubernetes vendors already, with every package the client uses.
#   vendor-custodian.sh <custodian source> <version>
set -euo pipefail
source=$1
version=$2
module=github.com/daveman1010221/custodian/go
dest=vendor/$module
mkdir -p "$dest/custodianpb"
install -m644 "$source/go/client.go" "$dest/"
install -m644 "$source"/go/custodianpb/*.go "$dest/custodianpb/"
install -m644 "$source/LICENSE" "$dest/"
# The requirement, in go.mod's first require block.
sed -i "0,/^require (/s||require (\n\t$module $version|" go.mod
cat >> vendor/modules.txt <<MODULES
# $module $version
## explicit; go 1.24
$module
$module/custodianpb
MODULES
