-- tests/cluster.dhall
--
-- The throwaway cluster `just check-cluster` builds, checks and removes: a control plane and two workers with no
-- taints, so that the works-tests can put a server on one worker and its client on the other. Its own name and port,
-- so it runs beside u7c and u7s and touches neither.

let Role = < ControlPlane | Worker >

let Effect = < NoSchedule | PreferNoSchedule | NoExecute >

let Taint = { key : Text, value : Text, effect : Effect }

let Labels = List { mapKey : Text, mapValue : Text }

let node =
      \(name : Text) ->
      \(role : Role) ->
        { name, role, labels = [] : Labels, taints = [] : List Taint }

in  { name = "u7t"
    , apiserverPort = 7543
    , nodes = [ node "cp" Role.ControlPlane, node "w1" Role.Worker, node "w2" Role.Worker ]
    }
