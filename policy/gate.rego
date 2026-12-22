package lab.gate

default allow = false

allow if count(deny) == 0

ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

deny contains "no verified build-identity evidence" if {
  count(ev("build-identity")) == 0
}

deny contains "build-identity belongs to different content" if {
  some e in ev("build-identity")
  e.predicate.tree != input.expected_tree
}

deny contains "no verified unit-test evidence" if {
  count(ev("unit-test")) == 0
}
