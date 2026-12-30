package authz.systems.example_system

import rego.v1

# Optional per-system hooks, read by the shared engine in ../../policy.rego.
# With none defined, access is decided by the shared RBAC engine alone.
#
# Veto: wins over every allow, including global admins.
# deny if {
#     input.action == "admin"
#     input.user.team != "operations"
# }
#
# Extra grant, on top of shared RBAC.
# allow if {
#     input.action == "read"
#     input.resource.id == "public-reports"
# }
#
# Custom response for POST /v1/data/authz/permissions.
# permissions := {"can_export": true}
