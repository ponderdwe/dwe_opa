package system.authz

import rego.v1

# API lock-down — loaded as a local file on the VM, NOT in any bundle.
# Deny everything by default; only allow health checks and authz queries
# from known clients.

default allow := false

# Health check — no auth required (used by load-balancer probes).
allow if {
    input.method == "GET"
    input.path == ["health"]
}

# Authorization query and metadata reads — Bearer token required.
allow if {
    input.method in {"POST", "GET"}
    input.path[0] == "v1"
    input.path[1] == "data"
    input.path[2] == "authz"
    input.identity in data.system.client_tokens
}

# Explicitly block policy/data writes — these must come only via signed bundles.
# PUT/PATCH/DELETE on /v1/policies and /v1/data are denied by the default above,
# but we document them here for clarity.
deny_write if {
    input.method in {"PUT", "PATCH", "DELETE"}
    input.path[0] == "v1"
    input.path[1] in {"policies", "data"}
}
