package authz

import rego.v1

default allow := false
default deny := false

sys     := input.resource.system
sysdata := data.systems[sys]
levels  := data.shared.levels

# Per-system deny veto — wins over every allow branch, including global_admin.
deny if {
    data.authz.systems[sys].deny
}

# Per-system extra allow hook (optional — missing package means no extra grant).
system_allow if {
    data.authz.systems[sys].allow
}

# School Role → System Roles mapping.
system_roles contains r if {
    some r in sysdata.school_role_to_system[input.user.school_role]
}

# A rule matches if the user has one of its roles and every where-condition passes.
rule_matches(rule) if {
    some r in rule.roles
    r in system_roles
    every attr, allowed in object.get(rule, "where", {}) {
        input.user[attr] in allowed
    }
}

# Check whether any resource rule at the requested level (or higher) matches.
rbac_allow if {
    some level, rules in sysdata.resources[input.resource.id]
    levels[level] >= levels[input.action]
    some rule in rules
    rule_matches(rule)
}

global_allow if {
    input.user.email in data.shared.global_admins
}

allow if {
    not deny
    rbac_allow
}

allow if {
    not deny
    system_allow
}

# Global admins respect per-system deny (Assumption: they do not bypass it).
allow if {
    not deny
    global_allow
}

# POST /v1/data/authz/permissions
# Delegates to the per-system permissions rule.
# Returns {} if the system does not define one — never undefined.
permissions := p if {
    p := data.authz.systems[sys].permissions
} else := {}

# reasons is a debug-only set — it never changes allow.
reasons contains "no matching rule for user/resource/action" if {
    not rbac_allow
    not system_allow
    not global_allow
}

reasons contains "denied by per-system policy" if {
    deny
}
