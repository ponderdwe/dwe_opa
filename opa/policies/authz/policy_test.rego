package authz_test

import data.authz

import rego.v1

# ─── Fixtures ────────────────────────────────────────────────────────────────
# Tests run against the sample data files in opa/data/ (passed via opa test).
# data.systems.example_system  ← opa/data/systems/example_system/data.json
# data.shared                  ← opa/data/shared/data.json

_principal := {
    "email":       "alice@example.org",
    "school_role": "Principal",
    "school":      "school-a",
    "gradespan":   "K-5",
    "region":      "west",
    "team":        "curriculum",
}

_teacher := {
    "email":       "bob@example.org",
    "school_role": "Teacher",
    "school":      "school-a",
    "gradespan":   "K-5",
    "region":      "west",
    "team":        "curriculum",
}

_read_reports := {"action": "read", "resource": {"system": "example_system", "id": "reports"}}
_edit_reports := {"action": "edit", "resource": {"system": "example_system", "id": "reports"}}
_read_district := {"action": "read", "resource": {"system": "example_system", "id": "district-reports"}}
_edit_district := {"action": "edit", "resource": {"system": "example_system", "id": "district-reports"}}

# ─── RBAC allow ───────────────────────────────────────────────────────────────

test_principal_can_read_reports if {
    authz.allow with input as object.union({"user": _principal}, _read_reports)
}

test_teacher_can_read_reports if {
    authz.allow with input as object.union({"user": _teacher}, _read_reports)
}

test_principal_can_edit_reports if {
    authz.allow with input as object.union({"user": _principal}, _edit_reports)
}

test_teacher_cannot_edit_reports if {
    not authz.allow with input as object.union({"user": _teacher}, _edit_reports)
}

# ─── Unknown system / resource / role → deny ─────────────────────────────────

test_unknown_system_deny if {
    not authz.allow with input as {
        "user":     _principal,
        "action":   "read",
        "resource": {"system": "ghost_system", "id": "anything"},
    }
}

test_unknown_resource_deny if {
    not authz.allow with input as {
        "user":     _principal,
        "action":   "read",
        "resource": {"system": "example_system", "id": "nonexistent"},
    }
}

test_unknown_role_deny if {
    not authz.allow with input as {
        "user":     object.union(_principal, {"school_role": "Substitute"}),
        "action":   "read",
        "resource": {"system": "example_system", "id": "reports"},
    }
}

# ─── where condition ─────────────────────────────────────────────────────────

test_where_pass_west_region if {
    authz.allow with input as object.union({"user": _principal}, _read_district)
}

test_where_fail_north_region if {
    not authz.allow with input as {
        "user":     object.union(_principal, {"region": "north"}),
        "action":   "read",
        "resource": {"system": "example_system", "id": "district-reports"},
    }
}

test_where_edit_pass_west if {
    authz.allow with input as object.union({"user": _principal}, _edit_district)
}

test_where_edit_fail_east if {
    not authz.allow with input as {
        "user":     object.union(_principal, {"region": "east"}),
        "action":   "edit",
        "resource": {"system": "example_system", "id": "district-reports"},
    }
}

# ─── Level hierarchy: a higher-level rule grants lower levels ─────────────────

test_edit_level_covers_read if {
    # edit-only-resource has only an edit rule; a Principal (editor) should still read.
    authz.allow with input as {
        "user":     _principal,
        "action":   "read",
        "resource": {"system": "example_system", "id": "edit-only-resource"},
    }
}

# ─── Per-system deny overrides rbac_allow ────────────────────────────────────

test_per_system_deny_overrides_rbac if {
    not authz.allow with input as object.union({"user": _principal}, _read_reports)
        with data.authz.systems.example_system.deny as true
}

test_per_system_deny_overrides_global_admin if {
    not authz.allow with input as {
        "user":     object.union(_principal, {"email": "admin@example.org"}),
        "action":   "read",
        "resource": {"system": "example_system", "id": "reports"},
    }
        with data.shared.global_admins as ["admin@example.org"]
        with data.authz.systems.example_system.deny as true
}

test_reasons_contains_deny_message if {
    r := authz.reasons with input as object.union({"user": _principal}, _read_reports)
        with data.authz.systems.example_system.deny as true
    "denied by per-system policy" in r
}

# ─── Global admin allow ───────────────────────────────────────────────────────

test_global_admin_allow if {
    authz.allow with input as {
        "user":     object.union(_principal, {"email": "super@example.org", "school_role": "Nobody"}),
        "action":   "admin",
        "resource": {"system": "example_system", "id": "reports"},
    }
        with data.shared.global_admins as ["super@example.org"]
}
