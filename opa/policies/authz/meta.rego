package authz

import rego.v1

# GET /v1/data/authz/registered_systems → list of registered system names (skips _template scaffolds)
# Named "registered_systems" to avoid conflicting with the authz.systems.* package namespace.
registered_systems := [s | some s; data.systems[s]; not startswith(s, "_")]

# GET /v1/data/authz/system_info → per-system school roles, system roles, and resources
system_info[s] := info if {
	some s
	data.systems[s]
	not startswith(s, "_")
	info := {
		"school_roles": [r | some r; data.systems[s].school_role_to_system[r]],
		"system_roles": {r |
			some school_role
			some r in data.systems[s].school_role_to_system[school_role]
		},
		"resources": [r | some r; data.systems[s].resources[r]],
		"role_map": {school_role: sys_roles |
			some school_role
			sys_roles := data.systems[s].school_role_to_system[school_role]
		},
	}
}

# GET /v1/data/authz/resource_matrix → flat rows for tabular display
resource_matrix[s] := rows if {
	some s
	data.systems[s]
	not startswith(s, "_")
	rows := [row |
		some resource_id, level
		some rule in data.systems[s].resources[resource_id][level]
		row := {
			"resource": resource_id,
			"action":   level,
			"roles":    rule.roles,
			"where":    object.get(rule, "where", {}),
		}
	]
}
