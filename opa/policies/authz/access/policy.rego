package authz.access

import rego.v1

# Access policy for apps that use dwe-portal-access (the DWE Portal, Track): feature permissions
# and page-level record access. Everything arrives in `input`, sent by the app's package with each
# query; the policy reads no `data`, so OPA holds no people and no app publishes a bundle.
#
# Endpoints: POST /v1/data/authz/access/{permissions,allow,hidden,revision}
#
# Input, every query:
#   system     the app's system name, e.g. "dwe_portal" or "track"
#   subject    {key, roles: [role], attributes: {name: [value]}, is_superuser}
#              `key` is the app's person key (portal: email, Track: employee_id).
#
# permissions (at refresh):
#   declared            [permission]                  every permission the app declares
#   grants              {role: [permission]}          the app's role grants
#   conditional_grants  [{permission, conditions: {name: [value]}, roles: [role]}]
#
# allow and hidden (record checks):
#   today        "YYYY-MM-DD", the app's date
#   subject.permissions  [permission], the person's stored permissions
#   record_type  {view, edit, manage}                 the type's permission names
#   allow:   action "view" | "edit", record {key, rules: [rule]}
#   hidden:  records [{key, rules: [rule]}]
#   rule:    {level: "view" | "edit", conditions: {name: [value]}, person, expires_on}
#            A group rule has conditions and no person; a person rule has a person and no
#            conditions. `expires_on` is the rule's last day, or null.

# The policy's version, shown on the apps' OPA status screen. Bump it on every change.
revision := 1

subject := input.subject

# A person's facts: their attributes, plus their roles as the attribute `role`.
facts(name) := {v | some v in subject.roles} if name == "role"

facts(name) := {v | some v in object.get(subject, ["attributes", name], [])} if name != "role"

# Conditions hold when, for every attribute, the person has at least one of its values.
# No conditions never hold, so a malformed group rule matches nobody.
conditions_hold(conditions) if {
	count(conditions) > 0
	every name, values in conditions {
		some v in values
		v in facts(name)
	}
}

# ── Feature permissions ──────────────────────────────────────────────────────

declared := {p | some p in input.declared}

role_grants := {p |
	some role in subject.roles
	some p in object.get(input.grants, role, [])
}

conditional_grants := {g.permission |
	some g in object.get(input, "conditional_grants", [])
	role_allowed(g)
	conditions_hold(g.conditions)
}

role_allowed(g) if count(object.get(g, "roles", [])) == 0

role_allowed(g) if {
	some role in g.roles
	role in subject.roles
}

# A superuser has every declared permission; anyone else has their roles' grants plus the
# conditional grants they match, limited to declared permissions.
permissions := declared if subject.is_superuser

permissions := (role_grants | conditional_grants) & declared if not subject.is_superuser

# ── Record access ────────────────────────────────────────────────────────────

held := {p | some p in object.get(subject, "permissions", [])}

has(permission) if permission in held

bypass if subject.is_superuser

bypass if has(input.record_type.manage)

at_level(rules, level) := [r | some r in rules; r.level == level]

# The last day is inclusive.
expired(r) if {
	r.expires_on != null
	r.expires_on < input.today
}

matches(r) if {
	object.get(r, "person", null) == null
	conditions_hold(r.conditions)
	not expired(r)
}

matches(r) if {
	r.person != null
	r.person == subject.key
	not expired(r)
}

# A level with any rule, expired ones included, is restricted: the person must match one.
# A level with no rules is open to everyone with the type's permission.
level_open(rules, level) if count(at_level(rules, level)) == 0

level_open(rules, level) if {
	some r in at_level(rules, level)
	matches(r)
}

can_edit(_) if bypass

can_edit(rules) if {
	has(input.record_type.edit)
	level_open(rules, "edit")
}

can_view(rules) if can_edit(rules)

can_view(rules) if {
	has(input.record_type.view)
	level_open(rules, "view")
}

can(rules, "view") if can_view(rules)

can(rules, "edit") if can_edit(rules)

# ── Decisions ────────────────────────────────────────────────────────────────

# {allowed: true}, or {allowed: false, denial} saying what is missing (see `denial`).
allow := {"allowed": true} if can(input.record.rules, input.action)

allow := {"allowed": false, "denial": denial(input.record.rules, input.action)} if {
	input.action in {"view", "edit"}
	not can(input.record.rules, input.action)
}

# Why a level was denied:
#   permission  the type's permission for the level, if the person lacks it (rules don't matter)
#   rules       each rule at the level, by its index in record.rules:
#               a group rule with `missing`, the conditions whose values the person has none of;
#               a person rule with `expired`, true when it names the person but has ended.
denial(_, level) := {"level": level, "permission": input.record_type[level], "rules": []} if {
	not has(input.record_type[level])
}

denial(rules, level) := {"level": level, "permission": null, "rules": details} if {
	has(input.record_type[level])
	details := [d |
		some i, r in rules
		r.level == level
		d := rule_detail(i, r)
	]
}

rule_detail(i, r) := {"index": i, "missing": missing(r.conditions)} if object.get(r, "person", null) == null

rule_detail(i, r) := {"index": i, "expired": r.person == subject.key} if r.person != null

missing(conditions) := {name: values |
	some name, values in conditions
	not has_any(name, values)
}

has_any(name, values) if {
	some v in values
	v in facts(name)
}

# The keys of the given records, all of one type, that this person can't view.
hidden := {rec.key |
	some rec in input.records
	not can_view(rec.rules)
}
