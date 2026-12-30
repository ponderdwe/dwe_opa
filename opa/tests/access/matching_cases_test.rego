package access_matching_cases_test

import rego.v1

# Runs the shared matching cases (matching_cases.json, loaded at data.access) against authz.access.
# The same file is run by dwe-portal-access against its Python matcher; keep the copies identical.

cases := data.access.cases

test_cases_loaded if count(cases) > 0

test_matching_cases if {
	failures := [c.name | some c in cases; not case_ok(c)]
	print("failing cases:", failures)
	count(failures) == 0
}

case_ok(c) if {
	c.kind == "permissions"
	got := data.authz.access.permissions with input as {
		"system": "test",
		"subject": c.subject,
		"declared": c.declared,
		"grants": c.grants,
		"conditional_grants": c.conditional_grants,
	}
	got == {p | some p in c.expect}
}

case_ok(c) if {
	c.kind == "record"
	every action in ["view", "edit"] {
		got := data.authz.access.allow.allowed with input as record_input(c, action)
		got == c.expect[action]
	}
	hidden := data.authz.access.hidden with input as object.union(base(c), {"records": [{"key": "r", "rules": c.rules}]})
	hidden == expected_hidden(c)
}

base(c) := {"system": "test", "today": c.today, "subject": c.subject, "record_type": c.record_type}

record_input(c, action) := object.union(base(c), {"action": action, "record": {"key": "r", "rules": c.rules}})

expected_hidden(c) := set() if c.expect.view

expected_hidden(c) := {"r"} if not c.expect.view
