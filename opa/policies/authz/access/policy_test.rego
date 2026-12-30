package authz.access_test

import rego.v1

import data.authz.access

# Matching itself is covered by the shared cases (opa/tests/access/matching_cases.json).
# These tests cover what the cases don't: denial details, lists and the input contract.

page := {"view": "page:view", "edit": "page:edit", "manage": "page:manage"}

teacher := {
	"key": "E1",
	"roles": ["teacher"],
	"attributes": {"uncommon_role": ["10"], "gradespan": ["MS"]},
	"is_superuser": false,
	"permissions": ["page:view"],
}

record_query(subject, action, rules) := {
	"system": "track",
	"today": "2027-01-15",
	"subject": subject,
	"record_type": page,
	"action": action,
	"record": {"key": "p1", "rules": rules},
}

# ── A denial says what is missing ────────────────────────────────────────────

test_denial_lists_missing_conditions if {
	rules := [{"level": "view", "conditions": {"uncommon_role": ["10"], "gradespan": ["HS"]}, "person": null, "expires_on": null}]
	answer := access.allow with input as record_query(teacher, "view", rules)
	answer == {"allowed": false, "denial": {
		"level": "view",
		"permission": null,
		"rules": [{"index": 0, "missing": {"gradespan": ["HS"]}}],
	}}
}

test_denial_lists_only_rules_at_the_level if {
	rules := [
		{"level": "edit", "conditions": {}, "person": "E9", "expires_on": null},
		{"level": "view", "conditions": {"school": ["104"]}, "person": null, "expires_on": null},
		{"level": "view", "conditions": {}, "person": "E2", "expires_on": null},
	]
	answer := access.allow with input as record_query(teacher, "view", rules)
	answer.denial.rules == [
		{"index": 1, "missing": {"school": ["104"]}},
		{"index": 2, "expired": false},
	]
}

test_denial_marks_their_own_expired_rule if {
	rules := [{"level": "view", "conditions": {}, "person": "E1", "expires_on": "2027-01-14"}]
	answer := access.allow with input as record_query(teacher, "view", rules)
	answer.denial.rules == [{"index": 0, "expired": true}]
}

test_denial_names_the_missing_permission if {
	no_edit := object.union(teacher, {"permissions": ["page:view"]})
	answer := access.allow with input as record_query(no_edit, "edit", [])
	answer == {"allowed": false, "denial": {"level": "edit", "permission": "page:edit", "rules": []}}
}

test_allowed_has_no_denial if {
	access.allow == {"allowed": true} with input as record_query(teacher, "view", [])
}

test_unknown_action_is_undefined if {
	not access.allow with input as record_query(teacher, "delete", [])
}

# ── Lists ────────────────────────────────────────────────────────────────────

test_hidden_answers_a_list_at_once if {
	q := {
		"system": "dwe_portal",
		"today": "2027-01-15",
		"subject": teacher,
		"record_type": page,
		"records": [
			{"key": "open", "rules": [{"level": "edit", "conditions": {}, "person": "E2", "expires_on": null}]},
			{"key": "mine", "rules": [{"level": "view", "conditions": {"uncommon_role": ["10"]}, "person": null, "expires_on": null}]},
			{"key": "theirs", "rules": [{"level": "view", "conditions": {}, "person": "E2", "expires_on": null}]},
			{"key": "high_school", "rules": [{"level": "view", "conditions": {"gradespan": ["HS"]}, "person": null, "expires_on": null}]},
		],
	}
	access.hidden == {"theirs", "high_school"} with input as q
}

test_hidden_is_empty_for_a_manager if {
	manager := object.union(teacher, {"permissions": ["page:manage"]})
	q := {
		"system": "dwe_portal",
		"today": "2027-01-15",
		"subject": manager,
		"record_type": page,
		"records": [{"key": "theirs", "rules": [{"level": "view", "conditions": {}, "person": "E2", "expires_on": null}]}],
	}
	access.hidden == set() with input as q
}

# ── Input contract ───────────────────────────────────────────────────────────

# Nothing in `data` is read: an app's old system data changes no answer.
test_ignores_data if {
	rules := [{"level": "view", "conditions": {}, "person": "E2", "expires_on": null}]
	answer := access.allow with input as record_query(teacher, "view", rules)
		with data.systems as {"track": {"rules": [], "grants": {"teacher": ["page:manage"]}}}
	answer.allowed == false
}

test_permissions_without_conditional_grants if {
	q := {
		"system": "track",
		"subject": {"key": "E1", "roles": ["esoy:admin"], "attributes": {}, "is_superuser": false},
		"declared": ["esoy:edit"],
		"grants": {"esoy:admin": ["esoy:edit"]},
	}
	access.permissions == {"esoy:edit"} with input as q
}

test_revision_is_a_number if is_number(access.revision)
