package system.log_test

import rego.v1

import data.system.log

_masked(event) := result if {
	result := {m.path: m.value | some m in log.mask} with input as event
}

test_masks_user_email_only if {
	m := _masked({"input": {"user": {"email": "ana@example.org", "school_role": "Principal"}, "action": "read"}, "result": true})
	m == {"/input": {"user": {"email": "[masked]", "school_role": "Principal"}, "action": "read"}}
}

test_masks_subject_email if {
	m := _masked({"input": {"system": "dwe_portal", "subject": {"email": "ana@example.org", "role": "teacher"}}})
	m == {"/input": {"system": "dwe_portal", "subject": {"email": "[masked]", "role": "teacher"}}}
}

test_masks_email_field_without_at_sign if {
	m := _masked({"input": {"user": {"email": "ana"}}})
	m == {"/input": {"user": {"email": "[masked]"}}}
}

test_masks_arrays_and_odd_keys if {
	m := _masked({"input": {"a/b": ["x", "ana@example.org"], "c d": {"~e": "ben@example.org"}}})
	m == {"/input": {"a/b": ["x", "[masked]"], "c d": {"~e": "[masked]"}}}
}

test_masks_result if {
	m := _masked({"input": {"system": "x"}, "result": {"rules": [{"principal": "ana@example.org", "level": "view"}]}})
	m == {"/result": {"rules": [{"principal": "[masked]", "level": "view"}]}}
}

test_masks_string_result if {
	_masked({"result": "ana@example.org"}) == {"/result": "[masked]"}
}

test_nothing_to_mask if {
	_masked({"input": {"action": "read"}, "result": false}) == {}
}

test_masks_access_person_keys if {
	m := _masked({
		"input": {
			"subject": {"key": "E1001", "roles": ["teacher"]},
			"record": {"key": "page-1", "rules": [
				{"level": "view", "conditions": {}, "person": "E1001"},
				{"level": "view", "conditions": {}, "person": "E2002"},
				{"level": "edit", "conditions": {"school": ["104"]}, "person": null},
			]},
		},
		"result": {"subject": {"key": "E1001"}, "revision": 1},
	})
	m == {
		"/input": {
			"subject": {"key": "[masked]", "roles": ["teacher"]},
			"record": {"key": "page-1", "rules": [
				{"level": "view", "conditions": {}, "person": "[masked]"},
				{"level": "view", "conditions": {}, "person": "[masked]"},
				{"level": "edit", "conditions": {"school": ["104"]}, "person": null},
			]},
		},
		"/result": {"subject": {"key": "[masked]"}, "revision": 1},
	}
}

test_masks_person_key_as_the_whole_result if {
	m := _masked({"input": {"subject": {"key": "E1001"}}, "result": "E1001"})
	m["/result"] == "[masked]"
}
