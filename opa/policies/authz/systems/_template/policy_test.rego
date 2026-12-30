package authz.systems.TEMPLATE_test

import data.authz

import rego.v1

# Starter test: a user with no recognised role is denied.
# Add a test here for every hook you enable in policy.rego.
test_unknown_role_denied if {
	not authz.allow with input as {
		"user": {"email": "nobody@example.org", "school_role": "Unknown"},
		"action": "read",
		"resource": {"system": "TEMPLATE", "id": "anything"},
	}
}
