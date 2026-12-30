package system.log

import rego.v1

# Decision-log masking — loaded as a local file on the VM, NOT in any bundle, so a bundle
# publish can't turn it off. OPA evaluates data.system.log.mask before it writes each decision
# (here `input` is the log event: the request is input.input, the response is input.result).
#
# Only the log changes; the policy and the client still see the real values.
# Whole sections are replaced because OPA's mask paths can't reach into arrays.

mask contains {"op": "upsert", "path": concat("/", ["", section]), "value": masked} if {
	some section in ["input", "result"]
	paths := identifier_paths(input[section])
	count(paths) > 0
	masked := json.patch(input[section], [{"op": "replace", "path": p, "value": "[masked]"} | some p in paths])
}

# A string result has no path inside it to patch.
mask contains {"op": "upsert", "path": "/result", "value": "[masked]"} if {
	is_string(input.result)
	is_identifier([""], input.result)
}

# What identifies a person:
#   - any string with an "@", and every field named "email" whatever it holds
#   - authz.access's person key, which may be an employee ID with no "@": `subject.key`
#     wherever it appears, and the `person` a rule names
identifier_paths(doc) := {[sprintf("%v", [k]) | some k in p] |
	walk(doc, [p, v])
	count(p) > 0
	is_identifier(p, v)
}

is_identifier(_, v) if {
	is_string(v)
	contains(v, "@")
}

is_identifier(p, v) if {
	p[count(p) - 1] == "email"
	not is_object(v)
	not is_array(v)
}

is_identifier(_, v) if {
	v != null
	v == input.input.subject.key
}

is_identifier(p, v) if {
	p[count(p) - 1] == "person"
	v != null
}
