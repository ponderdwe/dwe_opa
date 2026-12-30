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
	paths := email_paths(input[section])
	count(paths) > 0
	masked := json.patch(input[section], [{"op": "replace", "path": p, "value": "[masked]"} | some p in paths])
}

# A string result has no path inside it to patch.
mask contains {"op": "upsert", "path": "/result", "value": "[masked]"} if {
	is_string(input.result)
	contains(input.result, "@")
}

# Any string with an "@", plus every field named "email" whatever it holds.
email_paths(doc) := {[sprintf("%v", [k]) | some k in p] |
	walk(doc, [p, v])
	count(p) > 0
	is_email(p, v)
}

is_email(_, v) if {
	is_string(v)
	contains(v, "@")
}

is_email(p, v) if {
	p[count(p) - 1] == "email"
	not is_object(v)
	not is_array(v)
}
