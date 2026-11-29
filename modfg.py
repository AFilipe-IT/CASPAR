def match_value_rules(
	db,
	target_name: str,
	directive: Directive,
) -> list[Misconfiguration]:
	matched: dict[int, Misconfiguration] = {}

	for row in db.get_misconfigurations(
		target_name=target_name,
		directive=directive.name,
		bad_value=directive.value,
	):
		matched[row.id] = row

	directive_tokens = set(directive.value.split())
	if len(directive_tokens) > 1:
		for rule in db.get_value_rules(target_name, directive.name):
			if rule.id in matched:
				continue

			rule_tokens = set(rule.bad_value.split())
			if rule_tokens and rule_tokens <= directive_tokens:
				matched[rule.id] = rule

	return list(matched.values())


def detect_absences(
	absence_rules: list[Misconfiguration],
	all_parsed_names: set[str],
	directives: list[Directive],
) -> list[Misconfiguration]:
	found: list[Misconfiguration] = []

	for rule in absence_rules:
		if not check_condition(rule.required_when, all_parsed_names):
			if rule.expected_value_prefix:
				prefix = rule.expected_value_prefix
				if not any(
					d.name == rule.directive and prefix in d.value.split()
					for d in directives
				):
					rule.detected_in_scan = True
					rule.source_directive = None
					found.append(rule)
		elif rule.directive not in all_parsed_names:
			rule.detected_in_scan = True
			rule.source_directive = None
			found.append(rule)

	return found