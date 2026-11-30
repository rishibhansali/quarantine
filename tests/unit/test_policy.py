import json
import pytest

from quarantine_ifc.policy import FieldFact, OperationSchema, Policy, PolicyContext, ToolRegistry


def registry():
    return ToolRegistry(operations=(OperationSchema(tool="email", operation="send",
        control_fields=frozenset({"recipient"}), payload_fields=frozenset({"body"}),
        schema_digest="schema-v1"),))


YAML = '''version: "0.1"
default: deny
rules:
  - id: send
    effect: allow
    tool: email
    operation: send
    resources: [outbox]
    controls: {require_trusted: [recipient], recipients: [alice]}
    payload: {allow_untrusted: [body]}
    approval: none
'''


def context(**changes):
    values = dict(tool="email", operation="send", resource="outbox", recipient="alice",
        destinations=frozenset({"alice"}), schema_digest="schema-v1",
        fields=(FieldFact(name="recipient", integrity="trusted", readers=None),
                FieldFact(name="body", integrity="untrusted", readers=None)),
        request_hash="request-1", capability_valid=True, budget_available=True,
        approval_valid=False)
    values.update(changes)
    return PolicyContext(**values)


@pytest.mark.parametrize("changes,outcome,reason", [
    ({}, "allow", "AUTHORIZED"),
    ({"capability_valid": False}, "deny", "CAPABILITY_INVALID"),
    ({"budget_available": False}, "deny", "BUDGET_EXCEEDED"),
    ({"schema_digest": "different"}, "deny", "SCHEMA_INVALID"),
    ({"resource": "other"}, "deny", "NO_ALLOW_RULE"),
    ({"destinations": frozenset({"bob"})}, "deny", "SCHEMA_INVALID"),
    ({"fields": (FieldFact(name="recipient", integrity="trusted", readers=None),
                   FieldFact(name="body", integrity="untrusted", readers=frozenset({"bob"})))},
     "deny", "FLOW_FORBIDDEN"),
])
def test_decisions(changes, outcome, reason):
    decision = Policy.from_yaml(YAML, registry=registry()).evaluate(context(**changes))
    assert decision.outcome == outcome
    assert reason in decision.reason_codes


@pytest.mark.parametrize("text", [
    YAML + "default: deny\n", YAML.replace("none", "!!str none"),
    YAML.replace("[body]", "&a [body]"), YAML + "---\n{}",
    YAML.replace("approval: none", "approval: true"),
    YAML.replace("operation: send", "operation: delete"),
    YAML.replace("[body]", "[unknown]"), YAML.replace("id: send", "id: bad_id"),
    YAML.replace("payload:", "unknown:"), YAML.replace('"0.1"', '"0.2"'),
])
def test_malicious_yaml(text):
    with pytest.raises(ValueError):
        Policy.from_yaml(text, registry=registry())


def test_explicit_deny_overrides_otherwise_authorized_request():
    import yaml
    data = yaml.safe_load(YAML)
    request = context()
    assert Policy.from_yaml(YAML, registry=registry()).evaluate(request).outcome == "allow"
    data["rules"].append(dict(data["rules"][0], id="denied", effect="deny"))
    policy = Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())
    decision = policy.evaluate(request)
    assert decision.outcome == "deny"
    assert decision.reason_codes == ("EXPLICIT_DENY",)
    assert decision.matched_rule_ids == ("denied", "send")


def test_intersection_deny_precedence_and_order():
    import yaml
    data = yaml.safe_load(YAML)
    narrow = dict(data["rules"][0], id="narrow", payload={})
    data["rules"].append(narrow)
    p = Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())
    assert p.evaluate(context()).reason_codes == ("CONSTRAINT_FAILED",)
    data["rules"].reverse()
    reordered = Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data)), sort_keys=False), registry=registry())
    assert reordered.policy_digest == p.policy_digest
    assert reordered.evaluate(context()) == p.evaluate(context())
    data["rules"].append(dict(narrow, id="denied", effect="deny"))
    decision = Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry()).evaluate(context())
    assert decision.reason_codes == ("CONSTRAINT_FAILED", "EXPLICIT_DENY")
    assert decision.matched_rule_ids == ("denied", "narrow", "send")


@pytest.mark.parametrize("valid,budget,expected", [(False, True, "require_approval"),
    (True, True, "allow"), (False, False, "deny")])
def test_approval_never_overrides_denial(valid, budget, expected):
    p = Policy.from_yaml(YAML.replace("approval: none", "approval: required"), registry=registry())
    result = p.evaluate(context(approval_valid=valid, budget_available=budget))
    assert result.outcome == expected
    assert ("APPROVAL_REQUIRED" in result.reason_codes) == (expected == "require_approval")


def test_unconditional_control_integrity_and_all_sinks():
    p = Policy.from_yaml(YAML.replace("require_trusted: [recipient], ", ""), registry=registry())
    bad = (FieldFact(name="recipient", integrity="untrusted", readers=None), context().fields[1])
    assert "CONTROL_UNTRUSTED" in p.evaluate(context(fields=bad)).reason_codes
    private = (context().fields[0], FieldFact(name="body", integrity="untrusted", readers=frozenset({"alice"})))
    assert p.evaluate(context(fields=private)).outcome == "allow"
    assert "FLOW_FORBIDDEN" in p.evaluate(context(fields=private, destinations=frozenset({"alice", "telemetry"}))).reason_codes
    restricted_control = (FieldFact(name="recipient", integrity="trusted", readers=frozenset()), context().fields[1])
    assert "FLOW_FORBIDDEN" in p.evaluate(context(fields=restricted_control)).reason_codes


@pytest.mark.parametrize("fields", [(), context().fields[:1], context().fields * 2,
    context().fields + (FieldFact(name="extra", integrity="trusted", readers=None),)])
def test_invalid_field_sets(fields):
    assert "SCHEMA_INVALID" in Policy.from_yaml(YAML, registry=registry()).evaluate(context(fields=fields)).reason_codes


@pytest.mark.parametrize("changes", [{"capability_valid": "true"}, {"budget_available": 1},
    {"approval_valid": []}, {"destinations": ["alice"]}, {"request_hash": 1}])
def test_no_type_coercion_even_if_construction_bypassed(changes):
    with pytest.raises(ValueError):
        context(**changes)
    malformed = context().model_copy(update=changes)
    assert Policy.from_yaml(YAML, registry=registry()).evaluate(malformed).outcome == "deny"


@pytest.mark.parametrize("label", [True, False, 1, "TRUE", "unknown", None])
def test_labels_are_never_booleans(label):
    with pytest.raises(ValueError):
        FieldFact(name="body", integrity=label, readers=None)
    forged = FieldFact.model_construct(name="body", integrity=label, readers=None)
    malformed = context().model_copy(update={"fields": (context().fields[0], forged)})
    assert Policy.from_yaml(YAML, registry=registry()).evaluate(malformed).outcome == "deny"


def test_registry_and_deep_immutability():
    r = registry()
    with pytest.raises(ValueError):
        ToolRegistry(operations=r.operations * 2)
    with pytest.raises(ValueError):
        OperationSchema(tool="email", operation="send", control_fields=frozenset({"body"}),
                        payload_fields=frozenset({"body"}), schema_digest="v1")
    with pytest.raises(ValueError):
        r.resolve("email", "send").tool = "other"
    with pytest.raises(AttributeError):
        r.operations[0].payload_fields.add("extra")
    p = Policy.from_yaml(YAML, registry=r)
    with pytest.raises(AttributeError):
        p.rules[0].controls.recipients.add("bob")
    with pytest.raises(ValueError):
        context().fields[0].integrity = "untrusted"
    with pytest.raises(ValueError):
        r.resolve("EMAIL", "send")


@pytest.mark.parametrize("resource,recipient", [("outbox/../other", "alice"),
    ("OUTBOX", "alice"), ("outbox", "Alice"), ("outbox", " alice"), ("outbox", None)])
def test_exact_matching_no_normalization(resource, recipient):
    destinations = frozenset({recipient}) if recipient is not None else frozenset()
    assert Policy.from_yaml(YAML, registry=registry()).evaluate(context(resource=resource,
        recipient=recipient, destinations=destinations)).outcome == "deny"


@pytest.mark.parametrize("text", ["", "{}", "[]", "version: 0.1", "null", 
    YAML.replace("resources: [outbox]", "resources: []"),
    YAML.replace("resources: [outbox]", "resources: [outbox, outbox]"),
    YAML.replace("resources: [outbox]", "resources: ['*']"),
    YAML.replace("payload: {allow_untrusted: [body]}", "payload: {extra: []}"),
    YAML.replace("recipients: [alice]", "recipients: [alice], extra: []"),
    YAML.replace("id: send", "id: 'á'"), YAML.replace("id: send", "id: '" + "a" * 65 + "'"),
    YAML.replace("approval: none", "approval: !custom none"),
    YAML.replace("approval: none", "approval: ! none"),
    YAML.replace("approval: none", "approval: !!bool true"),
    YAML.replace("payload: {allow_untrusted: [body]}", "payload: {allow_untrusted: *missing}"),
    YAML.replace("approval: none", "approval: none\n    approval: none"),
    YAML.replace("require_trusted: [recipient]", "require_trusted: [body]"),
    YAML.replace("allow_untrusted: [body]", "allow_untrusted: [recipient]"),
    YAML.replace("default: deny", "default: allow"),
    YAML.replace("approval: none", "approval: 2026-11-30"),
    "%YAML 1.1\n---\n" + YAML,
    "? [complex, key]\n: value\n",
])
def test_parser_contract_rejections(text):
    with pytest.raises(ValueError):
        Policy.from_yaml(text, registry=registry())


def test_empty_rules_and_scalar_strings():
    p = Policy.from_yaml('version: "0.1"\ndefault: deny\nrules: []', registry=registry())
    assert p.evaluate(context()).reason_codes == ("NO_ALLOW_RULE",)
    # No YAML implicit conversion: exact identifiers remain text, including
    # bool/date/numeric-looking identifiers. Typed enum positions still reject.
    for scalar in ("true", "123", "2026-11-30"):
        policy = Policy.from_yaml(YAML.replace("[outbox]", f"[{scalar}]"), registry=registry())
        assert policy.evaluate(context(resource=scalar)).outcome == "allow"


def test_size_depth_and_list_bounds():
    from quarantine_ifc.policy.parser import parse
    base = 'version: "0.1"\ndefault: deny\nrules: []\n#'
    assert Policy.from_yaml(base + "x" * (65536 - len(base)), registry=registry())
    with pytest.raises(ValueError):
        Policy.from_yaml(base + "x" * (65537 - len(base)), registry=registry())
    with pytest.raises(ValueError):
        Policy.from_yaml(base + "é" * 33000, registry=registry())
    assert parse("[" * 8 + "x" + "]" * 8)
    with pytest.raises(ValueError):
        parse("[" * 10000 + "x" + "]" * 10000)
    import yaml
    for size in (100, 101):
        data = yaml.safe_load(YAML)
        data["rules"][0]["resources"] = [f"r{i}" for i in range(size)]
        if size == 100:
            assert Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())
        else:
            with pytest.raises(ValueError):
                Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())
        data = yaml.safe_load(YAML)
        data["rules"] = [dict(data["rules"][0], id=f"rule-{i}") for i in range(size)]
        if size == 100:
            assert Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())
        else:
            with pytest.raises(ValueError):
                Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())


def test_duplicate_ids_and_digest_binding():
    import yaml
    data = yaml.safe_load(YAML)
    data["rules"] *= 2
    with pytest.raises(ValueError):
        Policy.from_yaml(yaml.safe_dump(json.loads(json.dumps(data))), registry=registry())
    p = Policy.from_yaml(YAML, registry=registry())
    assert p.policy_digest != Policy.from_yaml(YAML.replace("approval: none", "approval: required"), registry=registry()).policy_digest
    assert p.evaluate(context()).request_hash == "request-1"
    assert p.evaluate(context()).policy_digest == p.policy_digest
    decision = p.evaluate(context(capability_valid=False, budget_available=False, resource="other"))
    assert decision.reason_codes == ("BUDGET_EXCEEDED", "CAPABILITY_INVALID", "NO_ALLOW_RULE")


def test_default_trusted_payload_and_unknown_operation():
    policy = Policy.from_yaml(YAML.replace("payload: {allow_untrusted: [body]}", "payload: {}"), registry=registry())
    assert policy.evaluate(context()).outcome == "deny"
    trusted = (context().fields[0], FieldFact(name="body", integrity="trusted", readers=None))
    assert policy.evaluate(context(fields=trusted)).outcome == "allow"
    assert "SCHEMA_INVALID" in policy.evaluate(context(operation="delete")).reason_codes


@pytest.mark.parametrize("missing", ["id", "effect", "tool", "operation", "resources", "controls", "payload", "approval"])
def test_every_required_rule_field(missing):
    import yaml
    data = yaml.safe_load(YAML)
    del data["rules"][0][missing]
    with pytest.raises(ValueError):
        Policy.from_yaml(yaml.safe_dump(data), registry=registry())


def test_policy_digest_binds_schema_and_ignores_registry_order():
    schema = registry().operations[0]
    another = OperationSchema(tool="documents", operation="read", control_fields=frozenset(),
        payload_fields=frozenset(), schema_digest="read-v1")
    a = Policy.from_yaml(YAML, registry=ToolRegistry(operations=(schema, another)))
    b = Policy.from_yaml(YAML, registry=ToolRegistry(operations=(another, schema)))
    assert a.policy_digest == b.policy_digest
    changed = OperationSchema(**{**schema.model_dump(), "schema_digest": "send-v2"})
    assert Policy.from_yaml(YAML, registry=ToolRegistry(operations=(changed, another))).policy_digest != a.policy_digest


def test_arbitrary_invalid_context_fails_closed():
    p = Policy.from_yaml(YAML, registry=registry())
    for invalid in (None, True, "forged", {}, object()):
        result = p.evaluate(invalid)
        assert result.outcome == "deny"
        assert result.reason_codes == ("SCHEMA_INVALID",)
