"""Strict policy loading and deterministic decisions over gateway-owned facts."""

import hashlib
import json
from typing import Literal

from pydantic import ValidationError

from .models import (Controls, Decision, FieldFact, FrozenModel, OperationSchema,
                     Payload, PolicyContext, Rule, ToolRegistry)
from .parser import PolicyParseError, mapping, parse, strings

__all__ = ["Policy", "PolicyParseError", "PolicyContext", "FieldFact", "Decision",
           "OperationSchema", "ToolRegistry"]


def canonical(value):
    if isinstance(value, FrozenModel):
        return canonical(value.model_dump())
    if isinstance(value, dict):
        return {key: canonical(item) for key, item in sorted(value.items())}
    if isinstance(value, (tuple, frozenset)):
        items = [canonical(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True))
    return value


class Policy(FrozenModel):
    version: Literal["0.1"] = "0.1"
    default: Literal["deny"] = "deny"
    rules: tuple[Rule, ...]
    registry: ToolRegistry

    @property
    def policy_digest(self) -> str:
        # Bind reviewed schemas as well as all policy constraints.
        data = json.dumps(canonical(self), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(data.encode("utf-8")).hexdigest()

    @classmethod
    def from_yaml(cls, text: str, *, registry: ToolRegistry) -> "Policy":
        try:
            registry = ToolRegistry.model_validate(registry)
            data = mapping(parse(text), {"version", "default", "rules"})
            if type(data["rules"]) is not list:
                raise PolicyParseError("rules must be a list")
            rules = []
            ids = set()
            for raw in data["rules"]:
                raw = mapping(raw, {"id", "effect", "tool", "operation", "resources", "controls", "payload", "approval"})
                controls = mapping(raw["controls"], set(), {"require_trusted", "recipients"})
                payload = mapping(raw["payload"], set(), {"allow_untrusted"})
                rule = Rule(**{**raw,
                    "resources": strings(raw["resources"], nonempty=True),
                    "controls": Controls(require_trusted=strings(controls.get("require_trusted", [])),
                        recipients=strings(controls["recipients"]) if "recipients" in controls else None),
                    "payload": Payload(allow_untrusted=strings(payload.get("allow_untrusted", [])))})
                schema = registry.resolve(rule.tool, rule.operation)
                if not rule.controls.require_trusted <= schema.control_fields:
                    raise PolicyParseError("unregistered control field")
                if not rule.payload.allow_untrusted <= schema.payload_fields:
                    raise PolicyParseError("unregistered payload field")
                if rule.id in ids:
                    raise PolicyParseError("duplicate rule id")
                ids.add(rule.id)
                rules.append(rule)
            return cls(version=data["version"], default=data["default"], rules=tuple(sorted(rules, key=lambda r: r.id)), registry=registry)
        except (ValidationError, ValueError, TypeError):
            raise PolicyParseError("invalid policy") from None

    def evaluate(self, context: PolicyContext) -> Decision:
        """Pure fail-closed evaluation; context must originate at the trusted gateway.

        No provenance lookup, clock, approval consumption or capability reservation
        occurs here. Invalid typed snapshots deny, including bypassed validation.
        """
        reasons = set()
        matched = ()
        request_hash = ""
        try:
            context = PolicyContext.model_validate(context)
            request_hash = context.request_hash
            if context.recipient is not None and context.recipient not in context.destinations:
                reasons.add("SCHEMA_INVALID")
            try:
                schema = self.registry.resolve(context.tool, context.operation)
            except ValueError:
                schema = None
                reasons.add("SCHEMA_INVALID")
            fields = {fact.name: fact for fact in context.fields}
            if len(fields) != len(context.fields):
                reasons.add("SCHEMA_INVALID")
            if schema is not None:
                if context.schema_digest != schema.schema_digest or fields.keys() != schema.control_fields | schema.payload_fields:
                    reasons.add("SCHEMA_INVALID")
                if any(fields[name].integrity != "trusted" for name in schema.control_fields if name in fields):
                    reasons.add("CONTROL_UNTRUSTED")
            rules = tuple(rule for rule in self.rules if (rule.tool, rule.operation) == (context.tool, context.operation) and context.resource in rule.resources)
            matched = tuple(sorted(rule.id for rule in rules))
            if any(rule.effect == "deny" for rule in rules):
                reasons.add("EXPLICIT_DENY")
            allows = tuple(rule for rule in rules if rule.effect == "allow")
            if not allows:
                reasons.add("NO_ALLOW_RULE")
            for rule in allows:
                if rule.controls.recipients is not None and context.recipient not in rule.controls.recipients:
                    reasons.add("CONSTRAINT_FAILED")
                if any(name not in fields or fields[name].integrity != "trusted" for name in rule.controls.require_trusted):
                    reasons.add("CONSTRAINT_FAILED")
                if schema is not None and any(fields[name].integrity == "untrusted" and name not in rule.payload.allow_untrusted for name in schema.payload_fields if name in fields):
                    reasons.add("CONSTRAINT_FAILED")
            if any(fact.readers is not None and not context.destinations <= fact.readers for fact in context.fields):
                reasons.add("FLOW_FORBIDDEN")
            if not context.capability_valid:
                reasons.add("CAPABILITY_INVALID")
            if not context.budget_available:
                reasons.add("BUDGET_EXCEEDED")
            if not reasons and any(rule.approval == "required" for rule in allows) and not context.approval_valid:
                reasons.add("APPROVAL_REQUIRED")
        except Exception:
            # Do not echo raw errors or sensitive context into decision evidence.
            reasons.add("SCHEMA_INVALID")
        outcome = "deny" if reasons - {"APPROVAL_REQUIRED"} else "require_approval" if reasons else "allow"
        return Decision(outcome=outcome, reason_codes=tuple(sorted(reasons or {"AUTHORIZED"})),
            matched_rule_ids=matched, policy_digest=self.policy_digest, request_hash=request_hash)
