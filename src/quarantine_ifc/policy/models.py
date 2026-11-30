"""Immutable policy contracts; none of these types confer authority by themselves."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints, model_validator

Identifier = Annotated[str, StringConstraints(min_length=1, max_length=4096)]


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", revalidate_instances="always")


class OperationSchema(FrozenModel):
    tool: Identifier
    operation: Identifier
    control_fields: frozenset[Identifier]
    payload_fields: frozenset[Identifier]
    schema_digest: Identifier

    @model_validator(mode="after")
    def disjoint(self):
        if self.control_fields & self.payload_fields:
            raise ValueError("overlapping schema fields")
        return self


class ToolRegistry(FrozenModel):
    operations: tuple[OperationSchema, ...]

    @model_validator(mode="after")
    def unique(self):
        keys = [(op.tool, op.operation) for op in self.operations]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate operation")
        return self

    def resolve(self, tool: str, operation: str) -> OperationSchema:
        for schema in self.operations:
            if (schema.tool, schema.operation) == (tool, operation):
                return schema
        raise ValueError("unregistered operation")


class FieldFact(FrozenModel):
    name: Identifier
    integrity: Literal["trusted", "untrusted"]
    readers: frozenset[Identifier] | None


class PolicyContext(FrozenModel):
    """Trusted INTERNAL gateway snapshot, never an external authorization API.

    Gateway resolves real provenance, actual destinations, capability scope/expiry,
    budget and request-bound approval before construction. Booleans supplied by a
    client are not authority. Gateway revalidates atomically before effects.
    ``approval_valid=False`` means no valid approval; replay/expiry handling and
    distinguishing an invalid submitted approval belong to the gateway.
    """

    tool: Identifier
    operation: Identifier
    resource: Identifier
    recipient: Identifier | None = None
    destinations: frozenset[Identifier]
    schema_digest: Identifier
    fields: tuple[FieldFact, ...]
    request_hash: Identifier
    capability_valid: bool
    budget_available: bool
    approval_valid: bool = False


class Decision(FrozenModel):
    outcome: Literal["allow", "deny", "require_approval"]
    reason_codes: tuple[str, ...]
    matched_rule_ids: tuple[str, ...]
    policy_digest: str
    request_hash: str


class Controls(FrozenModel):
    require_trusted: frozenset[Identifier] = frozenset()
    recipients: frozenset[Identifier] | None = None


class Payload(FrozenModel):
    allow_untrusted: frozenset[Identifier] = frozenset()


class Rule(FrozenModel):
    id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{1,64}$")]
    effect: Literal["allow", "deny"]
    tool: Identifier
    operation: Identifier
    resources: frozenset[Identifier]
    controls: Controls
    payload: Payload
    approval: Literal["none", "required"]
