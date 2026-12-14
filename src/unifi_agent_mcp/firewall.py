"""Typed policy previews and the fixed Integration API policy routes."""

from __future__ import annotations

from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StringConstraints,
    ValidationError,
    model_validator,
)

from .network_api import UniFiApiError, UniFiNetworkApi
from .policy_schema import (
    Action,
    ConnectionStates,
    Description,
    DestinationTrafficFilter,
    IpProtocolScope,
    IpsecFilter,
    Name,
    PolicyFields,
    Schedule,
    SourceTrafficFilter,
    canonical,
    list_references,
    normalized,
)

Operation = Literal["create", "update", "delete"]
Rule = dict[str, JsonValue]
Reason = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)
]
Clearable = Literal[
    "description",
    "connectionStateFilter",
    "ipsecFilter",
    "schedule",
    "sourceTrafficFilter",
    "destinationTrafficFilter",
    "reportFlowEnabled",
]

_WRITE_FIELDS = frozenset(
    {
        "action",
        "connectionStateFilter",
        "description",
        "destination",
        "enabled",
        "ipProtocolScope",
        "ipsecFilter",
        "loggingEnabled",
        "name",
        "reportFlowEnabled",
        "schedule",
        "source",
    }
)
_RESPONSE_FIELDS = {"id", "index", "metadata"}
# What the controller may report for an optional write field that the approved
# body leaves out. Any other value for such a field was never approved.
_CONTROLLER_DEFAULTS: dict[str, JsonValue] = {
    "reportFlowEnabled": False,
    "description": "",
}
_REQUIRED_FIELDS = {
    "action",
    "destination",
    "enabled",
    "ipProtocolScope",
    "loggingEnabled",
    "name",
    "source",
}
# The traffic matching list types that fit an address selector per ipVersion.
_ADDRESS_LISTS = {
    "IPV4": frozenset({"IPV4_ADDRESSES"}),
    "IPV6": frozenset({"IPV6_ADDRESSES"}),
    "IPV4_AND_IPV6": frozenset({"IPV4_ADDRESSES", "IPV6_ADDRESSES"}),
}


class _TypedModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RuleTarget(_TypedModel):
    site_id: UUID
    source_zone: UUID
    destination_zone: UUID


class PolicyScope(_TypedModel):
    targets: list[RuleTarget] = Field(min_length=1)
    protected_policy_ids: set[UUID] = Field(default_factory=set)

    def check(self, target: RuleTarget, policy_id: UUID | None) -> None:
        if target not in self.targets or policy_id in self.protected_policy_ids:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED",
                "target is outside the configured firewall scope",
            )


class CreateRule(PolicyFields):
    """A new rule. It is always created disabled."""

    def body(self) -> Rule:
        fields = self.model_dump(mode="json", exclude_none=True)
        return canonical(fields | {"enabled": False})


class EditRule(_TypedModel):
    """Replace or clear fields of an existing rule. Its zone pair cannot change."""

    name: Name | None = None
    description: Description | None = None
    enabled: StrictBool | None = None
    loggingEnabled: StrictBool | None = None
    reportFlowEnabled: StrictBool | None = None
    action: Action | None = None
    ipProtocolScope: IpProtocolScope | None = None
    connectionStateFilter: ConnectionStates | None = None
    ipsecFilter: IpsecFilter | None = None
    schedule: Schedule | None = None
    sourceTrafficFilter: SourceTrafficFilter | None = None
    destinationTrafficFilter: DestinationTrafficFilter | None = None
    clear: list[Clearable] = Field(default_factory=list)

    @model_validator(mode="after")
    def _names_one_change(self) -> EditRule:
        if len(set(self.clear)) != len(self.clear):
            raise ValueError("clear names a field more than once")
        for name in self.clear:
            if getattr(self, name) is not None:
                raise ValueError(f"{name} cannot be both replaced and cleared")
        if not self.clear and not self.model_dump(exclude_none=True, exclude={"clear"}):
            raise ValueError("an edit must replace or clear at least one field")
        return self

    def apply(self, before: Rule) -> Rule:
        """Return the canonical write body for `before` with this edit applied."""
        body: dict[str, Any] = dict(before)
        body.update(
            self.model_dump(
                mode="json",
                exclude_none=True,
                exclude={"clear", "sourceTrafficFilter", "destinationTrafficFilter"},
            )
        )
        for side_name in ("source", "destination"):
            filter_name = f"{side_name}TrafficFilter"
            replacement = getattr(self, filter_name)
            current = body.get(side_name)
            side = dict(current) if isinstance(current, dict) else {}
            if replacement is not None:
                side["trafficFilter"] = replacement.model_dump(
                    mode="json", exclude_none=True
                )
            if filter_name in self.clear:
                side.pop("trafficFilter", None)
            body[side_name] = side
        for name in self.clear:
            body.pop(name, None)
        return canonical(body)


class RuleOrder(_TypedModel):
    beforeSystemDefined: list[UUID] = Field(max_length=2000)
    afterSystemDefined: list[UUID] = Field(max_length=2000)

    @model_validator(mode="after")
    def verify_unique(self) -> RuleOrder:
        scope = self.beforeSystemDefined + self.afterSystemDefined
        if len(scope) != len(set(scope)):
            raise ValueError("firewall ordering contains duplicate rule IDs")
        return self

    def without(self, policy_id: UUID) -> RuleOrder:
        return RuleOrder(
            beforeSystemDefined=[
                item for item in self.beforeSystemDefined if item != policy_id
            ],
            afterSystemDefined=[
                item for item in self.afterSystemDefined if item != policy_id
            ],
        )


class Proposal(_TypedModel):
    operation: Operation
    target: RuleTarget
    policy_id: UUID | None
    before: Rule | None
    after: Rule | None
    order: RuleOrder
    reason: Reason


class FirewallController:
    """Build previews and send one closed policy operation."""

    def __init__(self, api: UniFiNetworkApi, scope: PolicyScope) -> None:
        self.api = api
        self.scope = scope

    @staticmethod
    def _path(site_id: UUID, policy_id: UUID | None = None) -> str:
        path = f"/v1/sites/{site_id}/firewall/policies"
        return path if policy_id is None else f"{path}/{policy_id}"

    def rule(self, site_id: UUID, policy_id: UUID) -> Rule:
        return self.api.get(self._path(site_id, policy_id))

    def order(self, target: RuleTarget) -> RuleOrder:
        response = self.api.get(
            self._path(target.site_id) + "/ordering",
            {
                "sourceFirewallZoneId": str(target.source_zone),
                "destinationFirewallZoneId": str(target.destination_zone),
            },
        )
        return RuleOrder.model_validate(response.get("orderedFirewallPolicyIds"))

    def _check_references(self, site_id: UUID, body: Rule) -> None:
        """Refuse a body naming a traffic matching list that is absent or unfit."""
        scope = body.get("ipProtocolScope")
        version = scope.get("ipVersion") if isinstance(scope, dict) else None
        for kind, list_id in list_references(body):
            accepted = (
                frozenset({"PORTS"})
                if kind == "port"
                else _ADDRESS_LISTS.get(str(version), frozenset())
            )
            try:
                found = self.api.get(
                    f"/v1/sites/{site_id}/traffic-matching-lists/{list_id}"
                )
            except UniFiApiError as error:
                if error.code != "UNIFI_API_UNSUPPORTED":
                    raise
                raise UniFiApiError(
                    "UNIFI_INPUT_INVALID",
                    "a referenced traffic matching list does not exist",
                ) from None
            if found.get("type") not in accepted:
                raise UniFiApiError(
                    "UNIFI_INPUT_INVALID",
                    f"a referenced traffic matching list does not fit a {kind} "
                    f"selector of {version}",
                )

    def create_preview(self, site_id: UUID, rule: CreateRule, reason: str) -> Proposal:
        target = RuleTarget(
            site_id=site_id,
            source_zone=rule.source.zoneId,
            destination_zone=rule.destination.zoneId,
        )
        self.scope.check(target, None)
        after = rule.body()
        self._check_references(site_id, after)
        return Proposal(
            operation="create",
            target=target,
            policy_id=None,
            before=None,
            after=after,
            order=self.order(target),
            reason=reason,
        )

    def change_preview(
        self, site_id: UUID, policy_id: UUID, reason: str, edit: EditRule | None
    ) -> Proposal:
        before = self.rule(site_id, policy_id)
        target = self._user_target(site_id, policy_id, before)
        self.scope.check(target, policy_id)
        order = self.order(target)
        if order.without(policy_id) == order:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED",
                "policy is absent from the user-defined ordering",
            )
        if edit is None:
            return Proposal(
                operation="delete",
                target=target,
                policy_id=policy_id,
                before=before,
                after=None,
                order=order,
                reason=reason,
            )
        current = _supported_body(before)
        try:
            after = edit.apply(current)
        except ValidationError as error:
            raise UniFiApiError("UNIFI_INPUT_INVALID", _describe(error)) from None
        if normalized(after) == normalized(current):
            raise UniFiApiError(
                "UNIFI_INPUT_INVALID", "the edit does not change the rule"
            )
        self._check_references(site_id, after)
        return Proposal(
            operation="update",
            target=target,
            policy_id=policy_id,
            before=before,
            after=after,
            order=order,
            reason=reason,
        )

    @staticmethod
    def _user_target(site_id: UUID, policy_id: UUID, rule: Rule) -> RuleTarget:
        metadata = rule.get("metadata")
        source, destination = rule.get("source"), rule.get("destination")
        if (
            rule.get("id") != str(policy_id)
            or not isinstance(metadata, dict)
            or metadata.get("origin") != "USER_DEFINED"
            or rule.get("index") == 2_147_483_647
            or not isinstance(source, dict)
            or not isinstance(destination, dict)
        ):
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED",
                "only an admitted user-defined policy may change",
            )
        return RuleTarget.model_validate(
            {
                "site_id": site_id,
                "source_zone": source.get("zoneId"),
                "destination_zone": destination.get("zoneId"),
            }
        )

    @staticmethod
    def _approved_body(proposal: Proposal) -> Rule:
        """Return the approved body when it is canonical and bound to its target."""
        if proposal.after is None:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED", "the proposal carries no replacement body"
            )
        body = _canonical_body(
            proposal.after, "the approved body is outside the supported profile"
        )
        if body != proposal.after:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED", "the approved body is not canonical"
            )
        target = proposal.target
        if _zones(body) != (str(target.source_zone), str(target.destination_zone)):
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED", "the approved body leaves its zone pair"
            )
        return body

    def recheck(self, proposal: Proposal) -> None:
        """Check operation shape and reject changes since the identical preview."""
        self.scope.check(proposal.target, proposal.policy_id)
        if proposal.operation == "create":
            if proposal.policy_id is not None or proposal.before is not None:
                raise UniFiApiError("UNIFI_TARGET_REFUSED", "invalid create proposal")
            body = self._approved_body(proposal)
            if body.get("enabled") is not False:
                raise UniFiApiError(
                    "UNIFI_TARGET_REFUSED", "a created rule must start disabled"
                )
            self._check_references(proposal.target.site_id, body)
        else:
            if proposal.policy_id is None or proposal.before is None:
                raise UniFiApiError(
                    "UNIFI_TARGET_REFUSED", "a current rule is required"
                )
            current = self.rule(proposal.target.site_id, proposal.policy_id)
            if (
                current != proposal.before
                or self._user_target(
                    proposal.target.site_id,
                    proposal.policy_id,
                    current,
                )
                != proposal.target
            ):
                raise UniFiApiError(
                    "UNIFI_POLICY_CHANGED", "rule changed since the approved preview"
                )
            if proposal.order.without(proposal.policy_id) == proposal.order:
                raise UniFiApiError(
                    "UNIFI_TARGET_REFUSED",
                    "approved ordering does not include the target",
                )
            if proposal.operation == "update":
                after = self._approved_body(proposal)
                if normalized(after) == normalized(_supported_body(current)):
                    raise UniFiApiError(
                        "UNIFI_TARGET_REFUSED",
                        "the approved edit does not change the rule",
                    )
                self._check_references(proposal.target.site_id, after)
            elif proposal.after is not None:
                raise UniFiApiError(
                    "UNIFI_TARGET_REFUSED", "delete must describe removal"
                )
        if self.order(proposal.target) != proposal.order:
            raise UniFiApiError(
                "UNIFI_POLICY_CHANGED", "rule order changed since the approved preview"
            )

    def send(self, proposal: Proposal) -> dict[str, Any]:
        method = {"create": "POST", "update": "PUT", "delete": "DELETE"}[
            proposal.operation
        ]
        return self.api._request(
            method,
            self._path(proposal.target.site_id, proposal.policy_id),
            body=proposal.after,
        )


def _write_body(rule: Rule) -> Rule:
    fields = set(rule) - _RESPONSE_FIELDS
    if fields - _WRITE_FIELDS or not _REQUIRED_FIELDS <= fields:
        raise UniFiApiError(
            "UNIFI_RULE_UNSUPPORTED",
            "controller rule is outside the supported replacement profile",
        )
    return {key: rule[key] for key in fields}


def _canonical_body(body: Rule, detail: str) -> Rule:
    try:
        return canonical(body)
    except ValidationError:
        raise UniFiApiError("UNIFI_RULE_UNSUPPORTED", detail) from None


def _describe(error: ValidationError) -> str:
    """Name up to three problems without echoing the input."""
    parts = []
    for problem in error.errors(include_url=False, include_input=False)[:3]:
        where = ".".join(str(part) for part in problem["loc"])
        message = problem["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {message}" if where else message)
    return "the edited rule is invalid: " + "; ".join(parts)


def _supported_body(rule: Rule) -> Rule:
    """Return the canonical write body of a controller rule, or refuse the rule."""
    return _canonical_body(
        _write_body(rule),
        "controller rule is outside the supported replacement profile",
    )


def _zones(body: Rule) -> tuple[object, object]:
    source, destination = body.get("source"), body.get("destination")
    return (
        source.get("zoneId") if isinstance(source, dict) else None,
        destination.get("zoneId") if isinstance(destination, dict) else None,
    )


def _is_unset(key: str, value: object) -> bool:
    """Whether a field the approval left out reads back as unset or at its default."""
    if value is None:
        return True
    default = _CONTROLLER_DEFAULTS.get(key)
    # Compare the type too, so that 0 does not stand for False.
    return type(value) is type(default) and value == default


def read_back(
    controller: FirewallController,
    proposal: Proposal,
    policy_id: UUID | None,
) -> bool:
    observed_order = controller.order(proposal.target)
    if policy_id is None:
        return False
    if proposal.operation == "delete":
        if observed_order != proposal.order.without(policy_id):
            return False
        try:
            controller.rule(proposal.target.site_id, policy_id)
        except UniFiApiError as error:
            if error.code == "UNIFI_API_UNSUPPORTED":
                return True
            raise
        return False

    if proposal.operation == "create":
        if (
            observed_order.without(policy_id) != proposal.order
            or observed_order == proposal.order
        ):
            return False
    elif observed_order != proposal.order:
        return False
    expected = proposal.after
    if expected is None:
        return False
    observed = controller.rule(proposal.target.site_id, policy_id)
    target = controller._user_target(proposal.target.site_id, policy_id, observed)
    if target != proposal.target:
        return False
    # A field the approval left out may be a cleared field the controller kept, or
    # one it added. Only an unset value or a controller default is verified.
    for key in _WRITE_FIELDS.difference(expected):
        if not _is_unset(key, observed.get(key)):
            return False
    # Compare the approved fields in one mapping, because `normalized` orders a
    # list by its key.
    return normalized({key: observed.get(key) for key in expected}) == normalized(
        expected
    )
