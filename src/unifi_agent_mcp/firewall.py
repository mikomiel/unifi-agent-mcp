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
    TypeAdapter,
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
from .traffic_lists import (
    TrafficListBody,
    canonical_list,
    list_items_normalized,
    list_projection,
    scan_references,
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
# A policy at this index is never an admitted user-defined policy.
_DEFAULT_RULE_INDEX = 2_147_483_647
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
    """What the operator allows. The broker's policy for this executor mirrors it."""

    targets: list[RuleTarget] = Field(default_factory=list)
    protected_policy_ids: set[UUID] = Field(default_factory=set)
    allow_reorder: StrictBool = False
    traffic_list_sites: list[UUID] = Field(default_factory=list)
    # List ID -> policies whose rules the operator accepts as affected by an
    # update of that list.
    traffic_list_exceptions: dict[UUID, set[UUID]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _names_a_scope(self) -> PolicyScope:
        if not self.targets and not self.traffic_list_sites:
            raise ValueError("a scope needs targets or traffic_list_sites")
        if self.allow_reorder and not self.targets:
            raise ValueError("allow_reorder needs targets")
        return self

    def check(self, target: RuleTarget, policy_id: UUID | None) -> None:
        if target not in self.targets or policy_id in self.protected_policy_ids:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED",
                "target is outside the configured firewall scope",
            )

    def check_reorder(self, target: RuleTarget) -> None:
        if not self.allow_reorder or target not in self.targets:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED",
                "reordering is outside the configured firewall scope",
            )

    def check_reorder_positions(self, order: RuleOrder, after_order: RuleOrder) -> None:
        """Refuse an ordering that moves a protected policy to another position."""
        for name in ("beforeSystemDefined", "afterSystemDefined"):
            current, proposed = getattr(order, name), getattr(after_order, name)
            for index, policy_id in enumerate(current):
                if policy_id in self.protected_policy_ids and (
                    index >= len(proposed) or proposed[index] != policy_id
                ):
                    raise UniFiApiError(
                        "UNIFI_TARGET_REFUSED",
                        "the ordering moves a protected policy",
                    )

    def check_list_site(self, site_id: UUID) -> None:
        if site_id not in self.traffic_list_sites:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED",
                "traffic matching lists of this site are outside the configured "
                "firewall scope",
            )

    def check_proposal(self, proposal: Proposal) -> None:
        """Apply the scope rule that belongs to the proposal's operation."""
        if isinstance(proposal, ReorderProposal):
            self.check_reorder(proposal.target)
        elif isinstance(proposal, TrafficListProposal):
            self.check_list_site(proposal.site_id)
        else:
            self.check(proposal.target, proposal.policy_id)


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
        scope = self.ids()
        if len(scope) != len(set(scope)):
            raise ValueError("firewall ordering contains duplicate rule IDs")
        return self

    def ids(self) -> list[UUID]:
        return self.beforeSystemDefined + self.afterSystemDefined

    def without(self, policy_id: UUID) -> RuleOrder:
        return RuleOrder(
            beforeSystemDefined=[
                item for item in self.beforeSystemDefined if item != policy_id
            ],
            afterSystemDefined=[
                item for item in self.afterSystemDefined if item != policy_id
            ],
        )


def _check_reorder(order: RuleOrder, after_order: RuleOrder) -> None:
    """Require a changed ordering that holds exactly the current policies."""
    current, proposed = order.ids(), after_order.ids()
    if not current:
        raise ValueError("reorder requires at least one user-defined policy")
    if len(proposed) != len(current) or set(proposed) != set(current):
        raise ValueError("the new ordering must hold exactly the current policies")
    if after_order == order:
        raise ValueError("the new ordering must differ from the current one")


class PolicyProposal(_TypedModel):
    operation: Operation
    target: RuleTarget
    policy_id: UUID | None
    before: Rule | None
    after: Rule | None
    order: RuleOrder
    reason: Reason


class ReorderProposal(_TypedModel):
    """Replace the order of the user-defined policies of one zone pair."""

    operation: Literal["reorder"]
    target: RuleTarget
    order: RuleOrder
    after_order: RuleOrder
    reason: Reason

    @model_validator(mode="after")
    def _reorders_the_current_policies(self) -> ReorderProposal:
        _check_reorder(self.order, self.after_order)
        return self


_LIST_WRITE_KEYS = frozenset({"name", "type", "items"})


class TrafficListProposal(_TypedModel):
    """Create, replace, or delete one traffic matching list of a site."""

    operation: Literal[
        "traffic_list_create", "traffic_list_update", "traffic_list_delete"
    ]
    site_id: UUID
    list_id: UUID | None
    before: Rule | None
    after: Rule | None
    reason: Reason

    @model_validator(mode="after")
    def _has_the_shape_of_its_operation(self) -> TrafficListProposal:
        if self.operation == "traffic_list_create":
            if self.list_id is not None or self.before is not None:
                raise ValueError("a created list has no ID or current state")
            if self.after is None or set(self.after) != _LIST_WRITE_KEYS:
                raise ValueError("a created list needs a name, type, and items")
            return self
        before = self.before
        if self.list_id is None or before is None:
            raise ValueError("a changed list needs its current state")
        if set(before) != _LIST_WRITE_KEYS | {"id"} or before["id"] != str(
            self.list_id
        ):
            raise ValueError("the current state needs the ID, name, type, and items")
        if self.operation == "traffic_list_delete":
            if self.after is not None:
                raise ValueError("a deleted list has no replacement")
        elif (
            self.after is None
            or set(self.after) != _LIST_WRITE_KEYS
            or self.after["type"] != before["type"]
        ):
            raise ValueError("a replacement needs a name, items, and the same type")
        return self


Proposal = Annotated[
    PolicyProposal | ReorderProposal | TrafficListProposal,
    Field(discriminator="operation"),
]
PROPOSAL_ADAPTER: TypeAdapter[Proposal] = TypeAdapter(Proposal)


class FirewallController:
    """Build previews and send one closed policy, ordering, or list operation."""

    def __init__(self, api: UniFiNetworkApi, scope: PolicyScope) -> None:
        self.api = api
        self.scope = scope

    @staticmethod
    def _path(site_id: UUID, policy_id: UUID | None = None) -> str:
        path = f"/v1/sites/{site_id}/firewall/policies"
        return path if policy_id is None else f"{path}/{policy_id}"

    @staticmethod
    def _list_path(site_id: UUID, list_id: UUID | None = None) -> str:
        path = f"/v1/sites/{site_id}/traffic-matching-lists"
        return path if list_id is None else f"{path}/{list_id}"

    @staticmethod
    def _zone_query(target: RuleTarget) -> dict[str, int | str]:
        return {
            "sourceFirewallZoneId": str(target.source_zone),
            "destinationFirewallZoneId": str(target.destination_zone),
        }

    def rule(self, site_id: UUID, policy_id: UUID) -> Rule:
        return self.api.get(self._path(site_id, policy_id))

    def traffic_list(self, site_id: UUID, list_id: UUID) -> Rule:
        """Read a list as its ID, name, type, and items."""
        return list_projection(self.api.get(self._list_path(site_id, list_id)), list_id)

    def order(self, target: RuleTarget) -> RuleOrder:
        response = self.api.get(
            self._path(target.site_id) + "/ordering", self._zone_query(target)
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
                found = self.api.get(self._list_path(site_id, list_id))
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

    def create_preview(
        self, site_id: UUID, rule: CreateRule, reason: str
    ) -> PolicyProposal:
        target = RuleTarget(
            site_id=site_id,
            source_zone=rule.source.zoneId,
            destination_zone=rule.destination.zoneId,
        )
        self.scope.check(target, None)
        after = rule.body()
        self._check_references(site_id, after)
        return PolicyProposal(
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
    ) -> PolicyProposal:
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
            return PolicyProposal(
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
        return PolicyProposal(
            operation="update",
            target=target,
            policy_id=policy_id,
            before=before,
            after=after,
            order=order,
            reason=reason,
        )

    def reorder_preview(
        self,
        site_id: UUID,
        source_zone: UUID,
        destination_zone: UUID,
        after_order: RuleOrder,
        reason: str,
    ) -> ReorderProposal:
        target = RuleTarget(
            site_id=site_id, source_zone=source_zone, destination_zone=destination_zone
        )
        self.scope.check_reorder(target)
        order = self.order(target)
        try:
            _check_reorder(order, after_order)
        except ValueError as error:
            raise UniFiApiError("UNIFI_INPUT_INVALID", str(error)) from None
        self.scope.check_reorder_positions(order, after_order)
        return ReorderProposal(
            operation="reorder",
            target=target,
            order=order,
            after_order=after_order,
            reason=reason,
        )

    def list_create_preview(
        self, site_id: UUID, body: TrafficListBody, reason: str
    ) -> TrafficListProposal:
        self.scope.check_list_site(site_id)
        return TrafficListProposal(
            operation="traffic_list_create",
            site_id=site_id,
            list_id=None,
            before=None,
            after=canonical_list(body),
            reason=reason,
        )

    def list_update_preview(
        self, site_id: UUID, list_id: UUID, body: TrafficListBody, reason: str
    ) -> TrafficListProposal:
        self.scope.check_list_site(site_id)
        before = self.traffic_list(site_id, list_id)
        _supported_list(before)
        after = canonical_list(body)
        _check_list_change(before, after, "UNIFI_INPUT_INVALID")
        self._check_list_users(site_id, list_id, deleting=False)
        return TrafficListProposal(
            operation="traffic_list_update",
            site_id=site_id,
            list_id=list_id,
            before=before,
            after=after,
            reason=reason,
        )

    def list_delete_preview(
        self, site_id: UUID, list_id: UUID, reason: str
    ) -> TrafficListProposal:
        self.scope.check_list_site(site_id)
        before = self.traffic_list(site_id, list_id)
        self._check_list_users(site_id, list_id, deleting=True)
        return TrafficListProposal(
            operation="traffic_list_delete",
            site_id=site_id,
            list_id=list_id,
            before=before,
            after=None,
            reason=reason,
        )

    def _check_list_users(
        self, site_id: UUID, list_id: UUID, *, deleting: bool
    ) -> None:
        """Refuse a list change that reaches a policy the scope does not cover.

        A deleted list may have no user at all. An updated list may be used by
        user-defined policies of the configured zone pairs, apart from the
        protected ones. The operator can accept other users of one list by
        naming them in `traffic_list_exceptions`, but never a policy that is
        system-defined or sits at the default index.
        """
        users = scan_references(self.api, site_id, list_id)
        if deleting and users:
            raise _referenced("a firewall policy still references the list")
        accepted = self.scope.traffic_list_exceptions.get(list_id, set())
        for policy in users:
            metadata = policy.get("metadata")
            origin = metadata.get("origin") if isinstance(metadata, dict) else None
            if origin != "USER_DEFINED" or policy.get("index") == _DEFAULT_RULE_INDEX:
                raise _referenced("a system-defined policy references the list")
            policy_id = _uuid(policy.get("id"))
            if policy_id in accepted:
                continue
            if (
                policy_id is None
                or policy_id in self.scope.protected_policy_ids
                or _zone_pair(site_id, policy) not in self.scope.targets
            ):
                raise _referenced(
                    "a policy outside the configured firewall scope references the list"
                )

    @staticmethod
    def _user_target(site_id: UUID, policy_id: UUID, rule: Rule) -> RuleTarget:
        metadata = rule.get("metadata")
        source, destination = rule.get("source"), rule.get("destination")
        if (
            rule.get("id") != str(policy_id)
            or not isinstance(metadata, dict)
            or metadata.get("origin") != "USER_DEFINED"
            or rule.get("index") == _DEFAULT_RULE_INDEX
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
    def _approved_body(proposal: PolicyProposal) -> Rule:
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

    @staticmethod
    def _approved_list(after: Rule | None) -> Rule:
        """Return the approved list body when it is valid and canonical."""
        if after is None:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED", "the proposal carries no replacement body"
            )
        try:
            body = canonical_list(after)
        except ValidationError:
            raise UniFiApiError(
                "UNIFI_RULE_UNSUPPORTED",
                "the approved list is outside the supported profile",
            ) from None
        if body != after:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED", "the approved list is not canonical"
            )
        return body

    def recheck(self, proposal: Proposal) -> None:
        """Check operation shape and reject changes since the identical preview."""
        self.scope.check_proposal(proposal)
        if isinstance(proposal, ReorderProposal):
            self._recheck_reorder(proposal)
        elif isinstance(proposal, TrafficListProposal):
            self._recheck_list(proposal)
        else:
            self._recheck_policy(proposal)

    def _recheck_reorder(self, proposal: ReorderProposal) -> None:
        try:
            _check_reorder(proposal.order, proposal.after_order)
        except ValueError:
            raise UniFiApiError(
                "UNIFI_TARGET_REFUSED", "invalid reorder proposal"
            ) from None
        self.scope.check_reorder_positions(proposal.order, proposal.after_order)
        if self.order(proposal.target) != proposal.order:
            raise UniFiApiError(
                "UNIFI_POLICY_CHANGED", "rule order changed since the approved preview"
            )

    def _recheck_list(self, proposal: TrafficListProposal) -> None:
        site_id, list_id, before = proposal.site_id, proposal.list_id, proposal.before
        if proposal.operation == "traffic_list_create":
            if list_id is not None or before is not None:
                raise UniFiApiError("UNIFI_TARGET_REFUSED", "invalid create proposal")
            self._approved_list(proposal.after)
            return
        if list_id is None or before is None:
            raise UniFiApiError("UNIFI_TARGET_REFUSED", "a current list is required")
        if self.traffic_list(site_id, list_id) != before:
            raise UniFiApiError(
                "UNIFI_POLICY_CHANGED", "list changed since the approved preview"
            )
        deleting = proposal.operation == "traffic_list_delete"
        if not deleting:
            after = self._approved_list(proposal.after)
            _check_list_change(before, after, "UNIFI_TARGET_REFUSED")
        elif proposal.after is not None:
            raise UniFiApiError("UNIFI_TARGET_REFUSED", "delete must describe removal")
        self._check_list_users(site_id, list_id, deleting=deleting)

    def _recheck_policy(self, proposal: PolicyProposal) -> None:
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
        if isinstance(proposal, ReorderProposal):
            return self.api._request(
                "PUT",
                self._path(proposal.target.site_id) + "/ordering",
                query=self._zone_query(proposal.target),
                body={
                    "orderedFirewallPolicyIds": proposal.after_order.model_dump(
                        mode="json"
                    )
                },
            )
        if isinstance(proposal, TrafficListProposal):
            return self.api._request(
                {
                    "traffic_list_create": "POST",
                    "traffic_list_update": "PUT",
                    "traffic_list_delete": "DELETE",
                }[proposal.operation],
                self._list_path(proposal.site_id, proposal.list_id),
                body=proposal.after,
            )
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


def _supported_list(current: Rule) -> None:
    """Refuse a controller list that the replacement profile cannot hold."""
    try:
        canonical_list({key: current[key] for key in _LIST_WRITE_KEYS})
    except ValidationError:
        raise UniFiApiError(
            "UNIFI_RULE_UNSUPPORTED",
            "controller traffic matching list is outside the supported profile",
        ) from None


def _check_list_change(before: Rule, after: Rule, code: str) -> None:
    """Require a replacement of the same type that changes the list."""
    if after["type"] != before["type"]:
        raise UniFiApiError(code, "a traffic matching list cannot change its type")
    if after["name"] == before["name"] and list_items_normalized(
        after["items"]
    ) == list_items_normalized(before["items"]):
        raise UniFiApiError(code, "the edit does not change the list")


def _referenced(detail: str) -> UniFiApiError:
    return UniFiApiError("UNIFI_TRAFFIC_LIST_REFERENCED", detail)


def _uuid(value: object) -> UUID | None:
    try:
        return UUID(str(value))
    except ValueError:
        return None


def _zone_pair(site_id: UUID, policy: Rule) -> RuleTarget | None:
    """Return the zone pair of a policy, or None when it names no valid pair."""
    try:
        return RuleTarget.model_validate(
            {
                "site_id": site_id,
                "source_zone": policy["source"]["zoneId"],
                "destination_zone": policy["destination"]["zoneId"],
            }
        )
    except (KeyError, TypeError, ValueError):
        return None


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
    observed_id: UUID | None,
) -> bool:
    """Whether the controller now holds exactly what the proposal approved.

    `observed_id` is the policy or list ID that the write reached. A reorder
    needs none.
    """
    if isinstance(proposal, ReorderProposal):
        return controller.order(proposal.target) == proposal.after_order
    if isinstance(proposal, TrafficListProposal):
        return _list_read_back(controller, proposal, observed_id)
    return _policy_read_back(controller, proposal, observed_id)


def _list_read_back(
    controller: FirewallController, proposal: TrafficListProposal, list_id: UUID | None
) -> bool:
    if list_id is None:
        return False
    if proposal.operation == "traffic_list_delete":
        try:
            controller.traffic_list(proposal.site_id, list_id)
        except UniFiApiError as error:
            if error.code == "UNIFI_API_UNSUPPORTED":
                return True
            raise
        return False
    expected = proposal.after
    if expected is None:
        return False
    observed = controller.traffic_list(proposal.site_id, list_id)
    return (
        observed["name"] == expected["name"]
        and observed["type"] == expected["type"]
        and list_items_normalized(observed["items"])
        == list_items_normalized(expected["items"])
    )


def _policy_read_back(
    controller: FirewallController,
    proposal: PolicyProposal,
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
