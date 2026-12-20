"""
Optional, decoupled UiPath Automation Cloud integration adapter.

AgentFlow runs completely offline without UiPath; this adapter is only invoked when an
already-approved ticket is explicitly dispatched to UiPath Orchestrator.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from agentflow.schemas import AgentFlowError, ApprovalRequiredError, ApprovalStatus, ExecutionEvidence, PolicyViolationError, TriageResult


_MAX_DEPTH = 4


def _unwrap_json_string(value: str) -> tuple[bool, Any]:
    stripped = value.strip()
    if len(stripped) < 2:
        return False, value
    if (stripped.startswith('"') and stripped.endswith('"')) or (
        (stripped.startswith("{") and stripped.endswith("}"))
        or (stripped.startswith("[") and stripped.endswith("]"))
    ):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return False, value
        if isinstance(parsed, (str, dict, list)):
            return True, parsed
    return False, value


def _normalize_value(value: Any, depth: int = 0) -> Any:
    if depth >= _MAX_DEPTH:
        return value
    if isinstance(value, dict):
        return {str(k): _normalize_value(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_value(v, depth + 1) for v in value]
    if isinstance(value, str):
        changed, unwrapped = _unwrap_json_string(value)
        if changed:
            return _normalize_value(unwrapped, depth + 1)
    return value


def normalize_output_arguments(raw: Any) -> dict[str, Any]:
    """Normalize raw dict or doubly-encoded JSON OutputArguments returned by UiPath."""
    current = raw
    for _ in range(_MAX_DEPTH):
        if isinstance(current, dict):
            return {str(k): _normalize_value(v) for k, v in current.items()}
        if isinstance(current, str):
            stripped = current.strip()
            if not stripped:
                return {}
            try:
                current = json.loads(stripped)
            except ValueError:
                return {}
            continue
        if current is None:
            return {}
        return {"value": _normalize_value(current)}
    return {}


def parse_order_lookup_result(output_arguments: dict[str, Any]) -> dict[str, Any]:
    """Normalize standard AgentFlow_OrderStatusLookup output contract keys."""
    args = normalize_output_arguments(output_arguments)
    status = str(args.get("out_orderStatus") or "").strip()
    normalized = status.upper().replace(" ", "_")
    if normalized in ("MISSING_ORDER_REFERENCE", "MISSING_REFERENCE"):
        lookup_status = "MISSING_REFERENCE"
    elif normalized in ("NOT_FOUND", "UNKNOWN", "ORDER_NOT_FOUND"):
        lookup_status = "NOT_FOUND"
    elif status:
        lookup_status = "FOUND"
    else:
        lookup_status = "MALFORMED"
    return {
        "lookup_status": lookup_status,
        "reference_id": args.get("out_referenceId"),
        "order_status": status or None,
        "tracking_number": args.get("out_trackingNumber") or None,
        "estimated_delivery": args.get("out_estimatedDelivery") or None,
        "summary": args.get("out_summary") or None,
    }


@dataclass(slots=True)
class UiPathConfig:
    """
    Optional UiPath Orchestrator settings.
    External UiPath execution is explicitly DISABLED by default (`enabled=False`) and
    requires both opt-in enablement and valid human-approved tickets.
    """

    enabled: bool = False
    base_url: str = "https://cloud.uipath.com"
    organization_name: str = ""
    tenant_name: str = ""
    client_id: str = ""
    client_secret: str = ""
    folder_key: str = ""
    scope: str = "OR.Execution OR.Jobs"
    runtime_type: str = "Serverless"
    default_process_name: str = "AgentFlow_TicketProcessor"
    order_lookup_process_name: str = "AgentFlow_OrderStatusLookup.process.RPA.Workflow"
    timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls) -> "UiPathConfig":
        raw_enabled = os.getenv("UIPATH_ENABLED", "false").strip().lower()
        return cls(
            enabled=raw_enabled in ("1", "true", "yes"),
            base_url=os.getenv("UIPATH_BASE_URL", "https://cloud.uipath.com"),
            organization_name=os.getenv("UIPATH_ORGANIZATION_NAME", ""),
            tenant_name=os.getenv("UIPATH_TENANT_NAME", ""),
            client_id=os.getenv("UIPATH_CLIENT_ID", ""),
            client_secret=os.getenv("UIPATH_CLIENT_SECRET", ""),
            folder_key=os.getenv("UIPATH_FOLDER_KEY", ""),
            scope=os.getenv("UIPATH_SCOPE", "OR.Execution OR.Jobs"),
            runtime_type=os.getenv("UIPATH_RUNTIME_TYPE", "Serverless"),
            default_process_name=os.getenv("UIPATH_DEFAULT_PROCESS_NAME", "AgentFlow_TicketProcessor"),
            order_lookup_process_name=os.getenv(
                "UIPATH_ORDER_LOOKUP_PROCESS_NAME", "AgentFlow_OrderStatusLookup.process.RPA.Workflow"
            ),
        )

    @property
    def is_configured(self) -> bool:
        return all(
            bool(str(v).strip())
            for v in (
                self.base_url,
                self.organization_name,
                self.tenant_name,
                self.client_id,
                self.client_secret,
                self.folder_key,
            )
        )


class OptionalUiPathAdapter:
    """
    Lightweight stdlib UiPath Orchestrator dispatcher for approved AgentFlow tickets.
    Supports both offline payload preview (dry_run=True) and live OAuth StartJobs execution.
    """

    def __init__(self, config: UiPathConfig | None = None) -> None:
        self.config = config or UiPathConfig.from_env()

    def build_start_jobs_payload(
        self,
        triage: TriageResult,
        *,
        action: str,
        release_key: str,
        approver_email: str,
    ) -> dict[str, Any]:
        order_ref = (triage.entities.primary_order_reference or "").strip()
        input_args = {
            "in_ticketId": triage.ticket_id,
            "in_ticketNumber": triage.ticket_id,
            "in_category": triage.ticket_category.value,
            "in_action": action,
            "in_orderReference": order_ref,
            "in_approvedByEmail": approver_email,
        }
        return {
            "startInfo": {
                "ReleaseKey": release_key,
                "Strategy": "ModernJobsCount",
                "JobsCount": 1,
                "RuntimeType": self.config.runtime_type,
                "InputArguments": json.dumps(input_args),
            }
        }

    def select_process_name(self, triage: TriageResult, action: str) -> str:
        if triage.ticket_category.value == "ORDER_STATUS" and action == "order_status_lookup":
            return self.config.order_lookup_process_name
        return self.config.default_process_name

    def _assert_authorized(self, triage: TriageResult, action: str) -> None:
        if triage.approval_status == ApprovalStatus.BLOCKED:
            raise PolicyViolationError(
                "UiPath dispatch blocked: ticket failed security/policy checks.",
                code="SECURITY_BLOCKED",
            )
        if triage.approval_status == ApprovalStatus.REJECTED:
            raise ApprovalRequiredError(
                "UiPath dispatch forbidden: ticket was explicitly rejected.",
                details={"ticket_id": triage.ticket_id},
            )
        if triage.approval_required and triage.approval_status not in (
            ApprovalStatus.APPROVED,
            ApprovalStatus.EDITED_AND_APPROVED,
        ):
            raise ApprovalRequiredError(
                f"UiPath dispatch requires explicit human approval before executing '{action}'.",
                details={"ticket_id": triage.ticket_id, "approval_status": triage.approval_status.value},
            )

    def dispatch_dry_run(
        self,
        triage: TriageResult,
        *,
        action: str,
        approver_email: str = "admin@local",
    ) -> dict[str, Any]:
        self._assert_authorized(triage, action)
        process_name = self.select_process_name(triage, action)
        return {
            "mode": "dry_run",
            "provider": "uipath",
            "enabled": self.config.enabled,
            "process_name": process_name,
            "payload": self.build_start_jobs_payload(
                triage,
                action=action,
                release_key="<resolved-at-runtime>",
                approver_email=approver_email,
            ),
        }

    def dispatch_live(
        self,
        triage: TriageResult,
        *,
        action: str,
        approver_email: str,
        release_key: str | None = None,
    ) -> ExecutionEvidence:
        if not self.config.enabled:
            raise AgentFlowError(
                "External UiPath execution is disabled by default. Set enabled=True (or UIPATH_ENABLED=true) explicitly to opt in.",
                code="UIPATH_DISABLED",
            )
        self._assert_authorized(triage, action)
        if not self.config.is_configured:
            raise AgentFlowError(
                "UiPath Orchestrator credentials are not configured in environment.",
                code="UIPATH_NOT_CONFIGURED",
            )

        token = self._fetch_token()
        target_process = self.select_process_name(triage, action)
        resolved_key = release_key or self._discover_release_key(token, target_process)
        payload = self.build_start_jobs_payload(
            triage,
            action=action,
            release_key=resolved_key,
            approver_email=approver_email,
        )

        odata_base = (
            f"{self.config.base_url.rstrip('/')}/{self.config.organization_name}/"
            f"{self.config.tenant_name}/orchestrator_/odata"
        )
        req = urllib.request.Request(
            url=f"{odata_base}/Jobs/UiPath.Server.Configuration.OData.StartJobs",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "X-UIPATH-OrganizationUnitId": self.config.folder_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            raise AgentFlowError(f"UiPath StartJobs failed: {exc}", code="UIPATH_DISPATCH_ERROR") from exc

        job = (body.get("value") or [{}])[0]
        raw_state = str(job.get("State") or "Pending")
        status_map = {
            "Pending": "QUEUED",
            "Running": "RUNNING",
            "Successful": "SUCCEEDED",
            "Faulted": "FAILED",
            "Stopped": "CANCELLED",
        }
        mapped = status_map.get(raw_state, "QUEUED")
        norm_outputs = normalize_output_arguments(job.get("OutputArguments"))

        return ExecutionEvidence(
            verified=(mapped == "SUCCEEDED"),
            provider="uipath",
            execution_status=mapped,
            job_id=str(job.get("Id") or ""),
            action=action,
            summary=f"UiPath job {job.get('Id')} ({target_process}) state: {raw_state}",
            output_data=norm_outputs,
        )

    def _fetch_token(self) -> str:
        form = urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "scope": self.config.scope,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url=f"{self.config.base_url.rstrip('/')}/identity_/connect/token",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return str(data["access_token"])
        except (urllib.error.HTTPError, urllib.error.URLError, KeyError, ValueError) as exc:
            raise AgentFlowError(f"UiPath OAuth authentication failed: {exc}", code="UIPATH_AUTH_ERROR") from exc

    def _discover_release_key(self, token: str, process_name: str) -> str:
        odata_base = (
            f"{self.config.base_url.rstrip('/')}/{self.config.organization_name}/"
            f"{self.config.tenant_name}/orchestrator_/odata"
        )
        req = urllib.request.Request(
            url=f"{odata_base}/Releases?$top=50",
            headers={
                "Authorization": f"Bearer {token}",
                "X-UIPATH-OrganizationUnitId": self.config.folder_key,
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                releases = json.loads(resp.read().decode("utf-8")).get("value", [])
        except (urllib.error.HTTPError, urllib.error.URLError, ValueError) as exc:
            raise AgentFlowError(f"Failed to query UiPath releases: {exc}", code="UIPATH_RELEASE_ERROR") from exc

        for item in releases:
            if item.get("Name") == process_name or item.get("ProcessKey") == process_name:
                return str(item["Key"])
        raise AgentFlowError(f"UiPath release '{process_name}' not found.", code="UIPATH_RELEASE_NOT_FOUND")
