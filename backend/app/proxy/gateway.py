"""Deep GovernanceGateway Module & EgressHandle (Hybrid Option B + Option C Architecture).

Consolidates Steps 1–6 (policy/header resolution & sanitization, pre-ingress media guards,
full segment inspection, Shadow Mode, Vault acquisition, conformal cloaking + Fail-Closed
zero-mapping upgrade, unified ingress audit) and Step 7b (managed streaming/non-streaming
restoration with `asyncio.shield` audit finalization) behind ONE narrow Interface.

Protocol-specific wire execution (Step 7a: OpenAI Chat, native Anthropic thinking/signature
passthrough, OpenAI Responses 404/405/501 fallback) stays cleanly outside the Seam via
stateless `ProtocolCodec` Adapters.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal, Protocol

from fastapi import Request
from fastapi.responses import JSONResponse

from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault, apply_alias_remaps_to_payload
from app.config import RuntimePolicy
from app.routes.proxy_helpers import (
    VALID_NUMERIC_PROFILES,
    ToolCallStreamRestorerAdapter,
    _FailClosedZeroMappingError,
    _cloak_tools_and_schema,
    _count_multimodal_images,
    _derive_conversation_session_id,
    _extract_last_user_content,
    _extract_message_inspect_segments,
    _extract_tools_and_schema_segments,
    apply_shadow_mode,
    audit_record_safe,
    detect_encrypted_document_in_messages,
    detect_forged_image_in_messages,
    make_tool_call_restorer,
    restore_text_with_vault,
    restore_tool_arguments,
    restore_tool_calls,
    restore_tool_name,
    sanitize_session_id_header,
)
from app.routes.proxy_helpers.message_cloak import _cloak_messages_with_inspected_detailed
from app.routes.security import (
    resolve_effective_image_guard,
    resolve_effective_mode,
    resolve_upstream_override,
)
from app.schemas import InspectResult, MultimodalImageGuard, NumericCloakProfile, PolicyMode

if TYPE_CHECKING:
    from app.runtime import GatewayRuntime


RouteKind = Literal["openai_chat", "anthropic_messages", "openai_responses"]


class BlockReason(str, Enum):
    """Canonical Fail-Closed ingress block categories returned as values by `GovernanceGateway.admit`."""

    MEDIA_ENCRYPTED_DOC = "encrypted_file_bypass"
    MEDIA_FORGED_OR_STEGO = "encoded_smuggling_bypass"
    MEDIA_MULTIMODAL_BLOCKED = "multimodal_image_bypass"
    POLICY_BLOCK = "policy_block"
    SESSION_CONFLICT = "prismguard_session_conflict"
    CLOAK_ZERO_MAPPING_FAIL_CLOSED = "cloak_zero_mapping_fail_closed"


def is_method_monkeypatched(obj: Any, name: str) -> bool:
    """Return True if an instance attribute overrides its class method (preserves legacy mock-upstream tests)."""
    if name not in getattr(obj, "__dict__", {}):
        return False
    inst_val = obj.__dict__[name]
    cls_val = getattr(type(obj), name, None)
    if cls_val is None:
        return True
    return getattr(inst_val, "__func__", None) is not cls_val


@dataclass(frozen=True)
class IngressRequest:
    """Protocol-neutral ingress envelope submitted to `GovernanceGateway.admit`."""

    request: Request
    raw_body: dict[str, Any]
    unified_messages: list[dict[str, Any]]
    linked_session_id: str | None = None
    for_anthropic_native_check: bool = False
    upstream_mode_label_fn: Callable[[str], str] | None = None


@dataclass(frozen=True)
class BlockedOutcome:
    """Fail-Closed ingress block result carrying guaranteed-sanitized `X-PrismGuard-*` headers."""

    request_id: str
    session_id: str
    safe_session_header: str
    mode: PolicyMode
    reason: BlockReason
    risk_category: str
    message: str
    headers: dict[str, str]
    http_status: int = 403
    multimodal_img_count: int = 0
    latency_dict: dict[str, Any] | None = None


class ProtocolCodec(Protocol):
    """Stateless protocol Adapter at the `GovernanceGateway` Seam (no I/O, no side effects)."""

    route_kind: RouteKind
    session_prefix: str
    audit_label: str

    def extra_headers(self, request_id: str) -> dict[str, str]: ...

    def format_block_response(self, blocked: BlockedOutcome) -> JSONResponse: ...


class EgressSession:
    """Managed streaming/non-streaming restoration context with guaranteed `asyncio.shield` audit finalization."""

    def __init__(
        self,
        *,
        vault: SessionVault | None,
        audit_store: Any,
        request_id: str,
    ) -> None:
        self.vault = vault
        self._audit = audit_store
        self._request_id = request_id
        self._text_restorer: StreamRestorer | None = StreamRestorer(vault) if vault is not None else None
        self._reasoning_restorer: StreamRestorer | None = StreamRestorer(vault) if vault is not None else None
        self._tool_restorers: dict[int, ToolCallStreamRestorerAdapter] = {}
        self._block_restorers: dict[int, Any] = {}
        self._total_restores: int = 0
        self._finalized: bool = False

    @property
    def is_active(self) -> bool:
        return self.vault is not None

    @property
    def total_restores(self) -> int:
        return self._total_restores

    def add_restores(self, count: int) -> None:
        if count > 0:
            self._total_restores += int(count)

    def feed_text(self, delta: str) -> str:
        if not delta or self._text_restorer is None:
            return delta
        out, traces = self._text_restorer.feed(delta)
        self._total_restores += len(traces)
        return out

    def flush_text(self) -> str:
        if self._text_restorer is None:
            return ""
        out, traces = self._text_restorer.flush()
        self._total_restores += len(traces)
        return out

    def feed_reasoning(self, delta: str) -> str:
        if not delta or self._reasoning_restorer is None:
            return delta
        out, traces = self._reasoning_restorer.feed(delta)
        self._total_restores += len(traces)
        return out

    def flush_reasoning(self) -> str:
        if self._reasoning_restorer is None:
            return ""
        out, traces = self._reasoning_restorer.flush()
        self._total_restores += len(traces)
        return out

    def feed_tool_args(self, index: int, delta: str) -> str:
        if not delta or self.vault is None:
            return delta
        adapter = self._tool_restorers.get(index)
        if adapter is None:
            adapter = make_tool_call_restorer(self.vault)
            self._tool_restorers[index] = adapter
        out, cnt = adapter.feed(delta)
        self._total_restores += cnt
        return out

    def flush_tool_args(self, index: int) -> str:
        adapter = self._tool_restorers.get(index)
        if adapter is None:
            return ""
        out, cnt = adapter.flush()
        self._total_restores += cnt
        return out

    def iter_tool_arg_flushes(self) -> list[tuple[int, str]]:
        flushed: list[tuple[int, str]] = []
        for idx, adapter in list(self._tool_restorers.items()):
            rem, cnt = adapter.flush()
            self._total_restores += cnt
            if rem:
                flushed.append((idx, rem))
        return flushed

    def feed_block_text(self, block_index: int, delta: str) -> str:
        if not delta or self.vault is None:
            return delta
        restorer = self._block_restorers.get(block_index)
        if restorer is None:
            restorer = StreamRestorer(self.vault)
            self._block_restorers[block_index] = restorer
        out, traces = restorer.feed(delta)
        self._total_restores += len(traces)
        return out

    def flush_block_text(self, block_index: int) -> str:
        restorer = self._block_restorers.pop(block_index, None)
        if restorer is None or isinstance(restorer, ToolCallStreamRestorerAdapter):
            return ""
        out, traces = restorer.flush()
        self._total_restores += len(traces)
        return out

    def feed_block_tool_json(self, block_index: int, delta: str) -> str:
        if not delta or self.vault is None:
            return delta
        restorer = self._block_restorers.get(block_index)
        if restorer is None:
            restorer = make_tool_call_restorer(self.vault)
            self._block_restorers[block_index] = restorer
        out, cnt = restorer.feed(delta)
        self._total_restores += cnt
        return out

    def flush_block_any(self, block_index: int) -> tuple[str, bool]:
        """Pop and flush block restorer; returns `(remaining_text, is_tool_json)`."""
        restorer = self._block_restorers.pop(block_index, None)
        if restorer is None:
            return "", False
        if isinstance(restorer, ToolCallStreamRestorerAdapter):
            rem, cnt = restorer.flush()
            self._total_restores += cnt
            return rem, True
        rem, traces = restorer.flush()
        self._total_restores += len(traces)
        return rem, False

    def flush_all_blocks(self) -> list[tuple[int, str, bool]]:
        out: list[tuple[int, str, bool]] = []
        for idx in list(self._block_restorers.keys()):
            rem, is_json = self.flush_block_any(idx)
            if rem:
                out.append((idx, rem, is_json))
        return out

    def restore_tool_name(self, name: str) -> str:
        restored, cnt = restore_tool_name(name, self.vault)
        self._total_restores += cnt
        return restored

    def restore_text(self, text: str) -> str:
        if not text or self.vault is None:
            return text
        restored, traces = restore_text_with_vault(text, self.vault)
        self._total_restores += len(traces)
        return restored

    def restore_tool_calls(self, tool_calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not tool_calls or self.vault is None:
            return tool_calls
        restored, cnt = restore_tool_calls(tool_calls, self.vault)
        self._total_restores += cnt
        return restored

    def restore_tool_arguments(self, raw_args: str) -> str:
        if not raw_args or self.vault is None:
            return raw_args
        restored, traces = restore_tool_arguments(raw_args, self.vault)
        self._total_restores += len(traces)
        return restored

    async def finalize(self) -> None:
        if self._finalized:
            return
        self._finalized = True
        if self._total_restores > 0:
            try:
                await asyncio.shield(
                    asyncio.to_thread(
                        self._audit.update_restore_count,
                        self._request_id,
                        self._total_restores,
                    )
                )
            except Exception:
                pass

    async def __aenter__(self) -> "EgressSession":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.finalize()


class EgressHandle:
    """Single-use capability issued exclusively inside `ProceedOutcome` to enter an `EgressSession`."""

    def __init__(
        self,
        *,
        vault: SessionVault | None,
        audit_store: Any,
        request_id: str,
    ) -> None:
        self.vault = vault
        self._audit = audit_store
        self._request_id = request_id
        self._opened = False

    def open(self) -> EgressSession:
        if self._opened:
            raise RuntimeError("EgressHandle may only be opened once per admitted turn")
        self._opened = True
        return EgressSession(
            vault=self.vault,
            audit_store=self._audit,
            request_id=self._request_id,
        )


@dataclass
class ProceedOutcome:
    """Admitted turn ready for protocol-native upstream execution and managed egress restoration."""

    request_id: str
    session_id: str
    safe_session_header: str
    policy: RuntimePolicy
    effective_mode: PolicyMode
    effective_numeric_profile: NumericCloakProfile
    effective_image_guard: MultimodalImageGuard
    upstream_override: str | None
    effective_upstream: str
    inspect_result: InspectResult
    shadow_would_action: str
    multimodal_img_count: int
    headers: dict[str, str]
    forward_messages: list[dict[str, Any]]
    schema_overrides: dict[str, Any] = field(default_factory=dict)
    last_user_text: str = ""
    cloaked_preview: str = ""
    cloak_ms: float = 0.0
    input_char_count: int = 0
    privacy_budget_escalated: bool = False
    egress: EgressHandle = field(repr=False, default=None)  # type: ignore[assignment]


IngressOutcome = BlockedOutcome | ProceedOutcome


class GovernanceGateway:
    """Deep governance Module executing Steps 1–6 atomically across all LLM proxy protocols."""

    def __init__(self, rt: GatewayRuntime) -> None:
        self._rt = rt

    async def admit(
        self,
        ingress: IngressRequest,
        codec: ProtocolCodec,
    ) -> IngressOutcome:
        rt = self._rt
        request = ingress.request
        body = ingress.raw_body
        unified_messages = ingress.unified_messages
        pol_snap = rt.settings.ensure_policy_usable()
        pol = pol_snap.policy
        pol_ver = pol_snap.version
        pol_digest = pol_snap.digest

        # Step 1: Context, policy strictness gating, and single-point session header sanitization
        if ingress.linked_session_id:
            session_id = ingress.linked_session_id
        else:
            session_id = _derive_conversation_session_id(
                request,
                unified_messages,
                fallback_prefix=codec.session_prefix,
            )
        safe_session_hdr = sanitize_session_id_header(session_id)

        eff_mode = resolve_effective_mode(request, request.headers.get("x-prismguard-mode"), pol.mode)
        num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
        eff_num_profile: NumericCloakProfile = (
            num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
        )
        upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)
        eff_img_guard = resolve_effective_image_guard(
            request, request.headers.get("x-prismguard-image-guard"), pol.multimodal_image_guard
        )
        _, last_user_text = _extract_last_user_content(unified_messages)

        # Step 2: Offloaded pre-ingress media guards (encrypted doc, forged media/stego, multimodal block)
        multimodal_img_count = await asyncio.to_thread(_count_multimodal_images, unified_messages)
        shadow_would_override = ""

        enc_doc_reason = await asyncio.to_thread(detect_encrypted_document_in_messages, unified_messages)
        if enc_doc_reason:
            if eff_mode == "shadow":
                shadow_would_override = "BLOCK"
            else:
                return await self._emit_media_block(
                    codec=codec,
                    session_id=session_id,
                    safe_session_hdr=safe_session_hdr,
                    eff_mode=eff_mode,
                    pol_ver=pol_ver,
                    pol_digest=pol_digest,
                    reason=BlockReason.MEDIA_ENCRYPTED_DOC,
                    risk_category="encrypted_file_bypass",
                    message=enc_doc_reason,
                    detect_ms=0.2,
                    upstream_label=f"none ({codec.audit_label} encrypted file blocked)",
                    prompt_preview=f"[ENCRYPTED FILE] {last_user_text[:120]}",
                    cloaked_preview="[BLOCKED AT INGRESS - ENCRYPTED FILE PAYLOAD - 0 BYTES EGRESS]",
                    hits_summary=[{"category": "encrypted_file_bypass", "text": "", "source": "L1_REGEX"}],
                )

        forged_img_reason = await asyncio.to_thread(
            detect_forged_image_in_messages, unified_messages, l1_scanner=rt.l1
        )
        if forged_img_reason:
            if eff_mode == "shadow":
                shadow_would_override = "BLOCK"
            else:
                return await self._emit_media_block(
                    codec=codec,
                    session_id=session_id,
                    safe_session_hdr=safe_session_hdr,
                    eff_mode=eff_mode,
                    pol_ver=pol_ver,
                    pol_digest=pol_digest,
                    reason=BlockReason.MEDIA_FORGED_OR_STEGO,
                    risk_category="encoded_smuggling_bypass",
                    message=forged_img_reason,
                    detect_ms=0.2,
                    upstream_label=f"none ({codec.audit_label} forged image blocked)",
                    prompt_preview=f"[FORGED IMAGE] {last_user_text[:120]}",
                    cloaked_preview="[BLOCKED AT INGRESS - FORGED IMAGE PAYLOAD - 0 BYTES EGRESS]",
                    hits_summary=[{"category": "encoded_smuggling_bypass", "text": "", "source": "L1_REGEX"}],
                )

        if multimodal_img_count > 0 and eff_img_guard == "block":
            if eff_mode == "shadow":
                shadow_would_override = "BLOCK"
            else:
                return await self._emit_media_block(
                    codec=codec,
                    session_id=session_id,
                    safe_session_hdr=safe_session_hdr,
                    eff_mode=eff_mode,
                    pol_ver=pol_ver,
                    pol_digest=pol_digest,
                    reason=BlockReason.MEDIA_MULTIMODAL_BLOCKED,
                    risk_category="multimodal_image_bypass",
                    message=(
                        f"多模态图像 Fail-Closed 守卫已拦截 {multimodal_img_count} 张未脱敏图片/扫描件外发"
                        "（防止截图绕过文本网关，0 字节外发）"
                    ),
                    detect_ms=0.05,
                    upstream_label=f"none ({codec.audit_label} multimodal image blocked)",
                    prompt_preview=f"[MULTIMODAL IMAGE x{multimodal_img_count}] {last_user_text[:120]}",
                    cloaked_preview="[BLOCKED AT INGRESS - MULTIMODAL IMAGE GUARD - 0 BYTES EGRESS]",
                    hits_summary=[{"category": "multimodal_image_bypass", "count": multimodal_img_count}],
                    multimodal_img_count=multimodal_img_count,
                )

        # Step 3: Isolated message & tools/schema segment inspection + Shadow Mode
        msg_segments: list[str] = []
        msg_roles: list[str] = []
        for m in unified_messages:
            if isinstance(m, dict):
                m_role = str(m.get("role") or "user").strip().lower()
                m_segs = _extract_message_inspect_segments(m)
                msg_segments.extend(m_segs)
                msg_roles.extend([m_role] * len(m_segs))
        meta_segments = _extract_tools_and_schema_segments(body)

        inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
            msg_segments,
            pol,
            eff_mode,
            async_client=rt.upstream.get_async_client(),
            meta_segments=meta_segments,
            segment_roles=msg_roles,
        )
        inspect_res, shadow_would_action = apply_shadow_mode(inspect_res, eff_mode)
        if shadow_would_override and eff_mode == "shadow":
            shadow_would_action = shadow_would_override
        msg_per_seg = per_seg[: len(msg_segments)]
        meta_per_seg = per_seg[len(msg_segments) :]

        eff_upstream = (
            rt.upstream.effective_mode(upstream_hdr, for_anthropic=ingress.for_anthropic_native_check)
            if ingress.for_anthropic_native_check
            else rt.upstream.effective_mode(upstream_hdr)
        )

        # Step 4: Canonical `X-PrismGuard-*` response headers & Policy BLOCK (stamped from ingress snapshot!)
        base_headers: dict[str, str] = {
            **codec.extra_headers(inspect_res.request_id),
            "X-PrismGuard-Request-Id": inspect_res.request_id,
            "X-PrismGuard-Decision": inspect_res.action,
            "X-PrismGuard-Mode": inspect_res.mode,
            "X-PrismGuard-Policy-Version": str(pol_ver),
            "X-PrismGuard-Policy-Digest": pol_digest,
            "X-PrismGuard-Session": safe_session_hdr,
            "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
        }
        if multimodal_img_count > 0:
            base_headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)
        if eff_mode == "shadow":
            base_headers["X-PrismGuard-Shadow"] = "true"
            base_headers["X-PrismGuard-Shadow-Would-Action"] = shadow_would_action or "PASS"
        if getattr(inspect_res.l2_scores, "conformal_abstained", False):
            base_headers["X-PrismGuard-Conformal-Abstained"] = "true"

        if inspect_res.action == "BLOCK":
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=inspect_res.request_id,
                session_id=session_id,
                mode=inspect_res.mode,
                action="BLOCK",
                risk_category=inspect_res.risk_category,
                l1_ms=inspect_res.latency.l1_ms,
                l2_ms=inspect_res.latency.l2_ms,
                cloak_ms=0.0,
                total_detect_ms=inspect_res.latency.total_detect_ms,
                upstream_mode=f"none ({codec.audit_label} blocked)",
                prompt_preview=last_user_text,
                cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            return BlockedOutcome(
                request_id=inspect_res.request_id,
                session_id=session_id,
                safe_session_header=safe_session_hdr,
                mode=inspect_res.mode,
                reason=BlockReason.POLICY_BLOCK,
                risk_category=inspect_res.risk_category,
                message=inspect_res.safe_reason,
                headers=base_headers,
                latency_dict=inspect_res.latency.model_dump(),
            )

        # Step 5: Vault acquisition, Conformal Cloaking, Fail-Closed zero-mapping upgrade, Vault persist
        forward_messages = [dict(m) for m in unified_messages if isinstance(m, dict)]
        schema_overrides: dict[str, Any] = {}
        vault_for_restore: SessionVault | None = None
        cloaked_preview = last_user_text
        cloak_ms = 0.0
        privacy_budget_escalated = False

        if inspect_res.action == "CLOAK" and (forward_messages or meta_segments):
            try:
                vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
            except ValueError as exc:
                base_headers["X-PrismGuard-Decision"] = "BLOCK"
                return BlockedOutcome(
                    request_id=inspect_res.request_id,
                    session_id=session_id,
                    safe_session_header=safe_session_hdr,
                    mode=inspect_res.mode,
                    reason=BlockReason.SESSION_CONFLICT,
                    risk_category="prismguard_session_conflict",
                    message=str(exc),
                    headers=base_headers,
                )

            async def render(vault: SessionVault) -> tuple[list[dict[str, Any]], dict[str, Any], float, bool]:
                forward_messages = [dict(m) for m in unified_messages if isinstance(m, dict)]
                schema_overrides: dict[str, Any] = {}
                privacy_budget_escalated = False
                msg_cloak_ms = 0.0
                msg_mappings = 0
                if forward_messages and msg_per_seg:
                    (
                        forward_messages,
                        msg_cloak_ms,
                        msg_mappings,
                        privacy_budget_escalated,
                    ) = await asyncio.to_thread(
                        _cloak_messages_with_inspected_detailed,
                        forward_messages,
                        msg_per_seg,
                        rt,
                        vault,
                        eff_num_profile,
                    )
                schema_cloak_ms = 0.0
                schema_mappings = 0
                if meta_segments and meta_per_seg:
                    schema_overrides, schema_cloak_ms, schema_mappings = await asyncio.to_thread(
                        _cloak_tools_and_schema,
                        body,
                        meta_per_seg,
                        rt,
                        vault,
                        eff_num_profile,
                    )
                cloak_ms = round(msg_cloak_ms + schema_cloak_ms, 3)
                if (msg_mappings + schema_mappings) == 0:
                    raise _FailClosedZeroMappingError(inspect_res.risk_category)
                forward_messages, schema_overrides = await self._persist_and_remap_vault(
                    vault, forward_messages, schema_overrides
                )
                return forward_messages, schema_overrides, cloak_ms, privacy_budget_escalated

            try:
                vault, rendered = await rt.vaults.render_with_retry(vault, render)
                forward_messages, schema_overrides, cloak_ms, privacy_budget_escalated = rendered
            except _FailClosedZeroMappingError as fc_err:
                inspect_res.action = "BLOCK"
                inspect_res.risk_category = fc_err.risk_category
                base_headers["X-PrismGuard-Decision"] = "BLOCK"
                await asyncio.to_thread(
                    audit_record_safe,
                    rt.audit,
                    req_id=inspect_res.request_id,
                    session_id=session_id,
                    mode=inspect_res.mode,
                    action="BLOCK",
                    risk_category=inspect_res.risk_category,
                    l1_ms=inspect_res.latency.l1_ms,
                    l2_ms=inspect_res.latency.l2_ms,
                    cloak_ms=cloak_ms,
                    total_detect_ms=inspect_res.latency.total_detect_ms,
                    upstream_mode=f"none ({codec.audit_label} fail-closed)",
                    prompt_preview=last_user_text,
                    cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                    hits_summary=[h.model_dump() for h in inspect_res.hits],
                )
                return BlockedOutcome(
                    request_id=inspect_res.request_id,
                    session_id=session_id,
                    safe_session_header=safe_session_hdr,
                    mode=inspect_res.mode,
                    reason=BlockReason.CLOAK_ZERO_MAPPING_FAIL_CLOSED,
                    risk_category=inspect_res.risk_category,
                    message="检出无明确替换锚点的改写机密，按 Fail-Closed 升级阻断（外发 0 字节）",
                    headers=base_headers,
                )

            inspect_res.latency.cloak_ms = cloak_ms
            inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms, 3)
            base_headers["X-PrismGuard-Detect-Ms"] = str(inspect_res.latency.total_detect_ms)
            base_headers["X-PrismGuard-Numeric-Profile"] = vault.numeric_profile
            if privacy_budget_escalated:
                base_headers["X-PrismGuard-Privacy-Budget-Escalated"] = "true"
            _, cloaked_preview = _extract_last_user_content(forward_messages)
            vault_for_restore = vault

        # Step 6: Uniform Ingress Audit (including multimodal_image_unscanned across ALL protocols!)
        audit_risk_cat = inspect_res.risk_category
        audit_hits = [h.model_dump() for h in inspect_res.hits]
        if multimodal_img_count > 0 and eff_img_guard == "audit":
            if audit_risk_cat == "benign":
                audit_risk_cat = "multimodal_image_unscanned"
            audit_hits.append({"category": "multimodal_image_unscanned", "count": multimodal_img_count})

        upstream_mode_label = (
            ingress.upstream_mode_label_fn(eff_upstream)
            if ingress.upstream_mode_label_fn is not None
            else eff_upstream
        )
        await asyncio.to_thread(
            audit_record_safe,
            rt.audit,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action=inspect_res.action,
            risk_category=audit_risk_cat,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=cloak_ms,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode=upstream_mode_label,
            prompt_preview=last_user_text,
            cloaked_preview=cloaked_preview,
            hits_summary=audit_hits,
            shadow_would_action=shadow_would_action or None,
        )

        return ProceedOutcome(
            request_id=inspect_res.request_id,
            session_id=session_id,
            safe_session_header=safe_session_hdr,
            policy=pol,
            effective_mode=eff_mode,
            effective_numeric_profile=eff_num_profile,
            effective_image_guard=eff_img_guard,
            upstream_override=upstream_hdr,
            effective_upstream=eff_upstream,
            inspect_result=inspect_res,
            shadow_would_action=shadow_would_action,
            multimodal_img_count=multimodal_img_count,
            headers=base_headers,
            forward_messages=forward_messages,
            schema_overrides=schema_overrides,
            last_user_text=last_user_text,
            cloaked_preview=cloaked_preview,
            cloak_ms=cloak_ms,
            input_char_count=sum(len(s) for s in msg_segments) + sum(len(s) for s in meta_segments),
            privacy_budget_escalated=privacy_budget_escalated,
            egress=EgressHandle(
                vault=vault_for_restore,
                audit_store=rt.audit,
                request_id=inspect_res.request_id,
            ),
        )

    async def _persist_and_remap_vault(
        self,
        vault: SessionVault,
        forward_messages: list[dict[str, Any]],
        schema_overrides: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        remaps = await asyncio.to_thread(self._rt.vaults.persist, vault)
        if not remaps:
            return forward_messages, schema_overrides
        remapped_msgs = apply_alias_remaps_to_payload(forward_messages, remaps)
        remapped_schema = apply_alias_remaps_to_payload(schema_overrides, remaps) if schema_overrides else schema_overrides
        return remapped_msgs, remapped_schema

    async def _emit_media_block(
        self,
        *,
        codec: ProtocolCodec,
        session_id: str,
        safe_session_hdr: str,
        eff_mode: PolicyMode,
        pol_ver: int,
        pol_digest: str,
        reason: BlockReason,
        risk_category: str,
        message: str,
        detect_ms: float,
        upstream_label: str,
        prompt_preview: str,
        cloaked_preview: str,
        hits_summary: list[dict[str, Any]],
        multimodal_img_count: int = 0,
    ) -> BlockedOutcome:
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        await asyncio.to_thread(
            audit_record_safe,
            self._rt.audit,
            req_id=req_id,
            session_id=session_id,
            mode=eff_mode,
            action="BLOCK",
            risk_category=risk_category,
            l1_ms=detect_ms,
            l2_ms=0.0,
            cloak_ms=0.0,
            total_detect_ms=detect_ms,
            upstream_mode=upstream_label,
            prompt_preview=prompt_preview,
            cloaked_preview=cloaked_preview,
            hits_summary=hits_summary,
        )
        headers: dict[str, str] = {
            **codec.extra_headers(req_id),
            "X-PrismGuard-Request-Id": req_id,
            "X-PrismGuard-Decision": "BLOCK",
            "X-PrismGuard-Mode": eff_mode,
            "X-PrismGuard-Policy-Version": str(pol_ver),
            "X-PrismGuard-Policy-Digest": pol_digest,
            "X-PrismGuard-Session": safe_session_hdr,
            "X-PrismGuard-Detect-Ms": str(detect_ms),
        }
        if multimodal_img_count > 0:
            headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)
        return BlockedOutcome(
            request_id=req_id,
            session_id=session_id,
            safe_session_header=safe_session_hdr,
            mode=eff_mode,
            reason=reason,
            risk_category=risk_category,
            message=message,
            headers=headers,
            multimodal_img_count=multimodal_img_count,
        )
