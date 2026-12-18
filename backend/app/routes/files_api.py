"""Multi-Format Document & Spreadsheet Cloaking Gateway Routes (/api/v1/files/* — V3.5 Hardened)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from app.cloak.file_gateway import encode_cloaked_download_b64, process_document_cloak
from app.cloak.vault import SessionVault
from app.cloak.vault.manager import MAX_RENDER_ATTEMPTS, VaultConflict
from app.routes.proxy_helpers import (
    VALID_NUMERIC_PROFILES,
    acquire_vault_checked,
    audit_record_safe,
    namespace_session_id,
)
from app.routes.security import (
    MAX_FILE_CLOAK_BYTES,
    _read_upload_bounded,
    enforce_rate_limit,
    resolve_effective_mode,
    verify_client_auth,
)
from app.runtime import GatewayRuntime, require_runtime
from app.schemas import DocumentCloakInlineRequest, NumericCloakProfile

router = APIRouter()


def _serialize_doc_cloak(
    out,
    *,
    include_restore_token: bool = True,
    shadow_mode: bool = False,
    shadow_would_action: str = "",
) -> JSONResponse | dict[str, Any]:
    if out.action == "BLOCK" and not shadow_mode:
        return JSONResponse(
            status_code=403,
            content={
                "action": "BLOCK",
                "filename": out.filename,
                "file_format": out.file_format,
                "segments_scanned": out.segments_scanned,
                "request_id": out.inspect_result.request_id,
                "risk_category": out.inspect_result.risk_category,
                "egress_bytes": 0,
                "reason": out.inspect_result.safe_reason,
                "preview_original": out.preview_original,
                "preview_cloaked": out.preview_cloaked,
                "latency": out.inspect_result.latency.model_dump(),
                "arbiter": out.inspect_result.arbiter.model_dump(),
            },
        )
    payload: dict[str, Any] = {
        "action": "PASS" if shadow_mode else out.action,
        "filename": out.filename,
        "cloaked_filename": out.cloaked_filename,
        "file_format": out.file_format,
        "segments_scanned": out.segments_scanned,
        "session_id": out.session_id,
        "scale_factor": None if shadow_mode else out.scale_factor,
        "numeric_profile": out.numeric_profile,
        "effective_profile": out.effective_profile,
        "magnitude_tier": out.magnitude_tier,
        "reporting_intent": out.reporting_intent,
        "mapping_count": 0 if shadow_mode else out.mapping_count,
        "mappings": [] if shadow_mode else [m.model_dump() for m in (out.mappings or [])],
        "preview_original": out.preview_original,
        "preview_cloaked": out.preview_original if shadow_mode else out.preview_cloaked,
        "content_type": out.content_type,
        "cloaked_base64": encode_cloaked_download_b64(out.cloaked_bytes),
        "cloak_ms": out.cloak_ms,
        "latency": out.inspect_result.latency.model_dump(),
        "arbiter": out.inspect_result.arbiter.model_dump(),
    }
    # P0 restore_token theft defense: emit restore_token ONLY when Vault was freshly created!
    if include_restore_token and not shadow_mode and out.restore_token:
        payload["restore_token"] = out.restore_token
    if shadow_mode:
        payload["shadow_mode"] = True
        payload["shadow_would_action"] = shadow_would_action or out.action
    return payload


@router.post(
    "/api/v1/files/cloak",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def api_v1_files_cloak(
    request: Request,
    file: UploadFile = File(...),
    mode: str | None = Form(default=None),
    numeric_profile: str | None = Form(default=None),
    session_id: str | None = Form(default=None),
    restore_token: str | None = Form(default=None),
    rt: GatewayRuntime = Depends(require_runtime),
):
    pol_snap = rt.settings.ensure_policy_usable()
    pol = pol_snap.policy
    raw = await _read_upload_bounded(file, MAX_FILE_CLOAK_BYTES)
    eff_mode = resolve_effective_mode(request, mode, pol.mode)
    prof_ov: NumericCloakProfile | None = (
        numeric_profile if numeric_profile in VALID_NUMERIC_PROFILES else None  # type: ignore[assignment]
    )
    ns_sid = namespace_session_id(request, session_id) if session_id else None
    supplied_tok = restore_token or request.headers.get("x-prismguard-restore-token")
    return await _cloak_document(
        rt, file.filename or "document.txt", raw, pol, eff_mode, prof_ov, ns_sid, supplied_tok, "file"
    )


@router.post(
    "/api/v1/files/cloak-inline",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def api_v1_files_cloak_inline(
    req: DocumentCloakInlineRequest,
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
):
    pol_snap = rt.settings.ensure_policy_usable()
    pol = pol_snap.policy
    raw = req.content_text.encode("utf-8")
    if len(raw) > MAX_FILE_CLOAK_BYTES:
        raise HTTPException(status_code=413, detail="Payload Too Large: inline document exceeds 8 MB safety limit")

    eff_mode = resolve_effective_mode(request, req.mode, pol.mode)
    ns_sid = namespace_session_id(request, req.session_id) if req.session_id else None
    supplied_tok = req.restore_token or request.headers.get("x-prismguard-restore-token")
    return await _cloak_document(
        rt, req.filename, raw, pol, eff_mode, req.numeric_profile, ns_sid, supplied_tok, "file-inline"
    )


async def _cloak_document(
    rt: GatewayRuntime, filename: str, raw: bytes, pol: Any, eff_mode: Any,
    profile: NumericCloakProfile | None, session_id: str | None, token: str | None, source: str,
):
    vault: SessionVault | None = None
    vault_is_new = False

    def acquire(sid: str) -> SessionVault:
        nonlocal vault, vault_is_new
        if vault is None:
            vault, vault_is_new = acquire_vault_checked(
                rt.vaults, sid, channel="file", supplied_restore_token=token
            )
        if sid != vault.session_id:
            raise VaultConflict("Document session changed")
        return vault

    def render():
        nonlocal vault
        for attempt in range(MAX_RENDER_ATTEMPTS):
            try:
                # Rebuild from original bytes so ZIP parts, JSON escaping, previews and
                # mapping tables all use the same final aliases. Never patch binary output.
                out = process_document_cloak(
                    filename=filename, raw_bytes=raw, decision_engine=rt.decision, scaler=rt.scaler,
                    vault_getter=acquire, policy=pol, mode_override=eff_mode, numeric_profile=profile,
                    session_id=vault.session_id if vault is not None else session_id,
                )
                if eff_mode == "shadow" or out.action != "CLOAK":
                    if attempt:
                        raise VaultConflict("Rerender no longer produces protected bytes")
                    return out
                if vault is None or vault.session_id != out.session_id:
                    raise VaultConflict("Missing document vault")
                if not vault._dirty and attempt:
                    return out
                if not rt.vaults.persist(vault):
                    return out
            except VaultConflict:
                if vault is None:
                    raise
            if vault is None:
                raise VaultConflict("Missing committed document")
            vault = rt.vaults.reload_committed(vault)
        raise VaultConflict("Document rendering could not be committed")

    def _run():
        out = render()
        is_shadow = eff_mode == "shadow"
        shadow_would = ""
        if is_shadow:
            shadow_would = str(getattr(out.inspect_result, "shadow_would_action", None) or out.action)
            if out.action != "PASS":
                out.cloaked_bytes = raw
        audit_record_safe(
            rt.audit,
            req_id=out.inspect_result.request_id,
            session_id=out.session_id or f"doc_{uuid.uuid4().hex[:8]}",
            mode=eff_mode if is_shadow else out.inspect_result.mode,
            action="PASS" if is_shadow else out.action,
            risk_category=out.inspect_result.risk_category,
            l1_ms=out.inspect_result.latency.l1_ms,
            l2_ms=out.inspect_result.latency.l2_ms,
            cloak_ms=out.cloak_ms,
            total_detect_ms=out.inspect_result.latency.total_detect_ms,
            upstream_mode=f"{source}:{out.file_format}",
            prompt_preview=f"[{source.upper()} {out.filename}] {out.preview_original[:120]}",
            cloaked_preview=out.preview_original[:160] if is_shadow else out.preview_cloaked[:160],
            hits_summary=[h.model_dump() for h in out.inspect_result.hits],
            shadow_would_action=shadow_would or None,
        )
        return out, is_shadow, shadow_would

    try:
        out, is_shadow, shadow_would = await asyncio.to_thread(_run)
    except VaultConflict:
        raise
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        msg = str(exc)
        if "isolated channel" in msg.lower():
            raise HTTPException(status_code=403, detail=msg) from exc
        raise HTTPException(status_code=400, detail=msg) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"文档解析失败: {exc}") from exc
    return _serialize_doc_cloak(
        out,
        include_restore_token=vault_is_new,
        shadow_mode=is_shadow,
        shadow_would_action=shadow_would,
    )
