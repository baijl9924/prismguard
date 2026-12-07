"""Multi-Format Document & Spreadsheet Cloaking Gateway Routes (/api/v1/files/*)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from app.cloak.file_gateway import encode_cloaked_download_b64, process_document_cloak
from app.cloak.vault import SessionVault
from app.config import settings
from app.routes.proxy_helpers import VALID_NUMERIC_PROFILES
from app.routes.security import MAX_FILE_CLOAK_BYTES, _read_upload_bounded, enforce_rate_limit
from app.schemas import DocumentCloakInlineRequest, NumericCloakProfile, PolicyMode

router = APIRouter()


def _serialize_doc_cloak(out) -> JSONResponse | dict[str, Any]:
    if out.action == "BLOCK":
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
    return {
        "action": out.action,
        "filename": out.filename,
        "cloaked_filename": out.cloaked_filename,
        "file_format": out.file_format,
        "segments_scanned": out.segments_scanned,
        "session_id": out.session_id,
        "restore_token": out.restore_token,
        "scale_factor": out.scale_factor,
        "numeric_profile": out.numeric_profile,
        "effective_profile": out.effective_profile,
        "magnitude_tier": out.magnitude_tier,
        "reporting_intent": out.reporting_intent,
        "mapping_count": out.mapping_count,
        "mappings": [m.model_dump() for m in (out.mappings or [])],
        "preview_original": out.preview_original,
        "preview_cloaked": out.preview_cloaked,
        "content_type": out.content_type,
        "cloaked_base64": encode_cloaked_download_b64(out.cloaked_bytes),
        "cloak_ms": out.cloak_ms,
        "latency": out.inspect_result.latency.model_dump(),
        "arbiter": out.inspect_result.arbiter.model_dump(),
    }


@router.post("/api/v1/files/cloak", dependencies=[Depends(enforce_rate_limit)])
async def api_v1_files_cloak(
    file: UploadFile = File(...),
    mode: str | None = Form(default=None),
    numeric_profile: str | None = Form(default=None),
    session_id: str | None = Form(default=None),
):
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    raw = await _read_upload_bounded(file, MAX_FILE_CLOAK_BYTES)
    mode_ov: PolicyMode | None = mode if mode in {"strict", "smart_cloak"} else None  # type: ignore[assignment]
    prof_ov: NumericCloakProfile | None = (
        numeric_profile if numeric_profile in VALID_NUMERIC_PROFILES else None  # type: ignore[assignment]
    )

    def _run():
        def _get_vault(sid: str) -> SessionVault:
            return rt.vaults.get_or_create(sid, False, "file")

        out = process_document_cloak(
            filename=file.filename or "document.txt",
            raw_bytes=raw,
            decision_engine=rt.decision,
            scaler=rt.scaler,
            vault_getter=_get_vault,
            policy=pol,
            mode_override=mode_ov,
            numeric_profile=prof_ov,
            session_id=session_id,
        )
        if out.action == "CLOAK" and out.session_id:
            v = rt.vaults.get(out.session_id)
            if v is not None:
                rt.vaults.persist(v)
        rt.audit.record(
            req_id=out.inspect_result.request_id,
            session_id=out.session_id or f"doc_{uuid.uuid4().hex[:8]}",
            mode=out.inspect_result.mode,
            action=out.action,
            risk_category=out.inspect_result.risk_category,
            l1_ms=out.inspect_result.latency.l1_ms,
            l2_ms=out.inspect_result.latency.l2_ms,
            cloak_ms=out.cloak_ms,
            total_detect_ms=out.inspect_result.latency.total_detect_ms,
            upstream_mode=f"file:{out.file_format}",
            prompt_preview=f"[FILE {out.filename}] {out.preview_original[:120]}",
            cloaked_preview=out.preview_cloaked[:160],
            hits_summary=[h.model_dump() for h in out.inspect_result.hits],
        )
        return out

    try:
        out = await asyncio.to_thread(_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"文档解析失败: {exc}") from exc
    return _serialize_doc_cloak(out)


@router.post("/api/v1/files/cloak-inline", dependencies=[Depends(enforce_rate_limit)])
async def api_v1_files_cloak_inline(req: DocumentCloakInlineRequest):
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    raw = req.content_text.encode("utf-8")
    if len(raw) > MAX_FILE_CLOAK_BYTES:
        raise HTTPException(status_code=413, detail="Payload Too Large: inline document exceeds 8 MB safety limit")

    def _run():
        def _get_vault(sid: str) -> SessionVault:
            return rt.vaults.get_or_create(sid, False, "file")

        out = process_document_cloak(
            filename=req.filename,
            raw_bytes=raw,
            decision_engine=rt.decision,
            scaler=rt.scaler,
            vault_getter=_get_vault,
            policy=pol,
            mode_override=req.mode,
            numeric_profile=req.numeric_profile,
            session_id=req.session_id,
        )
        if out.action == "CLOAK" and out.session_id:
            v = rt.vaults.get(out.session_id)
            if v is not None:
                rt.vaults.persist(v)
        return out

    try:
        out = await asyncio.to_thread(_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _serialize_doc_cloak(out)
