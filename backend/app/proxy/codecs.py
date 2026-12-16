"""Stateless ProtocolCodec Adapters for OpenAI Chat, Anthropic Messages, and OpenAI Responses."""

from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse

from app.proxy.gateway import BlockedOutcome, BlockReason, RouteKind


class _OpenAIShapedCodec:
    """Base protocol codec emitting OpenAI-compatible JSON error envelopes on Fail-Closed 403."""

    route_kind: RouteKind = "openai_chat"
    session_prefix: str = "s"
    audit_label: str = "openai"

    def extra_headers(self, request_id: str) -> dict[str, str]:
        return {}

    def format_block_response(self, blocked: BlockedOutcome) -> JSONResponse:
        if blocked.reason == BlockReason.SESSION_CONFLICT:
            return JSONResponse(
                status_code=blocked.http_status,
                headers=blocked.headers,
                content={
                    "error": {
                        "type": "prismguard_session_conflict",
                        "message": blocked.message,
                    }
                },
            )
        if blocked.reason == BlockReason.MEDIA_MULTIMODAL_BLOCKED:
            return JSONResponse(
                status_code=blocked.http_status,
                headers=blocked.headers,
                content={
                    "error": {
                        "type": "prismguard_multimodal_blocked",
                        "message": blocked.message,
                        "request_id": blocked.request_id,
                        "risk_category": blocked.risk_category,
                        "image_count": blocked.multimodal_img_count,
                    }
                },
            )
        err_body: dict[str, Any] = {
            "type": "prismguard_blocked",
            "message": blocked.message,
            "request_id": blocked.request_id,
            "risk_category": blocked.risk_category,
        }
        if blocked.reason == BlockReason.POLICY_BLOCK:
            err_body["code"] = "content_filter_blocked"
            if blocked.latency_dict is not None:
                err_body["latency_ms"] = blocked.latency_dict
        return JSONResponse(
            status_code=blocked.http_status,
            headers=blocked.headers,
            content={"error": err_body},
        )


class OpenAIChatCodec(_OpenAIShapedCodec):
    route_kind: RouteKind = "openai_chat"
    session_prefix: str = "s"
    audit_label: str = "openai"


class OpenAIResponsesCodec(_OpenAIShapedCodec):
    route_kind: RouteKind = "openai_responses"
    session_prefix: str = "resp"
    audit_label: str = "responses"


class AnthropicMessagesCodec:
    """Protocol codec emitting native Anthropic `permission_error` JSON envelopes and `request-id` header."""

    route_kind: RouteKind = "anthropic_messages"
    session_prefix: str = "anth"
    audit_label: str = "anthropic"

    def extra_headers(self, request_id: str) -> dict[str, str]:
        return {"request-id": request_id}

    def format_block_response(self, blocked: BlockedOutcome) -> JSONResponse:
        if blocked.reason == BlockReason.SESSION_CONFLICT:
            return JSONResponse(
                status_code=blocked.http_status,
                headers=blocked.headers,
                content={
                    "error": {
                        "type": "prismguard_session_conflict",
                        "message": blocked.message,
                    }
                },
            )
        prefix = (
            "[PrismGuard Multimodal BLOCK]"
            if blocked.reason == BlockReason.MEDIA_MULTIMODAL_BLOCKED
            else "[PrismGuard BLOCK]"
        )
        return JSONResponse(
            status_code=blocked.http_status,
            headers=blocked.headers,
            content={
                "type": "error",
                "error": {
                    "type": "permission_error",
                    "message": f"{prefix} {blocked.message}",
                },
            },
        )


OPENAI_CHAT_CODEC = OpenAIChatCodec()
OPENAI_RESPONSES_CODEC = OpenAIResponsesCodec()
ANTHROPIC_MESSAGES_CODEC = AnthropicMessagesCodec()
