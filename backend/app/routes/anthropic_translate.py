"""Pure Anthropic <-> OpenAI protocol translation and native Anthropic response restoration."""

from __future__ import annotations

import json
import uuid
from typing import Any

from app.cloak.vault import SessionVault
from app.routes.proxy_helpers import (
    _content_to_plain_text,
    _extract_document_block_text,
    remember_signed_thinking,
    restore_text_with_vault,
    restore_tool_arguments,
    restore_tool_name,
)


def _translate_anthropic_tools(raw_tools: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw_tools, list) or not raw_tools:
        return None
    out: list[dict[str, Any]] = []
    for t in raw_tools:
        if not isinstance(t, dict):
            continue
        if t.get("type") == "function" and isinstance(t.get("function"), dict):
            out.append(t)
            continue
        name = t.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        fn_def: dict[str, Any] = {"name": name}
        if isinstance(t.get("description"), str):
            fn_def["description"] = t["description"]
        schema = t.get("input_schema") if isinstance(t.get("input_schema"), dict) else {"type": "object", "properties": {}}
        fn_def["parameters"] = schema
        out.append({"type": "function", "function": fn_def})
    return out or None


def _translate_anthropic_tool_choice(raw_choice: Any) -> Any:
    if raw_choice is None:
        return None
    if isinstance(raw_choice, str):
        return raw_choice
    if isinstance(raw_choice, dict):
        ctype = str(raw_choice.get("type") or "").lower()
        if ctype == "auto":
            return "auto"
        if ctype == "any":
            return "required"
        if ctype == "none":
            return "none"
        if ctype == "tool" and isinstance(raw_choice.get("name"), str):
            return {"type": "function", "function": {"name": raw_choice["name"]}}
    return None


def _translate_anthropic_messages_to_openai(forward_messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Translate cloaked Anthropic messages into native OpenAI messages preserving tool_use,
    tool_result (including is_error!), document text, thinking, & images cleanly."""
    oai_messages: list[dict[str, Any]] = []
    for m in forward_messages:
        role = str(m.get("role", "user"))
        content = m.get("content", "")

        if role == "system":
            oai_messages.append({"role": "system", "content": _content_to_plain_text(content)})
            continue

        if isinstance(content, str):
            oai_messages.append({"role": role, "content": content})
            continue

        if not isinstance(content, list):
            oai_messages.append({"role": role, "content": _content_to_plain_text(content)})
            continue

        if role == "assistant":
            text_parts: list[str] = []
            thinking_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for part in content:
                if isinstance(part, str):
                    if part:
                        text_parts.append(part)
                elif isinstance(part, dict):
                    ptype = part.get("type")
                    if ptype == "text" and isinstance(part.get("text"), str):
                        text_parts.append(part["text"])
                    elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                        thinking_parts.append(part["thinking"])
                    elif ptype == "tool_use":
                        raw_inp = part.get("input", {})
                        args_str = raw_inp if isinstance(raw_inp, str) else json.dumps(raw_inp, ensure_ascii=False)
                        tool_calls.append(
                            {
                                "id": str(part.get("id") or f"call_{uuid.uuid4().hex[:12]}"),
                                "type": "function",
                                "function": {
                                    "name": str(part.get("name", "")),
                                    "arguments": args_str,
                                },
                            }
                        )
            msg_out: dict[str, Any] = {
                "role": "assistant",
                "content": "\n".join(text_parts) if text_parts else (None if tool_calls else ""),
            }
            if thinking_parts:
                msg_out["reasoning_content"] = "\n".join(thinking_parts)
            if tool_calls:
                msg_out["tool_calls"] = tool_calls
            oai_messages.append(msg_out)
            continue

        # User (or other) message: extract Anthropic tool_result blocks into OpenAI role='tool' messages,
        # handle document blocks cleanly (NEVER str(part)!), and preserve text & image blocks!
        tool_result_msgs: list[dict[str, Any]] = []
        user_parts: list[dict[str, Any]] = []
        has_image = False

        for part in content:
            if isinstance(part, str):
                if part:
                    user_parts.append({"type": "text", "text": part})
            elif isinstance(part, dict):
                ptype = part.get("type")
                if ptype == "tool_result":
                    tr_text = _content_to_plain_text(part.get("content", ""))
                    if part.get("is_error"):
                        tr_text = f"[TOOL_ERROR] {tr_text}" if tr_text else "[TOOL_ERROR]"
                    tr_msg: dict[str, Any] = {
                        "role": "tool",
                        "tool_call_id": str(part.get("tool_use_id") or ""),
                        "content": tr_text,
                    }
                    if part.get("is_error"):
                        tr_msg["is_error"] = True
                    tool_result_msgs.append(tr_msg)
                elif ptype == "text":
                    user_parts.append({"type": "text", "text": str(part.get("text", ""))})
                elif ptype == "document":
                    doc_txt = _extract_document_block_text(part)
                    title = str(part.get("title") or "").strip()
                    if title and doc_txt:
                        user_parts.append({"type": "text", "text": f"[Document: {title}]\n{doc_txt}"})
                    elif doc_txt:
                        user_parts.append({"type": "text", "text": doc_txt})
                    elif title:
                        user_parts.append({"type": "text", "text": f"[Document: {title}]"})
                elif ptype == "image" and isinstance(part.get("source"), dict):
                    src = part["source"]
                    if src.get("type") == "base64":
                        mtype = str(src.get("media_type") or "image/png")
                        b64 = str(src.get("data") or "")
                        user_parts.append({"type": "image_url", "image_url": {"url": f"data:{mtype};base64,{b64}"}})
                        has_image = True
                    elif src.get("type") == "url" and src.get("url"):
                        user_parts.append({"type": "image_url", "image_url": {"url": str(src["url"])}})
                        has_image = True
                elif ptype == "image_url":
                    user_parts.append(part)
                    has_image = True
                elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                    user_parts.append({"type": "text", "text": part["thinking"]})
                else:
                    txt = _content_to_plain_text(part)
                    if txt:
                        user_parts.append({"type": "text", "text": txt})

        oai_messages.extend(tool_result_msgs)
        if user_parts:
            if has_image:
                oai_messages.append({"role": role, "content": user_parts})
            else:
                oai_messages.append(
                    {"role": role, "content": "\n".join(str(p.get("text", "")) for p in user_parts)}
                )

    return oai_messages


def _map_finish_reason_to_anthropic(finish_reason: str | None, *, has_tool_use: bool) -> str:
    if has_tool_use or finish_reason == "tool_calls":
        return "tool_use"
    if finish_reason == "length":
        return "max_tokens"
    return "end_turn"


def _restore_native_anthropic_response(resp_obj: dict[str, Any], vault: SessionVault | None) -> tuple[dict[str, Any], int]:
    """Restore cloaked entities/numbers inside native Anthropic Messages response blocks."""
    if vault is None or not isinstance(resp_obj, dict):
        return resp_obj, 0
    total = 0
    out = dict(resp_obj)
    blocks = out.get("content")
    if isinstance(blocks, list):
        new_blocks: list[Any] = []
        for blk in blocks:
            if not isinstance(blk, dict):
                new_blocks.append(blk)
                continue
            b2 = dict(blk)
            btype = b2.get("type")
            if btype == "text" and isinstance(b2.get("text"), str):
                restored, tr = restore_text_with_vault(b2["text"], vault)
                b2["text"] = restored
                total += len(tr)
            elif btype == "thinking" and isinstance(b2.get("thinking"), str):
                sig = b2.get("signature")
                if isinstance(sig, str) and sig:
                    remember_signed_thinking(vault.session_id, sig, b2["thinking"])
                restored, tr = restore_text_with_vault(b2["thinking"], vault)
                b2["thinking"] = restored
                total += len(tr)
            elif btype == "redacted_thinking":
                # Keep official Anthropic encrypted redacted_thinking block untouched
                pass
            elif btype == "tool_use":
                if isinstance(b2.get("name"), str) and b2["name"]:
                    restored_name, name_cnt = restore_tool_name(b2["name"], vault)
                    b2["name"] = restored_name
                    total += name_cnt
                if isinstance(b2.get("input"), dict):
                    raw_json = json.dumps(b2["input"], ensure_ascii=False)
                    restored_json, tr = restore_tool_arguments(raw_json, vault)
                    total += len(tr)
                    try:
                        loaded = json.loads(restored_json)
                        if isinstance(loaded, dict):
                            b2["input"] = loaded
                    except json.JSONDecodeError:
                        pass
            new_blocks.append(b2)
        out["content"] = new_blocks
    return out, total

