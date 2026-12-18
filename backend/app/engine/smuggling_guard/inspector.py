"""Decoded payload collector, opaque ciphertext guard, and candidate token inspector."""

from __future__ import annotations

import math

from app.engine.smuggling_guard.decoders import (
    _is_inside_data_image_uri,
    _passes_short_b64_guard,
    _starts_with_image_magic,
    _try_b32_decode,
    _try_b64_decode,
    _try_decompress_gzip_zlib,
    _verify_genuine_image,
    extract_image_metadata_texts,
)
from app.engine.smuggling_guard.models import (
    MAX_DECOMPRESS_BYTES,
    MAX_UNWRAP_DEPTH,
    _BASE32_RE,
    _CIPHER_CTX_RE,
    _HEX_ONLY_RE,
    _MAX_COLLECT_PAYLOADS,
    _SHORT_SECRET_HINT_RE,
    _UUID_RE,
    DecodedPayload,
    DirectEncryptedHit,
    SmugglingScanOutput,
    _byte_entropy,
    _has_cjk,
    _is_readable_text,
)


def _record_payload(
    *,
    decoded_str: str,
    enc_label: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    depth: int,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    recurse_fn,
) -> None:
    """Record a decoded payload with overflow detection at depth >= MAX_UNWRAP_DEPTH."""
    if depth >= MAX_UNWRAP_DEPTH:
        out.nesting_overflow = True
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=f"检测到超过最大嵌套深度（>{MAX_UNWRAP_DEPTH}层，{enc_label}）的多重编码载荷，按 Fail-Closed 阻断",
            )
        )
        return

    if decoded_str in visited:
        return
    visited.add(decoded_str)
    if len(collected) < _MAX_COLLECT_PAYLOADS:
        collected.append(
            DecodedPayload(
                encoding=enc_label,
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet,
                decoded_text=decoded_str,
            )
        )
    else:
        out.truncated = True

    if depth + 1 <= MAX_UNWRAP_DEPTH:
        recurse_fn(decoded_str, depth + 1, (root_s, root_e), root_snippet, enc_label)


def _inspect_image_bytes(
    *,
    raw_bytes: bytes,
    enc_label: str,
    inside_data_img: bool,
    root_s: int,
    root_e: int,
    root_snippet: str,
    depth: int,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    recurse_fn,
) -> tuple[bool, bool]:
    """Verify image magic, metadata chunks, and forged data:image headers.

    Returns `(handled, is_valid_image)`.
    """
    starts_img_magic = _starts_with_image_magic(raw_bytes)
    is_valid_image = False
    img_fail_reason = ""
    if starts_img_magic:
        is_valid_image, img_fail_reason = _verify_genuine_image(raw_bytes)

    if is_valid_image:
        # V4.0: Even for structurally valid PNG/JPEG images, inspect `tEXt`/`iTXt`/`zTXt`/`COM`/EXIF metadata
        # so stego secrets hidden in image metadata chunks are always unwrapped & caught!
        meta_texts, meta_ovf = extract_image_metadata_texts(raw_bytes)
        if meta_ovf:
            out.direct_encrypted_hits.append(
                DirectEncryptedHit(
                    start=root_s,
                    end=root_e,
                    raw_snippet=root_snippet[:28] + "...",
                    detail="检测到图像元数据超限压缩流（metadata zip bomb），按 Fail-Closed 阻断",
                )
            )
            return True, True
        for mt in meta_texts:
            _record_payload(
                decoded_str=mt,
                enc_label=f"{enc_label}->image_metadata",
                root_s=root_s,
                root_e=root_e,
                root_snippet=root_snippet,
                depth=depth,
                out=out,
                collected=collected,
                visited=visited,
                recurse_fn=recurse_fn,
            )
        if inside_data_img or meta_texts:
            return True, True

    # Forged image magic or trailing appended polyglot data inside `data:image/...;base64,` -> Fail-Closed 403!
    if inside_data_img and starts_img_magic and not is_valid_image:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=(
                    f"检测到伪造或尾附隐藏数据的 data:image Base64 载荷（{img_fail_reason}），"
                    "按 Fail-Closed 阻断"
                ),
            )
        )
        return True, False

    return False, is_valid_image


def _inspect_compressed_bytes(
    *,
    raw_bytes: bytes,
    enc_label: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    depth: int,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    recurse_fn,
) -> bool:
    """Bounded Gzip/Zlib decompression with Fail-Closed zip-bomb rejection."""
    comp_algo, decomp_bytes, comp_overflow = _try_decompress_gzip_zlib(raw_bytes)
    if comp_overflow:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=f"检测到超限压缩流（{enc_label}->{comp_algo} 解压超过 {MAX_DECOMPRESS_BYTES}B 上限），按 Fail-Closed 阻断",
            )
        )
        return True
    if comp_algo and decomp_bytes:
        try:
            decomp_str = decomp_bytes.decode("utf-8")
        except UnicodeDecodeError:
            decomp_str = ""
        min_len = 4 if _has_cjk(decomp_str) else 6
        if decomp_str and _is_readable_text(decomp_str, min_len=min_len):
            _record_payload(
                decoded_str=decomp_str,
                enc_label=f"{enc_label}->{comp_algo}",
                root_s=root_s,
                root_e=root_e,
                root_snippet=root_snippet,
                depth=depth,
                out=out,
                collected=collected,
                visited=visited,
                recurse_fn=recurse_fn,
            )
            return True
    return False


def _is_readable_decoded_utf8(
    decoded_str: str,
    *,
    enc_name: str,
    cand: str,
    strict_ascii_readable: bool,
) -> bool:
    min_len = 4 if _has_cjk(decoded_str) else 6
    min_ratio = 0.92 if strict_ascii_readable else 0.85
    if not _is_readable_text(decoded_str, min_len=min_len, min_ratio=min_ratio):
        return False
    if strict_ascii_readable:
        # Extra precision guard for Base85/Base32 to guarantee zero FP on arbitrary prose/identifiers
        if any(ord(ch) < 32 and ch not in "\r\n\t" for ch in decoded_str):
            return False
        if not _has_cjk(decoded_str):
            if not (
                any(ch in decoded_str for ch in (" ", "\n", "{", ":", "="))
                or _SHORT_SECRET_HINT_RE.search(decoded_str)
            ):
                return False
    return enc_name != "base64" or _passes_short_b64_guard(cand, decoded_str)


def _try_decode_utf16_bytes(
    *,
    raw_bytes: bytes,
    zero_cnt: int,
    enc_label: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    depth: int,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    recurse_fn,
) -> bool:
    if zero_cnt < len(raw_bytes) // 4 or len(raw_bytes) % 2 != 0 or len(raw_bytes) < 16:
        return False
    for u16_enc in ("utf-16le", "utf-16be"):
        try:
            u16_str = raw_bytes.decode(u16_enc).strip("\x00")
        except UnicodeDecodeError:
            u16_str = ""
        if u16_str and _is_readable_text(u16_str, min_len=4 if _has_cjk(u16_str) else 6, min_ratio=0.90):
            _record_payload(
                decoded_str=u16_str,
                enc_label=f"{enc_label}->{u16_enc}",
                root_s=root_s,
                root_e=root_e,
                root_snippet=root_snippet,
                depth=depth,
                out=out,
                collected=collected,
                visited=visited,
                recurse_fn=recurse_fn,
            )
            return True
    return False


def _strip_ciphertext_padding(raw_bytes: bytes, zero_cnt: int) -> bytes:
    """Strip zero padding & repeated-byte tail padding so padded AES/ChaCha blobs cannot dilute entropy."""
    core_bytes = raw_bytes.strip(b"\x00")
    if zero_cnt >= 8 and len(raw_bytes) >= 32:
        nonzero_bytes = bytes(b for b in raw_bytes if b != 0)
        if len(nonzero_bytes) >= 16 and len(nonzero_bytes) < len(core_bytes):
            core_bytes = nonzero_bytes
    if len(core_bytes) >= 24:
        tail_b = core_bytes[-1]
        tail_run = 0
        for b in reversed(core_bytes):
            if b == tail_b:
                tail_run += 1
            else:
                break
        if tail_run >= 8 and len(core_bytes) - tail_run >= 16:
            core_bytes = core_bytes[:-tail_run]
    return core_bytes if len(core_bytes) >= 16 else raw_bytes


def _is_short_cipher_b64_shape(cand: str, eval_bytes: bytes) -> bool:
    if len(eval_bytes) >= 32:
        return True
    c_core = cand.rstrip("=")
    has_b64_sym = cand.endswith("=") or ("+" in c_core) or ("/" in c_core)
    has_mixed3 = (
        any(ch.islower() for ch in c_core)
        and any(ch.isupper() for ch in c_core)
        and any(ch.isdigit() for ch in c_core)
    )
    non_ascii_bytes = sum(1 for b in eval_bytes if b < 0x20 or b > 0x7E)
    return (has_b64_sym or has_mixed3) and (non_ascii_bytes >= max(3, len(eval_bytes) // 4))


def _inspect_opaque_ciphertext_bytes(
    *,
    raw_bytes: bytes,
    enc_label: str,
    cand: str,
    orig_text: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    cand_s_in_layer: int,
    layer_text: str,
    depth: int,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    recurse_fn,
) -> bool:
    """Detect UTF-16 smuggling or high-entropy opaque binary ciphertext blobs."""
    zero_cnt = raw_bytes.count(0)
    if _try_decode_utf16_bytes(
        raw_bytes=raw_bytes,
        zero_cnt=zero_cnt,
        enc_label=enc_label,
        root_s=root_s,
        root_e=root_e,
        root_snippet=root_snippet,
        depth=depth,
        out=out,
        collected=collected,
        visited=visited,
        recurse_fn=recurse_fn,
    ):
        return True

    eval_bytes = _strip_ciphertext_padding(raw_bytes, zero_cnt)
    ent = _byte_entropy(eval_bytes)
    max_possible_ent = min(8.0, math.log2(len(eval_bytes)))
    pad_note = "（去零填充后）" if len(eval_bytes) < len(raw_bytes) else ""
    layer_note = f"（经 {encoding_prefix} 剥壳后检出）" if encoding_prefix else ""

    # 6A. Context-free long binary ciphertext (>=64B core or >=88B raw, high entropy)
    is_long_cipher = (
        len(cand) >= 120 and len(raw_bytes) >= 88 and ent >= min(7.15, max_possible_ent * 0.92)
    ) or (
        len(eval_bytes) < len(raw_bytes)
        and len(cand) >= 80
        and len(eval_bytes) >= 48
        and ent >= min(6.6, max_possible_ent * 0.90)
    )
    if is_long_cipher:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=(
                    f"检测到高熵不可解密二进制密文块（{len(eval_bytes)}B{pad_note}，字节熵={ent:.2f} bits/B）"
                    f"{layer_note}，按 Fail-Closed 阻断"
                ),
            )
        )
        return True

    # 6B. Context-gated short/medium high-entropy ciphertext (>=16B core with explicit cipher cue)
    short_thresh = min(6.2, max_possible_ent * (0.88 if len(eval_bytes) < 32 else 0.90))
    if _is_short_cipher_b64_shape(cand, eval_bytes) and ent >= short_thresh:
        ctx_win = layer_text[max(0, cand_s_in_layer - 96) : min(len(layer_text), cand_s_in_layer + len(cand) + 96)]
        if _CIPHER_CTX_RE.search(ctx_win) or (len(orig_text) <= 512 and _CIPHER_CTX_RE.search(orig_text)):
            out.direct_encrypted_hits.append(
                DirectEncryptedHit(
                    start=root_s,
                    end=root_e,
                    raw_snippet=root_snippet[:28] + "...",
                    detail=(
                        f"检测到高熵短密文块（{len(eval_bytes)}B{pad_note}，字节熵={ent:.2f} bits/B，命中密文语境）"
                        f"{layer_note}，按 Fail-Closed 阻断"
                    ),
                )
            )
            return True
    return False


def _inspect_decoded_bytes(
    *,
    raw_bytes: bytes,
    enc_name: str,
    cand: str,
    orig_text: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    cand_s_in_layer: int,
    layer_text: str,
    depth: int,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    check_data_image: bool,
    strict_ascii_readable: bool,
    recurse_fn,
) -> bool:
    """Inspect decoded bytes for valid image / Salted__ / Gzip-Zlib / UTF-8 text / high-entropy ciphertext."""
    if not raw_bytes:
        return False

    enc_label = f"{encoding_prefix}->{enc_name}" if encoding_prefix else enc_name
    inside_data_img = check_data_image and _is_inside_data_image_uri(layer_text, cand_s_in_layer)

    # 1. Honest `data:image/...;base64,...` verification with full Pillow integrity + trailing-data guard!
    img_handled, is_valid_image = _inspect_image_bytes(
        raw_bytes=raw_bytes,
        enc_label=enc_label,
        inside_data_img=inside_data_img,
        root_s=root_s,
        root_e=root_e,
        root_snippet=root_snippet,
        depth=depth,
        out=out,
        collected=collected,
        visited=visited,
        recurse_fn=recurse_fn,
    )
    if img_handled:
        return True

    # 2. OpenSSL AES Salted__ header (U2FsdGVkX1...)
    if raw_bytes.startswith(b"Salted__") and len(raw_bytes) >= 16:
        layer_note = f"（经 {encoding_prefix} 剥壳后检出）" if encoding_prefix else ""
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail=f"检测到 OpenSSL AES Salted__ 加密密文（U2FsdGVkX1...）{layer_note}，按 Fail-Closed 阻断",
            )
        )
        return True

    # 3. Gzip / Zlib bounded decompression (<=64KB, zip-bomb Fail-Closed)
    if _inspect_compressed_bytes(
        raw_bytes=raw_bytes,
        enc_label=enc_label,
        root_s=root_s,
        root_e=root_e,
        root_snippet=root_snippet,
        depth=depth,
        out=out,
        collected=collected,
        visited=visited,
        recurse_fn=recurse_fn,
    ):
        return True

    # 4. Readable UTF-8 decoded payload (catches Base64/Base32/Base85/Hex smuggling & nested encodings)
    try:
        decoded_str = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        decoded_str = ""

    if decoded_str and _is_readable_decoded_utf8(
        decoded_str, enc_name=enc_name, cand=cand, strict_ascii_readable=strict_ascii_readable
    ):
        _record_payload(
            decoded_str=decoded_str,
            enc_label=enc_label,
            root_s=root_s,
            root_e=root_e,
            root_snippet=root_snippet,
            depth=depth,
            out=out,
            collected=collected,
            visited=visited,
            recurse_fn=recurse_fn,
        )
        return True

    # 5. Inside `data:image/...` with non-UTF8 / non-image garbage (e.g. truncated fake image bytes) -> Fail-Closed!
    if inside_data_img and not is_valid_image and not decoded_str and len(raw_bytes) >= 16:
        out.direct_encrypted_hits.append(
            DirectEncryptedHit(
                start=root_s,
                end=root_e,
                raw_snippet=root_snippet[:28] + "...",
                detail="检测到伪造 data:image 非图像二进制载荷（完整性校验失败），按 Fail-Closed 阻断",
            )
        )
        return True

    # 6. Opaque high-entropy non-UTF8 binary ciphertext blob (not a valid image)
    if not is_valid_image and not decoded_str and len(raw_bytes) >= 16:
        return _inspect_opaque_ciphertext_bytes(
            raw_bytes=raw_bytes,
            enc_label=enc_label,
            cand=cand,
            orig_text=orig_text,
            root_s=root_s,
            root_e=root_e,
            root_snippet=root_snippet,
            cand_s_in_layer=cand_s_in_layer,
            layer_text=layer_text,
            depth=depth,
            encoding_prefix=encoding_prefix,
            out=out,
            collected=collected,
            visited=visited,
            recurse_fn=recurse_fn,
        )

    return False


def _inspect_candidate_token(
    *,
    cand: str,
    orig_text: str,
    root_s: int,
    root_e: int,
    root_snippet: str,
    cand_s_in_layer: int,
    layer_text: str,
    depth: int,
    encoding_prefix: str,
    out: SmugglingScanOutput,
    collected: list[DecodedPayload],
    visited: set[str],
    check_data_image: bool,
    recurse_fn,
) -> bool:
    """Inspect a single Base64/Hex candidate; returns True if matched."""
    if len(cand) < 12 or _UUID_RE.fullmatch(cand):
        return False
    if len(set(cand.rstrip("="))) <= 4:
        return False
    # Fast-skip plain lowercase/Titlecase English words (<24 chars, e.g. `photovoltaic`, `semiconductor`)
    if len(cand) < 24 and cand.isalpha() and (cand.islower() or cand.istitle()):
        return False

    # 1. Hex-encoded payload FIRST (zero FP on SHA1/SHA256 because random hashes fail UTF-8 & gzip)
    if len(cand) % 2 == 0 and _HEX_ONLY_RE.fullmatch(cand):
        if any(ch in "abcdefABCDEF" for ch in cand):
            try:
                hex_bytes = bytes.fromhex(cand)
            except Exception:
                hex_bytes = b""
            if hex_bytes:
                # Check gzip/zlib inside hex or readable UTF-8 inside hex
                comp_algo, decomp_bytes, comp_overflow = _try_decompress_gzip_zlib(hex_bytes)
                if comp_overflow:
                    out.direct_encrypted_hits.append(
                        DirectEncryptedHit(
                            start=root_s,
                            end=root_e,
                            raw_snippet=root_snippet[:28] + "...",
                            detail=f"检测到超限 Hex+{comp_algo} 压缩流，按 Fail-Closed 阻断",
                        )
                    )
                    return True
                if comp_algo and decomp_bytes:
                    try:
                        decomp_str = decomp_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        decomp_str = ""
                    if decomp_str and _is_readable_text(decomp_str, min_len=4 if _has_cjk(decomp_str) else 6):
                        enc_label = f"{encoding_prefix}->hex->{comp_algo}" if encoding_prefix else f"hex->{comp_algo}"
                        _record_payload(
                            decoded_str=decomp_str,
                            enc_label=enc_label,
                            root_s=root_s,
                            root_e=root_e,
                            root_snippet=root_snippet,
                            depth=depth,
                            out=out,
                            collected=collected,
                            visited=visited,
                            recurse_fn=recurse_fn,
                        )
                        return True
                try:
                    hex_dec = hex_bytes.decode("utf-8")
                except Exception:
                    hex_dec = ""
                min_len = 4 if _has_cjk(hex_dec) else 6
                if hex_dec and _is_readable_text(hex_dec, min_len=min_len):
                    enc_label = f"{encoding_prefix}->hex" if encoding_prefix else "hex"
                    _record_payload(
                        decoded_str=hex_dec,
                        enc_label=enc_label,
                        root_s=root_s,
                        root_e=root_e,
                        root_snippet=root_snippet,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=recurse_fn,
                    )
                    return True
        if len(cand) in {32, 40, 64, 128} and (cand.islower() or cand.isupper()):
            return False

    # 1B. Pure Base32 (`[A-Z2-7]{16,}={0,6}`) check BEFORE Base64 so valid Base32 isn't misread as binary Base64!
    if len(cand) >= 16 and _BASE32_RE.fullmatch(cand):
        raw_b32 = _try_b32_decode(cand)
        if raw_b32:
            # Check Gzip/Zlib or readable UTF-8 inside Base32 before falling through to Base64
            comp_algo, decomp_bytes, comp_overflow = _try_decompress_gzip_zlib(raw_b32)
            if comp_overflow:
                out.direct_encrypted_hits.append(
                    DirectEncryptedHit(
                        start=root_s,
                        end=root_e,
                        raw_snippet=root_snippet[:28] + "...",
                        detail=f"检测到超限 Base32+{comp_algo} 压缩流，按 Fail-Closed 阻断",
                    )
                )
                return True
            if comp_algo and decomp_bytes:
                try:
                    decomp_str = decomp_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    decomp_str = ""
                if decomp_str and _is_readable_text(decomp_str, min_len=4 if _has_cjk(decomp_str) else 6):
                    enc_label = f"{encoding_prefix}->base32->{comp_algo}" if encoding_prefix else f"base32->{comp_algo}"
                    _record_payload(
                        decoded_str=decomp_str,
                        enc_label=enc_label,
                        root_s=root_s,
                        root_e=root_e,
                        root_snippet=root_snippet,
                        depth=depth,
                        out=out,
                        collected=collected,
                        visited=visited,
                        recurse_fn=recurse_fn,
                    )
                    return True
            try:
                b32_str = raw_b32.decode("utf-8")
            except UnicodeDecodeError:
                b32_str = ""
            if b32_str and _is_readable_text(b32_str, min_len=4 if _has_cjk(b32_str) else 6, min_ratio=0.90):
                enc_label = f"{encoding_prefix}->base32" if encoding_prefix else "base32"
                _record_payload(
                    decoded_str=b32_str,
                    enc_label=enc_label,
                    root_s=root_s,
                    root_e=root_e,
                    root_snippet=root_snippet,
                    depth=depth,
                    out=out,
                    collected=collected,
                    visited=visited,
                    recurse_fn=recurse_fn,
                )
                return True

    raw_bytes = _try_b64_decode(cand)
    if not raw_bytes:
        return False

    return _inspect_decoded_bytes(
        raw_bytes=raw_bytes,
        enc_name="base64",
        cand=cand,
        orig_text=orig_text,
        root_s=root_s,
        root_e=root_e,
        root_snippet=root_snippet,
        cand_s_in_layer=cand_s_in_layer,
        layer_text=layer_text,
        depth=depth,
        encoding_prefix=encoding_prefix,
        out=out,
        collected=collected,
        visited=visited,
        check_data_image=check_data_image,
        strict_ascii_readable=False,
        recurse_fn=recurse_fn,
    )

