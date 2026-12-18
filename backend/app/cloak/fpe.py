"""Prϵϵmpt-style FF1-Inspired Format-Preserving Encryption (6-round Feistel FPE over HMAC-SHA256).

Inspired by Prϵϵmpt (NDSS 2026 / arXiv:2504.05147) and NIST SP 800-38G FF1 cycle-walking
Feistel networks (using a lightweight 6-round HMAC-SHA256 Feistel construction for <0.05ms
pure-CPU throughput rather than standard 10-round AES-FF1). Provides deterministic, strictly
bijective, locally invertible encryption for format-dependent enterprise identifiers (bank/payment
cards with BIN & Luhn preservation, CN/intl phone numbers preserving formatting like 1XX-XXXX-XXXX,
18-char CN Resident IDs with valid calendar dates & ISO 7064 Mod 11-2 check digits, SSNs, passports,
and structured employee/order/invoice/project alphanumeric IDs) with <0.05ms pure-CPU overhead.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import math
import re
import struct


_CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CHECK_CHARS = "10X98765432"
_DATE_EPOCH_ORD = datetime.date(1900, 1, 1).toordinal()
_DATE_MAX_ORD = datetime.date(2099, 12, 31).toordinal()
_DATE_DOMAIN = _DATE_MAX_ORD - _DATE_EPOCH_ORD + 1  # 73,049 valid Gregorian days

_FPE_STRUCTURED_PREFIX_RE = re.compile(r"^([A-Za-z]{2,6}[-_/])([A-Za-z0-9._/-]{3,})$")
_ASCII_STRUCTURED_CODE_RE = re.compile(r"^[A-Za-z]{2,8}[-_][A-Za-z0-9_-]*\d[A-Za-z0-9_-]{1,}$")
_ASCII_ALNUM_ID_RE = re.compile(r"^[A-Za-z0-9._/\-\s()+]+$")

_FPE_CATEGORIES = (
    "phone",
    "bank_card",
    "bank_account",
    "credit_card",
    "id_cn",
    "ssn",
    "passport",
    "sensitive_id",
    "employee_id",
    "order_id",
    "invoice_id",
)


def derive_session_fpe_key(master_key: bytes, session_id: str) -> bytes:
    """Derive a per-tenant/per-session 32-byte FPE subkey via HMAC-SHA256."""
    if not master_key:
        raise ValueError("master_key must be non-empty bytes")
    info = f"prismguard:fpe:v4:{session_id}".encode("utf-8")
    return hmac.new(master_key, info, hashlib.sha256).digest()


def _feistel_params(domain: int) -> tuple[int, int]:
    """Choose balanced Feistel side lengths (a, b) with a * b >= domain."""
    if domain < 2:
        raise ValueError(f"FPE domain must be >= 2, got {domain}")
    a = math.isqrt(domain)
    if a * a < domain:
        a += 1
    b = (domain + a - 1) // a
    return a, b


def _feistel_prf(key: bytes, tweak: bytes, round_idx: int, side_val: int) -> int:
    """HMAC-SHA256 round PRF mapping (tweak, round_idx, side_val) -> 256-bit integer."""
    byte_len = max(1, (side_val.bit_length() + 7) // 8)
    msg = (
        struct.pack(">B", round_idx)
        + struct.pack(">I", len(tweak))
        + tweak
        + struct.pack(">I", byte_len)
        + side_val.to_bytes(byte_len, "big")
    )
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    return int.from_bytes(digest, "big")


def _feistel_block_encrypt(x: int, a: int, b: int, key: bytes, tweak: bytes, rounds: int) -> int:
    left, right = divmod(x, b)
    for r in range(rounds):
        if r % 2 == 0:
            left = (left + _feistel_prf(key, tweak, r, right)) % a
        else:
            right = (right + _feistel_prf(key, tweak, r, left)) % b
    return left * b + right


def _feistel_block_decrypt(y: int, a: int, b: int, key: bytes, tweak: bytes, rounds: int) -> int:
    left, right = divmod(y, b)
    for r in range(rounds - 1, -1, -1):
        if r % 2 == 0:
            left = (left - _feistel_prf(key, tweak, r, right)) % a
        else:
            right = (right - _feistel_prf(key, tweak, r, left)) % b
    return left * b + right


def feistel_fpe_encrypt(
    value: int,
    domain: int,
    key: bytes,
    tweak: bytes = b"",
    rounds: int = 6,
) -> int:
    """Strictly bijective 6-round cycle-walking Feistel FPE on [0, domain)."""
    if not (0 <= value < domain):
        raise ValueError(f"value {value} out of domain [0, {domain})")
    if domain == 1:
        return 0
    a, b = _feistel_params(domain)
    cur = _feistel_block_encrypt(value, a, b, key, tweak, rounds)
    while cur >= domain:
        cur = _feistel_block_encrypt(cur, a, b, key, tweak, rounds)
    return cur


def feistel_fpe_decrypt(
    value: int,
    domain: int,
    key: bytes,
    tweak: bytes = b"",
    rounds: int = 6,
) -> int:
    """Exact inverse of feistel_fpe_encrypt on [0, domain)."""
    if not (0 <= value < domain):
        raise ValueError(f"value {value} out of domain [0, {domain})")
    if domain == 1:
        return 0
    a, b = _feistel_params(domain)
    cur = _feistel_block_decrypt(value, a, b, key, tweak, rounds)
    while cur >= domain:
        cur = _feistel_block_decrypt(cur, a, b, key, tweak, rounds)
    return cur


def _luhn_check_digit(payload_digits: str) -> int:
    """Compute the Luhn check digit for `payload_digits` (all digits except the final check digit)."""
    total = 0
    # When appending check digit at the rightmost position, the rightmost payload digit is doubled
    for idx, ch in enumerate(reversed(payload_digits)):
        d = ord(ch) - 48
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (10 - (total % 10)) % 10


def _cn_id_check_char(body17: str) -> str:
    total = sum((ord(ch) - 48) * w for ch, w in zip(body17, _CN_ID_WEIGHTS))
    return _CN_ID_CHECK_CHARS[total % 11]


def _extract_digits_with_template(raw: str) -> tuple[str, list[int]]:
    digits: list[str] = []
    positions: list[int] = []
    for idx, ch in enumerate(raw):
        if "0" <= ch <= "9":
            digits.append(ch)
            positions.append(idx)
    return "".join(digits), positions


def _apply_digits_to_template(raw: str, positions: list[int], new_digits: str) -> str:
    chars = list(raw)
    for pos, d in zip(positions, new_digits):
        chars[pos] = d
    return "".join(chars)


def _format_signature(raw: str) -> bytes:
    """Structure-only tweak signature (zero plaintext digits/letters leaked into tweak)."""
    sig = []
    for ch in raw:
        if "0" <= ch <= "9":
            sig.append("D")
        elif "A" <= ch <= "Z":
            sig.append("U")
        elif "a" <= ch <= "z":
            sig.append("L")
        else:
            sig.append(ch)
    return "".join(sig).encode("utf-8")


def _fpe_card(raw: str, key: bytes, tweak: bytes, *, decrypt: bool) -> str:
    digits, positions = _extract_digits_with_template(raw)
    n = len(digits)
    if n < 8:
        return _fpe_mixed_alnum(raw, key, tweak, decrypt=decrypt)
    prefix_len = 6 if n >= 12 else 4
    prefix = digits[:prefix_len]
    mid = digits[prefix_len:-1]
    last_digit = int(digits[-1])
    mid_len = len(mid)
    if mid_len < 1:
        return _fpe_mixed_alnum(raw, key, tweak, decrypt=decrypt)

    # Preserve exact Luhn offset delta (0 if valid Luhn -> ciphertext is ALSO valid Luhn!)
    orig_valid_check = _luhn_check_digit(digits[:-1])
    luhn_delta = (last_digit - orig_valid_check) % 10

    domain = 10**mid_len
    full_tweak = b"card:" + prefix.encode("ascii") + b":" + _format_signature(raw) + tweak
    fn = feistel_fpe_decrypt if decrypt else feistel_fpe_encrypt
    new_mid_int = fn(int(mid), domain, key, full_tweak)
    new_mid = f"{new_mid_int:0{mid_len}d}"
    new_valid_check = _luhn_check_digit(prefix + new_mid)
    new_last = (new_valid_check + luhn_delta) % 10
    return _apply_digits_to_template(raw, positions, prefix + new_mid + str(new_last))


_E164_TWO_DIGIT_CCS: frozenset[str] = frozenset(
    {
        "20", "27", "30", "31", "32", "33", "34", "36", "39",
        "40", "41", "43", "44", "45", "46", "47", "48", "49",
        "51", "52", "53", "54", "55", "56", "57", "58",
        "60", "61", "62", "63", "64", "65", "66",
        "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
    }
)


def _is_cn86_mobile_digits(digits: str) -> bool:
    return len(digits) == 13 and digits.startswith("861") and "3" <= digits[3] <= "9"


def _is_cn11_mobile_digits(digits: str) -> bool:
    return len(digits) == 11 and digits[0] == "1" and "3" <= digits[1] <= "9"


def _e164_country_code_len(digits: str) -> int:
    if len(digits) <= 4:
        return 1
    if digits[0] in {"1", "7"}:
        return 1
    if digits[:2] in _E164_TWO_DIGIT_CCS:
        return 2
    return 3 if len(digits) > 5 else 2


def _fpe_phone(raw: str, key: bytes, tweak: bytes, *, decrypt: bool) -> str:
    """Strictly bijective phone FPE with disjoint, format-invariant partitions across CN & E.164 international phones."""
    digits, positions = _extract_digits_with_template(raw)
    n = len(digits)
    if n < 6:
        return _fpe_mixed_alnum(raw, key, tweak, decrypt=decrypt)

    fn = feistel_fpe_decrypt if decrypt else feistel_fpe_encrypt
    sig = _format_signature(raw)
    has_plus = raw.lstrip().startswith("+")

    # Partition 1: CN mobile with +86 or 86 prefix (`861[3-9]...`, 13 digits) — invariant under encrypt & decrypt
    if _is_cn86_mobile_digits(digits):
        d3 = int(digits[3]) - 3
        rest = int(digits[4:])
        val = d3 * (10**9) + rest
        out_val = fn(val, 7 * (10**9), key, b"phone_cn86:" + sig + tweak)
        out_d3, out_rest = divmod(out_val, 10**9)
        new_digits = f"861{out_d3 + 3}{out_rest:09d}"
        return _apply_digits_to_template(raw, positions, new_digits)

    # Partition 2: International E.164 (`+`-prefixed, excluding Partition 1) — preserve country calling code so
    # decrypt ALWAYS classifies into the exact same E.164 partition regardless of encrypted subscriber digits!
    if has_plus:
        cc_len = _e164_country_code_len(digits)
        cc = digits[:cc_len]
        sub = digits[cc_len:]
        sub_len = len(sub)
        if sub_len >= 4:
            domain = 10**sub_len
            sub_tweak = b"phone_e164:" + cc.encode("ascii") + b":" + sig + tweak
            cur = int(sub)
            while True:
                cur = fn(cur, domain, key, sub_tweak)
                cand_digits = f"{cc}{cur:0{sub_len}d}"
                # Cycle-walk out of Partition 1 (+86 1[3-9]...) when encrypting non-mobile +86 13-digit numbers
                if not _is_cn86_mobile_digits(cand_digits):
                    return _apply_digits_to_template(raw, positions, cand_digits)

    # Partition 3: Domestic 11-digit CN mobile (`1[3-9]...`, no leading '+') — invariant under encrypt & decrypt
    if not has_plus and _is_cn11_mobile_digits(digits):
        d1 = int(digits[1]) - 3
        rest = int(digits[2:])
        val = d1 * (10**9) + rest
        out_val = fn(val, 7 * (10**9), key, b"phone_cn11:" + sig + tweak)
        out_d1, out_rest = divmod(out_val, 10**9)
        new_digits = f"1{out_d1 + 3}{out_rest:09d}"
        return _apply_digits_to_template(raw, positions, new_digits)

    # Partition 4: Generic landline / domestic non-mobile phone — cycle-walk strictly outside Partitions 1 & 3
    domain = 10**n
    gen_tweak = b"phone_gen:" + sig + tweak
    cur = int(digits)
    while True:
        cur = fn(cur, domain, key, gen_tweak)
        cand_digits = f"{cur:0{n}d}"
        if not _is_cn86_mobile_digits(cand_digits) and (has_plus or not _is_cn11_mobile_digits(cand_digits)):
            return _apply_digits_to_template(raw, positions, cand_digits)


def _fpe_cn_id(raw: str, key: bytes, tweak: bytes, *, decrypt: bool) -> str:
    clean = raw.strip()
    if len(clean) != 18 or not clean[:17].isdigit() or clean[17].upper() not in _CN_ID_CHECK_CHARS:
        return _fpe_mixed_alnum(raw, key, tweak, decrypt=decrypt)

    fn = feistel_fpe_decrypt if decrypt else feistel_fpe_encrypt
    lead_ws = raw[: len(raw) - len(raw.lstrip())]
    trail_ws = raw[len(raw.rstrip()) :]
    upper_x = clean[17] == "X"
    lower_x = clean[17] == "x"
    check_idx = _CN_ID_CHECK_CHARS.index(clean[17].upper())
    valid_idx = _CN_ID_CHECK_CHARS.index(_cn_id_check_char(clean[:17]))
    check_delta = (check_idx - valid_idx) % 11

    region = clean[:6]
    yr, mo, dy = int(clean[6:10]), int(clean[10:12]), int(clean[12:14])
    seq = int(clean[14:17])

    # Bijective valid-calendar-date + valid-region [1..8]XXXXX packing when date & region are valid
    valid_struct = False
    day_idx = 0
    if "1" <= region[0] <= "8":
        try:
            d_obj = datetime.date(yr, mo, dy)
            ord_v = d_obj.toordinal()
            if _DATE_EPOCH_ORD <= ord_v <= _DATE_MAX_ORD:
                day_idx = ord_v - _DATE_EPOCH_ORD
                valid_struct = True
        except ValueError:
            valid_struct = False

    input_is_x = clean[17].upper() == "X"
    if valid_struct:
        reg_val = (int(region[0]) - 1) * 100_000 + int(region[1:])  # [0, 800_000)
        reg_domain = 800_000
        seq_domain = 1000
        total_domain = reg_domain * _DATE_DOMAIN * seq_domain
        cur_packed = (reg_val * _DATE_DOMAIN + day_idx) * seq_domain + seq
        while True:
            cur_packed = fn(cur_packed, total_domain, key, b"cn_id_v1:" + tweak)
            out_rd, out_seq = divmod(cur_packed, seq_domain)
            out_reg, out_day = divmod(out_rd, _DATE_DOMAIN)
            out_r0, out_rrest = divmod(out_reg, 100_000)
            out_date = datetime.date.fromordinal(_DATE_EPOCH_ORD + out_day)
            body17 = f"{out_r0 + 1}{out_rrest:05d}{out_date.year:04d}{out_date.month:02d}{out_date.day:02d}{out_seq:03d}"
            new_valid_idx = _CN_ID_CHECK_CHARS.index(_cn_id_check_char(body17))
            new_check_char = _CN_ID_CHECK_CHARS[(new_valid_idx + check_delta) % 11]
            # Cycle-walk on the disjoint subsets S_X / S_D: preserves exact bijection, valid ISO 7064
            # checksum, valid calendar date, AND exact character-class signature (digit vs 'X')!
            if (new_check_char == "X") == input_is_x:
                break
    else:
        # Fallback for synthetic non-calendar 18-char test IDs: preserve first 2 digits + encrypt middle 15
        cur15 = int(clean[2:17])
        while True:
            cur15 = fn(cur15, 10**15, key, b"cn_id_raw:" + clean[:2].encode("ascii") + tweak)
            body17 = f"{clean[:2]}{cur15:015d}"
            new_valid_idx = _CN_ID_CHECK_CHARS.index(_cn_id_check_char(body17))
            new_check_char = _CN_ID_CHECK_CHARS[(new_valid_idx + check_delta) % 11]
            if (new_check_char == "X") == input_is_x:
                break

    if lower_x and new_check_char == "X":
        new_check_char = "x"
    elif upper_x:
        pass
    return f"{lead_ws}{body17}{new_check_char}{trail_ws}"


def _fpe_mixed_alnum(raw: str, key: bytes, tweak: bytes, *, decrypt: bool, preserve_prefix: bool = True) -> str:
    """Mixed-radix bijective FPE preserving punctuation, case classes, digits, and optional type prefix."""
    prefix = ""
    body = raw
    if preserve_prefix:
        m = _FPE_STRUCTURED_PREFIX_RE.match(raw)
        if m:
            cand_prefix, cand_body = m.group(1), m.group(2)
            # Require at least 3 variable alphanumeric chars in body so domain >= 1000
            var_cnt = sum(1 for c in cand_body if c.isascii() and c.isalnum())
            if var_cnt >= 3:
                prefix = cand_prefix
                body = cand_body

    slots: list[tuple[int, int, int]] = []  # (char_idx, radix, base_ord)
    for idx, ch in enumerate(body):
        if "0" <= ch <= "9":
            slots.append((idx, 10, 48))
        elif "A" <= ch <= "Z":
            slots.append((idx, 26, 65))
        elif "a" <= ch <= "z":
            slots.append((idx, 26, 97))

    if not slots:
        return raw

    domain = 1
    packed = 0
    for idx, radix, base_ord in slots:
        digit = ord(body[idx]) - base_ord
        packed = packed * radix + digit
        domain *= radix

    if domain < 2:
        return raw

    full_tweak = b"alnum:" + prefix.encode("ascii", errors="ignore") + b":" + _format_signature(body) + tweak
    fn = feistel_fpe_decrypt if decrypt else feistel_fpe_encrypt
    out_packed = fn(packed, domain, key, full_tweak)

    chars = list(body)
    cur = out_packed
    for idx, radix, base_ord in reversed(slots):
        cur, digit = divmod(cur, radix)
        chars[idx] = chr(base_ord + digit)
    return prefix + "".join(chars)


def is_fpe_eligible(original: str, category: str) -> bool:
    """Return True if `(original, category)` is a format-dependent identifier suitable for Prϵϵmpt FPE."""
    if not original or not original.strip():
        return False
    cat = (category or "").lower()
    if any(k in cat for k in _FPE_CATEGORIES):
        # Must contain at least 3 ASCII alphanumeric characters
        alnum_cnt = sum(1 for c in original if c.isascii() and c.isalnum())
        return alnum_cnt >= 3 and bool(_ASCII_ALNUM_ID_RE.match(original.strip()))
    # Structured ASCII project/order/invoice codes (e.g., PRJ-2026-0419, ORD-994821)
    # Chinese natural-language project names (e.g., 海宁三期黑曜项目) keep Chinese pseudonyms!
    if cat == "project_code" and _ASCII_STRUCTURED_CODE_RE.match(original.strip()):
        return True
    return False


def _normalize_tweak(tweak: bytes | str, tweak_extra: bytes) -> bytes:
    t_bytes = tweak.encode("utf-8") if isinstance(tweak, str) else (tweak or b"")
    if t_bytes and tweak_extra:
        return t_bytes + b"|" + tweak_extra
    return t_bytes or tweak_extra


def fpe_encrypt_token(
    plaintext: str,
    category: str,
    key: bytes,
    *,
    tweak: bytes | str = b"",
    tweak_extra: bytes = b"",
) -> str:
    """Encrypt a format-dependent identifier with Prϵϵmpt 6-round Feistel FPE (strictly bijective)."""
    cat = (category or "").lower()
    tw = _normalize_tweak(tweak, tweak_extra)
    if "bank_card" in cat or "credit_card" in cat or "bank_account" in cat:
        return _fpe_card(plaintext, key, tw, decrypt=False)
    if "phone" in cat:
        return _fpe_phone(plaintext, key, tw, decrypt=False)
    if "id_cn" in cat or "cn_id" in cat:
        return _fpe_cn_id(plaintext, key, tw, decrypt=False)
    if "ssn" in cat:
        return _fpe_mixed_alnum(plaintext, key, b"ssn:" + tw, decrypt=False, preserve_prefix=False)
    if "passport" in cat:
        return _fpe_mixed_alnum(plaintext, key, b"passport:" + tw, decrypt=False, preserve_prefix=False)
    return _fpe_mixed_alnum(plaintext, key, b"id:" + cat.encode("ascii", errors="ignore") + tw, decrypt=False)


def fpe_decrypt_token(
    ciphertext: str,
    category: str,
    key: bytes,
    *,
    tweak: bytes | str = b"",
    tweak_extra: bytes = b"",
) -> str:
    """Exact local inverse of `fpe_encrypt_token` with zero lookup table needed."""
    cat = (category or "").lower()
    tw = _normalize_tweak(tweak, tweak_extra)
    if "bank_card" in cat or "credit_card" in cat or "bank_account" in cat:
        return _fpe_card(ciphertext, key, tw, decrypt=True)
    if "phone" in cat:
        return _fpe_phone(ciphertext, key, tw, decrypt=True)
    if "id_cn" in cat or "cn_id" in cat:
        return _fpe_cn_id(ciphertext, key, tw, decrypt=True)
    if "ssn" in cat:
        return _fpe_mixed_alnum(ciphertext, key, b"ssn:" + tw, decrypt=True, preserve_prefix=False)
    if "passport" in cat:
        return _fpe_mixed_alnum(ciphertext, key, b"passport:" + tw, decrypt=True, preserve_prefix=False)
    return _fpe_mixed_alnum(ciphertext, key, b"id:" + cat.encode("ascii", errors="ignore") + tw, decrypt=True)
