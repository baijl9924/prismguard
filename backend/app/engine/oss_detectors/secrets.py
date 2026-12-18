"""Deterministic Checksum, High-Entropy Secret Guard & Structured Bilingual PII Scanner (L0/L1)."""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field

import ahocorasick

from app.engine.normalizer import normalize_canonical_if_changed
from app.engine.oss_detectors.code_guard import _CODE_FILENAME_RE, _is_structural_dev_code_text
from app.engine.public_entities import is_public_entity
from app.schemas import HitSpan

# ---------------------------------------------------------------------------
# 1. Deterministic Checksum & High-Entropy Secret Guard (L0 Hard-Lock)
# ---------------------------------------------------------------------------

# Full multi-line PEM private key block (matches header + Base64 body + END or truncated EOF)
PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
    r"[\s\S]*?"
    r"(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|$)"
)
DB_DSN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|jdbc:[a-z0-9]+)://"
    r"(?P<user>[^/\s:@]+):(?P<pwd>[^/\s@]+)@(?P<host>[^/\s'\"\u4e00-\u9fff:]+)(?::\d{2,5})?[^\s'\"\u4e00-\u9fff]*",
    re.IGNORECASE,
)
_LOCAL_TUTORIAL_HOSTS: frozenset[str] = frozenset(
    {"localhost", "127.0.0.1", "[::1]", "::1", "0.0.0.0", "db", "postgres", "mysql", "redis", "mongo", "example.com"}
)
_DUMMY_DSN_USERS: frozenset[str] = frozenset(
    {"user", "username", "admin", "root", "postgres", "postgresql", "mysql", "test", "dev", "demo", "guest", "sa", "app"}
)
_DUMMY_DSN_PWDS: frozenset[str] = frozenset(
    {
        "password", "passwd", "pass", "pwd", "1234", "12345", "123456", "12345678",
        "postgres", "postgresql", "mysql", "root", "admin", "secret", "test", "dev",
        "demo", "changeme", "example", "your_password", "your-password", "pass123",
        "qwerty", "placeholder", "dummy", "local", "localhost",
    }
)


def _is_tutorial_local_dsn(user: str, pwd: str, host: str) -> bool:
    h = host.strip().lower()
    if h not in _LOCAL_TUTORIAL_HOSTS:
        return False
    u = user.strip().lower()
    p = pwd.strip().lower()
    if p in _DUMMY_DSN_PWDS:
        return True
    if u in _DUMMY_DSN_USERS and (p == u or "example" in p or "placeholder" in p or "dummy" in p or "changeme" in p):
        return True
    return False


JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?![A-Za-z0-9_])"
)
EXTENDED_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-ant-[A-Za-z0-9_\-]{16,}|"
    r"sk-proj-[A-Za-z0-9_\-]{16,}|"
    r"sk-live-[A-Za-z0-9_\-]{16,}|"
    r"sk-or-v1-[A-Za-z0-9_\-]{16,}|"
    r"sk-svcacct-[A-Za-z0-9_\-]{16,}|"
    r"sk-admin-[A-Za-z0-9_\-]{16,}|"
    r"sk_live_[A-Za-z0-9]{16,}|"
    r"sk_test_[A-Za-z0-9]{16,}|"
    r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|"
    r"github_pat_[A-Za-z0-9_]{24,}|"
    r"gho_[A-Za-z0-9]{24,}|"
    r"glpat-[A-Za-z0-9_\-]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{16,}|"
    r"AIza[0-9A-Za-z_\-]{30,}|"
    r"LTAI[0-9A-Za-z]{16,}"
    r")(?![A-Za-z0-9_])"
)
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|password|passwd|auth[_-]?token|token|secret|bearer|密[钥匙]|口令|令牌)"
    r"[\s:=：\"']{1,6}(?P<val>[A-Za-z0-9_\-+/=!@#$%^&*]{16,128})"
)
BEARER_TOKEN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:authorization\s+)?bearer[ \t]+(?P<val>[A-Za-z0-9_\-+/=.]{16,128})(?![A-Za-z0-9_])"
)
_PLACEHOLDER_SECRET_RE = re.compile(
    r"(?i)(?:example|placeholder|your[_-]|replace[_-]?with|changeme|dummy|insecure|xxxx|test[_-]?key|sample[_-]?key|fake[_-]?key|insert[_-]|redacted|todo[_-]|my[_-]?(?:api|secret|token))"
)
_CAMEL_CODE_IDENT_RE = re.compile(r"^(?:[a-z]{2,}(?:[A-Z][a-z]{1,}){2,}|(?:[A-Z][a-z]{1,}){3,})$")
_SNAKE_CODE_IDENT_RE = re.compile(r"^[a-z]{2,}(?:_[a-z]{2,}){2,}$")


def _is_real_high_entropy_secret(val: str, after_char: str) -> tuple[bool, float]:
    """Filter out developer code identifiers (`fetchUserOAuthAccessToken(req)`) and placeholders."""
    if after_char in ("(", "."):
        return False, 0.0
    if _PLACEHOLDER_SECRET_RE.search(val):
        return False, 0.0
    has_lower = any(c.islower() for c in val)
    has_upper = any(c.isupper() for c in val)
    has_digit = any(c.isdigit() for c in val)
    has_sym = any(c in "_-+/=!@#$%^&*." for c in val)
    # Reject camelCase / PascalCase function or variable identifiers with zero digits & zero symbols
    if not has_digit and not has_sym:
        if _CAMEL_CODE_IDENT_RE.fullmatch(val):
            return False, 0.0
    # Reject pure lowercase snake_case identifier names with zero digits/uppercase
    if not has_digit and not has_upper and _SNAKE_CODE_IDENT_RE.fullmatch(val):
        return False, 0.0
    ent = shannon_entropy(val)
    char_classes = sum([has_lower, has_upper, has_digit, has_sym])
    # Pure alphabetic tokens with no digits/symbols must meet a stricter entropy floor
    if not has_digit and not has_sym:
        return (ent >= 4.25 and char_classes >= 2), ent
    return (ent >= 3.70 and char_classes >= 2), ent
BANK_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){14,18}\d(?!\d)")
BANK_CARD_CONTEXT_RE = re.compile(r"(卡号|银行卡|信用卡|账户|账号|收款|付款|对公|支付|card|visa|mastercard|unionpay|amex)", re.IGNORECASE)
BANK_CARD_EXPLICIT_PREFIX_RE = re.compile(r"(?:卡号|银行卡号?|信用卡号?)(?:为|是|[：:\s]){1,3}$")
CN_BANK_ACCOUNT_LABELED_RE = re.compile(
    r"(?:银行账号|银行账户|对公账号|对公账户|公司账号|公司账户|企业账号|企业账户|"
    r"收款账号|收款账户|付款账号|付款账户|打款账号|打款账户|回款账号|回款账户|汇款账号|汇款账户|"
    r"结算账号|结算账户|开户账号|开户账户|基本户账号?|基本存款账户|一般户账号?|专户账号?|专用账户|"
    r"银行卡号?|借记卡号?|储蓄卡号?)"
    r"(?:[：:是为\s]|号码?为?){0,6}"
    r"(?P<acct>(?:\d[ \-]?){9,23}\d)(?!\d)"
)
CN_BANK_ACCOUNT_GENERIC_RE = re.compile(
    r"(?:账号|账户)(?:[：:是为\s]|号码?为?){0,5}"
    r"(?P<acct>(?:\d[ \-]?){9,23}\d)(?!\d)"
)
CN_BANK_CONTEXT_NEAR_RE = re.compile(
    r"(?:开户行|支行|分行|营业部|联行号|公户|对公|打款|汇款|转账|收款|付款|结算|"
    r"工商银行|农业银行|中国银行|建设银行|交通银行|招商银行|中信银行|浦发银行|民生银行|"
    r"兴业银行|光大银行|平安银行|广发银行|华夏银行|邮储银行|农商行|城商行|工行|农行|中行|建行|招行)"
)
EN_BANK_ACCOUNT_LABELED_RE = re.compile(
    r"(?i)\b(?:bank\s+account|corporate\s+account|settlement\s+account|beneficiary\s+account)"
    r"(?:\s+(?:number|no\.?|#))?"
    r"\s*(?:[:=#]|is\s+)?\s*"
    r"(?P<acct>(?:\d[ \-]?){9,23}\d)(?!\d)"
)
_ISO_DATE_LIKE_RE = re.compile(r"^(?:19|20)\d{2}-\d{2}-\d{2}(?:\s+\d{2})?$")


def _is_plausible_bank_account_digits(raw: str) -> bool:
    """Validate explicit-context bank/corporate account digits while excluding phones, CN IDs, dates & placeholders."""
    if _ISO_DATE_LIKE_RE.fullmatch(raw.strip()):
        return False
    digits = re.sub(r"[ \-]", "", raw)
    n = len(digits)
    if not (10 <= n <= 24) or len(set(digits)) <= 2:
        return False
    if n == 11 and digits[0] == "1" and "3" <= digits[1] <= "9":
        return False
    if n == 18 and verify_cn_resident_id(digits):
        return False
    return True
CN_ID_CANDIDATE_RE = re.compile(
    r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"
)
# Real-world structured PII recognizers (zero-overhead fast-guarded; CN + universal bilingual)
CN_PASSPORT_RE = re.compile(r"(?<![A-Za-z0-9])([GEPSD]\d{8}|1[45]\d{7})(?!\d)")
CN_PASSPORT_CONTEXT_RE = re.compile(r"(护照|签证|出入境|passport)", re.IGNORECASE)
CN_LICENSE_PLATE_RE = re.compile(
    r"([京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-HJ-NP-Z][·•\-]?(?:[A-HJ-NP-Z0-9]{4}[A-HJ-NP-Z0-9挂学警港澳]|[DF][A-HJ-NP-Z0-9]\d{4}|\d{5}[DF]))"
    r"(?![A-Za-z0-9])"
)
CN_LICENSE_PLATE_CTX_RE = re.compile(
    r"(?:车牌号?|号牌|车辆|机动车|名下车|牌照|行驶证)[^\n。！？；，,]{0,14}?"
    r"([京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-Z][·•\-]?[A-Z0-9]{5,6}[挂学警港澳]?)"
    r"(?![A-Za-z0-9])"
)
CN_STREET_ADDRESS_RE = re.compile(
    r"(?:户籍地址|家庭住址|居住地址|收货地址|联系地址|通信地址|常住地址|现住址|住址)(?:为|是|[：:\s]){1,3}"
    r"([\u4e00-\u9fff]{2,8}(?:省|自治区|市)[\u4e00-\u9fff0-9\-]{4,36}(?:路|街|道|巷|弄|号|栋|单元|室))"
)
US_SSN_LABELED_RE = re.compile(
    r"(?i)(?:ssn|social\s+security(?:\s+number)?|tax(?:payer)?\s+id(?:entification)?|reference|ref\.?|patient|employee|member|client|applicant|insured|record)(?:\*{0,2})\s*(?:is|no\.?|number|:|#)?(?:\*{0,2})\s*(\d{3}-\d{2}-\d{4})(?!\d)"
)
IPV6_FULL_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])")
EN_LABELED_PHONE_RE = re.compile(
    r"(?i)(?:phone|tel|telephone|mobile|cell|call|reach|dial|fax|contact)(?:\s+(?:number|me|us|him|her|at))?\s*(?:is|at|:)?\s*"
    r"((?:\+?\d{1,3}[\s\-.])?(?:\(?\d{2,5}\)?[\s\-.]\d{3,5}(?:[\s\-.]\d{2,5}){0,2}))(?!(?:\.\d|\d))"
)
LABELED_SENSITIVE_ID_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:cvv(?:\s+code)?|cvc(?:\s+code)?|security\s+code|imei|medical\s+record\s+number|"
    r"patient(?:\s+(?:id|number|no\.?|#))?|customer\s*(?:id|number|no\.?|#)|policy\s*(?:number|no\.?|#)|"
    r"employee\s*(?:id|number|no\.?|#)|staff\s*(?:id|number|no\.?|#)|badge\s*(?:id|number|no\.?|#)|"
    r"biometric\s*(?:id|identifier|number|no\.?|#)|vehicle\s*(?:id|identifier|number|no\.?|#)|"
    r"(?:driver'?s?\s+)?licen[cs]e\s*(?:plate|number|no\.?|#)|passport\s*(?:number|no\.?|#)|"
    r"routing\s*(?:number|no\.?|#)|account(?:\s*\(?\s*(?:number|no\.?|#|id)\s*\)?)?|\bvin\b)"
    r"(?:\*{0,2})\s*(?:is\s+|:\s*|#\s*|-\s*|\s+)(?:\*{0,2})([A-Za-z0-9][A-Za-z0-9.\-]{2,24})(?![A-Za-z0-9_])"
)
CN_LANDLINE_LABELED_RE = re.compile(
    r"(?:座机|固话|固定电话|办公电话|联系电话|传真)(?:号码?)?(?:[：:是为\s]){1,3}(0\d{2,3}[\-\s]?\d{7,8})(?!\d)"
)
CN_PERSON_LABELED_RE = re.compile(
    r"(?:患者姓名|客户姓名|员工姓名|联系人姓名|收件人姓名|寄件人姓名|法人姓名|实名|姓名)(?:[：:是为\s]){1,3}"
    r"([\u4e00-\u9fff]{2,4})(?=[，。！？；：、\s,.;:!?）)》」】]|$)"
)
_CN_PERSON_NON_NAME_WORDS: frozenset[str] = frozenset(
    {
        "先生", "女士", "经理", "总监", "主任", "博士", "教授", "老师",
        "公司", "企业", "客户", "患者", "员工", "未知", "暂无", "本人", "不详", "保密", "匿名",
    }
)
CN_DOB_LABELED_RE = re.compile(
    r"(?:出生日期|出生年月|生日)(?:[：:是为\s]){1,3}"
    r"((?:19|20)\d{2}(?:年\d{1,2}月\d{1,2}[日号]?|[-/.]\d{1,2}[-/.]\d{1,2}))"
)
CN_EMP_ID_LABELED_RE = re.compile(
    r"(?:员工工号|工号|员工编号|职员编号|警号|学号)(?:[：:是为\s]){1,3}([A-Za-z]{0,4}\d{4,12})(?![A-Za-z0-9])"
)
CN_IM_HANDLE_LABELED_RE = re.compile(
    r"(?:微信号?|微信账号|WeChat(?:\s*ID)?|QQ号?)(?:[：:是为\s]){1,3}"
    r"([A-Za-z][A-Za-z0-9_\-]{4,31}|\d{5,12})(?![A-Za-z0-9_\-])",
    re.IGNORECASE,
)
CN_POSTAL_LABELED_RE = re.compile(
    r"(?:邮政编码|邮编)(?:[：:是为\s]){1,3}(\d{6})(?!\d)"
)
EN_LABELED_CARD_RE = re.compile(
    r"(?i)(?:(?:credit|debit|payment|bank|pay\s+by)?\s*card(?:\s+(?:number|no\.?|#))?|mastercard|visa|maestro|amex|discover|"
    r"sensitive\s+data(?:\s+(?:such\s+as|like|:))?|please\s+protect|use\s+(?:card|this)?)"
    r"[^0-9\n]{0,24}?((?:\d[ \-]?){12,18}\d)(?!\d)"
)
EN_PAYMENT_CARD_CONTEXT_RE = re.compile(
    r"(?i)\b(?:payment|pay\s+for|to\s+pay|credit\s+card|debit\s+card|card\s+number|cvv|cvc|billing|checkout|transact)\b"
)
EN_SHORT_PASSWORD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:passwords?|passcode|pin\s+code)(?:[,\s]+(?:is|to|with|using|:))?[,\s]+([A-Za-z0-9!@#$%^&*_+\-]{8,32})(?![A-Za-z0-9_])"
)
TITLE_UNDERSCORE_HANDLE_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Z][a-z]{2,18}_[A-Z][a-z]{2,18}\d{0,6})(?![A-Za-z0-9_])"
)
_IBAN_FAST_RE = re.compile(r"[A-Z]{2}\d{2}")
IBAN_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{4}){2,7}(?:[ \-]?[A-Z0-9]{1,4})?)(?![A-Za-z0-9])"
)
BIC_LABELED_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:bic|swift)(?:\s*(?:code|number|#))?\s*(?:is|:)?\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?![A-Za-z0-9])"
)
MAC_ADDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:\-])((?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:\-])"
)
ETH_WALLET_RE = re.compile(r"(?<![0-9A-Za-z])(0x[0-9a-fA-F]{40})(?![0-9A-Za-z])")
BTC_BECH32_RE = re.compile(r"(?<![0-9A-Za-z])(bc1[ac-hj-np-z02-9]{25,59})(?![0-9A-Za-z])")
BTC_BASE58_RE = re.compile(r"(?<![0-9A-Za-z])([13LM][a-km-zA-HJ-NP-Z1-9]{25,34})(?![0-9A-Za-z])")
VIN_STANDALONE_RE = re.compile(r"(?<![A-Za-z0-9])([A-HJ-NPR-Z0-9]{17})(?![A-Za-z0-9])")
EN_STREET_ADDR_RE = re.compile(
    r"(?<![A-Za-z0-9])(\d{1,6}\s+[A-Z][A-Za-z0-9'.\-]{1,24}(?:\s+[A-Z0-9][A-Za-z0-9'.\-]{0,24}){0,3}\s+"
    r"(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Way|Court|Ct\.?|"
    r"Place|Pl\.?|Parkway|Pkwy\.?|Terrace|Circle|Cir\.?|Trail|Trl\.?|Highway|Hwy\.?|Square|Sq\.?|Alley|"
    r"Crescent|Close|Gardens|Grove|Mews|Walk|Row|Heights|Ridge|View|Plaza|Pass|Loop|Crossings?))(?![A-Za-z0-9])"
)
EN_SUITE_HOUSE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])((?:suite|ste\.?|apt\.?|apartment)\s+#?\d{1,5}[A-Za-z]?|"
    r"(?:house|building|flat)\s+(?:number|no\.?|#)\s*(?:is\s+)?\d{1,6}[A-Za-z]?|"
    r"p\.?\s*o\.?\s*box\s+\d{1,6})(?![A-Za-z0-9])"
)
EN_POSTAL_LABELED_RE = re.compile(
    r"(?i)(?:zip(?:\s+code)?|postal\s+code|postcode)\s*(?:is|:)?\s*([A-Z0-9][A-Z0-9 \-]{3,9}[A-Z0-9])(?![A-Za-z0-9])"
)
US_ZIP_PLUS4_RE = re.compile(r"(?<![0-9A-Za-z\-])(\d{5}-\d{4})(?![0-9A-Za-z\-])")
_ZIP4_NON_POSTAL_PREFIX_RE = re.compile(
    r"(?i)(?:iso|iec|ieee|gb/t|rfc|astm|part|sku|item|order|invoice|ticket|model|serial|version|id|code|ref|case)[\s:\-#]{0,3}$"
)
_ZIP4_LOC_CONTEXT_RE = re.compile(
    r"(?i)\b(?:live\s+in|lives?\s+at|residing|resident|home|address|postal|zip|mail|mailing|ship|shipping|deliver|billing|located|"
    r"customer|client|patient|intern|employee|applicant|member|clinic|hospital|icu|office|branch|street|ave|road|apt|suite)\b"
)
USER_AGENT_FINGERPRINT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(Mozilla/5\.0\s*\([^()\n]{6,180}\)(?:\s+[A-Za-z0-9._/\-]{2,48}){0,8})"
)
E164_INTL_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z])(\+(?:[1-9]\d{0,2})[\s\-]\(?\d{2,4}\)?[\s\-]\d{3,4}[\s\-]\d{3,4})(?![0-9])"
)
GPS_COORD_RE = re.compile(
    r"(?<![0-9.\-])([-+]?(?:[1-8]?\d\.\d{4,8}|90\.0{4,8})\s*,\s*[-+]?(?:1[0-7]\d|[1-9]?\d)\.\d{4,8})(?![0-9.])"
)
EN_DOB_LABELED_RE = re.compile(
    r"(?i)(?:date\s+of\s+birth|d\.?o\.?b\.?|born\s+on|birth\s*date|birthday)\s*(?:is|:|of)?\s*"
    r"((?:\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4})|(?:\d{4}[/\-.]\d{1,2}[/\-.]\d{1,2})|"
    r"(?:(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4})|"
    r"(?:\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?,?\s+\d{4}))"
)
EN_USERNAME_HANDLE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:username|user\s+name|handle|identified\s+as|account\s+(?:to|for|holder)|hello|dear|hi|customer|patient|member|profile)"
    r"\s*(?:is|:)?\s*@?([A-Za-z][A-Za-z0-9._\-]{3,31})(?![A-Za-z0-9_])"
)
_SQL_ID_STOPLIST: frozenset[str] = frozenset(
    {"select", "from", "where", "group", "order", "limit", "join", "null", "true", "false", "as", "and", "or", "is", "the", "this", "that", "number", "code", "type", "name", "holder", "balance", "status"}
)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PUBLIC_LABELED_IPV4_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_])(?:ip(?:v4)?(?:\s+address)?)\s*(?:is|:)?\s*({_OCTET}(?:\.{_OCTET}){{3}})(?!(?:\.\d|\d))"
)
UNLABELED_IPV4_RE = re.compile(
    rf"(?<![0-9A-Za-z._])({_OCTET}(?:\.{_OCTET}){{3}})(?!(?:\.\d|\d))"
)
_VERSION_IPV4_PREFIX_RE = re.compile(
    r"(?i)\b(?:v|ver\.?|version|rfc|iso|gb/t|ieee|section|fig\.?|table|chapter|release|build|tag)[\s:\-]{0,3}$"
)
PRIVATE_IPV4_RE = re.compile(
    rf"(?<![\d.])(?:10(?:\.{_OCTET}){{3}}|192\.168(?:\.{_OCTET}){{2}}|172\.(?:1[6-9]|2\d|3[01])(?:\.{_OCTET}){{2}})(?::\d{{2,5}})?(?!(?:\.\d|\d))"
)
INFRA_CONTEXT_RE = re.compile(
    r"(内网|生产|跳板机|堡垒机|数据库|集群|服务器|网关|ssh|root|admin|端口|vpc|pod|k8s|"
    r"(?<![A-Za-z0-9_])(?:host|node|server|redis|mysql|postgres|mongodb|ip|db|prod|staging|internal|cluster|endpoint|subnet|gateway)(?![A-Za-z0-9_]))",
    re.IGNORECASE,
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _luhn_mod10(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def verify_luhn(digits: str) -> bool:
    if not digits.isdigit() or not (15 <= len(digits) <= 19):
        return False
    if len(set(digits)) <= 2:
        return False
    # Major issuer prefix check (Visa 4, MC 51-55/22-27, Amex 34/37, UnionPay 62, Discover 6011/65)
    if not (
        digits.startswith(("4", "62", "34", "37", "6011", "65"))
        or (len(digits) >= 2 and 51 <= int(digits[:2]) <= 55)
        or (len(digits) >= 4 and 2221 <= int(digits[:4]) <= 2720)
    ):
        return False
    return _luhn_mod10(digits)


def verify_cn_resident_id(id18: str) -> bool:
    """ISO 7064:1983 MOD 11-2 checksum for 18-digit Chinese Resident ID (GB 11643-1999)."""
    if len(id18) != 18 or not id18[:17].isdigit():
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    total = sum(int(id18[i]) * weights[i] for i in range(17))
    expected = check_map[total % 11]
    return id18[17].upper() == expected


_IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27,
    "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
    "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24,
    "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23,
    "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}


def verify_iban(raw: str) -> bool:
    """ISO 13616 country-length + MOD-97-10 checksum verification for IBAN."""
    compact = raw.replace(" ", "").replace("-", "").upper()
    if len(compact) < 15 or len(compact) > 34 or not compact.isalnum():
        return False
    expected_len = _IBAN_COUNTRY_LENGTHS.get(compact[:2])
    if expected_len is None or len(compact) != expected_len:
        return False
    if not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    rem = 0
    for ch in rearranged:
        if ch.isdigit():
            rem = (rem * 10 + (ord(ch) - 48)) % 97
        else:
            val = ord(ch) - 55
            rem = (rem * 100 + val) % 97
    return rem == 1


def verify_us_ssn(raw: str) -> bool:
    """SSA structural validation for US SSN (AAA-GG-SSSS)."""
    parts = raw.split("-")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return False
    area, grp, ser = int(parts[0]), int(parts[1]), int(parts[2])
    if area == 0 or area == 666 or area >= 900:
        return False
    if grp == 0 or ser == 0:
        return False
    return True


def _is_non_routable_or_doc_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return True
    try:
        a, b, c, _d = (int(p) for p in parts)
    except ValueError:
        return True
    if a in (0, 127) or a >= 255:
        return True
    # RFC 5737 documentation/example ranges
    if (a, b, c) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}:
        return True
    return False


_NON_HANDLE_TOKENS: frozenset[str] = frozenset(
    {"401k", "1099", "1099s", "w-2", "w2", "s-corp", "c-corp", "b2b", "b2c", "c2c", "p2p", "covid-19", "utf-8", "sha-256", "iso-8601"}
)


def _is_plausible_pii_handle(val: str) -> bool:
    s = val.strip().rstrip(".,;:!?")
    if len(s) < 4 or len(s) > 32:
        return False
    sl = s.lower()
    if sl in _NON_HANDLE_TOKENS or sl in _SQL_ID_STOPLIST:
        return False
    if _CODE_FILENAME_RE.fullmatch(s):
        return False
    # Reject version strings like v1.2 / v2.0.1 or standard IDs like ISO-27001 / GB-30100
    if re.fullmatch(r"v\d+(?:\.\d+)+", sl) or re.fullmatch(r"(?:iso|rfc|iec|ieee|gb|en|astm|ieee|pci|hipaa|gdpr|soc|http|tls|ssl|aes|rsa|sha)[_\-]?\d[\d.\-]*", sl):
        return False
    has_sep_or_digit = ("_" in s) or any(ch.isdigit() for ch in s)
    alpha_cnt = sum(1 for ch in s if ch.isalpha())
    return has_sep_or_digit and alpha_cnt >= 2


@dataclass
class StructuredScanOutput:
    credential_hits: list[HitSpan] = field(default_factory=list)
    pii_hits: list[HitSpan] = field(default_factory=list)
    elapsed_ms: float = 0.0


_HAS_DIGIT_RE = re.compile(r"\d")
_HAS_UPPER_ASCII_RE = re.compile(r"[A-Z]")
_EXTENDED_KEY_FAST_PREFIXES: tuple[str, ...] = (
    "sk-", "sk_", "SG.", "github_pat_", "gho_", "glpat-", "hf_", "xox", "AIza", "LTAI"
)
_LONG_DIGIT_OR_CARD_RUN_RE = re.compile(r"\d{4}(?:\d{2}|[ -]\d{4})")
_IPV4_DOT_PRE_RE = re.compile(r"\d+\.\d+\.\d+\.\d+")

# Single C-level Aho-Corasick prefilter for all structured-secret / PII fast-guards (replaces 50+ Python `in` sweeps!)
_STRUCT_FAST_AUTO = ahocorasick.Automaton()
for _stag, _swords in (
    ("pem", ("private key",)),
    ("dsn", ("://",)),
    ("jwt", ("eyj",)),
    ("ext_key", ("sk-", "sk_", "sg.", "github_pat_", "gho_", "glpat-", "hf_", "xox", "aiza", "ltai")),
    ("secret_kw", ("key", "secret", "token", "pass", "bearer", "密钥", "密匙", "口令", "令牌")),
    ("bearer", ("bearer",)),
    ("passport_cn", ("护照", "签证", "出入境", "passport")),
    ("veh_cn", ("车牌", "号牌", "车辆", "机动车", "名下车", "牌照", "行驶证")),
    ("addr_cn", ("地址", "住址")),
    ("phone_en", ("phone", "tel", "mobile", "cell", "call ", "reach ", "dial ", "fax", "contact")),
    ("ip_kw", ("ip",)),
    ("ip_ctx", ("registered", "accessed", "logged", "login", "connect", "server", "client", "host", "device", "network", "router", "gateway", "endpoint", "session", "patient", "user", "account", "address", "traffic", "over ", "call ")),
    ("ssn_kw", ("ssn", "social security", "taxpayer", "tax id", "reference", "ref:", "ref ", "patient", "employee", "member", "applicant", "insured", "client", "record")),
    ("card_en", ("card", "mastercard", "visa", "maestro", "amex", "discover", "security code", "sensitive data", "payment", "to pay", "pay for", "please protect")),
    ("bank_acct_cn", ("银行账号", "银行账户", "对公账号", "对公账户", "公司账号", "公司账户", "企业账号", "企业账户", "收款账号", "收款账户", "付款账号", "付款账户", "打款账号", "打款账户", "回款账号", "回款账户", "汇款账号", "汇款账户", "结算账号", "结算账户", "开户账号", "开户账户", "基本户", "基本存款账户", "一般户", "专户", "专用账户", "银行卡", "借记卡", "储蓄卡")),
    ("bank_acct_ctx", ("开户行", "支行", "分行", "营业部", "联行号", "公户", "对公", "打款", "汇款", "转账", "收款", "付款", "结算", "银行")),
    ("bank_acct_en", ("bank account", "corporate account", "settlement account", "beneficiary account")),
    ("en_id_kw", ("cvv", "cvc", "security code", "imei", "medical record", "patient", "customer", "employee", "staff", "badge", "policy", "biometric", "vehicle", "vin ", "vin:", "license", "licence", "passport", "driver", "routing", "account")),
    ("cn_labeled_pii", ("座机", "固话", "固定电话", "办公电话", "联系电话", "传真", "姓名", "出生日期", "出生年月", "生日", "工号", "员工编号", "职员编号", "微信号", "微信账号", "wechat", "qq号", "邮政编码", "邮编")),
    ("zip4_ctx", ("live in", "lives at", "residing", "resident", "home", "address", "postal", "zip", "mail", "ship", "deliver", "billing", "located", "customer", "client", "patient", "intern", "employee", "applicant", "member", "clinic", "hospital", "icu", "office", "branch", "street", "ave", "road", "apt", "suite")),
    ("bic_kw", ("bic", "swift")),
    ("mac_kw", ("mac ", "mac:", "mac-", "hardware address", "eth0", "wlan", "interface", "router", "device", "network")),
    ("crypto_kw", ("0x", "bc1", "bitcoin", "btc", "litecoin", "ltc", "ethereum", "wallet", "crypto", "blockchain", "transact", "balance", "transfer", "deposit", "payment")),
    ("pwd_en", ("password", "passcode", "pin code")),
    ("addr_en", ("street", " st.", " st,", "avenue", " ave", "boulevard", " blvd", " road", " rd.", " rd,", " drive", " dr.", " lane", " ln.", " way", " court", " ct.", " place", "parkway", "terrace", "circle", "highway", "suite ", "ste.", "apt ", "apt.", "apartment", "house number", "building number", "flat ", "p.o. box", "po box", "zip code", "postal code", "postcode")),
    ("dob_kw", ("date of birth", "dob", "d.o.b", "born on", "birthdate", "birth date", "birthday")),
    ("user_handle_kw", ("username", "user name", "handle", "hello ", "dear ", "hi ", "identified as", "account to", "account for", "account holder", "customer ", "patient ", "member ", "profile ")),
    ("ua_fp", ("mozilla/5.0",)),
    ("priv_ip", ("10.", "192.168.", "172.")),
    ("dev_code", (
        "select", "create ", "alter ", "drop ", "pragma ", "export ", "async def", "def ", "import ",
        "public ", "func ", "fn ", "resource ", "type ", "#pragma", "#include", "#[", "@",
        "localhost", "127.0.0.1", "0.0.0.0", "dockerfile", "docker ", "kubernetes", "${{",
        "location /", "[service]", "[unit]", ".env", "regular expression", "iso-8601", "sql ",
        "graphql", "orm", "query", "schema", "code", "snippet", "function", "struct ", "class ",
    )),
):
    for _sw in _swords:
        _prev = _STRUCT_FAST_AUTO.get(_sw, None)
        if _prev is None:
            _STRUCT_FAST_AUTO.add_word(_sw, (_stag,))
        elif _stag not in _prev:
            _STRUCT_FAST_AUTO.add_word(_sw, _prev + (_stag,))
_STRUCT_FAST_AUTO.make_automaton()
_INVISIBLE_CHAR_SET: frozenset[str] = frozenset(
    [
        "\u180e",
        "\ufeff",
        "\u00ad",
        "\u034f",
        *(chr(c) for c in range(0x200B, 0x2010)),
        *(chr(c) for c in range(0x202A, 0x202F)),
        *(chr(c) for c in range(0x2060, 0x206A)),
        *(chr(c) for c in range(0xFE00, 0xFE10)),
    ]
)


@dataclass(slots=True)
class _StructuredScanCtx:
    text: str
    scan_text: str
    scan_low_sec: str
    idx_map: list[int] | None
    orig_len: int
    fast_tags: set[str]
    seen: list[tuple[int, int]]
    out: StructuredScanOutput
    _is_dev_code_cache: bool | None = None

    def to_orig(self, s: int, e: int) -> tuple[int, int, str]:
        if self.idx_map is None:
            return s, e, self.scan_text[s:e]
        os_ = self.idx_map[s] if s < len(self.idx_map) else self.orig_len
        oe_ = (self.idx_map[e - 1] + 1) if (e > 0 and e - 1 < len(self.idx_map)) else os_
        return os_, oe_, self.text[os_:oe_]

    def overlaps(self, s: int, e: int) -> bool:
        return any(not (e <= os_ or s >= oe_) for os_, oe_ in self.seen)

    def add_hit(
        self,
        target: list[HitSpan],
        s: int,
        e: int,
        category: str,
        detail: str,
        *,
        source: str = "L1_REGEX",
        locked: bool = True,
        strip_val: bool = False,
    ) -> bool:
        os_, oe_, mval = self.to_orig(s, e)
        if strip_val:
            mval = mval.strip()
        if self.overlaps(os_, oe_):
            return False
        self.seen.append((os_, oe_))
        target.append(
            HitSpan(
                start=os_,
                end=oe_,
                text=mval,
                category=category,
                source=source,  # type: ignore[arg-type]
                detail=detail,
                locked=locked,
            )
        )
        return True

    def is_dev_code(self) -> bool:
        if self._is_dev_code_cache is None:
            self._is_dev_code_cache = (
                _is_structural_dev_code_text(self.scan_text)
                if ("dev_code" in self.fast_tags or "_" in self.scan_text or "<" in self.scan_text)
                else False
            )
        return self._is_dev_code_cache


def _scan_hard_credentials(ctx: _StructuredScanCtx, entropy_enabled: bool) -> None:
    scan_text = ctx.scan_text
    fast_tags = ctx.fast_tags
    # 1. Irreversible hard-block secrets with zero-overhead single-pass C-level Aho-Corasick guards
    checks: list[tuple[str, str, re.Pattern[str], bool]] = [
        ("credential_private_key", "PEM完整私钥块(L0硬锁)", PEM_PRIVATE_KEY_RE, "pem" in fast_tags and "PRIVATE KEY" in scan_text),
        ("credential_db_dsn", "含口令数据库连接串(L0硬锁)", DB_DSN_RE, "dsn" in fast_tags),
        ("credential_jwt", "JWT签名令牌(L0硬锁)", JWT_RE, "jwt" in fast_tags and "eyJ" in scan_text),
        ("credential_api_key", "云厂商/平台API密钥(L0硬锁)", EXTENDED_KEY_RE, "ext_key" in fast_tags),
    ]
    for cat, detail, pat, needed in checks:
        if not needed:
            continue
        for m in pat.finditer(scan_text):
            if cat == "credential_db_dsn" and _is_tutorial_local_dsn(m.group("user"), m.group("pwd"), m.group("host")):
                continue
            ctx.add_hit(ctx.out.credential_hits, m.start(), m.end(), cat, detail, source="L1_ENTROPY", locked=True)

    # 2. Context-gated Shannon entropy secret guard (C-level fast keyword + delimiter check avoids O(n) scan on 32K prose)
    has_bearer_kw = "bearer" in fast_tags
    has_secret_kw = ("secret_kw" in fast_tags) and ("=" in scan_text or ":" in scan_text or "：" in scan_text)
    if not (entropy_enabled and (has_secret_kw or has_bearer_kw)):
        return
    entropy_pats = []
    if has_secret_kw:
        entropy_pats.append(SECRET_ASSIGN_RE)
    if has_bearer_kw:
        entropy_pats.append(BEARER_TOKEN_RE)
    for epat in entropy_pats:
        for m in epat.finditer(scan_text):
            val = m.group("val")
            os_, oe_, mval = ctx.to_orig(m.start("val"), m.end("val"))
            if ctx.overlaps(os_, oe_):
                continue
            after_slice = scan_text[m.end("val") :].lstrip(" \t")
            after_ch = after_slice[0] if after_slice else ""
            ok, ent = _is_real_high_entropy_secret(val, after_ch)
            if ok:
                ctx.seen.append((os_, oe_))
                ctx.out.credential_hits.append(
                    HitSpan(
                        start=os_,
                        end=oe_,
                        text=mval,
                        category="credential_high_entropy",
                        source="L1_ENTROPY",
                        detail=f"高熵凭据(H={ent:.2f} bits/char, L0硬锁)",
                        locked=True,
                    )
                )


def _scan_cn_id_and_bank_cards(ctx: _StructuredScanCtx) -> None:
    scan_text = ctx.scan_text
    # 3. Checksum-verified Chinese Resident ID (GB 11643-1999)
    for m in CN_ID_CANDIDATE_RE.finditer(scan_text):
        if verify_cn_resident_id(m.group(1)):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_id_cn", "中国身份证号(MOD 11-2校验通过, L0硬锁)")

    # 4. Luhn + issuer-prefix verified Bank/Credit Card numbers (compute card context lazily only on match!)
    has_card_ctx: bool | None = None
    for m in BANK_CARD_CANDIDATE_RE.finditer(scan_text):
        raw = m.group(0)
        digits = re.sub(r"[ -]", "", raw)
        os_, oe_, mval = ctx.to_orig(m.start(), m.end())
        if ctx.overlaps(os_, oe_):
            continue
        if has_card_ctx is None:
            has_card_ctx = bool(BANK_CARD_CONTEXT_RE.search(scan_text))
        is_card_grouped = bool(re.fullmatch(r"\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{3,4})?", raw))
        prefix_ctx = scan_text[max(0, m.start() - 12) : m.start()]
        is_explicit_card_prefix = (
            bool(BANK_CARD_EXPLICIT_PREFIX_RE.search(prefix_ctx))
            and 16 <= len(digits) <= 19
            and digits.startswith(("62", "4", "51", "52", "53", "54", "55"))
            and len(set(digits)) >= 2
        )
        if (verify_luhn(digits) and (has_card_ctx or is_card_grouped)) or is_explicit_card_prefix:
            ctx.seen.append((os_, oe_))
            ctx.out.pii_hits.append(
                HitSpan(
                    start=os_,
                    end=oe_,
                    text=mval,
                    category="pii_bank_card",
                    source="L1_REGEX",
                    detail="银行/支付卡号(发卡行/Luhn校验, L0硬锁)",
                    locked=True,
                )
            )


def _scan_explicit_bank_accounts(ctx: _StructuredScanCtx) -> None:
    """Step 4A: Explicit-context corporate & bank account numbers (supports non-Luhn 10-24 digit accounts)."""
    scan_text = ctx.scan_text
    fast_tags = ctx.fast_tags
    if "bank_acct_cn" in fast_tags:
        for m in CN_BANK_ACCOUNT_LABELED_RE.finditer(scan_text):
            if _is_plausible_bank_account_digits(m.group("acct")):
                ctx.add_hit(
                    ctx.out.pii_hits, m.start("acct"), m.end("acct"), "pii_bank_account", "显式标注银行/对公账号(L0硬锁)"
                )
    if "bank_acct_ctx" in fast_tags and ("账号" in scan_text or "账户" in scan_text):
        for m in CN_BANK_ACCOUNT_GENERIC_RE.finditer(scan_text):
            if not _is_plausible_bank_account_digits(m.group("acct")):
                continue
            line_s = scan_text.rfind("\n", 0, m.start()) + 1
            if CN_BANK_CONTEXT_NEAR_RE.search(scan_text[max(line_s, m.start() - 72) : m.start()]):
                ctx.add_hit(
                    ctx.out.pii_hits, m.start("acct"), m.end("acct"), "pii_bank_account", "开户行上下文银行/对公账号(L0硬锁)"
                )
    if "bank_acct_en" in fast_tags and not ctx.is_dev_code():
        for m in EN_BANK_ACCOUNT_LABELED_RE.finditer(scan_text):
            if _is_plausible_bank_account_digits(m.group("acct")):
                ctx.add_hit(
                    ctx.out.pii_hits, m.start("acct"), m.end("acct"), "pii_bank_account", "英文显式标注银行/结算账号(L0硬锁)"
                )


def _scan_cn_passport_plate_addr(ctx: _StructuredScanCtx, has_long_digits: bool) -> None:
    scan_text = ctx.scan_text
    # 4B. Chinese Passport (when accompanied by passport/visa context)
    if has_long_digits and "passport_cn" in ctx.fast_tags:
        for m in CN_PASSPORT_RE.finditer(scan_text):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_passport_cn", "中国/电子护照号码(L0硬锁)")

    # 4C. Mainland China License Plate (7-char fuel + 8-char EV; vehicle-context plates handled in 2B above)
    if not scan_text.isascii():
        for m in CN_LICENSE_PLATE_RE.finditer(scan_text):
            if m.start(1) > 0 and scan_text[m.start(1) - 1].isascii() and scan_text[m.start(1) - 1].isalnum():
                continue
            if sum(ch.isdigit() for ch in m.group(1)) >= 2:
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_license_plate_cn", "中国机动车号牌(PII)")

    # 4D. Explicitly labeled Chinese residential/household street address
    if "addr_cn" in ctx.fast_tags:
        for m in CN_STREET_ADDRESS_RE.finditer(scan_text):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_address_cn", "个人详细住址/户籍地址(PII)", locked=False)


def _scan_ssn_iban_bic(ctx: _StructuredScanCtx) -> None:
    scan_text = ctx.scan_text
    # 4E-1. US SSN (SSA-validated, labeled or reference/patient/member-cued)
    if "-" in scan_text and "ssn_kw" in ctx.fast_tags:
        for m in US_SSN_LABELED_RE.finditer(scan_text):
            if verify_us_ssn(m.group(1)):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_ssn", "SSN社会保障号(L0硬锁)")

    # 4E-2. ISO 13616 IBAN (MOD-97 checksum verified) & context-gated BIC/SWIFT
    if _IBAN_FAST_RE.search(scan_text):
        for m in IBAN_CAND_RE.finditer(scan_text):
            if verify_iban(m.group(1)):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_iban", "国际银行账号IBAN(MOD-97校验, L0硬锁)")
    if "bic_kw" in ctx.fast_tags:
        for m in BIC_LABELED_RE.finditer(scan_text):
            if m.group(1).isupper():
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_bic", "BIC/SWIFT银行识别码(PII)")


def _scan_phone_ip_mac(ctx: _StructuredScanCtx) -> None:
    scan_text = ctx.scan_text
    fast_tags = ctx.fast_tags
    # 4E-3. International / US / UK / EU phone numbers (dot, space, hyphen, extension formats)
    if "phone_en" in fast_tags:
        for m in EN_LABELED_PHONE_RE.finditer(scan_text):
            raw_ph = m.group(1).strip()
            digits_only = "".join(ch for ch in raw_ph if ch.isdigit())
            if not (9 <= len(digits_only) <= 15):
                continue
            if re.fullmatch(r"\d{4}[-/]\d{2}[-/]\d{2}", raw_ph) or raw_ph.count(".") >= 3:
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_phone_intl", "国际/欧美电话号码(PII)", strip_val=True)
    if "+" in scan_text and not ctx.is_dev_code():
        for m in E164_INTL_PHONE_RE.finditer(scan_text):
            digits_only = "".join(ch for ch in m.group(1) if ch.isdigit())
            if 10 <= len(digits_only) <= 15:
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_phone_intl", "E.164国际区号电话(PII)", strip_val=True)

    # 4E-4. Full IPv6 & context-gated MAC address
    if ":" in scan_text:
        for m in IPV6_FULL_RE.finditer(scan_text):
            ctx.add_hit(ctx.out.pii_hits, m.start(), m.end(), "pii_ipv6", "完整IPv6地址(PII)")
    if ("mac_kw" in fast_tags) and (":" in scan_text or "-" in scan_text):
        for m in MAC_ADDR_RE.finditer(scan_text):
            if m.group(1).lower().replace("-", ":") not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_mac", "设备MAC地址(PII)")

    # 4E-5. Labeled IPv4 & context-gated unlabeled non-loopback public IPv4
    has_ipv4_dots = ("." in scan_text) and bool(_IPV4_DOT_PRE_RE.search(scan_text))
    if has_ipv4_dots and "ip_kw" in fast_tags:
        for m in PUBLIC_LABELED_IPV4_RE.finditer(scan_text):
            if not _is_non_routable_or_doc_ipv4(m.group(1)):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_ip", "显式标注IPv4地址(PII)")
    if has_ipv4_dots and "ip_ctx" in fast_tags and not ctx.is_dev_code():
        for m in UNLABELED_IPV4_RE.finditer(scan_text):
            ip_val = m.group(1)
            if _is_non_routable_or_doc_ipv4(ip_val):
                continue
            if ip_val.startswith(("10.", "192.168.")) or re.match(r"^172\.(?:1[6-9]|2\d|3[01])\.", ip_val):
                continue
            if _VERSION_IPV4_PREFIX_RE.search(scan_text[max(0, m.start(1) - 14) : m.start(1)]):
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_ip", "上下文IPv4地址(PII)")


def _scan_crypto_wallets(ctx: _StructuredScanCtx) -> None:
    if "crypto_kw" not in ctx.fast_tags or ctx.is_dev_code():
        return
    scan_text = ctx.scan_text
    if "0x" in ctx.scan_low_sec:
        for m in ETH_WALLET_RE.finditer(scan_text):
            hval = m.group(1)[2:]
            if any(ch.isdigit() for ch in hval) and any(ch.isalpha() for ch in hval):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_crypto_wallet", "加密钱包地址ETH(PII)")
    if "bc1" in ctx.scan_low_sec:
        for m in BTC_BECH32_RE.finditer(scan_text):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_crypto_wallet", "加密钱包地址BTC(PII)")
    for m in BTC_BASE58_RE.finditer(scan_text):
        wval = m.group(1)
        if (
            any(c.islower() for c in wval)
            and any(c.isupper() for c in wval)
            and any(c.isdigit() for c in wval)
            and shannon_entropy(wval) >= 3.8
        ):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_crypto_wallet", "加密钱包地址BTC/LTC(PII)")


def _scan_en_cards_and_passwords(ctx: _StructuredScanCtx, has_long_digits: bool) -> None:
    scan_text = ctx.scan_text
    # 4E-7. English explicitly labeled / payment-context payment cards (supports synthetic/intl non-Luhn cards)
    if has_long_digits and "card_en" in ctx.fast_tags and not ctx.is_dev_code():
        has_pay_ctx = bool(EN_PAYMENT_CARD_CONTEXT_RE.search(scan_text))
        for m in EN_LABELED_CARD_RE.finditer(scan_text):
            digits_c = re.sub(r"[ \-]", "", m.group(1))
            if not (13 <= len(digits_c) <= 19) or len(set(digits_c)) <= 1:
                continue
            full_low = m.group(0).lower()
            is_explicit_card_lbl = any(k in full_low for k in ("credit card", "debit card", "bank card", "payment card", "card number"))
            if len(set(digits_c)) == 2 and not (is_explicit_card_lbl and _luhn_mod10(digits_c)):
                continue
            if ("use " in full_low or "please protect" in full_low) and not (has_pay_ctx and digits_c[0] in "3456"):
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_bank_card", "英文显式标注支付卡号(PII)")

    # 4E-7B. Context-gated personal passwords (8-32 char mixed-case+digit high-entropy secrets in PII prose)
    if "pwd_en" in ctx.fast_tags and not ctx.is_dev_code():
        for m in EN_SHORT_PASSWORD_RE.finditer(scan_text):
            pval = m.group(1)
            if _PLACEHOLDER_SECRET_RE.search(pval):
                continue
            if (
                any(c.islower() for c in pval)
                and any(c.isupper() for c in pval)
                and any(c.isdigit() for c in pval)
                and shannon_entropy(pval) >= 2.8
            ):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_password", "个人密码/口令(PII)")


def _scan_labeled_ids_and_vin(ctx: _StructuredScanCtx) -> None:
    if "en_id_kw" not in ctx.fast_tags or ctx.is_dev_code():
        return
    scan_text = ctx.scan_text
    for m in LABELED_SENSITIVE_ID_RE.finditer(scan_text):
        val = m.group(1).rstrip(".,;:)")
        if not val or val.lower() in _SQL_ID_STOPLIST:
            continue
        full_m_low = m.group(0).lower()
        digit_cnt = sum(1 for ch in val if ch.isdigit())
        if digit_cnt == 0:
            continue
        if ("account" in full_m_low or "patient" in full_m_low) and digit_cnt < 5:
            continue
        if "routing" in full_m_low and digit_cnt != 9:
            continue
        if ("security code" in full_m_low or "cvv" in full_m_low or "cvc" in full_m_low) and not (
            3 <= len(val) <= 4 and val.isdigit()
        ):
            continue
        if (
            "license" in full_m_low
            or "licence" in full_m_low
            or "vehicle" in full_m_low
            or "biometric" in full_m_low
            or "passport" in full_m_low
        ) and digit_cnt < 2:
            continue
        ctx.add_hit(
            ctx.out.pii_hits,
            m.start(1),
            m.start(1) + len(val),
            "pii_sensitive_id",
            "显式标注敏感编号(ID/Account/VIN/License)",
        )

    # Standalone 17-char ISO 3779 VIN when vehicle/license/driver context is present
    if any(w in ctx.scan_low_sec for w in ("vehicle", "vin", "license", "licence", "driver", "car ", "truck", "auto", "registration")):
        for m in VIN_STANDALONE_RE.finditer(scan_text):
            vval = m.group(1)
            if sum(c.isdigit() for c in vval) >= 4 and sum(c.isupper() for c in vval) >= 3:
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_sensitive_id", "车辆识别代号VIN(PII)")


def _scan_cn_labeled_pii(ctx: _StructuredScanCtx) -> None:
    """Detect explicitly labeled Chinese personal PII fields (name, landline, DOB, employee ID, WeChat/QQ, postal code)."""
    if "cn_labeled_pii" not in ctx.fast_tags or ctx.is_dev_code():
        return
    scan_text = ctx.scan_text
    if "姓名" in scan_text or "实名" in scan_text:
        for m in CN_PERSON_LABELED_RE.finditer(scan_text):
            val = m.group(1)
            if val in _CN_PERSON_NON_NAME_WORDS or is_public_entity(val):
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_person", "显式标注中文姓名(PII)", locked=False)
    for m in CN_LANDLINE_LABELED_RE.finditer(scan_text):
        ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_phone_cn", "显式标注座机/办公电话(PII)", locked=False)
    for m in CN_DOB_LABELED_RE.finditer(scan_text):
        ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_dob", "显式标注出生日期/生日(PII)", locked=False)
    for m in CN_EMP_ID_LABELED_RE.finditer(scan_text):
        ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_sensitive_id", "显式标注员工工号/编号(PII)", locked=False)
    for m in CN_IM_HANDLE_LABELED_RE.finditer(scan_text):
        ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_username", "显式标注微信/社交账号(PII)", locked=False)
    for m in CN_POSTAL_LABELED_RE.finditer(scan_text):
        ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_address_cn", "显式标注邮政编码(PII)", locked=False)


def _scan_zip4_and_user_agent(ctx: _StructuredScanCtx) -> None:
    """Detect NIST SP 800-122 USPS ZIP+4 postal codes and GDPR Art. 4 browser User-Agent fingerprints."""
    scan_text = ctx.scan_text
    if ctx.is_dev_code():
        return
    if "-" in scan_text and "zip4_ctx" in ctx.fast_tags and _ZIP4_LOC_CONTEXT_RE.search(scan_text):
        for m in US_ZIP_PLUS4_RE.finditer(scan_text):
            if _ZIP4_NON_POSTAL_PREFIX_RE.search(scan_text[max(0, m.start(1) - 18) : m.start(1)]):
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_address_en", "USPS ZIP+4邮政编码(PII)", locked=False)
    if "ua_fp" in ctx.fast_tags and "```" not in scan_text:
        for m in USER_AGENT_FINGERPRINT_RE.finditer(scan_text):
            pre_ua = ctx.scan_low_sec[max(0, m.start(1) - 32) : m.start(1)]
            if any(k in pre_ua for k in ("user-agent", "user_agent", "headers", "curl", "wget", "-a ")):
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_device_fingerprint", "浏览器User-Agent设备指纹(GDPR PII)", locked=False)


def _scan_en_address_gps_dob_handles(ctx: _StructuredScanCtx) -> None:
    scan_text = ctx.scan_text
    # 4E-9. English Street Address / Suite / Apt / House Number / Postal Code & GPS Coordinates
    if "addr_en" in ctx.fast_tags and not ctx.is_dev_code():
        for apat in (EN_STREET_ADDR_RE, EN_SUITE_HOUSE_RE):
            for m in apat.finditer(scan_text):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_address_en", "英文街道/门牌地址(PII)", locked=False)
        if "zip" in ctx.scan_low_sec or "postal" in ctx.scan_low_sec or "postcode" in ctx.scan_low_sec:
            for m in EN_POSTAL_LABELED_RE.finditer(scan_text):
                if sum(c.isdigit() for c in m.group(1).strip()) >= 2:
                    ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_address_en", "邮政编码(PII)", locked=False)
    # 4E-9B. USPS ZIP+4 (9-digit postal code in location/person context) & GDPR Browser User-Agent fingerprint
    _scan_zip4_and_user_agent(ctx)
    if "," in scan_text and "." in scan_text and not ctx.is_dev_code():
        for m in GPS_COORD_RE.finditer(scan_text):
            lat_s, lon_s = [p.strip() for p in m.group(1).split(",", 1)]
            try:
                lat_f, lon_f = float(lat_s), float(lon_s)
            except ValueError:
                continue
            if abs(lat_f) > 90.0 or abs(lon_f) > 180.0 or (lat_f == 0.0 and lon_f == 0.0):
                continue
            if lat_f == int(lat_f) or lon_f == int(lon_f):
                continue
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_gps", "精确GPS地理坐标(PII)")

    # 4E-10. Date of Birth (DOB) with explicit birth context
    if "dob_kw" in ctx.fast_tags:
        for m in EN_DOB_LABELED_RE.finditer(scan_text):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_dob", "个人出生日期DOB(PII)")

    # 4E-11. Context-gated account/salutation username handles
    if ("user_handle_kw" in ctx.fast_tags or "_" in scan_text) and not ctx.is_dev_code():
        if "user_handle_kw" in ctx.fast_tags:
            for m in EN_USERNAME_HANDLE_RE.finditer(scan_text):
                hval = m.group(1).rstrip(".,;:!?")
                if _is_plausible_pii_handle(hval):
                    ctx.add_hit(
                        ctx.out.pii_hits,
                        m.start(1),
                        m.start(1) + len(hval),
                        "pii_username",
                        "个人账号/用户名标识(PII)",
                        locked=False,
                    )
        if "_" in scan_text:
            for m in TITLE_UNDERSCORE_HANDLE_RE.finditer(scan_text):
                ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_username", "个人账号/用户名标识(PII)", locked=False)


def _scan_private_rfc1918_ip(ctx: _StructuredScanCtx) -> None:
    if "priv_ip" not in ctx.fast_tags:
        return
    scan_text = ctx.scan_text
    has_infra = bool(INFRA_CONTEXT_RE.search(scan_text))
    if not (has_infra or ("://" in scan_text) or (":" in scan_text)):
        return
    for m in PRIVATE_IPV4_RE.finditer(scan_text):
        if not has_infra:
            pre3 = scan_text[max(0, m.start() - 3) : m.start()]
            if pre3 != "://" and ":" not in m.group(0):
                continue
        ctx.add_hit(ctx.out.pii_hits, m.start(), m.end(), "pii_internal_ip", "内网私有IP地址(RFC1918, L0硬锁)")


def scan_structured_secrets(
    text: str,
    *,
    entropy_enabled: bool = True,
    already_normalized: bool = False,
    scan_low: str | None = None,
) -> StructuredScanOutput:
    t0 = time.perf_counter()
    out = StructuredScanOutput()
    if not text:
        return out

    if already_normalized:
        scan_text, idx_map = text, None
    else:
        scan_text, idx_map = normalize_canonical_if_changed(text)
    scan_low_sec = scan_low if scan_low is not None else scan_text.lower()

    fast_tags: set[str] = set()
    ft_upd = fast_tags.update
    for _, tag_tup in _STRUCT_FAST_AUTO.iter(scan_low_sec):
        ft_upd(tag_tup)

    ctx = _StructuredScanCtx(
        text=text,
        scan_text=scan_text,
        scan_low_sec=scan_low_sec,
        idx_map=idx_map,
        orig_len=len(text),
        fast_tags=fast_tags,
        seen=[],
        out=out,
    )

    _scan_hard_credentials(ctx, entropy_enabled)

    # 2B. Vehicle-context Chinese license plates (placed BEFORE digit check so zero-digit plates like `车辆苏AMHBMB` match!)
    if not scan_text.isascii() and "veh_cn" in fast_tags:
        for m in CN_LICENSE_PLATE_CTX_RE.finditer(scan_text):
            ctx.add_hit(ctx.out.pii_hits, m.start(1), m.end(1), "pii_license_plate_cn", "中国机动车号牌(车辆语境PII)")

    # 2C. Explicitly labeled Chinese personal PII (includes digit-free fields such as `患者姓名为...`)
    if "cn_labeled_pii" in fast_tags:
        _scan_cn_labeled_pii(ctx)

    # 3-5. Digit-bearing structured PII & RFC1918 IP checks (skip O(n) lookbehind sweeps when zero digits exist)
    if _HAS_DIGIT_RE.search(scan_text):
        has_long_digits = bool(_LONG_DIGIT_OR_CARD_RUN_RE.search(scan_text))
        if has_long_digits:
            _scan_cn_id_and_bank_cards(ctx)
        _scan_explicit_bank_accounts(ctx)
        _scan_cn_passport_plate_addr(ctx, has_long_digits)
        _scan_ssn_iban_bic(ctx)
        _scan_phone_ip_mac(ctx)
        _scan_crypto_wallets(ctx)
        _scan_en_cards_and_passwords(ctx, has_long_digits)
        _scan_labeled_ids_and_vin(ctx)
        _scan_en_address_gps_dob_handles(ctx)
        _scan_private_rfc1918_ip(ctx)

    out.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return out

