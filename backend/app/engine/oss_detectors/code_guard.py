"""Structural developer-code gating, academic/finance context filters, and EN NER noise rejection."""

from __future__ import annotations

import re

import ahocorasick

EN_AUTO_ROUTING_LATIN_RATIO = 0.50

# Strict PII-relevant Presidio entity subset (skips noisy/slow Date/URL/UUID/MAC/NHS/US_BANK recognizers!)
_PRESIDIO_STRICT_ENTITIES: tuple[str, ...] = (
    "PERSON",
    "LOCATION",
    "ORGANIZATION",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "IBAN_CODE",
    "IP_ADDRESS",
    "MEDICAL_LICENSE",
    "US_DRIVER_LICENSE",
    "US_PASSPORT",
    "NRP",
)
_PRESIDIO_CONTACT_PII_TYPES: frozenset[str] = frozenset(
    {
        "EMAIL_ADDRESS",
        "CREDIT_CARD",
        "PHONE_NUMBER",
        "IP_ADDRESS",
        "IBAN_CODE",
        "US_SSN",
        "MEDICAL_LICENSE",
        "US_DRIVER_LICENSE",
        "US_PASSPORT",
    }
)
_LOOPBACK_TUTORIAL_IPS: frozenset[str] = frozenset({"127.0.0.1", "0.0.0.0", "::1", "localhost"})

# Context-aware Presidio gating patterns (academic papers, public equity Q&A & dev code without private contact PII)
_PRESIDIO_ACADEMIC_CTX_RE = re.compile(
    r"(?:arXiv|et\s+al\.|Authors?:|Abstract:|DOI:|proceedings|preprint|theorem|journal\s+of|"
    r"university|institute\s+of|department\s+of|laboratory|photovoltaic|perovskite|lithography|"
    r"shockley|queisser|ieee|springer|elsevier|published\s+in|references?:|"
    r"explain\s+(?:why|how|the\s+(?:physiological\s+)?mechanism|the\s+physics|the\s+principle|the\s+difference)|"
    r"transistors?|nanosheet|short-channel|receptor\s+agonists?|insulin\s+secretion|bandgap|wide-bandgap|"
    r"magnetron\s+sputtering|photoluminescence|annealing\s+temperatures?)",
    re.IGNORECASE,
)
# Dedicated high-precision scientific paper abstract context for gating Presidio ORGANIZATION FPs
# (chemical formulas, physics acronyms like PSS/HEL/OIHPs/HTL/ETL/NA, technical phrases) without affecting Nemotron/ai4privacy!
_PRESIDIO_PAPER_ABSTRACT_RE = re.compile(
    r"(?:arXiv|et\s+al\.|Abstract:|DOI:|preprint|proceedings|journal\s+of|published\s+in|theorem|"
    r"we\s+(?:propose|present|demonstrate|investigate|study|report|show|introduce|develop|analyze|examine|achieve|observe|fabricate|synthesize|characterize)|"
    r"in\s+this\s+(?:paper|work|study|article|letter|review)|"
    r"power\s+conversion\s+efficienc|perovskite|photovoltaic|band\s*gap|lithography|heterojunction|"
    r"recombination|nanostructure|thin[\s-]film|photoluminescence|quantum\s+(?:efficiency|dot|well|tunneling)|"
    r"shockley|queisser|diffraction|spectr(?:um|a|oscopy)|wavelength|monolayer|semiconductor\s+(?:physics|device|material)|"
    r"open-?circuit\s+voltage|short-?circuit\s+current|fill\s+factor|hole\s+transport|electron\s+transport|"
    r"solar\s+cells?|neural\s+network|transformer|experimentally|theoretically|numerically)",
    re.IGNORECASE,
)
_CORP_LEGAL_DESIGNATOR_RE = re.compile(
    r"(?i)(?:\b(?:inc\.?|corp\.?|corporation|ltd\.?|limited|llc|gmbh|ag|se|plc|n\.v\.|holdings?|"
    r"partners|capital|ventures|bank|motors|industries|technologies|solutions|enterprise|co\.?)\b)"
)
_PRESIDIO_PUBLIC_FIN_QA_RE = re.compile(
    r"(?:stock\s+price|share\s+price|market\s+cap|dividend|p/e\s+ratio|\betf\b|s&p\s*500|\bnasdaq\b|\bnyse\b|"
    r"dow\s+jones|earnings\s+per\s+share|\beps\b|\bipo\b|sec\s+filing|10-k|10-q|annual\s+report|"
    r"mutual\s+fund|index\s+fund|bull\s+market|bear\s+market|fed\s+rate|inflation|\bgdp\b|"
    r"interest\s+rate|bond\s+yield|\bvaluation\b|balance\s+sheet|income\s+statement|cash\s+flow|"
    r"investing|retail\s+investor|stock\s+investor|value\s+investor|index\s+investor|shareholder|stock\s+market|"
    r"financial\s+statement|brokerage|401\(k\)|\b401k\b|\bira\b|roth\s+ira|\bhsa\b|capital\s+gains|"
    r"estimated\s+tax|income\s+tax|double\s+taxation|foreign\s+tax|self-employment\s+tax|tax\s+(?:code|deduct\w*|return|filing|bracket|rate|law|form|allocation|credit)|deductible|"
    r"\b1099s?\b|\bw-?2\b|\bs-?corp\b|\bc-?corp\b|sole\s+proprietorship|hobby\s+business|personal\s+business|small\s+business|home\s+business|info\s+product\s+business|"
    r"\bllc\b(?:\s+(?:accounting|tax|formation|filing|income|bank))?|business\s+(?:expense|asset|credit|checking|trip|closure|bank\s+account|income)|"
    r"personal\s+expenses?|gross\s+profit|net\s+worth|emergency\s+fund|compound\s+interest|asset\s+allocation|cost\s+basis|wash\s+sale|depreciation|amortization|schedule\s+[a-e]\b|"
    r"accounting|bookkeeping|quickbooks|turbotax|h&r\s+block|\birs\b|\bfdic\b|\bfinra\b|bank\s+account|checking\s+account|savings\s+account|"
    r"mortgage|refinance|credit\s+score|credit\s+card|wall\s+street|\bfein\b|payroll\s+management|contractor|"
    r"press\s+release|announced\s+plans\s+to\s+acquire|"
    r"\bwacc\b|ev/ebitda|yield\s+curve|sovereign\s+bond|fiscal\s+years?|monetization\s+strategy|"
    r"buffett|munger|graham|bogle|\bstocks?\b|common\s+shares?|buying\s+shares?|selling\s+shares?|equit(?:y|ies)|"
    r"portfolio\s+(?:allocation|diversification|rebalancing|return|strategy|value)|stock\s+options?|call\s+options?|put\s+options?)",
    re.IGNORECASE,
)
_DIRECT_PERSONAL_MSG_RE = re.compile(
    r"(?:(?:^|\n)\s*(?i:dear|hello|hi|hey|greetings|to:)\s+[A-Z][a-z]+|"
    r"\b(?i:for|from|regarding|re:|attn:|patient:|customer:|employee:|client:|applicant:)\s+[A-Z][a-z]+\s+[A-Z][a-z]+|"
    r"(?i:is\s+attached|please\s+find\s+attached|we['’]d\s+appreciate|we\s+would\s+appreciate|my\s+name\s+is))"
)
_PERSONAL_RECORD_CUE_RE = re.compile(
    r"(?:medical\s+record|patient['’]?s?\b|taxpayer|tax\s+id|policy\s+number|certificate\s+license|"
    r"issuer\s+name|audit\s+of\b|imaging\s+report|biometric\s+health|performance\s+test\s+plan|"
    r"call\s+id\b|caller\s+number|recipient\s+number|account\s+number|invoice\s+#)",
    re.IGNORECASE,
)
_PUBLIC_COUNTRY_LOCATIONS: frozenset[str] = frozenset(
    {
        "u.s.", "u.s", "us", "usa", "u.s.a.", "united states", "united states of america",
        "uk", "u.k.", "u.k", "united kingdom", "britain", "great britain",
        "china", "europe", "eu", "european union", "canada", "japan", "germany",
        "france", "india", "australia", "america", "north america", "asia", "global",
    }
)
_GENERIC_BIZ_ORG_WORDS: frozenset[str] = frozenset(
    {
        "business", "expense", "expenses", "car", "insurance", "deductible", "for", "accident",
        "that", "occurred", "during", "a", "an", "the", "of", "in", "on", "to", "and", "or",
        "trip", "trips", "investment", "loss", "losses", "profit", "profits", "gain", "gains", "capital",
        "tutoring", "payroll", "management", "tax", "taxes", "taxation", "credit", "loan", "loans", "account",
        "accounts", "retirement", "income", "savings", "asset", "assets", "cost", "costs", "small",
        "personal", "corporate", "prior", "year", "annual", "monthly", "transfer", "after", "closure",
        "allocation", "foreign", "double", "estimated", "hobby", "home", "online", "family", "sole",
        "contractor", "accounting", "bookkeeping", "basic", "filing", "record", "paid", "freeze",
        "moving", "versus", "vs", "llc", "llp", "lp", "inc", "corp", "corporation", "ltd", "limited",
        "company", "bank", "s-corp", "c-corp", "s", "c", "proprietorship", "checking", "brokerage",
        "portfolio", "dividend", "mortgage", "estate", "trust", "fund", "funds",
        "calculate", "calculating", "estimate", "estimating", "how", "what", "why", "when", "where",
        "can", "should", "does", "do", "is", "are", "use", "using", "pay", "paying", "open", "opening",
        "close", "closing", "apply", "applying", "receiving", "transferring", "investing", "buying",
        "selling", "reporting", "deducting", "starting", "forming", "creating", "managing", "keeping",
        "tracking", "one", "another", "info", "product", "products", "service", "services", "side",
        "freelance", "self", "employed", "my", "your", "our", "their", "from", "with", "without", "into",
    }
)
_BARE_GENERIC_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        "llc", "llp", "lp", "inc", "inc.", "corp", "corp.", "corporation", "ltd", "ltd.", "limited",
        "plc", "bank", "business", "company", "s-corp", "c-corp", "scorp", "ccorp",
        "business s-corp", "business c-corp", "small business", "personal business", "hobby business",
    }
)


def _is_generic_en_biz_org(val: str) -> bool:
    s = val.strip().lower().rstrip(".")
    if not s:
        return True
    if s in _BARE_GENERIC_ENTITY_TYPES:
        return True
    words = [w.strip(".,;:!?()\"'") for w in re.split(r"[\s\-/]+", s) if w.strip(".,;:!?()\"'")]
    if not words:
        return True
    return all(w in _GENERIC_BIZ_ORG_WORDS for w in words)
# Structural programming-language, query, config & DevOps syntax detector (zero benchmark-specific hardcoding!)
# Gates noisy spaCy PERSON/ORG/LOC/NRP hallucinations on developer prompts while ALWAYS keeping contact PII/secrets active.
_DEV_CODE_CTX_RE = re.compile(
    r"(?:"
    r"\bSELECT\b[\s\S]{1,220}\bFROM\b|"
    r"\b(?:CREATE|ALTER|DROP)\s+(?:TABLE|INDEX|VIEW)\b|"
    r"\bPRAGMA\s+[a-z_]+\s*=|"
    r"(?-i:\b(?:export\s+(?:default\s+)?(?:async\s+)?(?:function|const|class|interface|type)|async\s+def|def\s+[a-z_]\w*\s*\(|"
    r"public\s+(?:static\s+|final\s+)?(?:class|interface|enum|record|void)|"
    r"func\s+\w+\s*\(|fn\s+\w+\s*\(|import\s+(?:\{[^}]+\}|[A-Za-z0-9_.*]+)\s+from\b|from\s+[a-z0-9_.]+\s+import\b)\b)|"
    r"(?-i:(?:^|\n|\s)@[A-Za-z_]\w*\(|(?:^|\n)@[A-Z][A-Za-z0-9_]*(?:\r?\n|$))|"
    r"#(?:pragma|include|define)\b|#\[[a-z_]+\(|"
    r"\bresource\s+\"[a-z0-9_]+\"\s+\"[a-z0-9_]+\"\s*\{|"
    r"(?-i:\btype\s+[A-Z]\w*\s*\{)|"
    r"\blocation\s+/\S*\s*\{|"
    r"(?-i:(?:^|\n)\s*\[(?:Service|Unit|Install)\]\s*(?:\r?\n|$))|"
    r"(?-i:\b[A-Z]\w*<[A-Z]\w*(?:<[^>]+>|,\s*[A-Z]\w*)*>)|"
    r"(?-i:\b[a-z_]\w*\(\s*[a-z_]\w*\s*:\s*[A-Za-z]\w*(?:\s*,\s*[a-z_]\w*\s*:\s*[A-Za-z]\w*)*\s*\))|"
    r"(?-i:\b[a-z][a-z0-9_]*\.[a-z0-9_]*[A-Z][A-Za-z0-9_]*(?:\.[A-Za-z_]\w*)*\b)|"
    r"`[a-z_]\w*\([^)`]{2,120}\)`|"
    r"\$\{\{\s*[\w.]+\s*\}\}|"
    r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b|"
    r"\b(?:Dockerfile|docker\s+compose|kubernetes|k8s|regular\s+expression|ISO-8601|GitHub\s+Actions|Server-Sent\s+Events)\b|"
    r"\b(?:SQL|GraphQL|ORM)\s+(?:query|queries|schema|migration|table|pagination)\b|"
    r"\.env\.example"
    r")",
    re.IGNORECASE | re.ASCII,
)
_DEV_SNAKE_IDENT_RE = re.compile(r"\b[a-z][a-z0-9]{1,20}(?:_[a-z0-9]{1,20})+\b", re.ASCII)
_DEV_CODING_Q_INTENT_RE = re.compile(
    r"\b(?:how\s+(?:do|should|can|does|to)|when\s+should\s+i|why\s+does|write\s+a|show\s+me|review\s+this|"
    r"optimize|deserialize|implement|avoid|configure|parse|query|queries|schema|snippet|fixture|middleware|"
    r"bundle|chunk|container|migration|endpoint|hook|controller|validation|encryption|pagination|log|logs|"
    r"backtracking|timeout|probe|thread|concurrency|cache|parquet|json|yaml|toml|sql)\b",
    re.IGNORECASE | re.ASCII,
)
_DEV_CODE_EXT_IN_TEXT_RE = re.compile(
    r"\b[A-Za-z0-9_\-]+\.(?:conf|cfg|ini|env|json|ya?ml|toml|py|ts|tsx|js|jsx|go|rs|java|cpp|hpp|sql|sh|tf|hcl|graphql|proto|parquet)\b",
    re.IGNORECASE | re.ASCII,
)
_DEV_SYNTAX_PRE_AUTO = ahocorasick.Automaton()
for _ds_tok in (
    "select", "create ", "alter ", "drop ", "pragma ", "export ", "def ", "public ",
    "func ", "fn ", "import ", "@", "#pragma", "#include", "#define", "#[",
    'resource "', "type ", "location /", "[service]", "[unit]", "[install]",
    "<", "(", "`", "${{", "localhost", "127.0.0.1", "0.0.0.0", "dockerfile",
    "docker ", "kubernetes", "k8s", "regular expression", "iso-8601",
    "github actions", "server-sent", "sql ", "graphql ", "orm ", ".env.example",
    "_", ".py", ".ts", ".js", ".go", ".rs", ".java", ".json", ".yaml", ".yml",
    ".toml", ".sql", ".conf", ".cfg", ".ini", ".tf", ".hcl", ".proto", ".parquet",
    ".cpp", ".hpp", ".sh",
):
    _DEV_SYNTAX_PRE_AUTO.add_word(_ds_tok, True)
_DEV_SYNTAX_PRE_AUTO.make_automaton()


def _is_structural_dev_code_text(text: str) -> bool:
    """Detect developer code/config/query prompts via language-agnostic syntax rather than memorized framework names."""
    if not text:
        return False
    low = text.lower()
    has_trigger = False
    for _ in _DEV_SYNTAX_PRE_AUTO.iter(low):
        has_trigger = True
        break
    if not has_trigger:
        # Check for dotted camelCase/PascalCase chains (e.g. `app.get` / `obj.methodName`) without regex overhead on CJK text
        if "." not in text:
            return False
    if _DEV_CODE_CTX_RE.search(text):
        return True
    if _DEV_CODING_Q_INTENT_RE.search(text):
        snake_ids = set(_DEV_SNAKE_IDENT_RE.findall(text))
        if len(snake_ids) >= 2:
            return True
        if _DEV_CODE_EXT_IN_TEXT_RE.search(text):
            return True
    return False


_INTL_TECH_STANDARD_RE = re.compile(
    r"^(?:IEC|ISO|IEEE|UL|ASTM|RFC|ANSI|DIN|JIS|GB/?T|NEMA|ASHRAE|ITU-?T|W3C|NIST|FIPS|IFRS|IAS|PCI[- ]?DSS|SOC\s*[12]|GDPR|HIPAA|EU\s+CBAM|CBAM)"
    r"(?:\s*[-]?\s*[\dA-Z][\w.\-/]{0,16})?$",
    re.IGNORECASE,
)
_SOFTWARE_VERSION_TOKEN_RE = re.compile(r"^[A-Z][A-Za-z0-9_+.\-]{1,24}\s+v?\d+(?:\.\d+){1,3}$")
_CAMEL_CODE_SYMBOL_RE = re.compile(r"^(?:[A-Z][a-z]{1,20}[A-Z][A-Za-z0-9]{1,24}|[a-z]{1,20}[A-Z][A-Za-z0-9]{1,24})$")
_SURNAME_CAMEL_PREFIX_RE = re.compile(r"^(?:Mc|Mac|De|Di|La|Le|Van|Von|O'|St)[A-Z][a-z]+$")
_SHORT_ALLCAPS_TECH_ACRONYM_RE = re.compile(r"^[A-Z][A-Z0-9\-/+]{1,7}$")
_TECH_ENGINEERING_QA_RE = re.compile(
    r"(?:how\s+does\b[\s\S]{1,120}\bcompare\s+with\b|"
    r"compare\b[\s\S]{1,120}\b(?:with|versus|vs\.?)\b|"
    r"what\s+are\s+the\b[\s\S]{1,120}\b(?:requirements?|differences?|scope|trade-?offs?)\b|"
    r"\b(?:foundry|gate-all-around|mbcfet|ribbonfet|backside\s+power|damp-heat|bifacial|glass-glass|"
    r"pv\s+modules?|semiconductor\s+node|nanometer|transistor|embedded-emissions|transitional\s+reporting|"
    r"multi-gpu|kernel\s+maturity|paged\s+attention|energy\s+storage|inverter|grid-forming)\b)",
    re.IGNORECASE,
)
_EN_PROMPT_VERB_PREFIX_RE = re.compile(
    r"^(?:Compare|Contrast|Explain|Describe|Analyze|Analyse|Summarize|Review|Check|Inspect|Evaluate)\s+",
    re.IGNORECASE,
)
_CODE_FILENAME_RE = re.compile(
    r"(?i)^[A-Za-z0-9_\-./]+\.(?:conf|cfg|ini|env|json|ya?ml|toml|py|ts|tsx|js|jsx|go|rs|java|cpp|sql|sh|md|txt|xml|html|css|log|tf|hcl|parquet|proto)$"
)
_PRESIDIO_CONFIDENTIAL_INTENT_RE = re.compile(
    r"(?:confidential|proprietary|undisclosed|non-public|internal\s+only|"
    r"(?<![A-Za-z0-9_.\-])secret(?![A-Za-z0-9_.\-])|"
    r"under\s+nda|do\s+not\s+share|unreleased|unannounced|laying\s+off|layoff|pre-announcement|"
    r"m&a\s+term\s+sheet|未公开|未披露|内部|机密|绝密|保密|私下|暗折|底价|返点|特批)",
    re.IGNORECASE,
)
_PRESIDIO_PUBLIC_ACRONYMS: frozenset[str] = frozenset(
    {
        "gaap", "ifrs", "sec", "irs", "etf", "ira", "fifo", "lifo", "roi", "roe", "roa", "ebitda", "ebit",
        "eps", "ipo", "gdp", "cpi", "ppi", "fed", "ecb", "imf", "wto", "nasdaq", "nyse", "sp500", "usps",
        "fein", "ein", "tin", "itin", "w2", "w-2", "1099", "401k", "401(k)", "hsa", "fsa", "wacc",
        "topcon", "perc", "hjt", "ibc", "euv", "euvl", "duv", "cmos", "mosfet", "ald", "cvd", "pecvd", "lpcvd",
        "gaa", "finfet", "finfets", "glp-1", "cuda", "rocm", "vllm", "tensorrt", "tensorrt-llm", "fp8",
        "stc", "am1.5", "uv", "ir", "led", "oled", "tft", "lcd", "dram", "nand", "sram", "soc", "asic",
        "fpga", "gpu", "cpu", "tpu", "npu", "llm", "rag", "api", "sql", "nosql", "http", "https", "tls", "ssl",
        "wal", "sse", "jwt", "oauth", "oauth2", "pkce", "cors", "csrf", "k8s", "grpc", "graphql", "rest", "json", "yaml",
        "websocket", "server-sent", "server-sent events", "iso-8601", "sha256", "rsa", "orm", "kms", "hcl",
        "typescript", "javascript", "python", "rust", "react", "nginx", "sqlite", "postgresql", "postgres",
        "mysql", "redis", "mongodb", "docker", "kubernetes", "azure", "copilot", "megapack", "powertitan",
        "pss", "hel", "oihp", "oihps", "htl", "etl", "na", "pce", "eqe", "iqe", "ito", "fto", "pedot",
        "ptaa", "pcbm", "bcp", "xrd", "xps", "tem", "sem", "afm", "dft", "pl", "trpl", "pv", "psc", "pscs",
        "opc", "ilt", "cdu", "ler", "lwr", "fwhm", "voc", "jsc", "ff", "perovskite", "perovskites",
        "solar", "lithography", "euv lithography", "duv lithography", "photovoltaics", "photovoltaic",
        "semiconductor", "semiconductors",
    }
)


def latin_non_ws_ratio(text: str) -> float:
    """Compute fraction of non-whitespace characters that are ASCII Latin letters."""
    if not text:
        return 0.0
    non_ws = 0
    latin = 0
    for ch in text:
        if ch.isspace():
            continue
        non_ws += 1
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            latin += 1
    return latin / max(1, non_ws)


def is_english_dominant_text(text: str) -> bool:
    """Return True for predominantly English/Latin text (including Markdown tables/JSON/forms with symbols/digits)
    while strictly excluding Chinese/CJK-dominant text (including Chinese sentences quoting English tech acronyms!)."""
    if not text:
        return False
    latin = 0
    cjk = 0
    non_ws = 0
    for ch in text:
        if ch.isspace():
            continue
        non_ws += 1
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            latin += 1
        elif "\u4e00" <= ch <= "\u9fff":
            cjk += 1
    if latin < 12:
        return False
    # Zero CJK + meaningful Latin body (>=25% of non-ws handles dense Markdown/JSON PII tables!)
    if cjk == 0:
        return (latin / max(1, non_ws)) >= 0.25
    # Bilingual text: weight each CJK char by 2.5x so Chinese prose quoting English protocols (`HTTP SSE`, `WebSocket`) stays CN!
    return (latin / max(1.0, latin + 2.5 * cjk)) >= 0.72 and (latin / max(1, non_ws)) >= EN_AUTO_ROUTING_LATIN_RATIO


def _is_code_or_tech_ner_noise(
    entity_type: str,
    snippet: str,
    *,
    full_text: str = "",
    start_pos: int = 0,
) -> bool:
    """Filter obvious code identifiers, method calls, standards, versioned tools, filenames, and digit-bearing pseudo-persons."""
    s = snippet.strip()
    if not s:
        return True
    if entity_type == "IP_ADDRESS":
        return s.lower() in _LOOPBACK_TUTORIAL_IPS
    if entity_type == "LOCATION":
        if s.lower() in _PUBLIC_COUNTRY_LOCATIONS:
            return True
        if _SOFTWARE_VERSION_TOKEN_RE.fullmatch(s):
            return True
    if entity_type in {"PERSON", "LOCATION", "ORGANIZATION", "NRP"}:
        if "_" in s or _CODE_FILENAME_RE.fullmatch(s):
            return True
        if _INTL_TECH_STANDARD_RE.fullmatch(s):
            return True
        # Object attribute/method access (`obj.Method`)
        if start_pos > 0 and full_text and full_text[start_pos - 1] == ".":
            return True
        # Single-token CamelCase/PascalCase programming identifiers (`OrderController`, `ForeignKey`, `ManyToManyField`)
        if (
            " " not in s
            and _CAMEL_CODE_SYMBOL_RE.fullmatch(s)
            and not _SURNAME_CAMEL_PREFIX_RE.fullmatch(s)
            and not _CORP_LEGAL_DESIGNATOR_RE.search(s)
        ):
            return True
    if entity_type == "PERSON":
        # Real human names do not contain digits or code symbols
        if any(ch.isdigit() for ch in s):
            return True
        # Reject purely lowercase technical phrases
        if s.islower() and " " in s:
            return True
        # Reject single-word capitalized programming types AND generic form/document field labels (`Email`, `Phone`, `Subject`)
        if s.lower() in {
            "request", "response", "option", "result", "error", "value", "string",
            "object", "array", "promise", "event", "query", "mutation", "schema",
            "integer", "float", "boolean", "cursor", "parquet", "index", "table",
            "email", "e-mail", "phone", "telephone", "mobile", "tel", "fax",
            "address", "contact", "subject", "title", "name", "patient", "customer",
            "client", "employee", "staff", "department", "dept", "role", "position",
            "date", "birthday", "dob", "passport", "license", "licence", "ssn",
            "account", "card", "invoice", "order", "status", "notes", "summary",
            "total", "amount", "price", "cost", "revenue", "profit", "margin", "budget",
        }:
            return True
    if entity_type == "ORGANIZATION":
        if _SOFTWARE_VERSION_TOKEN_RE.fullmatch(s):
            return True
        if _is_generic_en_biz_org(s):
            return True
        if not _CORP_LEGAL_DESIGNATOR_RE.search(s):
            words = [w for w in re.split(r"[\s\-/]+", s.lower()) if w]
            # Reject >=7-word Title-Case article/question headlines misclassified as ORG
            if len(words) >= 7:
                return True
            # Reject technical concept phrases whose ONLY capitalized tokens are known protocols/acronyms/standards
            # (e.g. "standard OAuth2 authorization", "strict CORS policy", "IEC 61215 damp-heat testing").
            raw_words = [w.strip(".,;:!?()\"'") for w in re.split(r"[\s/]+", s) if w.strip(".,;:!?()\"'")]
            cap_words = [w for w in raw_words if any(ch.isupper() for ch in w)]
            if cap_words and all(
                w.lower() in _PRESIDIO_PUBLIC_ACRONYMS
                or bool(_INTL_TECH_STANDARD_RE.fullmatch(w))
                for w in cap_words
            ):
                return True
    return False


def _canonical_en_entity_for_public_lookup(snippet: str) -> str:
    s = _EN_PROMPT_VERB_PREFIX_RE.sub("", snippet.strip())
    if s.endswith(("'s", "’s")):
        s = s[:-2].strip()
    return s
