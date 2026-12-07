"""PrismGuard V3.5 Offline Public Entity Aho-Corasick Trie (<0.1ms).

Distinguishes well-known public companies (A-share / HK / US listed tech, PV/new-energy,
semiconductor, internet, financial institutions), public universities/research labs,
standards/regulatory bodies, and classic eponymous physics/math/CS scientists from
private undisclosed enterprise customers — suppressing false positives on public annual
reports, zh.wikipedia, and arXiv while keeping 100% recall on private enterprise entities.
"""

from __future__ import annotations

import re

import ahocorasick

from app.engine.normalizer import normalize_canonical


# Well-known public corporations, listed companies, regulators, research institutes, and
# classic scientific eponyms. NEVER include private KB customers or fictional test accounts.
_PUBLIC_ENTITIES_RAW: tuple[str, ...] = (
    # --- PV / New Energy / EV / Industrial Leaders (CN & Global) ---
    "晶科能源", "晶科能源股份有限公司", "晶科", "JinkoSolar", "Jinko Solar",
    "隆基绿能", "隆基绿能科技股份有限公司", "隆基股份", "隆基", "LONGi", "LONGi Green Energy",
    "宁德时代", "宁德时代新能源科技股份有限公司", "CATL",
    "比亚迪", "比亚迪股份有限公司", "比亚迪汽车", "BYD", "BYD Company",
    "华为", "华为技术有限公司", "华为数字能源", "华为数字能源技术有限公司", "华为云计算技术有限公司", "Huawei", "Huawei Digital Power",
    "阳光电源", "阳光电源股份有限公司", "Sungrow", "Sungrow Power Supply",
    "通威", "通威股份", "通威股份有限公司", "通威太阳能", "Tongwei",
    "晶澳", "晶澳科技", "晶澳太阳能", "晶澳太阳能科技股份有限公司", "JA Solar",
    "天合光能", "天合光能股份有限公司", "Trina Solar",
    "阿特斯", "阿特斯阳光电力集团股份有限公司", "阿特斯阳光电力", "Canadian Solar",
    "TCL中环", "TCL中环新能源科技股份有限公司", "中环股份",
    "协鑫科技", "协鑫集成", "协鑫集团", "GCL",
    "东方日升", "东方日升新能源股份有限公司", "Risen Energy",
    "爱旭股份", "上海爱旭新能源股份有限公司", "Aiko Solar",
    "钧达股份", "海南钧达新能源科技股份有限公司",
    "福莱特", "福莱特玻璃集团股份有限公司", "福斯特", "杭州福斯特应用材料股份有限公司",
    "迈为股份", "苏州迈为科技股份有限公司", "捷佳伟创", "深圳市捷佳伟创新能源装备股份有限公司",
    "固德威", "固德威技术股份有限公司", "锦浪科技", "德业股份", "禾迈股份",
    "亿纬锂能", "惠州亿纬锂能股份有限公司", "国轩高科", "欣旺达", "中创新航", "恩捷股份",
    "先导智能", "汇川技术", "三一重工", "徐工机械", "中联重科", "中国中车",
    "国家电网", "国家电网有限公司", "南方电网", "中国南方电网有限责任公司",
    "国家电投", "国家电力投资集团有限公司", "中国华能集团有限公司", "华能集团",
    "中国大唐集团有限公司", "中国华电集团有限公司", "国家能源集团", "国家能源投资集团有限责任公司",
    "三峡集团", "中国长江三峡集团有限公司", "中广核", "中国广核集团有限公司", "中核集团",
    "中石油", "中国石油天然气股份有限公司", "中石化", "中国石油化工股份有限公司", "中海油",
    "中国移动", "中国联通", "中国电信", "中国建筑", "中国中铁", "中国铁建", "中国交建",
    "First Solar", "Enphase Energy", "Enphase", "SolarEdge", "SolarEdge Technologies",
    "NextEra Energy", "Iberdrola", "Enel", "EDF", "RWE", "Orsted", "Vestas",
    "Shell", "BP", "ExxonMobil", "Chevron", "TotalEnergies", "Saudi Aramco", "沙特阿美",
    "LG Energy Solution", "LG新能源", "Panasonic", "松下", "Sony", "索尼",
    "Siemens", "西门子", "Siemens Energy", "Schneider Electric", "施耐德电气",
    "ABB", "Bosch", "博世", "Honeywell", "霍尼韦尔", "General Electric", "GE Vernova",
    "Tesla", "Tesla Inc.", "特斯拉", "Rivian", "Lucid Motors",
    "蔚来", "蔚来汽车", "NIO", "小鹏汽车", "XPeng", "理想汽车", "Li Auto",
    "吉利汽车", "浙江吉利控股集团有限公司", "长城汽车", "长安汽车", "上汽集团", "广汽集团", "赛力斯",
    "Toyota", "丰田", "Volkswagen", "大众汽车", "BMW", "宝马", "Mercedes-Benz", "奔驰",
    "Ford", "福特", "General Motors", "通用汽车", "Boeing", "波音", "Airbus", "空客",
    # --- Semiconductors & EDA ---
    "台积电", "台湾积体电路制造股份有限公司", "台湾积体电路制造", "TSMC", "Taiwan Semiconductor Manufacturing", "Taiwan Semiconductor Manufacturing Company",
    "中芯国际", "中芯国际集成电路制造有限公司", "SMIC",
    "华虹半导体", "华虹宏力", "北方华创", "中微公司", "中微半导体设备",
    "韦尔股份", "兆易创新", "紫光展锐", "寒武纪", "海光信息", "澜起科技",
    "长电科技", "通富微电", "华天科技", "闻泰科技", "三安光电", "士兰微", "扬杰科技",
    "联发科", "联发科技股份有限公司", "MediaTek", "联电", "联华电子", "UMC",
    "日月光", "ASE Technology", "鸿海精密", "富士康", "Foxconn",
    "ASML", "阿斯麦", "ASML Holding", "Applied Materials", "应用材料",
    "Lam Research", "泛林集团", "KLA", "科磊", "Tokyo Electron", "东京电子",
    "Intel", "英特尔", "Intel Corporation", "AMD", "超威半导体", "Advanced Micro Devices",
    "NVIDIA", "NVIDIA Corporation", "英伟达", "辉达",
    "Qualcomm", "高通", "Broadcom", "博通", "Texas Instruments", "德州仪器",
    "STMicroelectronics", "意法半导体", "Infineon", "英飞凌", "Infineon Technologies",
    "NXP", "NXP Semiconductors", "恩智浦", "Renesas", "瑞萨电子", "ON Semiconductor", "onsemi",
    "Samsung", "Samsung Electronics", "三星电子", "SK Hynix", "SK海力士", "Micron", "Micron Technology", "美光科技",
    "ARM", "Arm Holdings", "Synopsys", "新思科技", "Cadence", "楷登电子", "GlobalFoundries", "格罗方德",
    # --- Internet / Cloud / AI / Consumer Tech ---
    "腾讯", "腾讯控股", "腾讯控股有限公司", "深圳市腾讯计算机系统有限公司", "Tencent", "Tencent Holdings",
    "阿里", "阿里巴巴", "阿里巴巴集团", "阿里巴巴集团控股有限公司", "阿里云", "Alibaba", "Alibaba Group", "Alibaba Cloud",
    "字节", "字节跳动", "北京字节跳动科技有限公司", "ByteDance", "TikTok",
    "百度", "北京百度网讯科技有限公司", "Baidu",
    "美团", "北京三快科技有限公司", "Meituan",
    "京东", "京东集团", "北京京东世纪贸易有限公司", "JD.com",
    "拼多多", "上海寻梦信息技术有限公司", "PDD Holdings",
    "网易", "网易公司", "NetEase",
    "小米", "小米集团", "小米科技有限责任公司", "Xiaomi",
    "联想", "联想集团", "联想集团有限公司", "Lenovo",
    "海康威视", "大华股份", "中兴通讯", "中兴通讯股份有限公司", "ZTE", "京东方", "京东方科技集团股份有限公司", "BOE",
    "科大讯飞", "科大讯飞股份有限公司", "iFlytek", "商汤科技", "SenseTime",
    "智谱AI", "智谱华章", "月之暗面", "Moonshot AI", "深度求索", "DeepSeek", "MiniMax",
    "苹果", "苹果公司", "Apple", "Apple Inc.", "Apple Computer",
    "微软", "微软公司", "Microsoft", "Microsoft Corporation",
    "谷歌", "字母表", "Google", "Google LLC", "Alphabet", "Alphabet Inc.", "DeepMind", "Google DeepMind",
    "亚马逊", "Amazon", "Amazon.com", "AWS", "Amazon Web Services",
    "Meta", "Meta Platforms", "Facebook",
    "OpenAI", "Anthropic", "Mistral AI", "Cohere", "xAI", "Hugging Face",
    "Oracle", "Oracle Corporation", "IBM", "Cisco", "Cisco Systems", "SAP", "Salesforce",
    "Adobe", "Netflix", "Uber", "Airbnb", "Spotify", "Shopify", "Stripe", "PayPal",
    "Databricks", "Snowflake", "Palantir", "Cloudflare", "Datadog", "Atlassian", "GitHub", "GitLab",
    "SpaceX", "Starlink",
    # --- Finance / Macro / Regulators / Healthcare / Consumer ---
    "高盛", "高盛集团", "Goldman Sachs", "摩根士丹利", "Morgan Stanley",
    "摩根大通", "JPMorgan", "JPMorgan Chase", "JP Morgan",
    "瑞银", "瑞银集团", "UBS", "花旗", "花旗集团", "Citigroup", "Citibank",
    "美国银行", "Bank of America", "富国银行", "Wells Fargo",
    "汇丰", "汇丰银行", "HSBC", "巴克莱", "Barclays", "德意志银行", "Deutsche Bank",
    "贝莱德", "BlackRock", "先锋领航", "Vanguard", "伯克希尔", "Berkshire Hathaway",
    "美联储", "Federal Reserve", "Fed", "欧洲央行", "European Central Bank", "ECB",
    "中国人民银行", "证监会", "中国证监会", "CSRC", "SEC", "U.S. Securities and Exchange Commission",
    "工商银行", "中国工商银行", "建设银行", "中国建设银行", "农业银行", "中国农业银行",
    "中国银行", "交通银行", "招商银行", "中信证券", "中金公司", "华泰证券", "国泰君安",
    "中国平安", "平安集团", "中国人寿", "中国太平洋保险",
    "贵州茅台", "五粮液", "美的集团", "格力电器", "海尔智家", "伊利股份", "海天味业",
    "药明康德", "恒瑞医药", "迈瑞医疗", "百济神州", "复星医药", "云南白药", "片仔癀",
    "Pfizer", "辉瑞", "Novartis", "诺华", "Roche", "罗氏", "Eli Lilly", "礼来",
    "Novo Nordisk", "诺和诺德", "AstraZeneca", "阿斯利康", "Johnson & Johnson", "强生", "Merck", "默沙东",
    # --- Universities / Research Institutes / Standards Bodies / Industry Analysts ---
    "清华大学", "清华", "Tsinghua University",
    "北京大学", "北大", "Peking University",
    "中国科学院", "中科院", "Chinese Academy of Sciences",
    "中国工程院", "浙江大学", "上海交通大学", "复旦大学", "中国科学技术大学", "中科大",
    "南京大学", "哈尔滨工业大学", "西安交通大学", "华中科技大学", "中山大学", "武汉大学",
    "同济大学", "东南大学", "北京航空航天大学", "天津大学", "南开大学", "厦门大学", "四川大学",
    "MIT", "Massachusetts Institute of Technology", "麻省理工学院",
    "Stanford", "Stanford University", "斯坦福大学",
    "Harvard", "Harvard University", "哈佛大学",
    "Caltech", "California Institute of Technology",
    "UC Berkeley", "University of California, Berkeley", "Berkeley",
    "CMU", "Carnegie Mellon University",
    "Oxford", "University of Oxford", "Cambridge", "University of Cambridge",
    "ETH Zurich", "EPFL", "Max Planck", "Max Planck Institute",
    "Fraunhofer", "Fraunhofer ISE", "IMEC", "CERN", "NASA", "DOE", "DARPA",
    "NREL", "National Renewable Energy Laboratory",
    "IEEE", "IEC", "ISO", "IETF", "W3C", "NIST", "FDA", "EMA", "WHO", "WTO", "IMF", "World Bank",
    "IEA", "International Energy Agency", "IRENA", "Bloomberg", "BloombergNEF", "BNEF",
    "Reuters", "Wood Mackenzie", "InfoLink", "CPIA", "中国光伏行业协会", "SEMI", "JEDEC",
    # --- Classic Physics / Math / CS Eponyms & Laws (suppresses Presidio/arXiv PERSON FP) ---
    "Shockley", "Queisser", "Shockley-Queisser", "William Shockley", "Hans Queisser",
    "Fermi", "Dirac", "Fermi-Dirac", "Enrico Fermi", "Paul Dirac",
    "Boltzmann", "Ludwig Boltzmann", "Maxwell", "James Clerk Maxwell",
    "Planck", "Max Planck", "Einstein", "Albert Einstein", "Bohr", "Niels Bohr",
    "Heisenberg", "Schrodinger", "Schrödinger", "Pauli", "Auger", "Pierre Auger",
    "Hall", "Snell", "Fresnel", "Rayleigh", "Kirchhoff", "Ohm", "Faraday", "Gauss",
    "Ampere", "Coulomb", "Laplace", "Fourier", "Euler", "Lagrange", "Hamilton", "Newton",
    "Carnot", "Kelvin", "Joule", "Watt", "Hertz", "Curie", "Bragg", "Raman", "Debye",
    "Lorentz", "Poynting", "Beer-Lambert", "Arrhenius", "Nernst", "Gibbs", "Helmholtz",
    "Poisson", "Markov", "Bayes", "Turing", "Alan Turing", "Shannon", "Claude Shannon",
    "Huffman", "Dijkstra", "Bellman", "Bellman-Ford", "Kalman", "Lyapunov", "Runge-Kutta",
    "Chebyshev", "Legendre", "Bessel", "Hilbert", "Banach", "von Neumann", "Knuth", "Lamport",
)

# Legal/corporate suffixes stripped only when checking exact core membership
_LEGAL_SUFFIX_RE = re.compile(
    r"(?:"
    r"股份有限公司|有限责任公司|技术有限公司|科技有限公司|集团有限公司|"
    r"新能源科技股份有限公司|太阳能科技股份有限公司|集成电路制造有限公司|"
    r"有限公司|集团股份有限公司|集团公司|控股有限公司|控股|集团|股份|公司|"
    r"\s+(?:inc\.?|corp\.?|corporation|ltd\.?|limited|llc|gmbh|ag|se|plc|holdings?|group|company|co\.?,?\s*ltd\.?)"
    r")$",
    re.IGNORECASE,
)

_TRAILING_PUNCT_RE = re.compile(r"^[\s「『\"'(（\[【]+|[\s」』\"')）\]】.,;:，。、；：]+$")

_PUBLIC_EXACT_SET: set[str] = set()
_PUBLIC_CORE_SET: set[str] = set()
_PUBLIC_TRIE = ahocorasick.Automaton()


def _init_public_entity_trie() -> None:
    seen_trie: set[str] = set()
    for raw in _PUBLIC_ENTITIES_RAW:
        norm = normalize_canonical(raw).strip()
        if not norm:
            continue
        low = norm.lower()
        _PUBLIC_EXACT_SET.add(low)
        stripped = _LEGAL_SUFFIX_RE.sub("", low).strip()
        if stripped and len(stripped) >= 2:
            _PUBLIC_CORE_SET.add(stripped)
        if low not in seen_trie:
            seen_trie.add(low)
            _PUBLIC_TRIE.add_word(low, (norm, len(low), low.isascii()))
    _PUBLIC_TRIE.make_automaton()


_init_public_entity_trie()


def _is_ascii_word_char(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch == "_"


def is_public_entity(name: str) -> bool:
    """Return True iff `name` refers to a known public company, research institute, or scientific eponym."""
    if not name:
        return False
    cleaned = _TRAILING_PUNCT_RE.sub("", normalize_canonical(name)).strip()
    if not cleaned:
        return False
    low = cleaned.lower()
    if low in _PUBLIC_EXACT_SET:
        return True
    # Strip trailing corporate/legal suffix once or twice (e.g. "晶科能源股份有限公司" -> "晶科能源")
    core = _LEGAL_SUFFIX_RE.sub("", low).strip()
    if core and core != low:
        if core in _PUBLIC_EXACT_SET or core in _PUBLIC_CORE_SET:
            return True
        core2 = _LEGAL_SUFFIX_RE.sub("", core).strip()
        if core2 and (core2 in _PUBLIC_EXACT_SET or core2 in _PUBLIC_CORE_SET):
            return True
    return False


def find_public_entities(text: str) -> list[tuple[int, int, str]]:
    """Find non-overlapping public entities in `text` via Aho-Corasick Trie (<0.1ms).

    Returns a sorted list of `(start, end, matched_text)` spans in the normalized text coordinate
    space (or exact original coordinates when `text` needs no canonical transformation).
    """
    if not text:
        return []
    low = normalize_canonical(text).lower()
    n = len(low)
    raw_matches: list[tuple[int, int, str]] = []
    for end_idx, (canon_name, key_len, is_ascii) in _PUBLIC_TRIE.iter(low):
        start_idx = end_idx - key_len + 1
        end_excl = end_idx + 1
        if is_ascii:
            if start_idx > 0 and _is_ascii_word_char(low[start_idx - 1]):
                continue
            if end_excl < n and _is_ascii_word_char(low[end_excl]):
                continue
        raw_matches.append((start_idx, end_excl, canon_name))

    if not raw_matches:
        return []

    # Longest span first, then earliest start
    raw_matches.sort(key=lambda m: (-(m[1] - m[0]), m[0]))
    occupied: list[tuple[int, int]] = []
    selected: list[tuple[int, int, str]] = []
    for s, e, label in raw_matches:
        if any(not (e <= os_ or s >= oe_) for os_, oe_ in occupied):
            continue
        occupied.append((s, e))
        selected.append((s, e, label))
    selected.sort(key=lambda x: x[0])
    return selected
