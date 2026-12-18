"""PrismGuard V4.0 Offline + Runtime-Extensible Public Entity Aho-Corasick Trie (<0.1ms).

Distinguishes well-known public companies (A-share / HK / US / EU listed tech, PV/new-energy,
semiconductor, internet, financial institutions), public universities/research labs,
standards/regulatory bodies, and classic eponymous physics/math/CS scientists from
private undisclosed enterprise customers — suppressing false positives on public annual
reports, zh.wikipedia, and arXiv while keeping 100% recall on private enterprise entities.

V4.0 Enhancements:
- Thread-safe runtime CRUD (`list_public_entities`, `add_public_entity`, `remove_public_entity`)
  backed by SQLite WAL persistence with atomic Aho-Corasick Trie rebuild.
- Country/region prefix stripping (`荷兰阿斯麦公司` -> `阿斯麦`) + legal suffix normalization.
- Expanded global & CN PV/semiconductor/tech/industrial public entity registry.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import ahocorasick

from app.config import DATA_DIR
from app.engine.normalizer import normalize_canonical


# Well-known public corporations, listed companies, regulators, research institutes, and
# classic scientific eponyms. NEVER include private KB customers or fictional test accounts.
_PUBLIC_ENTITIES_RAW: tuple[str, ...] = (
    # --- PV / New Energy / EV / Industrial Leaders (CN & Global) ---
    "晶科能源", "晶科能源股份有限公司", "晶科科技", "晶科储能", "晶科", "JinkoSolar", "Jinko Solar", "JinkoSolar Holding", "JinkoSolar Holding Co., Ltd.", "Jinko ESS",
    "隆基绿能", "隆基绿能科技股份有限公司", "隆基绿能科技", "隆基股份", "隆基乐叶", "隆基", "LONGi", "LONGi Green Energy",
    "宁德时代", "宁德时代新能源科技股份有限公司", "CATL",
    "比亚迪", "比亚迪股份有限公司", "比亚迪汽车", "BYD", "BYD Company",
    "华为", "华为技术有限公司", "华为数字能源", "华为数字能源技术有限公司", "华为云计算技术有限公司", "华为海思", "海思", "海思半导体", "Huawei", "Huawei Digital Power", "HiSilicon",
    "阳光电源", "阳光电源股份有限公司", "阳光新能源", "Sungrow", "Sungrow Power Supply",
    "通威", "通威股份", "通威股份有限公司", "通威集团", "通威太阳能", "通威新能源", "Tongwei",
    "晶澳", "晶澳科技", "晶澳太阳能", "晶澳太阳能科技", "晶澳太阳能科技股份有限公司", "JA Solar",
    "天合光能", "天合光能股份有限公司", "天合光能科技", "Trina Solar",
    "阿特斯", "阿特斯阳光电力集团股份有限公司", "阿特斯阳光电力", "阿特斯储能", "Canadian Solar",
    "TCL", "TCL科技", "TCL中环", "TCL中环新能源科技股份有限公司", "中环股份",
    "协鑫科技", "协鑫集成", "协鑫集团", "协鑫能科", "GCL",
    "东方日升", "东方日升新能源股份有限公司", "Risen Energy",
    "爱旭股份", "上海爱旭新能源股份有限公司", "Aiko Solar",
    "钧达股份", "海南钧达新能源科技股份有限公司",
    "大全能源", "大全新能源", "特变电工", "新特能源", "合盛硅业", "双良节能", "弘元绿能",
    "正泰新能", "正泰电器", "一道新能", "横店东磁", "亿晶光电", "中来股份", "林洋能源",
    "信义光能", "信义玻璃", "福莱特", "福莱特玻璃", "福莱特玻璃集团股份有限公司", "福斯特", "杭州福斯特应用材料股份有限公司",
    "迈为股份", "苏州迈为科技股份有限公司", "捷佳伟创", "深圳市捷佳伟创新能源装备股份有限公司",
    "奥特维", "高测股份", "帝尔激光", "拉普拉斯", "微导纳米", "帝科股份", "聚和材料", "中信博",
    "固德威", "固德威技术股份有限公司", "锦浪科技", "德业股份", "禾迈股份", "上能电气", "科华数据", "盛弘股份",
    "亿纬锂能", "惠州亿纬锂能股份有限公司", "国轩高科", "欣旺达", "中创新航", "恩捷股份",
    "瑞浦兰钧", "海辰储能", "派能科技", "鹏辉能源", "天赐材料", "新宙邦", "璞泰来", "贝特瑞",
    "杉杉股份", "容百科技", "当升科技", "湖南裕能", "德方纳米", "天齐锂业", "赣锋锂业", "盐湖股份", "华友钴业", "紫金矿业", "洛阳钼业",
    "先导智能", "汇川技术", "三一重工", "徐工机械", "中联重科", "中国中车", "福耀玻璃",
    "国家电网", "国家电网有限公司", "南方电网", "中国南方电网有限责任公司",
    "国家电投", "国家电力投资集团有限公司", "中国华能集团有限公司", "华能集团",
    "中国大唐集团有限公司", "中国华电集团有限公司", "国家能源集团", "国家能源投资集团有限责任公司",
    "三峡集团", "中国长江三峡集团有限公司", "中广核", "中国广核集团有限公司", "中核集团",
    "中石油", "中国石油天然气股份有限公司", "中石化", "中国石油化工股份有限公司", "中海油",
    "中国移动", "中国联通", "中国电信", "中国建筑", "中国中铁", "中国铁建", "中国交建",
    "First Solar", "Enphase Energy", "Enphase", "SolarEdge", "SolarEdge Technologies",
    "NextEra Energy", "Iberdrola", "Enel", "EDF", "RWE", "Orsted", "Vestas",
    "Shell", "BP", "ExxonMobil", "Chevron", "TotalEnergies", "Saudi Aramco", "沙特阿美",
    "LG Energy Solution", "LG新能源", "LG电子", "LG化学", "Panasonic", "松下", "Sony", "索尼",
    "Siemens", "西门子", "Siemens Energy", "西门子能源", "Schneider Electric", "施耐德电气", "施耐德",
    "ABB", "Bosch", "博世", "博世集团", "Honeywell", "霍尼韦尔", "General Electric", "GE Vernova",
    "BASF", "巴斯夫", "Bayer", "拜耳", "Wacker Chemie", "瓦克化学", "Alstom", "阿尔斯通", "Philips", "飞利浦",
    "Tesla", "Tesla Inc.", "特斯拉", "Rivian", "Lucid Motors",
    "蔚来", "蔚来汽车", "NIO", "小鹏汽车", "XPeng", "理想汽车", "Li Auto", "极氪", "零跑汽车", "小米汽车",
    "吉利汽车", "浙江吉利控股集团有限公司", "长城汽车", "长安汽车", "上汽集团", "广汽集团", "赛力斯", "奇瑞汽车", "一汽集团", "东风汽车", "北汽集团",
    "Toyota", "丰田", "丰田汽车", "Honda", "本田", "Nissan", "日产", "Hyundai", "现代汽车", "Kia", "起亚",
    "Volkswagen", "大众汽车", "BMW", "宝马", "Mercedes-Benz", "奔驰",
    "Ford", "福特", "General Motors", "通用汽车", "Boeing", "波音", "Airbus", "空客", "空客集团",
    # --- Semiconductors, Optics & EDA ---
    "台积电", "台积电公司", "台积公司", "台湾积体电路", "台湾积体电路制造股份有限公司", "台湾积体电路制造", "TSMC", "Taiwan Semiconductor", "Taiwan Semiconductor Manufacturing", "Taiwan Semiconductor Manufacturing Co.", "Taiwan Semiconductor Manufacturing Company",
    "中芯国际", "中芯国际公司", "中芯国际集成电路制造", "中芯国际集成电路制造有限公司", "SMIC", "Semiconductor Manufacturing International", "Semiconductor Manufacturing International Corporation",
    "华虹半导体", "华虹宏力", "北方华创", "中微公司", "中微半导体设备", "长鑫存储", "长江存储", "YMTC", "CXMT",
    "韦尔股份", "兆易创新", "紫光展锐", "紫光股份", "新华三", "寒武纪", "海光信息", "澜起科技", "中科曙光", "浪潮信息",
    "长电科技", "通富微电", "华天科技", "闻泰科技", "三安光电", "士兰微", "扬杰科技",
    "联发科", "联发科技股份有限公司", "MediaTek", "联电", "联华电子", "UMC",
    "日月光", "ASE Technology", "鸿海精密", "富士康", "Foxconn", "立讯精密", "歌尔股份", "蓝思科技", "工业富联",
    "ASML", "阿斯麦", "阿斯麦公司", "阿斯麦控股", "ASML Holding", "ASML Holding N.V.",
    "蔡司", "卡尔蔡司", "卡尔·蔡司", "Carl Zeiss", "Zeiss", "Carl Zeiss SMT",
    "尼康", "Nikon", "佳能", "Canon", "东芝", "Toshiba", "日立", "Hitachi", "三菱电机", "Mitsubishi Electric",
    "京瓷", "Kyocera", "村田制作所", "Murata", "信越化学", "Shin-Etsu", "SUMCO", "胜高", "爱德万测试", "Advantest", "富士胶片", "Fujifilm",
    "Applied Materials", "应用材料", "Lam Research", "泛林集团", "KLA", "科磊", "Tokyo Electron", "东京电子",
    "Intel", "英特尔", "英特尔公司", "Intel Corporation", "AMD", "超威半导体", "超威半导体公司", "Advanced Micro Devices",
    "NVIDIA", "NVIDIA Corporation", "英伟达", "英伟达公司", "辉达",
    "Qualcomm", "高通", "高通公司", "Broadcom", "博通", "博通公司", "Texas Instruments", "德州仪器", "德州仪器公司", "Marvell", "迈威尔", "Analog Devices", "亚德诺",
    "STMicroelectronics", "意法半导体", "Infineon", "英飞凌", "Infineon Technologies",
    "NXP", "NXP Semiconductors", "恩智浦", "Renesas", "瑞萨电子", "ON Semiconductor", "onsemi", "安森美", "Microchip", "微芯科技",
    "Samsung", "Samsung Electronics", "三星", "三星电子", "三星集团", "三星SDI", "SK Hynix", "SK海力士", "Micron", "Micron Technology", "美光科技",
    "ARM", "Arm Holdings", "Synopsys", "新思科技", "Cadence", "楷登电子", "GlobalFoundries", "格罗方德",
    "Western Digital", "西部数据", "Seagate", "希捷", "Supermicro", "超微电脑",
    # --- Internet / Cloud / AI / Consumer Tech ---
    "腾讯", "腾讯控股", "腾讯控股有限公司", "深圳市腾讯计算机系统有限公司", "Tencent", "Tencent Holdings",
    "阿里", "阿里巴巴", "阿里巴巴集团", "阿里巴巴集团控股有限公司", "阿里云", "蚂蚁集团", "Alibaba", "Alibaba Group", "Alibaba Cloud",
    "字节", "字节跳动", "北京字节跳动科技有限公司", "ByteDance", "TikTok",
    "百度", "北京百度网讯科技有限公司", "Baidu",
    "美团", "北京三快科技有限公司", "Meituan",
    "京东", "京东集团", "北京京东世纪贸易有限公司", "JD.com",
    "拼多多", "上海寻梦信息技术有限公司", "PDD Holdings",
    "网易", "网易公司", "NetEase", "快手", "哔哩哔哩", "Bilibili", "小红书", "携程", "滴滴", "滴滴出行", "顺丰", "顺丰控股",
    "小米", "小米集团", "小米科技有限责任公司", "Xiaomi", "荣耀", "OPPO", "vivo", "一加", "OnePlus", "传音控股",
    "大疆", "大疆创新", "DJI", "宇树科技", "金山办公", "用友网络",
    "联想", "联想集团", "联想集团有限公司", "Lenovo",
    "海康威视", "大华股份", "中兴通讯", "中兴通讯股份有限公司", "ZTE", "京东方", "京东方科技集团股份有限公司", "BOE",
    "科大讯飞", "科大讯飞股份有限公司", "iFlytek", "商汤科技", "SenseTime",
    "智谱AI", "智谱华章", "月之暗面", "Moonshot AI", "深度求索", "DeepSeek", "MiniMax",
    "诺基亚", "Nokia", "爱立信", "Ericsson", "软银", "SoftBank", "任天堂", "Nintendo",
    "苹果", "苹果公司", "苹果电脑", "苹果电脑公司", "Apple", "Apple Inc.", "Apple Computer", "Apple Computer, Inc.",
    "微软", "微软公司", "Microsoft", "Microsoft Corporation",
    "谷歌", "字母表", "Google", "Google LLC", "Alphabet", "Alphabet Inc.", "DeepMind", "Google DeepMind",
    "亚马逊", "Amazon", "Amazon.com", "AWS", "Amazon Web Services",
    "Meta", "Meta Platforms", "Facebook",
    "OpenAI", "Anthropic", "Mistral AI", "Cohere", "xAI", "Hugging Face", "Perplexity",
    "Oracle", "Oracle Corporation", "甲骨文", "IBM", "Cisco", "Cisco Systems", "思科", "SAP", "Salesforce",
    "HP", "惠普", "Dell", "戴尔", "Red Hat", "红帽", "VMware",
    "Adobe", "Netflix", "Uber", "Airbnb", "Spotify", "Shopify", "Stripe", "PayPal",
    "Databricks", "Snowflake", "Palantir", "Cloudflare", "Datadog", "Atlassian", "GitHub", "GitHub Actions", "GitLab",
    "Activision", "Activision Blizzard", "USPS",
    "MongoDB", "Elastic", "Confluent", "CrowdStrike", "Palo Alto Networks", "ServiceNow", "Workday", "Zoom", "Figma", "Canva", "Notion", "Vercel", "Supabase", "Linear",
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
    "IRS", "Internal Revenue Service", "FDIC", "FINRA", "SIPC", "SBA", "Small Business Administration",
    "Social Security Administration", "Medicare", "Medicaid", "U.S. Treasury", "S&P 500", "Dow Jones", "Russell 2000", "FTSE 100",
    "QuickBooks", "TurboTax", "Intuit", "Quicken", "Mint", "Xero", "FreshBooks", "H&R Block", "Credit Karma", "NerdWallet",
    "Fidelity", "Fidelity Investments", "Charles Schwab", "Schwab", "Robinhood", "E*TRADE", "Merrill Lynch", "TD Ameritrade", "Interactive Brokers",
    "Ally Bank", "Capital One", "Chase", "American Express", "Amex", "Visa", "Mastercard", "Discover", "Venmo", "Zelle", "Cash App", "Coinbase",
    "Equifax", "Experian", "TransUnion", "FICO",
    "港交所", "香港交易所", "香港联合交易所", "上交所", "上海证券交易所", "深交所", "深圳证券交易所", "纳斯达克", "纽交所", "纽约证券交易所", "NASDAQ", "NYSE", "HKEX",
    "工商银行", "中国工商银行", "建设银行", "中国建设银行", "农业银行", "中国农业银行",
    "中国银行", "交通银行", "招商银行", "中信证券", "中金公司", "华泰证券", "国泰君安",
    "中国平安", "平安集团", "中国人寿", "中国太平洋保险",
    "贵州茅台", "五粮液", "美的集团", "美的", "格力电器", "格力", "海尔智家", "海尔", "海信", "伊利股份", "海天味业",
    "药明康德", "恒瑞医药", "迈瑞医疗", "联影医疗", "百济神州", "信达生物", "君实生物", "复星医药", "云南白药", "片仔癀",
    "Pfizer", "辉瑞", "Novartis", "诺华", "Roche", "罗氏", "Eli Lilly", "礼来",
    "Novo Nordisk", "诺和诺德", "AstraZeneca", "阿斯利康", "Johnson & Johnson", "强生", "Merck", "默沙东", "默克", "Sanofi", "赛诺菲", "GSK", "葛兰素史克",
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
    "Warren Buffett", "Charlie Munger", "Benjamin Graham", "Peter Lynch", "John Bogle", "Elon Musk",
)

# Legal/corporate suffixes stripped only when checking exact core membership
_LEGAL_SUFFIX_RE = re.compile(
    r"(?:"
    r"股份有限公司|有限责任公司|技术有限公司|科技有限公司|集团有限公司|"
    r"新能源科技股份有限公司|太阳能科技股份有限公司|集成电路制造有限公司|"
    r"有限公司|集团股份有限公司|集团公司|控股有限公司|控股|集团|股份|公司|"
    r"\s+(?:inc\.?|corp\.?|corporation|ltd\.?|limited|llc|gmbh|ag|se|plc|n\.v\.|holdings?|group|company|co\.?,?\s*ltd\.?)"
    r")$",
    re.IGNORECASE,
)

# Leading country/region prefixes stripped before public entity core lookup
_COUNTRY_PREFIX_RE = re.compile(
    r"^(?:荷兰|德国|美国|日本|韩国|中国|台湾|英国|法国|瑞士|瑞典|芬兰|以色列|加拿大|澳大利亚|印度|新加坡|意大利|西班牙|比利时|挪威|丹麦|爱尔兰|中国台湾|中国香港)+"
)

_TRAILING_PUNCT_RE = re.compile(r"^[\s「『\"'(（\[【]+|[\s」』\"')）\]】.,;:，。、；：]+$")


@dataclass(frozen=True)
class _PublicEntityState:
    exact_set: frozenset[str]
    core_set: frozenset[str]
    trie: ahocorasick.Automaton
    ordered_entities: tuple[str, ...]
    custom_entities: frozenset[str]
    removed_builtins: frozenset[str]


_LOCK = threading.RLock()
_DB_PATH: Path | None = None
_DB_VERSION: int = 0
_LAST_DB_SYNC: float = 0.0
_SYNC_INTERVAL_SEC = 0.25
_CUSTOM_ENTITIES: dict[str, str] = {}  # low -> canonical display
_REMOVED_BUILTINS: set[str] = set()  # low
_STATE: _PublicEntityState | None = None

_BUILTIN_CANON_MAP: dict[str, str] = {}
for _raw in _PUBLIC_ENTITIES_RAW:
    _norm = normalize_canonical(_raw).strip()
    if _norm and _norm.lower() not in _BUILTIN_CANON_MAP:
        _BUILTIN_CANON_MAP[_norm.lower()] = _norm


def _resolve_default_db_path() -> Path | None:
    env_p = os.environ.get("PRISM_PUBLIC_ENTITIES_DB_PATH", "").strip()
    if env_p.lower() in {"none", "memory", ":memory:"}:
        return None
    if env_p:
        return Path(env_p)
    return DATA_DIR / "prismguard_public_entities.db"


def _connect_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def _rebuild_state_locked() -> _PublicEntityState:
    global _STATE
    exact: set[str] = set()
    core: set[str] = set()
    trie = ahocorasick.Automaton()
    ordered: list[str] = []
    seen_trie: set[str] = set()

    combined: list[tuple[str, str]] = []
    for low, disp in _BUILTIN_CANON_MAP.items():
        if low not in _REMOVED_BUILTINS:
            combined.append((low, disp))
    for low, disp in sorted(_CUSTOM_ENTITIES.items()):
        if low not in _BUILTIN_CANON_MAP or low in _REMOVED_BUILTINS:
            combined.append((low, disp))

    for low, disp in combined:
        if not low:
            continue
        exact.add(low)
        stripped = _LEGAL_SUFFIX_RE.sub("", low).strip()
        if stripped and len(stripped) >= 2:
            core.add(stripped)
        if low not in seen_trie:
            seen_trie.add(low)
            ordered.append(disp)
            trie.add_word(low, (disp, len(low), low.isascii()))

    if seen_trie:
        trie.make_automaton()

    _STATE = _PublicEntityState(
        exact_set=frozenset(exact),
        core_set=frozenset(core),
        trie=trie,
        ordered_entities=tuple(ordered),
        custom_entities=frozenset(_CUSTOM_ENTITIES.values()),
        removed_builtins=frozenset(_REMOVED_BUILTINS),
    )
    return _STATE


def _init_db_locked(db_path: Path | None) -> None:
    global _DB_PATH, _DB_VERSION, _LAST_DB_SYNC
    _DB_PATH = db_path
    _CUSTOM_ENTITIES.clear()
    _REMOVED_BUILTINS.clear()
    _DB_VERSION = 0
    if _DB_PATH is None:
        _rebuild_state_locked()
        return
    try:
        _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        with closing(_connect_db(_DB_PATH)) as conn:
            cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
            if not cur_jm or str(cur_jm[0]).lower() != "wal":
                conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS public_entity_overrides (
                    key_lower TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    op TEXT NOT NULL CHECK (op IN ('add', 'remove')),
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS public_entity_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.execute("INSERT OR IGNORE INTO public_entity_meta (id, version) VALUES (1, 1)")
            conn.commit()
            _load_overrides_from_conn_locked(conn)
    except Exception:
        # Gracefully fall back to in-memory runtime allowlist if filesystem is read-only
        _DB_PATH = None
        _rebuild_state_locked()
    _LAST_DB_SYNC = time.monotonic()


def _load_overrides_from_conn_locked(conn: sqlite3.Connection) -> None:
    global _DB_VERSION
    vrow = conn.execute("SELECT version FROM public_entity_meta WHERE id = 1").fetchone()
    db_ver = int(vrow[0]) if vrow else 1
    rows = conn.execute(
        "SELECT key_lower, display_name, op FROM public_entity_overrides ORDER BY updated_at ASC"
    ).fetchall()
    _CUSTOM_ENTITIES.clear()
    _REMOVED_BUILTINS.clear()
    for key_low, disp, op in rows:
        if op == "add":
            _CUSTOM_ENTITIES[str(key_low)] = str(disp)
            _REMOVED_BUILTINS.discard(str(key_low))
        elif op == "remove":
            _REMOVED_BUILTINS.add(str(key_low))
            _CUSTOM_ENTITIES.pop(str(key_low), None)
    _DB_VERSION = db_ver
    _rebuild_state_locked()


def _sync_from_db_if_needed(*, force: bool = False) -> _PublicEntityState:
    global _LAST_DB_SYNC
    st = _STATE
    if _DB_PATH is None:
        assert st is not None
        return st
    now = time.monotonic()
    if not force and st is not None and (now - _LAST_DB_SYNC) < _SYNC_INTERVAL_SEC:
        return st
    with _LOCK:
        now = time.monotonic()
        if not force and _STATE is not None and (now - _LAST_DB_SYNC) < _SYNC_INTERVAL_SEC:
            return _STATE
        _LAST_DB_SYNC = now
        if _DB_PATH is not None:
            try:
                with closing(_connect_db(_DB_PATH)) as conn:
                    vrow = conn.execute("SELECT version FROM public_entity_meta WHERE id = 1").fetchone()
                    db_ver = int(vrow[0]) if vrow else 1
                    if force or db_ver > _DB_VERSION or _STATE is None:
                        _load_overrides_from_conn_locked(conn)
            except Exception:
                pass
        assert _STATE is not None
        return _STATE


def configure_public_entities_db(db_path: Path | str | None) -> None:
    """Re-bind the runtime public entity allowlist store (primarily for isolated unit tests)."""
    with _LOCK:
        _init_db_locked(Path(db_path) if db_path is not None else None)


def list_public_entities(*, custom_only: bool = False) -> list[str]:
    """Return sorted active public entities (builtin + runtime custom, or custom-only)."""
    st = _sync_from_db_if_needed(force=True)
    if custom_only:
        return sorted(st.custom_entities)
    return list(st.ordered_entities)


def get_public_entities_metadata() -> dict[str, object]:
    """Return structured public entity counts and custom additions for admin APIs."""
    st = _sync_from_db_if_needed(force=True)
    return {
        "total": len(st.ordered_entities),
        "builtin_count": len(_BUILTIN_CANON_MAP) - len(st.removed_builtins),
        "custom_count": len(st.custom_entities),
        "custom_entities": sorted(st.custom_entities),
        "entities": list(st.ordered_entities),
    }


def add_public_entity(name: str) -> bool:
    """Add a public entity to the runtime allowlist (persisted to SQLite WAL + atomic Trie rebuild).

    Returns True if newly added (or re-enabled), False if already active.
    """
    global _DB_VERSION, _LAST_DB_SYNC
    cleaned = _TRAILING_PUNCT_RE.sub("", normalize_canonical(name or "")).strip()
    if not cleaned:
        raise ValueError("Public entity name cannot be empty")
    low = cleaned.lower()

    with _LOCK:
        st = _sync_from_db_if_needed(force=True)
        already_active = (low in st.exact_set) and (low not in _REMOVED_BUILTINS)
        if already_active:
            return False

        _REMOVED_BUILTINS.discard(low)
        if low not in _BUILTIN_CANON_MAP:
            _CUSTOM_ENTITIES[low] = cleaned

        if _DB_PATH is not None:
            try:
                now = time.time()
                with closing(_connect_db(_DB_PATH)) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    if low in _BUILTIN_CANON_MAP:
                        conn.execute("DELETE FROM public_entity_overrides WHERE key_lower = ?", (low,))
                    else:
                        conn.execute(
                            """
                            INSERT INTO public_entity_overrides (key_lower, display_name, op, updated_at)
                            VALUES (?, ?, 'add', ?)
                            ON CONFLICT(key_lower) DO UPDATE SET
                                display_name = excluded.display_name,
                                op = 'add',
                                updated_at = excluded.updated_at
                            """,
                            (low, cleaned, now),
                        )
                    conn.execute("UPDATE public_entity_meta SET version = version + 1 WHERE id = 1")
                    vrow = conn.execute("SELECT version FROM public_entity_meta WHERE id = 1").fetchone()
                    conn.commit()
                    if vrow:
                        _DB_VERSION = int(vrow[0])
            except Exception:
                pass

        _rebuild_state_locked()
        _LAST_DB_SYNC = time.monotonic()
        return True


def remove_public_entity(name: str) -> bool:
    """Remove a public entity from the runtime allowlist (persisted to SQLite WAL + atomic Trie rebuild).

    Returns True if an active entity was removed, False if not found.
    """
    global _DB_VERSION, _LAST_DB_SYNC
    cleaned = _TRAILING_PUNCT_RE.sub("", normalize_canonical(name or "")).strip()
    if not cleaned:
        return False
    low = cleaned.lower()

    with _LOCK:
        st = _sync_from_db_if_needed(force=True)
        if low not in st.exact_set:
            return False

        is_builtin = low in _BUILTIN_CANON_MAP
        _CUSTOM_ENTITIES.pop(low, None)
        if is_builtin:
            _REMOVED_BUILTINS.add(low)

        if _DB_PATH is not None:
            try:
                now = time.time()
                with closing(_connect_db(_DB_PATH)) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    if is_builtin:
                        conn.execute(
                            """
                            INSERT INTO public_entity_overrides (key_lower, display_name, op, updated_at)
                            VALUES (?, ?, 'remove', ?)
                            ON CONFLICT(key_lower) DO UPDATE SET
                                op = 'remove',
                                updated_at = excluded.updated_at
                            """,
                            (low, cleaned, now),
                        )
                    else:
                        conn.execute("DELETE FROM public_entity_overrides WHERE key_lower = ?", (low,))
                    conn.execute("UPDATE public_entity_meta SET version = version + 1 WHERE id = 1")
                    vrow = conn.execute("SELECT version FROM public_entity_meta WHERE id = 1").fetchone()
                    conn.commit()
                    if vrow:
                        _DB_VERSION = int(vrow[0])
            except Exception:
                pass

        _rebuild_state_locked()
        _LAST_DB_SYNC = time.monotonic()
        return True


with _LOCK:
    _init_db_locked(_resolve_default_db_path())


def _is_ascii_word_char(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch == "_"


def _matches_public_sets(cand_low: str, exact_set: frozenset[str], core_set: frozenset[str]) -> bool:
    if not cand_low:
        return False
    if cand_low in exact_set:
        return True
    core = _LEGAL_SUFFIX_RE.sub("", cand_low).strip()
    if core and core != cand_low:
        if core in exact_set or core in core_set:
            return True
        core2 = _LEGAL_SUFFIX_RE.sub("", core).strip()
        if core2 and (core2 in exact_set or core2 in core_set):
            return True
    return False


def is_public_entity(name: str) -> bool:
    """Return True iff `name` refers to a known public company, research institute, or scientific eponym."""
    if not name:
        return False
    cleaned = _TRAILING_PUNCT_RE.sub("", normalize_canonical(name)).strip()
    if not cleaned:
        return False
    st = _sync_from_db_if_needed()
    low = cleaned.lower()
    if _matches_public_sets(low, st.exact_set, st.core_set):
        return True
    # V4.0: Strip leading country/region prefix (e.g. `荷兰阿斯麦公司` -> `阿斯麦公司` -> `阿斯麦`)
    no_country = _COUNTRY_PREFIX_RE.sub("", low).strip()
    if no_country and no_country != low and len(no_country) >= 2:
        if _matches_public_sets(no_country, st.exact_set, st.core_set):
            return True
    return False


def find_public_entities(text: str) -> list[tuple[int, int, str]]:
    """Find non-overlapping public entities in `text` via Aho-Corasick Trie (<0.1ms).

    Returns a sorted list of `(start, end, matched_text)` spans in the normalized text coordinate
    space (or exact original coordinates when `text` needs no canonical transformation).
    """
    if not text:
        return []
    st = _sync_from_db_if_needed()
    if not st.ordered_entities:
        return []
    low = normalize_canonical(text).lower()
    n = len(low)
    raw_matches: list[tuple[int, int, str]] = []
    for end_idx, (canon_name, key_len, is_ascii) in st.trie.iter(low):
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
