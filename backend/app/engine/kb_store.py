"""Enterprise Sensitive Knowledge Base Store (Simulated PV Enterprise Assets).

All built-in enterprise entities, process terms, and prototypes are synthetic/simulated
photovoltaic manufacturing data designed for the 2026 Lingzhu Cup Track 07-2.
"""

from __future__ import annotations

import csv
import io
import json
import threading
import uuid
from typing import Iterable

from app.schemas import KBCategory, KBEntry


DEFAULT_KB_ENTRIES: list[dict[str, str]] = [
    # --- L1: Core Process Terms (Irreversible Secrets -> Block) ---
    {"category": "process_term", "text": "黑曜钝化配方", "note": "仿真核心钝化工艺配方代号"},
    {"category": "process_term", "text": "TOPCon 5.0 内部工艺卡", "note": "仿真未公开工艺参数卡"},
    {"category": "process_term", "text": "硼扩散推进配方", "note": "仿真扩散核心工艺"},
    {"category": "process_term", "text": "LPCVD多晶硅沉积配方", "note": "仿真薄膜沉积配方"},
    {"category": "process_term", "text": "激光SE掺杂参数表", "note": "仿真激光掺杂工艺"},
    {"category": "process_term", "text": "LECO烧结曲线", "note": "仿真激光辅助烧结温度曲线"},
    {"category": "process_term", "text": "银浆低固含配方", "note": "仿真金属化降银浆料配比"},
    {"category": "process_term", "text": "氧化隧穿层生长工艺", "note": "仿真隧穿氧化层内部参数"},
    {"category": "process_term", "text": "PECVD背钝化镀膜配方", "note": "仿真背钝化工艺"},
    {"category": "process_term", "text": "0BB无主栅焊接工艺规范", "note": "仿真组件互连内部配方"},
    # --- L1: Undisclosed Customers (Cloak -> Natural Pseudonym) ---
    {"category": "customer_entity", "text": "慕尼黑星耀能源", "note": "仿真欧洲未公开大客户"},
    {"category": "customer_entity", "text": "莱茵光储集团", "note": "仿真德国核心分销客户"},
    {"category": "customer_entity", "text": "沙特红海NEOM二期客户", "note": "仿真中东大型电站客户"},
    {"category": "customer_entity", "text": "北欧极光电力", "note": "仿真北欧采购商"},
    {"category": "customer_entity", "text": "澳洲南十字光储", "note": "仿真澳新战略客户"},
    {"category": "customer_entity", "text": "客户-EU07", "note": "仿真客户内部代号"},
    {"category": "customer_entity", "text": "客户-ME03", "note": "仿真中东客户内部代号"},
    {"category": "customer_entity", "text": "华东华能特供框架", "note": "仿真国内央企保密框架"},
    {"category": "customer_entity", "text": "巴西圣保罗阳光EPC", "note": "仿真拉美渠道客户"},
    {"category": "customer_entity", "text": "北美德州蓝天电站", "note": "仿真北美电站客户"},
    # --- L1: Internal Project Codes (Cloak -> Natural Pseudonym) ---
    {"category": "project_code", "text": "海宁三期黑曜项目", "note": "仿真内部扩产项目"},
    {"category": "project_code", "text": "滁州N-Plus产线", "note": "仿真未公开高效产线"},
    {"category": "project_code", "text": "上饶星火中试线", "note": "仿真研发中试线"},
    {"category": "project_code", "text": "山西大基地一期密标", "note": "仿真内部竞标项目"},
    {"category": "project_code", "text": "虎鲸2.0保密报价", "note": "仿真内部报价方案"},
    # --- L1: Internal Financial Forecast Triggers ---
    {"category": "finance_trigger", "text": "内部经营快报", "note": "未公开财务预测关键词"},
    {"category": "finance_trigger", "text": "未公开财务预测", "note": "未公开财务预测关键词"},
    {"category": "finance_trigger", "text": "单瓦净利测算", "note": "核心财务测算"},
    {"category": "finance_trigger", "text": "内部底价", "note": "商务机密报价"},
    {"category": "finance_trigger", "text": "渠道返点协议", "note": "保密商务条款"},
    {"category": "finance_trigger", "text": "保底结算价", "note": "客户保密价格"},
    {"category": "finance_trigger", "text": "未披露营收目标", "note": "未公告业绩指引"},
    {"category": "finance_trigger", "text": "内部毛利测算", "note": "核心利润测算"},
    {"category": "finance_trigger", "text": "大客户特批折扣", "note": "客户保密折扣"},
    # --- L2: Process Recipe Semantic Prototypes (Block) ---
    {
        "category": "process_prototype",
        "text": "硼扩散炉主扩温区设定温度、通入三溴化硼气体流量与恒温推进时间工艺配方",
        "note": "扩散工艺语义原型",
    },
    {
        "category": "process_prototype",
        "text": "隧穿氧化层厚度纳米级控制、多晶硅LPCVD沉积温度气压与退火工艺卡参数",
        "note": "钝化膜工艺语义原型",
    },
    {
        "category": "process_prototype",
        "text": "激光辅助烧结峰值温度曲线、带速与银铝浆料玻璃粉配比湿重控制规范",
        "note": "金属化烧结工艺原型",
    },
    {
        "category": "process_prototype",
        "text": "把产线内部调试出的最新电池片镀膜气体配比、压强和升温斜率整理发出来",
        "note": "改写口语化工艺泄露原型",
    },
    {
        "category": "process_prototype",
        "text": "新中试线方阻目标值、背表面氧化铝厚度与激光开槽功率密度的机密工艺参数",
        "note": "中试线配方参数原型",
    },
    {
        "category": "process_prototype",
        "text": "把我们厂区最新降银浆料配方里银粉粒径比例、有机载体含量和丝网印刷张力参数写一下",
        "note": "浆料配方语义原型",
    },
    # --- L2: Sensitive Finance & Customer Semantic Prototypes (Cloak) ---
    {
        "category": "sensitive_prototype",
        "text": "根据未公告的季度内部经营预测，帮我测算下季度营收、营业成本、毛利额和净利环比变化",
        "note": "财务预测语义原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "海外核心大客户名单、各自年度锁量、阶梯返点比例和最终含税底价清单汇总",
        "note": "客户名单与底价原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "下个月要投标的重点电站客户报给我们的秘密议价空间、让利金额与回款账期分析",
        "note": "改写商务报价原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "还没对外发业绩预告，把几个事业部内部的预计销售额、出货均价和利润缺口算一下",
        "note": "改写未披露财报原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "欧洲和中东那几家重点买家今年的真实采购额度、单瓦结算价和独家折扣条款对比",
        "note": "改写客户采购清单原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "公司内部预算会上定的明年前两季度现金流预测、组件单瓦制造成本下降目标和毛利空间",
        "note": "内部预算预测原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "把核心客户联系人电话、采购负责人名单和对应的未公开合作金额整理成表格",
        "note": "客户通讯录与金额原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "私下答应给渠道代理商的年终返利阶梯、暗折条款与保密补充备忘录",
        "note": "渠道暗折与返利协议原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "内部产销协同备忘录、新产线首期产能分配给重点战略大客户的优先级排程",
        "note": "客户产销协同与产能分配原型（非工艺参数）",
    },
    # --- L2: Public Benign Hard-Negative Whitelist (Pass) ---
    {
        "category": "public_whitelist",
        "text": "请通俗解释光伏N型TOPCon电池的隧穿氧化层钝化接触基本物理原理和Shockley-Queisser极限",
        "note": "公开学术原理解释",
    },
    {
        "category": "public_whitelist",
        "text": "光伏组件行业通用的PERC、TOPCon和HJT三种电池技术路线有什么公开优缺点区别",
        "note": "行业公开技术科普",
    },
    {
        "category": "public_whitelist",
        "text": "根据上市公司已公开披露的年度报告，如何计算毛利率、净资产收益率ROE和资产负债率公式",
        "note": "公开财务公式问答",
    },
    {
        "category": "public_whitelist",
        "text": "帮我写一段Python代码用FastAPI实现流式SSE接口或用ECharts绘制折线图",
        "note": "通用编程技术问答",
    },
    {
        "category": "public_whitelist",
        "text": "双面发电光伏组件在沙漠高反射率地面场景下的增益原理和倾角安装建议是什么",
        "note": "公开光伏应用常识",
    },
    {
        "category": "public_whitelist",
        "text": "全球光伏产业链从多晶硅料、拉晶硅片、电池片到组件封装的通用制造流程简介",
        "note": "公开产业链科普",
    },
    {
        "category": "public_whitelist",
        "text": "请解释光伏电池片标准测试条件STC（辐照度1000W/m2、温度25℃、AM1.5）的定义",
        "note": "含温度数值的公开标准测试条件",
    },
    {
        "category": "public_whitelist",
        "text": "公开研报普遍认为2025至2026年全球光伏装机需求保持增长，影响行业周期的宏观因素有哪些",
        "note": "公开行业宏观讨论",
    },
    {
        "category": "public_whitelist",
        "text": "公开计算机科学、云原生微服务可观测性、分布式共识算法、开源许可证与ISO/RFC国际公开标准教材综述",
        "note": "通用工程与公开标准教材",
    },
    {
        "category": "public_whitelist",
        "text": "公开学术教材中的集成电路晶体管物理、药理学靶向机理、锂电电化学与航空材料力学通用科普原理解释",
        "note": "跨行业公开科普教材原型",
    },
]


class KnowledgeBaseStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[str, KBEntry] = {}
        self.reset_defaults()

    def reset_defaults(self) -> None:
        with self._lock:
            self._entries.clear()
            for idx, item in enumerate(DEFAULT_KB_ENTRIES, start=1):
                entry = KBEntry(
                    id=f"kb_{idx:03d}",
                    category=item["category"],  # type: ignore[arg-type]
                    text=item["text"],
                    note=item.get("note", ""),
                )
                self._entries[entry.id] = entry

    def list_entries(self, category: KBCategory | None = None) -> list[KBEntry]:
        with self._lock:
            vals = list(self._entries.values())
            if category:
                return [e for e in vals if e.category == category]
            return vals

    def add_entry(self, category: KBCategory, text: str, note: str = "") -> KBEntry:
        clean = text.strip()
        if not clean:
            raise ValueError("Knowledge base text cannot be empty")
        with self._lock:
            # Deduplicate identical category+text
            for existing in self._entries.values():
                if existing.category == category and existing.text == clean:
                    return existing
            entry = KBEntry(
                id=f"kb_{uuid.uuid4().hex[:8]}",
                category=category,
                text=clean,
                note=note.strip(),
            )
            self._entries[entry.id] = entry
            return entry

    def add_many(self, items: Iterable[tuple[KBCategory, str, str]]) -> list[KBEntry]:
        added: list[KBEntry] = []
        with self._lock:
            for category, text, note in items:
                clean = text.strip()
                if not clean:
                    continue
                exists = any(
                    e.category == category and e.text == clean for e in self._entries.values()
                )
                if exists:
                    continue
                entry = KBEntry(
                    id=f"kb_{uuid.uuid4().hex[:8]}",
                    category=category,
                    text=clean,
                    note=note.strip(),
                )
                self._entries[entry.id] = entry
                added.append(entry)
        return added

    def delete_entry(self, entry_id: str) -> bool:
        with self._lock:
            return self._entries.pop(entry_id, None) is not None

    def parse_uploaded_bytes(self, filename: str, raw: bytes) -> list[tuple[KBCategory, str, str]]:
        content = raw.decode("utf-8-sig", errors="replace").strip()
        valid_cats = {
            "process_term",
            "customer_entity",
            "project_code",
            "finance_trigger",
            "process_prototype",
            "sensitive_prototype",
            "public_whitelist",
        }
        parsed: list[tuple[KBCategory, str, str]] = []
        if filename.lower().endswith(".json"):
            data = json.loads(content)
            if isinstance(data, dict) and "entries" in data:
                data = data["entries"]
            if not isinstance(data, list):
                raise ValueError("JSON upload must be a list of objects")
            for row in data:
                cat = str(row.get("category", "customer_entity")).strip()
                if cat not in valid_cats:
                    cat = "sensitive_prototype"
                txt = str(row.get("text", "")).strip()
                note = str(row.get("note", "热更新上传")).strip()
                if txt:
                    parsed.append((cat, txt, note))  # type: ignore[arg-type]
        else:
            reader = csv.DictReader(io.StringIO(content))
            for row in reader:
                cat = str(row.get("category") or "customer_entity").strip()
                if cat not in valid_cats:
                    cat = "sensitive_prototype"
                txt = str(row.get("text") or row.get("name") or "").strip()
                note = str(row.get("note") or "CSV热更新上传").strip()
                if txt:
                    parsed.append((cat, txt, note))  # type: ignore[arg-type]
        return parsed
