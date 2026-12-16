"""Enterprise Sensitive Knowledge Base Store (SQLite WAL Persistent + Multi-Worker Versioned Hot-Reload).

All built-in enterprise entities, process terms, and prototypes are synthetic/simulated
photovoltaic manufacturing data designed for the 2026 Lingzhu Cup Track 07-2.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import random
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Iterable, TypeVar

from app.schemas import KBCategory, KBEntry

_T = TypeVar("_T")


def _is_sqlite_locked_error(exc: BaseException) -> bool:
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _in_running_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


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
    {
        "category": "process_prototype",
        "text": "把产线内部单晶炉拉晶热场梯度、石英坩埚复投拉速、晶转埚转和间隙氧电阻率工艺卡参数整理发出来",
        "note": "单晶硅拉晶与晶体生长工艺原型",
    },
    {
        "category": "process_prototype",
        "text": "把车间内部钨丝金刚线多线切片机线径线速、走线张力和硅片TTV翘曲度工艺规范参数整理发出来",
        "note": "钨丝金刚线切片工艺原型",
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
    {
        "category": "sensitive_prototype",
        "text": "绝密并购与战略重组方案：秘密收购目标公司计划、裁撤研发部门与核心业务线人员优化名单",
        "note": "企业绝密并购与裁撤重组原型",
    },
    {
        "category": "sensitive_prototype",
        "text": "垂直一体化基地非硅转换成本BOM拆分、硅料批次UFLPA溯源审计清单、海外合资基地双反税率原产地核算及大客户PPA长单保底供货价",
        "note": "光伏全球化垂直一体化供应链与合规财务原型",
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
        "text": "公开学术教材中的集成电路晶体管物理、药理学靶向机理、药剂学冻干干燥原理、材料热处理与合金基础知识、锂电电化学与航空材料力学通用科普原理解释",
        "note": "跨行业公开科普教材原型",
    },
    {
        "category": "public_whitelist",
        "text": "半导体薄膜沉积工艺公开教材课程：化学气相沉积LPCVD与PECVD的工艺温度区间、台阶覆盖率、薄膜致密性与成膜基本原理对比",
        "note": "半导体薄膜沉积公开教材原型",
    },
    {
        "category": "public_whitelist",
        "text": "公开百科词条与上市公司简介：某跨国科技股份有限公司创立于某年、总部位于某市，在港交所、上交所或纳斯达克上市，主营产品、晶圆代工、消费电子、软件或新能源业务与公开市值历程介绍",
        "note": "上市公司公开百科词条原型",
    },
    {
        "category": "public_whitelist",
        "text": "直拉法Czochralski单晶硅生长基本物理原理、间隙氧与位错对少子寿命影响的教科书科普、光伏行业N型硅片薄片化主流厚度与钨丝金刚线降低切缝损耗和硅耗的公开趋势，以及上市光伏企业Tiger Neo组件功率与ISFH认证效率世界纪录公开白皮书介绍",
        "note": "单晶硅物理科普、薄片化行业常识与光伏公开白皮书原型",
    },
]


def _chmod_owner_only(path: Path) -> None:
    try:
        if path.exists():
            os.chmod(path, 0o600)
    except OSError:
        pass


class KnowledgeBaseStore:
    def __init__(self, db_path: Path | str | None = None) -> None:
        self._lock = threading.RLock()
        self._db_path: Path | None = Path(db_path) if db_path is not None else None
        self._conn: sqlite3.Connection | None = None
        self._entries: dict[str, KBEntry] = {}
        self._version: int = 1
        self._cached_db_version: int = -1

        if self._db_path is not None:
            self._init_sqlite()
        else:
            self.reset_defaults()

    def _init_sqlite(self) -> None:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        max_attempts = 8
        last_exc: Exception | None = None

        for attempt in range(max_attempts):
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(
                    str(self._db_path),
                    timeout=10.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
                # Set busy_timeout BEFORE switching journal_mode=WAL so concurrent cold-start workers wait cleanly
                conn.execute("PRAGMA busy_timeout=10000")
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS kb_entries (
                        id TEXT PRIMARY KEY,
                        category TEXT NOT NULL,
                        text TEXT NOT NULL,
                        note TEXT NOT NULL DEFAULT '',
                        created_order INTEGER NOT NULL DEFAULT 0,
                        UNIQUE(category, text)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS kb_meta (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        version INTEGER NOT NULL DEFAULT 1,
                        initialized INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                _chmod_owner_only(self._db_path)

                # Race-safe one-time seeding across concurrent OS workers
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT OR IGNORE INTO kb_meta (id, version, initialized) VALUES (1, 1, 0)")
                row = conn.execute("SELECT version, initialized FROM kb_meta WHERE id = 1").fetchone()
                initialized = int(row[1]) if row else 0
                cnt_row = conn.execute("SELECT COUNT(*) FROM kb_entries").fetchone()
                count = int(cnt_row[0]) if cnt_row else 0
                if initialized == 0 and count == 0:
                    for idx, item in enumerate(DEFAULT_KB_ENTRIES, start=1):
                        conn.execute(
                            "INSERT OR IGNORE INTO kb_entries (id, category, text, note, created_order) VALUES (?, ?, ?, ?, ?)",
                            (f"kb_{idx:03d}", item["category"], item["text"], item.get("note", ""), idx),
                        )
                    conn.execute("UPDATE kb_meta SET initialized = 1 WHERE id = 1")
                elif initialized == 0:
                    conn.execute("UPDATE kb_meta SET initialized = 1 WHERE id = 1")
                conn.execute("COMMIT")

                self._conn = conn
                self._sync_from_db_locked(force=True)
                return
            except sqlite3.OperationalError as exc:
                if conn is not None:
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    try:
                        conn.close()
                    except Exception:
                        pass
                if _is_sqlite_locked_error(exc) and attempt + 1 < max_attempts:
                    last_exc = exc
                    time.sleep(min(0.4, 0.03 * (2**attempt)) + random.uniform(0.0, 0.02))
                    continue
                raise
            except Exception:
                if conn is not None:
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    try:
                        conn.close()
                    except Exception:
                        pass
                raise

        if last_exc is not None:
            raise last_exc

    def _run_tx_locked(self, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        assert self._conn is not None
        max_attempts = 6
        for attempt in range(max_attempts):
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                res = fn(self._conn)
                self._conn.execute("COMMIT")
                return res
            except sqlite3.OperationalError as exc:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                except Exception:
                    pass
                if _is_sqlite_locked_error(exc) and attempt + 1 < max_attempts:
                    time.sleep(min(0.4, 0.03 * (2**attempt)) + random.uniform(0.0, 0.02))
                    continue
                raise
            except Exception:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        raise sqlite3.OperationalError("database is locked after retries")

    def _sync_from_db_locked(self, *, force: bool = False) -> int:
        if self._conn is None:
            return self._version
        in_loop = _in_running_event_loop()
        for attempt in range(5):
            try:
                row = self._conn.execute("SELECT version FROM kb_meta WHERE id = 1").fetchone()
                db_ver = int(row[0]) if row else 1
                if force or db_ver != self._cached_db_version:
                    rows = self._conn.execute(
                        "SELECT id, category, text, note FROM kb_entries ORDER BY created_order ASC, rowid ASC"
                    ).fetchall()
                    self._entries = {
                        r[0]: KBEntry(id=r[0], category=r[1], text=r[2], note=r[3])  # type: ignore[arg-type]
                        for r in rows
                    }
                    self._cached_db_version = db_ver
                    self._version = db_ver
                return db_ver
            except sqlite3.OperationalError as exc:
                if _is_sqlite_locked_error(exc):
                    if in_loop:
                        return self._version
                    if attempt < 4:
                        time.sleep(0.02 * (2**attempt))
                        continue
                raise
        return self._version

    def get_version(self) -> int:
        """Return monotonic KB version (SQLite WAL cross-worker consistent in ~0.004ms)."""
        with self._lock:
            if self._conn is None:
                return self._version
            in_loop = _in_running_event_loop()
            for attempt in range(5):
                try:
                    row = self._conn.execute("SELECT version FROM kb_meta WHERE id = 1").fetchone()
                    db_ver = int(row[0]) if row else self._version
                    if db_ver >= self._version:
                        self._version = db_ver
                    return self._version
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_locked_error(exc):
                        if in_loop:
                            return self._version
                        if attempt < 4:
                            time.sleep(0.02 * (2**attempt))
                            continue
                    raise
            return self._version

    def snapshot_with_version(self) -> tuple[int, list[KBEntry]]:
        """Atomically read `(kb_version, entries)` under one lock so reloaders never see torn state."""
        with self._lock:
            if self._conn is not None:
                self._sync_from_db_locked(force=False)
            return self._version, list(self._entries.values())

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def reset_defaults(self) -> None:
        with self._lock:
            if self._conn is None:
                self._entries.clear()
                for idx, item in enumerate(DEFAULT_KB_ENTRIES, start=1):
                    entry = KBEntry(
                        id=f"kb_{idx:03d}",
                        category=item["category"],  # type: ignore[arg-type]
                        text=item["text"],
                        note=item.get("note", ""),
                    )
                    self._entries[entry.id] = entry
                self._version += 1
                return

            def _do_reset(conn: sqlite3.Connection) -> None:
                conn.execute("DELETE FROM kb_entries")
                for idx, item in enumerate(DEFAULT_KB_ENTRIES, start=1):
                    conn.execute(
                        "INSERT INTO kb_entries (id, category, text, note, created_order) VALUES (?, ?, ?, ?, ?)",
                        (f"kb_{idx:03d}", item["category"], item["text"], item.get("note", ""), idx),
                    )
                conn.execute("UPDATE kb_meta SET version = version + 1, initialized = 1 WHERE id = 1")

            self._run_tx_locked(_do_reset)
            self._sync_from_db_locked(force=True)

    def list_entries(self, category: KBCategory | None = None) -> list[KBEntry]:
        with self._lock:
            if self._conn is not None:
                self._sync_from_db_locked(force=False)
            vals = list(self._entries.values())
            if category:
                return [e for e in vals if e.category == category]
            return vals

    def add_entry(self, category: KBCategory, text: str, note: str = "") -> KBEntry:
        clean = text.strip()
        if not clean:
            raise ValueError("Knowledge base text cannot be empty")
        clean_note = note.strip()
        with self._lock:
            if self._conn is None:
                for existing in self._entries.values():
                    if existing.category == category and existing.text == clean:
                        return existing
                entry = KBEntry(
                    id=f"kb_{uuid.uuid4().hex[:8]}",
                    category=category,
                    text=clean,
                    note=clean_note,
                )
                self._entries[entry.id] = entry
                self._version += 1
                return entry

            def _do_add(conn: sqlite3.Connection) -> tuple[KBEntry, bool]:
                existing_row = conn.execute(
                    "SELECT id, category, text, note FROM kb_entries WHERE category = ? AND text = ?",
                    (category, clean),
                ).fetchone()
                if existing_row is not None:
                    return (
                        KBEntry(
                            id=existing_row[0],
                            category=existing_row[1],  # type: ignore[arg-type]
                            text=existing_row[2],
                            note=existing_row[3],
                        ),
                        False,
                    )
                max_order_row = conn.execute("SELECT COALESCE(MAX(created_order), 0) FROM kb_entries").fetchone()
                next_order = int(max_order_row[0]) + 1 if max_order_row else 1
                new_entry = KBEntry(
                    id=f"kb_{uuid.uuid4().hex[:8]}",
                    category=category,
                    text=clean,
                    note=clean_note,
                )
                conn.execute(
                    "INSERT INTO kb_entries (id, category, text, note, created_order) VALUES (?, ?, ?, ?, ?)",
                    (new_entry.id, new_entry.category, new_entry.text, new_entry.note, next_order),
                )
                conn.execute("UPDATE kb_meta SET version = version + 1 WHERE id = 1")
                return new_entry, True

            entry, inserted = self._run_tx_locked(_do_add)
            self._sync_from_db_locked(force=inserted)
            return entry

    def add_many(self, items: Iterable[tuple[KBCategory, str, str]]) -> list[KBEntry]:
        added: list[KBEntry] = []
        with self._lock:
            if self._conn is None:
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
                if added:
                    self._version += 1
                return added

            item_list = list(items)

            def _do_add_many(conn: sqlite3.Connection) -> list[KBEntry]:
                batch_added: list[KBEntry] = []
                max_order_row = conn.execute("SELECT COALESCE(MAX(created_order), 0) FROM kb_entries").fetchone()
                next_order = int(max_order_row[0]) + 1 if max_order_row else 1
                for category, text, note in item_list:
                    clean = text.strip()
                    if not clean:
                        continue
                    dup = conn.execute(
                        "SELECT 1 FROM kb_entries WHERE category = ? AND text = ?",
                        (category, clean),
                    ).fetchone()
                    if dup is not None:
                        continue
                    new_entry = KBEntry(
                        id=f"kb_{uuid.uuid4().hex[:8]}",
                        category=category,
                        text=clean,
                        note=note.strip(),
                    )
                    conn.execute(
                        "INSERT INTO kb_entries (id, category, text, note, created_order) VALUES (?, ?, ?, ?, ?)",
                        (new_entry.id, new_entry.category, new_entry.text, new_entry.note, next_order),
                    )
                    next_order += 1
                    batch_added.append(new_entry)
                if batch_added:
                    conn.execute("UPDATE kb_meta SET version = version + 1 WHERE id = 1")
                return batch_added

            added = self._run_tx_locked(_do_add_many)
            self._sync_from_db_locked(force=bool(added))
            return added

    def delete_entry(self, entry_id: str) -> bool:
        with self._lock:
            if self._conn is None:
                removed = self._entries.pop(entry_id, None) is not None
                if removed:
                    self._version += 1
                return removed

            def _do_delete(conn: sqlite3.Connection) -> bool:
                cur = conn.execute("DELETE FROM kb_entries WHERE id = ?", (entry_id,))
                was_deleted = cur.rowcount > 0
                if was_deleted:
                    conn.execute("UPDATE kb_meta SET version = version + 1 WHERE id = 1")
                return was_deleted

            deleted = self._run_tx_locked(_do_delete)
            if deleted:
                self._sync_from_db_locked(force=True)
            return deleted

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
