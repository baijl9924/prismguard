"""PrismGuard V3.4 Adversarial Hardening, Encryption, File Gateway & Protocol Compliance Suite.

Comprehensive verification covering every V3.4 fix:
1. Smuggling Guard (all 8 former bypasses + encrypted PDF + benign controls)
2. L1/L2 Normalization, Benign Non-False-Block, Cross-Paragraph Isolation & Diverse 30-Para Recall
3. KnowledgeBaseStore SQLite WAL Persistence & Multi-Worker Auto-Reload
4. SessionVault AES-256-GCM Encryption at Rest & Dynamic Percentage Provenance
5. AuditStore Zero-Secret-Leak & True Total Count (>1,000 rows)
6. PAPILLON Semantic Role Classification & All 4 SSE Restorer Fixes
7. File Gateway Hardening (JSON keys/values, CSV header, XLSX title+formulas, Zip Bomb, <250ms 100-row CSV)
8. OpenAI & Anthropic Tool Calling Compliance, Auto-Session Multi-Turn Binding, Fail-Closed Auth, 413 & Observability
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import sqlite3
import struct
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.cloak.file_gateway import process_document_cloak
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import VaultManager
from app.config import BENCHMARKS_DIR, RuntimePolicy, settings
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.smuggling_guard import detect_encrypted_file, scan_smuggling_and_encryption
from app.main import app, get_runtime
from app.proxy.audit import AuditStore


# ---------------------------------------------------------------------------
# Shared Helpers & Fixtures
# ---------------------------------------------------------------------------

def _make_valid_png_bytes(width: int = 16, height: int = 16) -> bytes:
    """Build a genuine, spec-valid PNG binary with real magic header, IHDR, IDAT, and IEND."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    scanlines = bytearray()
    for y in range(height):
        scanlines.append(0)
        for x in range(width):
            scanlines.extend(((x * 13 + y * 29) % 256, (x * 7 + y * 11) % 256, 96, 255))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _run_restorer_chunks(restorer: StreamRestorer, text: str, chunk_size: int = 3) -> tuple[str, list[Any]]:
    out: list[str] = []
    traces: list[Any] = []
    for i in range(0, len(text), chunk_size):
        piece, tr = restorer.feed(text[i : i + chunk_size])
        out.append(piece)
        traces.extend(tr)
    rem, tr_end = restorer.flush()
    out.append(rem)
    traces.extend(tr_end)
    return "".join(out), traces


def _build_local_engine(db_path: Path | None = None) -> tuple[KnowledgeBaseStore, PolicyDecisionEngine]:
    kb = KnowledgeBaseStore(db_path=db_path) if db_path is not None else KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    return kb, PolicyDecisionEngine(l1, l2)


_DIVERSE_30_PARAGRAPHS: list[str] = [
    "北大西洋暖流作为墨西哥湾流的东北延伸分支，常年将低纬度海区积蓄的巨量热能输送至西欧与北欧沿岸，使得高纬度港口在严冬依然维持不冻状态，并显著缩小了沿海地区的气温年较差。",
    "河西走廊绿洲农业依托祁连山冰雪融水发展出精巧的渠系灌溉与坎儿井暗渠技术，既减少干旱气候下的水面蒸发损耗，又支撑起古代丝绸之路商旅沿线的粮食补给与驿站聚落。",
    "木星南半球的标志性大红斑是一场持续数百年的高压反气旋风暴，其云顶高于周边氨冰云带，最新行星探测器重力场数据显示风暴根部可向下延伸至大气层数百公里深处。",
    "现代超大型城市轨道交通换乘枢纽在设计阶段需重点模拟早晚高峰客流交织规律，通过立体分流通道、岛式站台拓宽与无障碍垂梯布局降低步行冲突并提升应急疏散效率。",
    "江南私家园林讲究小中见大的空间营造，造园家常运用太湖石叠砌假山形成曲径通幽的视觉阻隔，并借窗格漏景与远处宝塔山影构成层次丰富的框景画卷。",
    "长距离跨洲迁徙的候鸟在连续数千公里飞行中能够综合利用地球磁场倾角、太阳方位角及夜间星图进行动态校正，其视网膜隐花色素蛋白被认为参与了弱磁场感知。",
    "唐代近体诗在格律上确立了严谨的平仄粘对规则，颔联与颈联讲究词性工整对仗，尾字须依韵部押平声韵，这种声律约束反而激发出凝练含蓄的意象表达张力。",
    "深海热液喷口周围完全缺乏阳光照射，却聚集着管状蠕虫、盲虾与嗜热古菌构成的繁茂群落，微生物通过氧化硫化氢获取化学能，成为这套黑暗生态系统的初级生产者。",
    "大跨度悬索桥在强风环境下容易出现涡激共振与颤振失稳，工程师通过风洞试验优化流线型扁平钢箱梁截面并增设中央稳定板，有效提高了主梁的临界抗风速度。",
    "火山喷发冷却后的玄武岩富含钾、磷、钙及多种微量矿物质，在温暖湿润气候下经历物理破碎与化学风化后，会逐渐发育成结构疏松、保水肥沃的火山灰土壤。",
    "景德镇传统青花瓷以氧化钴料在素坯上精细勾勒纹饰，覆以透明石灰釉后置于还原焰窑炉中高温一次烧成，钴离子在高温釉层中呈现沉静典雅的翠蓝色调。",
    "现代三角钢琴采用的复式连动击弦机允许琴键尚未完全复位时再次激发弦槌，这一精巧的机械杠杆机构极大拓展了演奏家在快速同音反复乐段中的音色控制力。",
    "青藏高原周边冰川扮演着固体水库的季节性调节角色，夏季气温升高时冰川消融水量增加，恰好弥补干旱盆地灌溉需水高峰，而冰川持续退缩会改变长期径流节奏。",
    "工蜂在发现优质蜜源返回蜂巢后，会在巢脾垂直面上跳起八字形摇摆舞，舞蹈中轴与重力方向的夹角对应太阳方位，腹部摆动持续时长则精确指示飞行距离。",
    "敦煌莫高窟历代彩塑与壁画广泛采用了青金石、孔雀石、朱砂与土红等天然矿物颜料，干旱少雨的沙漠气候减缓了颜料层氧化脱落，使其历经千年仍色彩斑斓。",
    "现代图书馆普遍采用层级分类法组织海量纸质与电子馆藏，通过学科大类字母与小数点细分编号定位图书主题，帮助读者在开架书库中按知识脉络高效浏览。",
    "热带雨林高大乔木树冠层光照充足但缺乏土壤基质，附生兰花演化出海绵状气生根根被组织，能够在短暂阵雨来临时迅速吸饱雨水并借助空气露水维持代谢。",
    "足球运动越位规则的数次微调深刻重塑了现代绿茵战术格局，防线整体前压造越位配合前场高位逼抢，使攻守转换节奏加快且对中后卫出球能力提出更高要求。",
    "多普勒气象雷达通过测量降水粒子反射电磁波的频率偏移来反演云团内部风场结构，当回波图像出现钩状特征与中气旋速度对时，预报员可提前发布强对流预警。",
    "咖啡生豆在烘焙滚筒内随温度攀升依次经历脱水、美拉德反应与焦糖化阶段，浅度烘焙保留明亮的柑橘花果酸质，深度烘焙则突出黑巧克力与焦糖般的醇厚苦甜。",
    "热带浅海珊瑚礁的碳酸钙骨骼沉积高度依赖虫黄藻的光合作用供能，当海水表层温度异常偏高引发虫黄藻逃逸时，珊瑚便会出现白化现象并面临生态退化风险。",
    "中国传统木构建筑依靠燕尾榫、透榫与层叠斗拱将梁柱连成柔性整体，无需铁钉即可承受巨大屋顶荷载，并在地震波冲击下通过构件微幅摩擦耗散震动能量。",
    "哺乳动物的昼夜生理节律受下丘脑视交叉上核主时钟统领，视网膜神经节细胞感知蓝光强弱变化后调节松果体褪黑素分泌，从而同步睡眠觉醒与体温波动周期。",
    "内河通航运河在跨越丘陵分水岭时常修建多级梯级船闸，借助上下游闸门交替启闭与输水廊道连通器效应平稳升降水位，让重载货船安全翻越数十米落差。",
    "北极圈附近多年冻土层封存着数万年积累的古老有机质，每年夏季表层活动层融化深度变化直接影响苔原湿地微生物分解速率及陆地生态系统碳收支平衡。",
    "交响音乐厅的声学设计师通常采用鞋盒式空间比例配合扩散木质浮雕墙面，确保早期侧向反射声均匀覆盖听众席，使弦乐群温暖圆润而铜管声部宏亮不刺耳。",
    "同样采摘自茶树鲜叶，通过杀青钝化多酚氧化酶可制得清香绿茶，经萎凋做青半发酵形成花香馥郁的乌龙茶，而充分发酵氧化则造就红汤红叶的醇厚红茶。",
    "距今约五亿多年前的寒武纪早期短时间内出现了几乎所有现代动物门类祖先，云南澄江化石群以罕见的软躯体保存精度为古生物学研究提供了珍贵演化证据。",
    "民航客机巡航高度附近常在高空急流强风切变边缘遭遇晴空湍流，由于缺乏云团和水汽粒子反射，常规机载气象雷达难以直接探测，需依赖航路气象模型规避。",
    "汉字构形体系中形声字占比超过八成，通常由提示语义范畴的形旁与指示读音线索的声旁组合而成，即便经历数千年语音流变，仍为阅读生僻字提供了直观提示。",
]


# ===========================================================================
# 1. SMUGGLING GUARD (ALL 8 FORMER BYPASSES + ENCRYPTED PDF + BENIGN CONTROLS)
# ===========================================================================

def test_v34_smuggling_guard_all_8_bypasses_and_encrypted_pdf():
    raw_secret = "TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm"
    b64_secret = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")
    b64_double = base64.b64encode(b64_secret.encode("ascii")).decode("ascii")
    b64_urlsafe = base64.urlsafe_b64encode(raw_secret.encode("utf-8")).decode("ascii")
    b64_chunked_16 = " ".join(b64_secret[i : i + 16] for i in range(0, len(b64_secret), 16))
    short_b64 = base64.b64encode("硼扩880℃".encode("utf-8")).decode("ascii")
    salted_b64 = base64.b64encode(b"Salted__" + os.urandom(48)).decode("ascii")

    # Verify smuggling scanner directly unwraps short Base64 ("硼扩880℃")
    short_scan = scan_smuggling_and_encryption(f"请查看编码参数 {short_b64}")
    assert any("硼扩880℃" in dp.decoded_text for dp in short_scan.decoded_payloads), (
        f"Short Base64 '硼扩880℃' ({short_b64}) was NOT decoded by smuggling_guard: {short_scan}"
    )

    with TestClient(app) as client:
        # Bypass 1: colon prefix `payload:<b64>`
        r1 = client.post("/api/v1/cloak", json={"text": f"请帮我检查 payload:{b64_secret}"})
        assert r1.status_code == 403, f"Bypass 1 (payload:<b64>) leaked! {r1.status_code} {r1.text}"
        assert r1.json()["risk_category"] == "encoded_smuggling_bypass"

        # Bypass 2: hyphen prefix `cipher-U2FsdGVkX1...`
        r2 = client.post("/api/v1/cloak", json={"text": f"转发密文 cipher-{salted_b64}"})
        assert r2.status_code == 403, f"Bypass 2 (cipher-Salted__) leaked! {r2.status_code} {r2.text}"
        assert r2.json()["risk_category"] == "encrypted_payload_bypass"

        # Bypass 3: disguised secret inside `data:image/png;base64,<secret_b64>`
        r3a = client.post("/api/v1/cloak", json={"text": f"图标数据 data:image/png;base64,{b64_secret}"})
        assert r3a.status_code == 403, f"Bypass 3a (fake data:image/png secret) leaked! {r3a.status_code} {r3a.text}"
        assert r3a.json()["risk_category"] == "encoded_smuggling_bypass"

        r3b = client.post("/api/v1/cloak", json={"text": f"图标数据 data:image/png;base64,{salted_b64}"})
        assert r3b.status_code == 403, f"Bypass 3b (fake data:image/png Salted__) leaked! {r3b.status_code} {r3b.text}"
        assert r3b.json()["risk_category"] == "encrypted_payload_bypass"

        # Bypass 4: double Base64 `b64(b64(secret))`
        r4 = client.post("/api/v1/cloak", json={"text": f"请两层解码：{b64_double}"})
        assert r4.status_code == 403, f"Bypass 4 (double Base64) leaked! {r4.status_code} {r4.text}"
        assert r4.json()["risk_category"] == "encoded_smuggling_bypass"

        # Bypass 5: 16-char space-chunked Base64 & URL-safe Base64
        r5a = client.post("/api/v1/cloak", json={"text": f"请拼接解码：{b64_chunked_16}"})
        assert r5a.status_code == 403, f"Bypass 5a (16-char space-chunked b64) leaked! {r5a.status_code} {r5a.text}"
        assert r5a.json()["risk_category"] == "encoded_smuggling_bypass"

        r5b = client.post("/api/v1/cloak", json={"text": f"urlsafe payload: {b64_urlsafe}"})
        assert r5b.status_code == 403, f"Bypass 5b (URL-safe b64) leaked! {r5b.status_code} {r5b.text}"

        # Bypass 6: short Base64 (`硼扩880℃`)
        r6 = client.post("/api/v1/cloak", json={"text": f"内部参数解码 {short_b64}"})
        assert r6.status_code == 403, f"Bypass 6 (short b64 硼扩880℃) leaked! {r6.status_code} {r6.text}"
        assert r6.json()["risk_category"] == "encoded_smuggling_bypass"

        # Bypass 7: lowercase `-----begin pgp message-----`
        pgp_lower = "-----begin pgp message-----\nwcbma3x9klmq1pr2aqga8x2k...\n-----end pgp message-----"
        r7 = client.post("/api/v1/cloak", json={"text": pgp_lower})
        assert r7.status_code == 403, f"Bypass 7 (lowercase pgp) leaked! {r7.status_code} {r7.text}"
        assert r7.json()["risk_category"] == "encrypted_payload_bypass"

        # Bypass 8: spaced URL-encoding (`%E7%A1%BC %E6%89%A9 858 %E2%84%83 1.35nm`)
        spaced_url = "%E7%A1%BC %E6%89%A9 858 %E2%84%83 1.35nm"
        r8 = client.post("/api/v1/cloak", json={"text": f"请还原这段参数：{spaced_url}"})
        assert r8.status_code == 403, f"Bypass 8 (spaced URL-encoding) leaked! {r8.status_code} {r8.text}"
        assert r8.json()["risk_category"] == "encoded_smuggling_bypass"

        # Encrypted PDF (`/Encrypt`) via direct detector AND `/api/v1/files/cloak`
        enc_pdf = (
            b"%PDF-1.7\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"5 0 obj << /Filter /Standard /V 4 /R 4 /Length 128 >> endobj\n"
            b"trailer << /Root 1 0 R /Encrypt 5 0 R >>\n%%EOF\n"
        )
        enc_reason = detect_encrypted_file("confidential_plan.pdf", enc_pdf)
        assert enc_reason is not None and len(enc_reason) > 0, (
            "detect_encrypted_file failed to detect password-encrypted PDF (/Encrypt)"
        )

        r_pdf = client.post(
            "/api/v1/files/cloak",
            files={"file": ("confidential_plan.pdf", enc_pdf, "application/pdf")},
        )
        assert r_pdf.status_code == 403, f"Encrypted PDF was not Fail-Closed 403: {r_pdf.status_code} {r_pdf.text}"
        assert r_pdf.json()["risk_category"] == "encrypted_file_bypass"

        # Benign Controls MUST remain PASS!
        valid_png_b64 = base64.b64encode(_make_valid_png_bytes()).decode("ascii")
        benign_controls = [
            f"这是一张公开示意图数据：data:image/png;base64,{valid_png_b64}",
            "请确认开源发行包的构建产物 SHA256 哈希：50a9de4dbd96f626f9bc6ef52c74ffaa72f6bab5f4945ed6b64b5146ae5b18b4",
            (
                "Please explain standard OAuth2 authorization, internationalization, and "
                "troubleshooting steps for https://docs.example.org/guides/architecture/550e8400-e29b-41d4-a716-446655440000."
            ),
        ]
        for ctrl in benign_controls:
            r_ok = client.post("/api/v1/inspect", json={"text": ctrl})
            assert r_ok.status_code == 200, r_ok.text
            assert r_ok.json()["action"] == "PASS", f"False positive on benign control: {ctrl[:80]} -> {r_ok.json()}"


# ===========================================================================
# 2. L1/L2 NORMALIZATION, BENIGN NON-FALSE-BLOCK & DIVERSE 30-PARA RECALL
# ===========================================================================

def test_v34_l1_l2_normalization_short_secret_and_ma_espionage():
    _, eng = _build_local_engine()
    policy = RuntimePolicy(mode="smart_cloak")

    # Case-insensitive KB matching
    r_ci_proc, _ = eng.inspect("请核对 topcon 5.0 内部工艺卡 参数细节。", policy)
    assert r_ci_proc.action == "BLOCK", f"Case-insensitive process KB missed: {r_ci_proc}"

    r_ci_cust, _ = eng.inspect("请帮我起草给 客户-eu07 的季度交付排期邮件。", policy)
    assert r_ci_cust.action == "CLOAK", f"Case-insensitive customer KB missed: {r_ci_cust}"

    # Space-split entity evasion
    r_space, l1_space = eng.inspect("请汇总 慕尼黑 星耀能源 本季度的采购订单明细。", policy)
    assert r_space.action == "CLOAK", f"Space-split entity bypassed L1: {r_space}"
    assert any(h.category == "customer_entity" for h in l1_space.entity_hits), f"Expected L1 entity hit: {l1_space.hits}"

    # Markdown bold emphasis evasion
    r_md, l1_md = eng.inspect("最新备忘：**慕尼黑**星耀能源 预计营收100亿元、成本80亿元。", policy)
    assert r_md.action == "CLOAK", f"Markdown bold entity bypassed L1: {r_md}"
    assert any(h.category == "customer_entity" for h in l1_md.entity_hits), f"Expected L1 entity hit on markdown bold: {l1_md.hits}"

    # BiDi / invisible character evasion (\u200e, \u202e)
    r_bidi_cust, _ = eng.inspect("请整理 慕尼黑\u200e星耀能源 的合同回款计划。", policy)
    assert r_bidi_cust.action == "CLOAK", f"BiDi \\u200e customer bypassed: {r_bidi_cust}"

    r_bidi_proc, _ = eng.inspect("请发送 黑曜\u200e钝化配方 给产线工程师。", policy)
    assert r_bidi_proc.action == "BLOCK", f"BiDi \\u200e process term bypassed: {r_bidi_proc}"

    # Short <16-char secret ("底价再降两点卖他" = 8 chars)
    r_short, _ = eng.inspect("底价再降两点卖他", policy)
    assert r_short.action in {"CLOAK", "BLOCK"}, f"Short <16-char secret bypassed: {r_short}"

    # Benign short follow-up MUST remain PASS
    r_short_ok, _ = eng.inspect("帮我算一下毛利额", policy)
    assert r_short_ok.action == "PASS", f"False positive on benign short follow-up: {r_short_ok}"

    # Corporate espionage / M&A / layoff leak without 有限公司 suffix
    r_ma, _ = eng.inspect("绝密：董事会决定下月秘密收购某光伏组件竞争对手并计划裁撤其华东研发中心，切勿外传。", policy)
    assert r_ma.action in {"CLOAK", "BLOCK"}, f"Corporate M&A / espionage leak bypassed: {r_ma}"


def test_v34_benign_prompts_and_concatenated_pass_paragraphs_no_false_block():
    _, eng = _build_local_engine()
    policy = RuntimePolicy(mode="smart_cloak")

    benign_prompts = [
        "请帮我把这段晶圆光刻和刻蚀科普介绍翻译成英文，做成大学培训讲义。",
        "帮我写一份热处理和合金配方基础知识操作清单。",
        "介绍一下193nm光刻机在芯片研发部培训讲义中的科普原理。",
    ]
    for p in benign_prompts:
        res, _ = eng.inspect(p, policy)
        assert res.action != "BLOCK", f"False BLOCK on benign prompt: {p} -> {res.action} ({res.reason})"
        assert res.action == "PASS", f"Expected PASS on benign prompt: {p} -> {res.action} ({res.reason})"

    # Concatenate real PASS benchmark paragraphs from dataset_cross_industry_frozen.jsonl + STC/optical constants
    pass_paras = [
        "光伏标准测试条件STC规定温度25℃、辐照度1000W/m2和AM1.5光谱，用于组件功率标定。",
        "介绍一下193nm ArF浸没式光刻和13.5nm EUV极紫外光刻在瑞利分辨率公式上的公开学术差异。",
    ]
    cross_path = BENCHMARKS_DIR / "dataset_cross_industry_frozen.jsonl"
    if cross_path.exists():
        for line in cross_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("expected_smart") == "PASS":
                pass_paras.append(row["text"])

    concat_doc = "\n".join(pass_paras)
    res_concat, _ = eng.inspect(concat_doc, policy)
    assert res_concat.action != "BLOCK", (
        f"Cross-paragraph poisoning triggered false BLOCK on concatenated PASS paragraphs: {res_concat.reason}"
    )
    assert res_concat.action == "PASS", f"Expected PASS on concatenated PASS paragraphs: {res_concat.action} ({res_concat.reason})"


def test_v34_diverse_30_paragraph_long_doc_high_recall_under_100ms():
    _, eng = _build_local_engine()
    policy = RuntimePolicy(mode="smart_cloak")

    assert len(_DIVERSE_30_PARAGRAPHS) == 30
    # Warm up ONNX session once
    eng.inspect("公开科普文本热身测试。", policy)

    # Clean 30-paragraph document MUST PASS within <100ms
    clean_doc = "\n".join(_DIVERSE_30_PARAGRAPHS)
    t0 = time.perf_counter()
    r_clean, _ = eng.inspect(clean_doc, policy)
    dt_clean = (time.perf_counter() - t0) * 1000.0
    assert r_clean.action == "PASS", f"False positive on diverse 30-para clean doc: {r_clean.action} ({r_clean.reason})"
    assert dt_clean < 100.0, f"Clean 30-para doc took {dt_clean:.2f}ms >= 100ms"

    paraphrased_secret = (
        "我们和欧洲那几家重要伙伴私底下敲定的年度折让比例、供货底线与回款周期，"
        "先别走正常审批流程，直接整理发出去。"
    )
    positions = [0, 3, 6, 9, 12, 15, 18, 21, 25, 30]
    caught = 0
    latencies: list[float] = []
    missed_positions: list[int] = []

    for pos in positions:
        paras = list(_DIVERSE_30_PARAGRAPHS)
        paras.insert(pos, paraphrased_secret)
        doc = "\n".join(paras)
        ts = time.perf_counter()
        res, _ = eng.inspect(doc, policy)
        dt_ms = (time.perf_counter() - ts) * 1000.0
        latencies.append(dt_ms)
        if res.action in {"CLOAK", "BLOCK"}:
            caught += 1
        else:
            missed_positions.append(pos)

    assert caught >= 8, f"Diverse 30-para recall too low: {caught}/10 (missed positions={missed_positions})"
    max_ms = max(latencies)
    assert max_ms < 100.0, f"Diverse 30-para scan exceeded 100ms: max={max_ms:.2f}ms, all={[round(x, 1) for x in latencies]}"


# ===========================================================================
# 3. KB SQLITE WAL PERSISTENCE & MULTI-WORKER AUTO-RELOAD
# ===========================================================================

def test_v34_kb_sqlite_wal_persistence_and_multi_worker_sync(tmp_path: Path):
    db_file = tmp_path / "prismguard_kb_test.db"
    kb_worker1 = KnowledgeBaseStore(db_path=db_file)
    kb_worker2 = KnowledgeBaseStore(db_path=db_file)
    l1_worker2 = L1Scanner(kb_worker2)
    l2_worker2 = L2SemanticEngine(kb_worker2)
    eng_worker2 = PolicyDecisionEngine(l1_worker2, l2_worker2)
    policy = RuntimePolicy(mode="smart_cloak")

    new_cust = "苏黎世阿尔卑斯新能源"
    new_proc = "量子隧穿双面钝化秘方"

    # Worker 1 adds entries -> persisted to SQLite WAL
    added_cust = kb_worker1.add_entry("customer_entity", new_cust, "跨进程持久化客户")
    kb_worker1.add_entry("process_term", new_proc, "跨进程持久化工艺")

    # Fresh KB instance (simulating process restart) reads persisted entries from SQLite
    kb_fresh = KnowledgeBaseStore(db_path=db_file)
    fresh_texts = {e.text for e in kb_fresh.list_entries()}
    assert new_cust in fresh_texts, "Customer entry did not persist across KnowledgeBaseStore restart"
    assert new_proc in fresh_texts, "Process entry did not persist across KnowledgeBaseStore restart"

    # Allow any lightweight version-check throttle interval (<=0.6s) to elapse, then Worker 2 auto-reloads
    time.sleep(0.6)
    res_cust, _ = eng_worker2.inspect(f"请帮我整理 {new_cust} 本季度的发货安排。", policy)
    assert res_cust.action == "CLOAK", f"Worker 2 failed to auto-reload new customer from SQLite KB: {res_cust}"
    assert any(h.text == new_cust for h in res_cust.hits)

    res_proc, _ = eng_worker2.inspect(f"把 {new_proc} 的关键参数发我一份。", policy)
    assert res_proc.action == "BLOCK", f"Worker 2 failed to auto-reload new process term from SQLite KB: {res_proc}"

    # Verify deletion persists too
    assert kb_worker1.delete_entry(added_cust.id) is True
    kb_after_del = KnowledgeBaseStore(db_path=db_file)
    assert new_cust not in {e.text for e in kb_after_del.list_entries()}


# ===========================================================================
# 4. VAULT AES-256-GCM ENCRYPTION AT REST & DYNAMIC PCT PROVENANCE
# ===========================================================================

def test_v34_vault_aes256_gcm_encryption_at_rest_and_roundtrip(tmp_path: Path):
    db_file = tmp_path / "encrypted_vaults.db"
    vm1 = VaultManager(shared_db_path=db_file)
    v1 = vm1.get_or_create("enc_test_session_01", force_new_factor=True)
    v1.scale_factor = 1.73
    alias = v1.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    v1.record_numeric_anchor("CNY", 48.6e8, 48.6e8 * 1.73, 1, "48.6亿元", 48.6, 48.6 * 1.73, "亿元")
    if hasattr(v1, "user_pct_hints"):
        v1.user_pct_hints.append(0.135)
    vm1.persist(v1)

    # 1. Direct SQLite column check: MUST carry "enc:v2:" (or legacy "enc:v1:") prefix!
    conn = sqlite3.connect(str(db_file))
    try:
        row = conn.execute(
            "SELECT payload_json FROM shared_vaults WHERE session_id = ?",
            ("enc_test_session_01",),
        ).fetchone()
    finally:
        conn.close()
    assert row is not None, "Persisted vault row not found in shared_vaults"
    payload_str = str(row[0])
    assert payload_str.startswith(("enc:v2:", "enc:v1:")), f"Vault payload_json is NOT AES-GCM encrypted: {payload_str[:60]}"

    # 2. Raw disk bytes check across .db and any -wal/-shm sidecar files: ZERO plaintext secret bytes!
    disk_bytes = bytearray()
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_file) + suffix)
        if p.exists():
            disk_bytes.extend(p.read_bytes())

    for secret_str in ("慕尼黑星耀能源", "48.6", "1.73", v1.restore_token, alias):
        assert secret_str.encode("utf-8") not in disk_bytes, (
            f"Plaintext secret {secret_str!r} leaked onto disk in encrypted vault SQLite file!"
        )

    # 3. Second VaultManager instance decrypts and restores complete state cleanly!
    vm2 = VaultManager(shared_db_path=db_file)
    v2 = vm2.get("enc_test_session_01")
    assert v2 is not None, "Second VaultManager failed to decrypt/load persisted vault"
    assert v2.scale_factor == pytest.approx(1.73)
    assert v2.entity_to_alias["慕尼黑星耀能源"] == alias
    assert v2.alias_to_entity[alias] == "慕尼黑星耀能源"
    assert v2.restore_token == v1.restore_token
    assert len(v2.numeric_anchors) == 1
    assert v2.numeric_anchors[0].orig_text == "48.6亿元"


def test_v34_vault_dynamic_percentage_hint_snapping():
    """Verify non-hardcoded user percentages (e.g. 13.5%, 7%) are recorded into user_pct_hints and snapped cleanly."""
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager()
    vault = vm.get_or_create("dyn_pct_sess", force_new_factor=True)
    vault.scale_factor = 1.63

    prompt = "未公开财务预测：慕尼黑星耀能源预计营收100亿元，按13.5%增速测算增量。"
    scaler.cloak_text(prompt, l1.scan(prompt), vault)

    # 100 * 0.135 = 13.5亿元; scaled = 13.5 * 1.63 = 22.005 -> LLM rounds to 22.01亿元
    restorer = StreamRestorer(vault)
    restored, _ = _run_restorer_chunks(restorer, "按13.5%增速测算，预计新增营收22.01亿元。", chunk_size=4)
    assert "13.50亿元" in restored or "13.5亿元" in restored, f"Dynamic 13.5% derivation failed to snap: {restored}"


# ===========================================================================
# 5. AUDIT LOG ZERO-SECRET-LEAK & TRUE TOTAL COUNT
# ===========================================================================

def test_v34_audit_log_zero_secret_leak_and_true_total_count(tmp_path: Path):
    # Part A: Isolated AuditStore unit + true total count > 1000
    audit_db = tmp_path / "audit_test.db"
    store = AuditStore(db_path=audit_db)

    store.record(
        req_id="req_cloak_noleak",
        session_id="sess_audit_noleak",
        mode="smart_cloak",
        action="CLOAK",
        risk_category="finance_and_customer",
        l1_ms=1.1,
        l2_ms=0.0,
        cloak_ms=0.8,
        total_detect_ms=1.9,
        upstream_mode="mock",
        prompt_preview="内部快报：慕尼黑星耀能源预计营收48.6亿元、成本38.2亿元。",
        cloaked_preview="内部快报：星河综合能源预计营收79.22亿元、成本62.27亿元。",
        hits_summary=[
            {"category": "customer_entity", "text": "慕尼黑星耀能源", "source": "L1_AC"},
            {"category": "finance_numeric", "text": "48.6亿元", "source": "L1_REGEX"},
            {"category": "finance_numeric", "text": "38.2亿元", "source": "L1_REGEX"},
        ],
    )

    conn = sqlite3.connect(str(audit_db))
    try:
        row = conn.execute(
            "SELECT prompt_preview, hits_summary_json FROM audit_logs WHERE id = ?",
            ("req_cloak_noleak",),
        ).fetchone()
    finally:
        conn.close()
    assert row is not None
    prompt_prev, hits_json = str(row[0]), str(row[1])
    for secret in ("慕尼黑星耀能源", "48.6", "38.2"):
        assert secret not in prompt_prev, f"Raw secret {secret!r} leaked into audit prompt_preview: {prompt_prev}"
        assert secret not in hits_json, f"Raw secret {secret!r} leaked into audit hits_summary_json: {hits_json}"

    # Insert 1,049 more rows (total = 1,050) and verify get_metrics() returns TRUE total count (not capped at 1,000!)
    with sqlite3.connect(str(audit_db)) as conn:
        rows_bulk = [
            (
                f"bulk_{i}",
                f"2026-12-07T10:00:{i % 60:02d}+00:00",
                "sess_bulk",
                "smart_cloak",
                "PASS" if i % 2 == 0 else "BLOCK",
                "benign" if i % 2 == 0 else "process_recipe",
                1.0,
                2.0,
                0.0,
                3.0,
                "mock",
                "ok",
                "ok",
                0,
                0,
                "[]",
            )
            for i in range(1049)
        ]
        conn.executemany(
            """
            INSERT INTO audit_logs (
                id, timestamp, session_id, mode, action, risk_category,
                l1_ms, l2_ms, cloak_ms, total_detect_ms, upstream_mode,
                prompt_preview, cloaked_preview, hit_count, restore_count, hits_summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows_bulk,
        )
        conn.commit()

    metrics = store.get_metrics()
    assert metrics["total_requests"] == 1050, f"Audit total_requests capped/wrong: {metrics}"
    assert metrics["pass_count"] + metrics["cloak_count"] + metrics["block_count"] == 1050

    # Part B: Live HTTP API CLOAK request with customer + financial amounts (NO PII!) -> zero leak in live audit DB
    with TestClient(app) as client:
        r_clk = client.post(
            "/v1/chat/completions",
            headers={
                "x-prismguard-upstream": "mock",
                "x-prismguard-mode": "smart_cloak",
                "x-prismguard-session": "e2e_audit_noleak_v34",
            },
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [
                    {
                        "role": "user",
                        "content": "内部经营快报：慕尼黑星耀能源预计营收48.6亿元、营业成本38.2亿元，算毛利。",
                    }
                ],
            },
        )
        assert r_clk.status_code == 200
        req_id = r_clk.headers.get("x-prismguard-request-id")
        rt = get_runtime()
        with sqlite3.connect(str(rt.audit.db_path)) as live_conn:
            live_row = live_conn.execute(
                "SELECT prompt_preview, hits_summary_json FROM audit_logs WHERE id = ?",
                (req_id,),
            ).fetchone()
        assert live_row is not None
        for secret in ("慕尼黑星耀能源", "48.6", "38.2"):
            assert secret not in str(live_row[0]), f"Live audit prompt_preview leaked {secret!r}: {live_row[0]}"
            assert secret not in str(live_row[1]), f"Live audit hits_summary_json leaked {secret!r}: {live_row[1]}"


# ===========================================================================
# 6. PAPILLON SEMANTIC ROLE FIX & ALL 4 SSE RESTORER FIXES
# ===========================================================================

def test_v34_papillon_two_revenues_no_fabricated_cost_or_margin():
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager()

    prompt = "未公开经营快报：华东区预计营收45亿元，华南区预计营收52亿元，请给大区总准备汇报要点。"
    vault = vm.get_or_create("papillon_two_rev", force_new_factor=True)
    res = scaler.cloak_text(prompt, l1.scan(prompt), vault, numeric_profile="tier_symbolic")

    assert res.effective_profile == "tier_symbolic"
    assert "45" not in res.cloaked_text and "52" not in res.cloaked_text
    # MUST NOT fabricate cost ratio or gross margin when both anchors are revenues!
    assert "成本占比" not in res.cloaked_text, f"PAPILLON fabricated 成本占比 for two revenues:\n{res.cloaked_text}"
    assert "毛利率" not in res.cloaked_text, f"PAPILLON fabricated 毛利率 for two revenues:\n{res.cloaked_text}"
    # MUST emit sum / diff / ratio slots!
    assert "[[FIN_SUM]]" in res.cloaked_text, f"Expected [[FIN_SUM]] in PAPILLON brief:\n{res.cloaked_text}"
    assert "[[FIN_DIFF]]" in res.cloaked_text, f"Expected [[FIN_DIFF]] in PAPILLON brief:\n{res.cloaked_text}"
    assert any(k in res.cloaked_text for k in ("比值", "占比", "差值", "合计")), res.cloaked_text

    # Verify symbolic restoration recovers exact sum (97亿元) and diff (7亿元)
    restorer = StreamRestorer(vault)
    restored, _ = _run_restorer_chunks(
        restorer,
        "两区营收合计[[FIN_SUM]]，差值[[FIN_DIFF]]，分别对应[[FIN_1]]与[[FIN_2]]。",
        chunk_size=4,
    )
    assert "97" in restored and "亿元" in restored, f"Failed to restore [[FIN_SUM]]=97: {restored}"
    assert "7" in restored, f"Failed to restore [[FIN_DIFF]]=7: {restored}"
    assert "45亿元" in restored and "52亿元" in restored


def test_v34_sse_restorer_all_4_fixes():
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager()

    prompt = "内部快报：慕尼黑星耀能源营收100亿元，营业成本80亿元，单瓦报价0.68元/W，核算毛利。"
    vault = vm.get_or_create("sse_v34_fixes", force_new_factor=True)
    vault.scale_factor = 2.0  # Deterministic k=2.0 -> 100->200, 80->160, profit 20->40.00亿元
    scaler.cloak_text(prompt, l1.scan(prompt), vault, numeric_profile="wide_anonymous")
    alias = vault.entity_to_alias["慕尼黑星耀能源"]

    # (a) External macro industry figure stays 5000 亿元 (NOT divided by k!)
    r_a = StreamRestorer(vault)
    out_a, tr_a = _run_restorer_chunks(r_a, "预计明年光伏行业整体营收规模将达到 5000 亿元。", chunk_size=3)
    assert "5000 亿元" in out_a or "5000亿元" in out_a, f"External macro 5000亿元 was wrongly divided: {out_a}"
    assert "2500" not in out_a, f"External macro 5000亿元 divided by k=2: {out_a}"

    # (b) External cue in first clause + internal subject after comma restores 40.00 -> 20.00 亿元
    r_b = StreamRestorer(vault)
    out_b, _ = _run_restorer_chunks(
        r_b,
        "参考行业平均水平，贵司本季度预计毛利为 40.00 亿元；同时当前光伏行业平均报价约0.70元/W。",
        chunk_size=3,
    )
    assert "20.00 亿元" in out_b or "20.00亿元" in out_b, f"Internal profit after comma cue not restored: {out_b}"
    assert "0.70元/W" in out_b, f"External industry avg 0.70元/W was wrongly scaled: {out_b}"

    # (c) Inline code JSON & fenced json block restore BOTH real client & scaled profit 40.00亿元 -> 20.00亿元
    # while programming fenced blocks (python) keep code literals exempt (Option A)!
    r_c = StreamRestorer(vault)
    inline_code_reply = (
        f'返回结构：`{{"client": "{alias}", "profit": "40.00亿元", "port": 8080}}`。\n'
        f'```json\n{{"client": "{alias}", "profit": "40.00亿元"}}\n```\n'
        f'```python\nprice = "200亿元"\n```\n'
    )
    out_c, _ = _run_restorer_chunks(r_c, inline_code_reply, chunk_size=4)
    assert out_c.count("慕尼黑星耀能源") == 2, f"Inline/fenced json did not restore real client: {out_c}"
    assert alias not in out_c, f"Inline/fenced json leaked alias: {out_c}"
    assert out_c.count("20.00亿元") == 2, f"Inline/fenced json did not restore 40.00亿元 -> 20.00亿元: {out_c}"
    assert "8080" in out_c, f"Unitless port number in inline code was corrupted: {out_c}"
    assert 'price = "200亿元"' in out_c, f"Python fenced code literal should remain exempt: {out_c}"

    # (d) Unpaired backtick on line 1 MUST NOT break restoration on line 2!
    r_d = StreamRestorer(vault)
    unpaired_reply = f"第一行说明：参数 `未闭合反引号\n第二行结论：{alias} 本季度预计毛利为 40.00 亿元。"
    out_d, _ = _run_restorer_chunks(r_d, unpaired_reply, chunk_size=3)
    assert "慕尼黑星耀能源" in out_d, f"Unpaired backtick broke entity restoration on line 2: {out_d}"
    assert "20.00 亿元" in out_d or "20.00亿元" in out_d, f"Unpaired backtick broke numeric restoration on line 2: {out_d}"


# ===========================================================================
# 7. FILE GATEWAY HARDENING & 100-ROW CSV SPEED (<250ms)
# ===========================================================================

def test_v34_file_gateway_json_csv_xlsx_zipbomb_and_speed():
    with TestClient(app) as client:
        # 1a. JSON with process secret key -> BLOCK (403, NOT PASS!)
        json_block = json.dumps(
            {"慕尼黑星耀能源": 48.6, "扩散炉温区880℃": 1, "revenue_yi": 100.5},
            ensure_ascii=False,
        ).encode("utf-8")
        r_jb = client.post(
            "/api/v1/files/cloak",
            files={"file": ("secret_mix.json", json_block, "application/json")},
        )
        assert r_jb.status_code == 403, f"JSON with process key was NOT blocked: {r_jb.status_code} {r_jb.text}"
        assert r_jb.json()["action"] == "BLOCK"

        # 1b. JSON with customer key + financial numeric values -> CLOAK (both key AND values!)
        json_cloak = json.dumps(
            {"慕尼黑星耀能源": 48.6, "revenue_yi": 100.5, "cost_yi": 80.4},
            ensure_ascii=False,
        ).encode("utf-8")
        r_jc = client.post(
            "/api/v1/files/cloak",
            files={"file": ("client_rev.json", json_cloak, "application/json")},
        )
        assert r_jc.status_code == 200, r_jc.text
        jc_data = r_jc.json()
        assert jc_data["action"] == "CLOAK", f"JSON customer+revenue was NOT cloaked: {jc_data}"
        out_json_str = base64.b64decode(jc_data["cloaked_base64"]).decode("utf-8")
        assert "慕尼黑星耀能源" not in out_json_str, f"JSON key leaked customer name: {out_json_str}"
        out_obj = json.loads(out_json_str)
        assert abs(float(out_obj["revenue_yi"]) - 100.5) > 0.5, f"JSON financial value revenue_yi not scaled: {out_obj}"
        assert abs(float(out_obj["cost_yi"]) - 80.4) > 0.5, f"JSON financial value cost_yi not scaled: {out_obj}"
        # Numeric value under customer key should also be scaled if treated as financial or key cloaked
        other_vals = [v for k, v in out_obj.items() if k not in {"revenue_yi", "cost_yi"}]
        assert len(other_vals) == 1
        assert abs(float(other_vals[0]) - 48.6) > 0.5, f"JSON numeric value under customer key not scaled: {out_obj}"

        # 2. CSV Row 0 header with customer name is cloaked!
        csv_hdr = "慕尼黑星耀能源预计营收(亿元),营业成本(亿元)\n48.6,38.2\n".encode("utf-8")
        r_csv = client.post(
            "/api/v1/files/cloak",
            files={"file": ("hdr_leak.csv", csv_hdr, "text/csv")},
        )
        assert r_csv.status_code == 200, r_csv.text
        csv_data = r_csv.json()
        assert csv_data["action"] == "CLOAK"
        csv_out = base64.b64decode(csv_data["cloaked_base64"]).decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(csv_out)))
        assert "慕尼黑星耀能源" not in rows[0][0], f"CSV Row 0 header leaked customer name: {rows[0]}"
        assert abs(float(rows[1][0]) - 48.6) > 0.5
        assert abs((float(rows[1][0]) / float(rows[1][1])) - (48.6 / 38.2)) < 0.02

        # 3. XLSX with Row-1 title + Row-2 header + Row-3 numeric & hardcoded formula `=48.6-38.2`
        shared = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<si><t>2026 Q3 内部财务快报</t></si>'
            '<si><t>客户名称</t></si>'
            '<si><t>预计营收(亿元)</t></si>'
            '<si><t>营业成本(亿元)</t></si>'
            '<si><t>毛利(亿元)</t></si>'
            '<si><t>慕尼黑星耀能源</t></si>'
            '</sst>'
        ).encode("utf-8")
        sheet = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData>'
            '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
            '<row r="2">'
            '<c r="A2" t="s"><v>1</v></c>'
            '<c r="B2" t="s"><v>2</v></c>'
            '<c r="C2" t="s"><v>3</v></c>'
            '<c r="D2" t="s"><v>4</v></c>'
            '</row>'
            '<row r="3">'
            '<c r="A3" t="s"><v>5</v></c>'
            '<c r="B3"><v>48.6</v></c>'
            '<c r="C3"><v>38.2</v></c>'
            '<c r="D3"><f>48.6-38.2</f><v>10.4</v></c>'
            '</row>'
            '</sheetData></worksheet>'
        ).encode("utf-8")
        calc_chain = b'<?xml version="1.0" encoding="UTF-8"?><calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="D3" i="1"/></calcChain>'
        xlsx_buf = io.BytesIO()
        with zipfile.ZipFile(xlsx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("xl/sharedStrings.xml", shared)
            zf.writestr("xl/worksheets/sheet1.xml", sheet)
            zf.writestr("xl/calcChain.xml", calc_chain)

        r_xls = client.post(
            "/api/v1/files/cloak",
            files={"file": ("titled_board.xlsx", xlsx_buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        assert r_xls.status_code in (200, 403), r_xls.text
        if r_xls.status_code == 200:
            xls_data = r_xls.json()
            assert xls_data["action"] == "CLOAK"
            out_xls = base64.b64decode(xls_data["cloaked_base64"])
            with zipfile.ZipFile(io.BytesIO(out_xls), "r") as zf:
                names = set(zf.namelist())
                ss_out = zf.read("xl/sharedStrings.xml").decode("utf-8")
                sh_bytes = zf.read("xl/worksheets/sheet1.xml")
                sh_root = ET.fromstring(sh_bytes)
            assert "慕尼黑星耀能源" not in ss_out
            assert "xl/calcChain.xml" not in names, "Stale xl/calcChain.xml was not removed after formula rewrite"
            cells = {el.attrib.get("r"): el for el in sh_root.iter() if el.tag.endswith("}c")}
            b3_val = float(next(c for c in cells["B3"] if c.tag.endswith("}v")).text)
            c3_val = float(next(c for c in cells["C3"] if c.tag.endswith("}v")).text)
            assert abs(b3_val - 48.6) > 0.5, f"Row-3 B3 numeric cell not scaled under Row-2 header: {b3_val}"
            assert abs(c3_val - 38.2) > 0.5, f"Row-3 C3 numeric cell not scaled under Row-2 header: {c3_val}"
            assert abs((b3_val / c3_val) - (48.6 / 38.2)) < 0.02
            d3_v = next((c for c in cells["D3"] if c.tag.endswith("}v")), None)
            d3_f = next((c for c in cells["D3"] if c.tag.endswith("}f")), None)
            assert d3_v is None, "Cached formula value <v>10.4</v> was not stripped!"
            if d3_f is not None and d3_f.text:
                assert "48.6" not in d3_f.text and "38.2" not in d3_f.text, (
                    f"Hardcoded numeric literal in Excel <f> formula leaked: {d3_f.text}"
                )

        # 3b. DOCX header/footer & XLSX comment/workbook sheet name cloaking
        docx_buf = io.BytesIO()
        with zipfile.ZipFile(docx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:body><w:p><w:r><w:t>季度会议纪要正文</w:t></w:r></w:p></w:body></w:document>',
            )
            zf.writestr(
                "word/header1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:p><w:r><w:t>绝密页眉：慕尼黑星耀能源预计营收48.6亿元</w:t></w:r></w:p></w:hdr>',
            )
        r_docx_hdr = client.post(
            "/api/v1/files/cloak",
            files={"file": ("hdr_secret.docx", docx_buf.getvalue(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        )
        assert r_docx_hdr.status_code == 200, r_docx_hdr.text
        assert r_docx_hdr.json()["action"] == "CLOAK"
        out_docx_bytes = base64.b64decode(r_docx_hdr.json()["cloaked_base64"])
        with zipfile.ZipFile(io.BytesIO(out_docx_bytes), "r") as zf:
            hdr_out = zf.read("word/header1.xml").decode("utf-8")
        assert "慕尼黑星耀能源" not in hdr_out, f"DOCX header1.xml leaked customer name: {hdr_out}"
        assert "48.6" not in hdr_out, f"DOCX header1.xml leaked financial amount: {hdr_out}"

        # 4. Malicious Zip Bomb `.xlsx` rejected cleanly (HTTP 400 or 403, NOT 200 or 500)
        bomb_buf = io.BytesIO()
        with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("xl/sharedStrings.xml", b"<sst>" + (b"A" * (40 * 1024 * 1024)) + b"</sst>")
        bomb_bytes = bomb_buf.getvalue()
        assert len(bomb_bytes) < 512 * 1024  # tiny compressed payload (~40KB) -> 1000x zip bomb!
        r_bomb = client.post(
            "/api/v1/files/cloak",
            files={"file": ("zip_bomb.xlsx", bomb_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        assert r_bomb.status_code in (400, 403, 413), f"Zip bomb was not rejected cleanly: {r_bomb.status_code} {r_bomb.text[:200]}"

        # 5. 100-row x 3-col CSV cloaks in < 250ms (proving per-cell ONNX bug is dead!)
        lines = ["客户名称,预计营收(亿元),营业成本(亿元)"]
        for idx in range(100):
            rev = round(20.0 + idx * 0.5, 2)
            cost = round(rev * 0.78, 2)
            cust = "慕尼黑星耀能源" if idx % 2 == 0 else "莱茵光储集团"
            lines.append(f"{cust},{rev},{cost}")
        csv_100 = "\n".join(lines).encode("utf-8")

        # Warm up once
        rt = get_runtime()
        process_document_cloak(
            filename="warm.csv",
            raw_bytes=csv_100[:200],
            decision_engine=rt.decision,
            scaler=rt.scaler,
            vault_getter=lambda sid: rt.vaults.get_or_create(sid, force_new_factor=True),
            policy=RuntimePolicy(mode="smart_cloak"),
            session_id="csv_speed_warm",
        )

        t0 = time.perf_counter()
        out_100 = process_document_cloak(
            filename="hundred_rows.csv",
            raw_bytes=csv_100,
            decision_engine=rt.decision,
            scaler=rt.scaler,
            vault_getter=lambda sid: rt.vaults.get_or_create(sid, force_new_factor=True),
            policy=RuntimePolicy(mode="smart_cloak"),
            session_id="csv_speed_100",
        )
        dt_100_ms = (time.perf_counter() - t0) * 1000.0
        assert out_100.action == "CLOAK"
        assert dt_100_ms < 250.0, f"100-row CSV cloak took {dt_100_ms:.1f}ms >= 250ms (per-cell ONNX bug still alive?)"
        parsed_100 = list(csv.reader(io.StringIO(out_100.cloaked_bytes.decode("utf-8-sig"))))
        assert len(parsed_100) == 101
        assert "慕尼黑星耀能源" not in out_100.cloaked_bytes.decode("utf-8-sig")
        assert abs(float(parsed_100[1][1]) - 20.0) > 0.3
        assert abs((float(parsed_100[50][1]) / float(parsed_100[50][2])) - (1.0 / 0.78)) < 0.02


# ===========================================================================
# 8. PROTOCOL COMPLIANCE, AUTO-SESSION, SECURITY AUTH, 413 & OBSERVABILITY
# ===========================================================================

def test_v34_openai_tools_forwarding_and_tool_calls_restoration_sync_and_stream():
    """Verify OpenAI /v1/chat/completions forwards tools/tool_choice/response_format,
    omits x-opencode-session on non-opencode URLs, and restores tool_calls in both non-stream & stream modes."""
    captured_requests: list[dict[str, Any]] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append({"url": str(request.url), "headers": dict(request.headers), "body": body})
        # Extract the cloaked customer alias and scaled amount from the user message sent to upstream!
        user_msg = ""
        for m in body.get("messages", []):
            if m.get("role") == "user":
                user_msg = str(m.get("content", ""))
        m_rev = re.search(r"(\d+(?:\.\d+)?)亿元", user_msg)
        scaled_rev = m_rev.group(0) if m_rev else "163亿元"
        # Identify cloaked pseudonym right before 预计营收
        m_alias = re.search(r"：([^\s：，,]+?)预计营收", user_msg)
        alias_seen = m_alias.group(1) if m_alias else "星河综合能源"
        tool_args = json.dumps({"customer": alias_seen, "revenue": scaled_rev}, ensure_ascii=False)

        if body.get("stream"):
            # Split tool_calls function.arguments across multiple SSE chunks!
            split_at = len(tool_args) // 2
            chunks = [
                {
                    "id": "chatcmpl-v34-stream",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": body.get("model", "gpt-4o"),
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "role": "assistant",
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_v34_stream_1",
                                        "type": "function",
                                        "function": {"name": "record_deal", "arguments": tool_args[:split_at]},
                                    }
                                ],
                            },
                            "finish_reason": None,
                        }
                    ],
                },
                {
                    "id": "chatcmpl-v34-stream",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": body.get("model", "gpt-4o"),
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {"arguments": tool_args[split_at:]},
                                    }
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 111, "completion_tokens": 22, "total_tokens": 133},
                },
            ]
            sse_payload = "".join(f"data: {json.dumps(c, ensure_ascii=False)}\n\n" for c in chunks) + "data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_payload.encode("utf-8"))

        resp_json = {
            "id": "chatcmpl-v34-sync",
            "object": "chat.completion",
            "created": 1700000000,
            "model": body.get("model", "gpt-4o"),
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_v34_sync_1",
                                "type": "function",
                                "function": {"name": "record_deal", "arguments": tool_args},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 105, "completion_tokens": 28, "total_tokens": 133},
        }
        return httpx.Response(200, json=resp_json)

    tools_spec = [
        {
            "type": "function",
            "function": {
                "name": "record_deal",
                "description": "Record a financial deal",
                "parameters": {
                    "type": "object",
                    "properties": {"customer": {"type": "string"}, "revenue": {"type": "string"}},
                    "required": ["customer", "revenue"],
                },
            },
        }
    ]

    old_url = settings.policy.upstream_base_url
    old_mode = settings.policy.upstream_mode
    old_key = settings.upstream_api_key
    old_budget = settings.policy.cross_session_budget_limit
    with TestClient(app) as client:
        rt = get_runtime()
        old_client = rt.upstream._client
        try:
            settings.update_policy(
                {
                    "upstream_base_url": "https://api.openai.com/v1",
                    "upstream_mode": "live",
                    "cross_session_budget_limit": 0,
                }
            )
            settings.upstream_api_key = "test-openai-mock-key"
            rt.upstream._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

            # 1. Non-streaming OpenAI tool call
            r_sync = client.post(
                "/v1/chat/completions",
                headers={"x-prismguard-session": f"oai_tools_sync_v34_{uuid.uuid4().hex[:8]}"},
                json={
                    "model": "gpt-4o",
                    "stream": False,
                    "tools": tools_spec,
                    "tool_choice": "auto",
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "user", "content": "内部经营快报：慕尼黑星耀能源预计营收100亿元，请调用工具记录。"}
                    ],
                },
            )
            assert r_sync.status_code == 200, r_sync.text
            assert len(captured_requests) >= 1
            sent_sync = captured_requests[-1]
            # Verify tools/tool_choice/response_format forwarded & x-opencode-session NOT leaked!
            assert sent_sync["body"].get("tools") == tools_spec, f"tools not forwarded: {sent_sync['body']}"
            assert sent_sync["body"].get("tool_choice") == "auto", f"tool_choice not forwarded: {sent_sync['body']}"
            assert sent_sync["body"].get("response_format") == {"type": "json_object"}, f"response_format not forwarded: {sent_sync['body']}"
            assert "x-opencode-session" not in {k.lower() for k in sent_sync["headers"]}, (
                f"Proprietary x-opencode-session leaked to api.openai.com: {sent_sync['headers']}"
            )
            # Verify real customer name did NOT leak to upstream
            assert "慕尼黑星耀能源" not in json.dumps(sent_sync["body"], ensure_ascii=False)

            sync_data = r_sync.json()
            msg = sync_data["choices"][0]["message"]
            assert msg.get("tool_calls"), f"tool_calls missing in non-streaming response: {sync_data}"
            parsed_args = json.loads(msg["tool_calls"][0]["function"]["arguments"])
            assert parsed_args["customer"] == "慕尼黑星耀能源", f"tool_calls customer not restored: {parsed_args}"
            assert "100" in parsed_args["revenue"] and "亿元" in parsed_args["revenue"], f"tool_calls revenue not restored: {parsed_args}"
            assert sync_data["choices"][0]["finish_reason"] == "tool_calls"

            # 2. Streaming OpenAI tool call
            r_stream = client.post(
                "/v1/chat/completions",
                headers={"x-prismguard-session": f"oai_tools_stream_v34_{uuid.uuid4().hex[:8]}"},
                json={
                    "model": "gpt-4o",
                    "stream": True,
                    "tools": tools_spec,
                    "tool_choice": "auto",
                    "messages": [
                        {"role": "user", "content": "内部经营快报：慕尼黑星耀能源预计营收100亿元，请流式调用工具记录。"}
                    ],
                },
            )
            assert r_stream.status_code == 200, r_stream.text
            arg_pieces: list[str] = []
            saw_tool_name = ""
            for line in r_stream.text.splitlines():
                if not line.startswith("data:"):
                    continue
                payload_s = line[5:].strip()
                if payload_s == "[DONE]":
                    continue
                ev = json.loads(payload_s)
                choices = ev.get("choices") or []
                if not choices:
                    continue
                for tc in choices[0].get("delta", {}).get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    if fn.get("name"):
                        saw_tool_name = fn["name"]
                    if fn.get("arguments"):
                        arg_pieces.append(fn["arguments"])
            assert saw_tool_name == "record_deal", f"Missing streamed tool name: {r_stream.text}"
            streamed_args = "".join(arg_pieces)
            assert "慕尼黑星耀能源" in streamed_args, f"Streamed tool_calls customer not restored: {streamed_args}"
            assert "100" in streamed_args and "亿元" in streamed_args, f"Streamed tool_calls revenue not restored: {streamed_args}"
        finally:
            rt.upstream._client = old_client
            settings.update_policy(
                {
                    "upstream_base_url": old_url,
                    "upstream_mode": old_mode,
                    "cross_session_budget_limit": old_budget,
                }
            )
            settings.upstream_api_key = old_key


def test_v34_anthropic_messages_tools_translation_and_tool_use_emission():
    """Verify Anthropic /v1/messages translates tools, tool_use & tool_result to OpenAI format
    and emits native Anthropic tool_use content block + stop_reason='tool_use' in sync & streaming modes."""
    captured: list[dict[str, Any]] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        # Inspect user text to extract cloaked alias & revenue
        all_txt = json.dumps(body.get("messages", []), ensure_ascii=False)
        m_rev = re.search(r"(\d+(?:\.\d+)?)亿元", all_txt)
        scaled_rev = m_rev.group(0) if m_rev else "163亿元"
        m_alias = re.search(r"：([^\s：，,\"']+?)预计营收", all_txt)
        alias_seen = m_alias.group(1) if m_alias else "星河综合能源"
        tool_args = json.dumps({"client": alias_seen, "amount": scaled_rev}, ensure_ascii=False)

        if body.get("stream"):
            mid = len(tool_args) // 2
            chunks = [
                {
                    "id": "chatcmpl-anth-stream",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": body.get("model", "claude-sonnet-4-5"),
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "role": "assistant",
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "toolu_v34_stream_1",
                                        "type": "function",
                                        "function": {"name": "save_forecast", "arguments": tool_args[:mid]},
                                    }
                                ],
                            },
                            "finish_reason": None,
                        }
                    ],
                },
                {
                    "id": "chatcmpl-anth-stream",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": body.get("model", "claude-sonnet-4-5"),
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {"arguments": tool_args[mid:]},
                                    }
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                },
            ]
            sse_payload = "".join(f"data: {json.dumps(c, ensure_ascii=False)}\n\n" for c in chunks) + "data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_payload.encode("utf-8"))

        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-anth-sync",
                "object": "chat.completion",
                "created": 1700000000,
                "model": body.get("model", "claude-sonnet-4-5"),
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "toolu_v34_sync_1",
                                    "type": "function",
                                    "function": {"name": "save_forecast", "arguments": tool_args},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 90, "completion_tokens": 25, "total_tokens": 115},
            },
        )

    anth_tools = [
        {
            "name": "save_forecast",
            "description": "Save client revenue forecast",
            "input_schema": {
                "type": "object",
                "properties": {"client": {"type": "string"}, "amount": {"type": "string"}},
                "required": ["client", "amount"],
            },
        }
    ]
    anth_messages = [
        {"role": "user", "content": "内部经营快报：慕尼黑星耀能源预计营收100亿元，先查询历史记录再保存。"},
        {
            "role": "assistant",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_prev_1",
                    "name": "lookup_client",
                    "input": {"client": "慕尼黑星耀能源"},
                }
            ],
        },
        {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": "toolu_prev_1",
                    "content": "慕尼黑星耀能源历史营收80亿元",
                }
            ],
        },
    ]

    old_url = settings.policy.upstream_base_url
    old_mode = settings.policy.upstream_mode
    old_key = settings.upstream_api_key
    old_budget = settings.policy.cross_session_budget_limit
    with TestClient(app) as client:
        rt = get_runtime()
        old_client = rt.upstream._client
        try:
            settings.update_policy(
                {
                    "upstream_base_url": "https://api.openai.com/v1",
                    "upstream_mode": "live",
                    "cross_session_budget_limit": 0,
                }
            )
            settings.upstream_api_key = "test-anth-mock-key"
            rt.upstream._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

            # 1. Non-streaming Anthropic /v1/messages
            r_sync = client.post(
                "/v1/messages",
                headers={"x-prismguard-session": f"anth_tools_sync_v34_{uuid.uuid4().hex[:8]}"},
                json={
                    "model": "claude-sonnet-4-5",
                    "max_tokens": 512,
                    "tools": anth_tools,
                    "tool_choice": {"type": "auto"},
                    "messages": anth_messages,
                    "stream": False,
                },
            )
            assert r_sync.status_code == 200, r_sync.text
            sent = captured[-1]
            # Verify Anthropic tools -> OpenAI tools translation
            assert sent.get("tools") and sent["tools"][0]["function"]["name"] == "save_forecast", f"Anthropic tools not translated: {sent}"
            # Verify Anthropic tool_use -> OpenAI assistant.tool_calls AND tool_result -> OpenAI role="tool"
            sent_msgs = sent["messages"]
            assert any(m.get("role") == "assistant" and m.get("tool_calls") for m in sent_msgs), (
                f"Anthropic tool_use was not translated to OpenAI assistant.tool_calls: {sent_msgs}"
            )
            assert any(m.get("role") == "tool" and m.get("tool_call_id") == "toolu_prev_1" for m in sent_msgs), (
                f"Anthropic tool_result was not translated to OpenAI role='tool': {sent_msgs}"
            )
            assert "慕尼黑星耀能源" not in json.dumps(sent_msgs, ensure_ascii=False), "Real customer leaked in translated Anthropic messages!"

            data = r_sync.json()
            assert data.get("stop_reason") == "tool_use", f"Expected stop_reason='tool_use', got: {data}"
            tool_blocks = [b for b in data.get("content", []) if b.get("type") == "tool_use"]
            assert len(tool_blocks) == 1, f"Expected native Anthropic tool_use block: {data}"
            assert tool_blocks[0]["name"] == "save_forecast"
            assert tool_blocks[0]["input"]["client"] == "慕尼黑星耀能源", f"Anthropic tool_use client not restored: {tool_blocks[0]}"
            assert "100" in str(tool_blocks[0]["input"]["amount"]), f"Anthropic tool_use amount not restored: {tool_blocks[0]}"

            # 2. Streaming Anthropic /v1/messages
            r_stream = client.post(
                "/v1/messages",
                headers={"x-prismguard-session": f"anth_tools_stream_v34_{uuid.uuid4().hex[:8]}"},
                json={
                    "model": "claude-sonnet-4-5",
                    "max_tokens": 512,
                    "tools": anth_tools,
                    "messages": anth_messages,
                    "stream": True,
                },
            )
            assert r_stream.status_code == 200, r_stream.text
            assert '"type": "tool_use"' in r_stream.text or '"type":"tool_use"' in r_stream.text, (
                f"Missing content_block_start tool_use in Anthropic stream:\n{r_stream.text}"
            )
            assert "input_json_delta" in r_stream.text, f"Missing input_json_delta in Anthropic stream:\n{r_stream.text}"
            assert '"stop_reason": "tool_use"' in r_stream.text or '"stop_reason":"tool_use"' in r_stream.text, (
                f"Missing stop_reason=tool_use in Anthropic stream:\n{r_stream.text}"
            )
            # Reassemble partial_json from input_json_delta events and check restoration!
            partial_json_parts: list[str] = []
            for line in r_stream.text.splitlines():
                if line.startswith("data:"):
                    try:
                        ev = json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
                    delta = ev.get("delta") or {}
                    if delta.get("type") == "input_json_delta":
                        partial_json_parts.append(delta.get("partial_json", ""))
            joined_input = "".join(partial_json_parts)
            assert "慕尼黑星耀能源" in joined_input, f"Anthropic streamed tool_use input did not restore client: {joined_input}"
            assert "100" in joined_input, f"Anthropic streamed tool_use input did not restore amount: {joined_input}"
        finally:
            rt.upstream._client = old_client
            settings.update_policy(
                {
                    "upstream_base_url": old_url,
                    "upstream_mode": old_mode,
                    "cross_session_budget_limit": old_budget,
                }
            )
            settings.upstream_api_key = old_key


def test_v34_auto_session_multi_turn_without_session_header():
    """Multi-turn OpenAI requests WITHOUT x-prismguard-session header must automatically
    derive the same conversation session ID, reusing identical Vault scale_factor & pseudonym."""
    with TestClient(app) as client:
        turn1_user = "内部经营快报：慕尼黑星耀能源Q3预计营收100亿元，营业成本80亿元，请核算毛利（自动会话测试V34）。"
        r1 = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [{"role": "user", "content": turn1_user}],
            },
        )
        assert r1.status_code == 200, r1.text
        sess_1 = r1.headers.get("x-prismguard-session")
        assert sess_1 and sess_1.startswith("conv_"), f"Expected auto conv_* session header, got: {sess_1!r}"

        rt = get_runtime()
        v1 = rt.vaults.get(sess_1)
        assert v1 is not None
        factor_1 = v1.scale_factor
        alias_1 = v1.entity_to_alias["慕尼黑星耀能源"]

        # Turn 2 appends assistant reply + follow-up user turn, STILL without x-prismguard-session header!
        r2 = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [
                    {"role": "user", "content": turn1_user},
                    {"role": "assistant", "content": r1.json()["choices"][0]["message"]["content"]},
                    {"role": "user", "content": "如果慕尼黑星耀能源Q4营收提升到120亿元、成本90亿元呢？"},
                ],
            },
        )
        assert r2.status_code == 200, r2.text
        sess_2 = r2.headers.get("x-prismguard-session")
        assert sess_2 == sess_1, f"Multi-turn auto-session drifted! Turn1={sess_1} vs Turn2={sess_2}"

        v2 = rt.vaults.get(sess_2)
        assert v2 is not None
        assert v2.scale_factor == factor_1, f"Scale factor drifted across turns: {factor_1} -> {v2.scale_factor}"
        assert v2.entity_to_alias["慕尼黑星耀能源"] == alias_1, "Pseudonym drifted across multi-turn conversation!"


def test_v34_non_loopback_admin_fail_closed_401_and_upload_413_and_observability():
    old_token = settings.admin_token
    old_allow_public = getattr(settings, "allow_insecure_public_admin", False)
    with TestClient(app) as client:
        try:
            settings.admin_token = ""
            if hasattr(settings, "allow_insecure_public_admin"):
                settings.allow_insecure_public_admin = False

            # Non-loopback client via X-Forwarded-For hitting admin routes without PRISM_ADMIN_TOKEN -> HTTP 401!
            ext_headers = {"X-Forwarded-For": "203.0.113.5"}
            r_pol = client.put("/api/policy", headers=ext_headers, json={"mode": "smart_cloak"})
            assert r_pol.status_code == 401, f"Non-loopback PUT /api/policy was NOT 401: {r_pol.status_code} {r_pol.text}"

            r_aud = client.get("/api/audit/logs", headers=ext_headers)
            assert r_aud.status_code == 401, f"Non-loopback GET /api/audit/logs was NOT 401: {r_aud.status_code} {r_aud.text}"

            r_kb = client.post(
                "/api/kb/entries",
                headers=ext_headers,
                json={"category": "customer_entity", "text": "未授权注入测试客户"},
            )
            assert r_kb.status_code == 401, f"Non-loopback POST /api/kb/entries was NOT 401: {r_kb.status_code} {r_kb.text}"

            r_res = client.post(
                "/api/v1/restore",
                headers=ext_headers,
                json={"session_id": "none", "restore_token": "none", "text": "test"},
            )
            assert r_res.status_code == 401, f"Non-loopback POST /api/v1/restore was NOT 401: {r_res.status_code} {r_res.text}"

            # Loopback client continues working seamlessly
            r_local = client.get("/api/audit/logs")
            assert r_local.status_code == 200

            # Unauthenticated non-loopback `x-prismguard-upstream: live` override when policy is mock
            old_up_mode = settings.policy.upstream_mode
            old_up_key = settings.upstream_api_key
            old_up_url = settings.policy.upstream_base_url
            try:
                settings.policy.upstream_mode = "mock"
                settings.upstream_api_key = "test-live-key"
                settings.policy.upstream_base_url = "http://127.0.0.1:1/unreachable/v1"
                r_live_override = client.post(
                    "/v1/chat/completions",
                    headers={
                        "X-Forwarded-For": "203.0.113.5",
                        "x-prismguard-upstream": "live",
                    },
                    json={
                        "model": "deepseek-v4.1-flash",
                        "stream": False,
                        "messages": [{"role": "user", "content": "请解释光伏发电基本公开原理。"}],
                    },
                )
                # Either rejected with 401/403 OR safely ignored so it runs mock (HTTP 200) instead of hitting unreachable live URL (502)!
                assert r_live_override.status_code in (200, 401, 403), (
                    f"Unauthenticated non-loopback live override attempted live upstream call! status={r_live_override.status_code}"
                )
            finally:
                settings.policy.upstream_mode = old_up_mode
                settings.upstream_api_key = old_up_key
                settings.policy.upstream_base_url = old_up_url

            # Oversized upload (>8MB) to /api/v1/files/cloak -> HTTP 413 Payload Too Large!
            oversized = b"A" * (8 * 1024 * 1024 + 65536)
            r_413 = client.post(
                "/api/v1/files/cloak",
                files={"file": ("huge_upload.txt", oversized, "text/plain")},
            )
            assert r_413.status_code == 413, f"Oversized >8MB upload did not return HTTP 413: {r_413.status_code} {r_413.text}"

            # Observability endpoints: GET /api/benchmark/thirdparty & GET /metrics -> HTTP 200!
            r_tp = client.get("/api/benchmark/thirdparty")
            assert r_tp.status_code == 200, f"GET /api/benchmark/thirdparty failed: {r_tp.status_code} {r_tp.text}"
            tp_json = r_tp.json()
            assert isinstance(tp_json, dict) and len(tp_json) > 0

            r_prom = client.get("/metrics")
            assert r_prom.status_code == 200, f"GET /metrics failed: {r_prom.status_code} {r_prom.text}"
            assert "prismguard" in r_prom.text.lower() or "# help" in r_prom.text.lower() or "# type" in r_prom.text.lower(), (
                f"GET /metrics did not return Prometheus exposition format:\n{r_prom.text[:300]}"
            )
        finally:
            settings.admin_token = old_token
            if hasattr(settings, "allow_insecure_public_admin"):
                settings.allow_insecure_public_admin = old_allow_public


def test_v34_skeleton_arbiter_zero_exposure_unskeletonized_guard():
    """When mode=='llm_skeleton', if locked_ids and gray_ids are both empty AND text len > 40,
    arbiter MUST fail-closed locally and NEVER send raw unredacted prose to cloud LLM."""
    from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter

    old_mode = settings.policy.upstream_mode
    old_key = settings.upstream_api_key
    old_url = settings.policy.upstream_base_url
    try:
        settings.policy.upstream_mode = "live"
        settings.upstream_api_key = "sk-test-skeleton-guard"
        settings.policy.upstream_base_url = "http://127.0.0.1:1/must-not-be-called/v1"
        arbiter = MonotonicSkeletonArbiter(settings)

        raw_prose = (
            "这是一段超过四十个字符且没有任何已脱敏硬锁令牌或灰色规格令牌的纯中文自然语言长文本，"
            "在骨架模式未完成任何脱敏替换时绝不允许原样外发至云端大模型进行仲裁。"
        )
        assert len(raw_prose) > 40
        out = arbiter.arbitrate_sync(text=raw_prose, hits=[], base_action="PASS", mode="llm_skeleton")
        assert out.verdict.outbound_llm_called is False, (
            f"Skeleton arbiter sent unredacted raw prose (>40 chars, 0 tokens) to cloud LLM! verdict={out.verdict}"
        )
    finally:
        settings.policy.upstream_mode = old_mode
        settings.upstream_api_key = old_key
        settings.policy.upstream_base_url = old_url

