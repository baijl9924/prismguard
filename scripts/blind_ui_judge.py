"""True Blind Pairwise + Absolute Multimodal UI Judge (kimi-k3.1-pro, temperature=0).

Randomizes candidate ordering (A vs B) using deterministic per-round seed so the judge
has ZERO knowledge of which screenshots are 'old' vs 'new' or what changed.
Saves both the anonymized mapping and full judge critique for reproducible 3-round evolution.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


BLIND_SYSTEM_PROMPT = """你是一位曾在 Stripe、Linear、Cloudflare 担任设计总监的顶级商业产品 UI/UX 盲评评委。
现在你会看到同一款企业级 AI 安全网关产品（PrismGuard：企业大模型敏感信息保形代理网关）的两套界面方案：**方案 A** 和 **方案 B**，每套均提供 4 张 1440×900 实拍桌面截图（主控制台 Cloak 态、主控制台 Block 态、词库策略页、实测基准看板页）。

【严格盲评规则】
1. 你完全不知道 A 和 B 哪个是旧版、哪个是新版、哪个经过优化。你必须完全基于像素截图本身做冷酷、客观的商业产品级盲评。
2. 严禁客套和给同情分：普通 AI 生成的深色/浅色 SaaS 卡片模板最高只给 65–74 分；具备明显商业规范感但仍有信息过载或细节瑕疵给 75–84 分；达到真正一线企业开发者工具水准（克制、清晰、高信噪比、排版与图表精良、无 AI 模板味）才可给 85–92 分；顶级标杆给 93+ 分。
3. 你必须从以下 5 个维度分别给 **方案 A** 和 **方案 B** 打分（满分 100）：
   - `anti_ai_slop_distinctiveness`（去 AI 模板味与品牌辨识度，满分 25）：是否摆脱廉价 AI 仪表盘感（如满屏彩色小徽章、嵌套圆角阴影卡片、中点拼接标题、杂乱等宽字体）？配色、材质、视觉锚点是否克制而有记忆点？
   - `hierarchy_and_clarity`（首屏信息层次与视觉呼吸感，满分 25）：第一眼 3 秒内能否看懂核心价值？留白、字号阶梯、行高、视觉焦点是否清晰，不拥挤、不靠费力滚动找关键对比？
   - `prism_storytelling`（业务叙事清晰度，满分 20）：员工真实输入/还原 vs 云端平行宇宙假数据 vs 工艺 0 字节拦截，三者的空间对照关系是否直观秒懂？
   - `data_and_chart_craft`（数据密度控制、排版与图表工艺，满分 15）：数字表格、基准柱状图、坐标轴、100ms 红线、错例与边界披露是否清晰无裁切、具备商业/学术报告级质感？
   - `enterprise_polish_and_trust`（企业级可信度与全页一致性，满分 15）：主界面、阻断态、词库页、基准页四屏之间设计语言是否高度统一、无割裂、让人愿意在真实企业生产环境部署？
4. 明确裁决 `winner`（"A" 或 "B"）并给出简洁硬核理由；同时针对你判定得分更高的那一方（或两方各自）列出 **Top 5 最具提升价值的具体像素级/交互级缺陷**，必须精确到具体页面、具体区域、具体视觉问题和可落地修改指令。

【严格输出格式】只输出合法 JSON，禁止 Markdown 代码块外附加文字：
{
  "winner": "A" | "B",
  "margin_summary": "一句话说明胜出方案赢在哪里",
  "candidate_A": {
    "total_score": 0,
    "dimensions": {
      "anti_ai_slop_distinctiveness": {"score": 0, "max": 25, "comment": "..."},
      "hierarchy_and_clarity": {"score": 0, "max": 25, "comment": "..."},
      "prism_storytelling": {"score": 0, "max": 20, "comment": "..."},
      "data_and_chart_craft": {"score": 0, "max": 15, "comment": "..."},
      "enterprise_polish_and_trust": {"score": 0, "max": 15, "comment": "..."}
    },
    "top_5_defects": [
      {"priority": "P0|P1", "page": "Cloak|Block|KB|Benchmark|Global", "issue": "...", "concrete_fix": "..."}
    ]
  },
  "candidate_B": {
    "total_score": 0,
    "dimensions": {
      "anti_ai_slop_distinctiveness": {"score": 0, "max": 25, "comment": "..."},
      "hierarchy_and_clarity": {"score": 0, "max": 25, "comment": "..."},
      "prism_storytelling": {"score": 0, "max": 20, "comment": "..."},
      "data_and_chart_craft": {"score": 0, "max": 15, "comment": "..."},
      "enterprise_polish_and_trust": {"score": 0, "max": 15, "comment": "..."}
    },
    "top_5_defects": [
      {"priority": "P0|P1", "page": "Cloak|Block|KB|Benchmark|Global", "issue": "...", "concrete_fix": "..."}
    ]
  }
}
"""


def load_env(env_path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not env_path.exists():
        return env
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def encode_png(path: Path) -> str:
    b64 = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def extract_json(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        s, e = text.find("{"), text.rfind("}")
        return json.loads(text[s : e + 1])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--round", type=int, required=True)
    parser.add_argument("--baseline-dir", type=str, required=True)
    parser.add_argument("--baseline-label", type=str, required=True)
    parser.add_argument("--challenger-dir", type=str, required=True)
    parser.add_argument("--challenger-label", type=str, required=True)
    parser.add_argument("--out-json", type=str, required=True)
    args = parser.parse_args()

    env = load_env(ROOT / ".env")
    base_url = env.get("JUDGE_BASE_URL", "https://opencode.ai/inference/go/openai/v1").rstrip("/")
    api_key = env.get("JUDGE_API_KEY") or os.environ.get("JUDGE_API_KEY")
    model = env.get("JUDGE_MODEL", "kimi-k3.1-pro")
    if not api_key:
        raise RuntimeError("JUDGE_API_KEY missing")

    # Deterministic blind coin flip per round (truly hides baseline vs challenger order!)
    seed_int = int(hashlib.sha256(f"prism_blind_ui_r{args.round}_{args.challenger_label}".encode()).hexdigest()[:8], 16)
    rng = random.Random(seed_int)
    challenger_is_a = bool(rng.randint(0, 1))

    if challenger_is_a:
        slot_a = (args.challenger_label, Path(args.challenger_dir))
        slot_b = (args.baseline_label, Path(args.baseline_dir))
    else:
        slot_a = (args.baseline_label, Path(args.baseline_dir))
        slot_b = (args.challenger_label, Path(args.challenger_dir))

    shot_names = [
        ("01_console_cloak.png", "主控制台 · 保形换皮态 (Cloak)"),
        ("02_console_block.png", "主控制台 · 工艺阻断态 (Block)"),
        ("03_kb_hotreload.png", "词库与策略管理页"),
        ("04_benchmark.png", "实测基准对比看板页"),
    ]

    user_content: list[dict[str, Any]] = [
        {
            "type": "text",
            "text": (
                f"盲评轮次：Round {args.round}。\n"
                "请严格按 System Prompt 对以下两套匿名界面方案（方案 A vs 方案 B）进行冷酷的商业产品级视觉与体验盲评，输出合法 JSON："
            ),
        }
    ]

    for tag, (_, folder) in (("方案 A", slot_a), ("方案 B", slot_b)):
        user_content.append({"type": "text", "text": f"\n========== {tag}（共 4 张 1440×900 实拍截图） =========="})
        for fname, desc in shot_names:
            fpath = folder / fname
            if not fpath.exists():
                raise FileNotFoundError(f"Missing screenshot: {fpath}")
            user_content.append({"type": "text", "text": f"[{tag} - {desc}]"})
            user_content.append({"type": "image_url", "image_url": {"url": encode_png(fpath)}})

    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": 24576,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": BLIND_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
    }

    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "x-opencode-session": f"ses_prismguard_blind_ui_r{args.round}",
            "User-Agent": "PrismGuard-BlindUIJudge/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Blind Judge HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}") from exc

    content = body["choices"][0]["message"].get("content") or ""
    parsed = extract_json(content)

    # Unblind result cleanly for our engineering report
    winner_slot = parsed.get("winner")
    winner_label = slot_a[0] if winner_slot == "A" else slot_b[0]
    unblinded = {
        "round": args.round,
        "model": model,
        "blind_mapping": {"A": slot_a[0], "B": slot_b[0]},
        "winner_slot": winner_slot,
        "winner_label": winner_label,
        "baseline_label": args.baseline_label,
        "challenger_label": args.challenger_label,
        "baseline_score": parsed["candidate_B" if challenger_is_a else "candidate_A"]["total_score"],
        "challenger_score": parsed["candidate_A" if challenger_is_a else "candidate_B"]["total_score"],
        "challenger_defects": parsed["candidate_A" if challenger_is_a else "candidate_B"]["top_5_defects"],
        "raw_blind_judgment": parsed,
    }

    out_path = Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(unblinded, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"\n========== BLIND UI JUDGE (ROUND {args.round}) ==========")
    print(f"Blind Mapping: A={slot_a[0]} | B={slot_b[0]}")
    print(f"Winner: {winner_slot} => [{winner_label}]")
    print(f"Scores: {args.baseline_label}={unblinded['baseline_score']}/100  vs  {args.challenger_label}={unblinded['challenger_score']}/100 (delta={unblinded['challenger_score'] - unblinded['baseline_score']:+d})")
    print("Margin:", parsed.get("margin_summary"))
    print(f"\nTop 5 Defects for Challenger ({args.challenger_label}):")
    for d in unblinded["challenger_defects"]:
        print(f"  [{d.get('priority')}] ({d.get('page')}) {d.get('issue')} -> {d.get('concrete_fix')}")


if __name__ == "__main__":
    main()
