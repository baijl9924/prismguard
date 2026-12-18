"""Automated Zero-Drift Release Gate (`scripts/assert_zero_drift.py`).

Programmatically verifies across ALL competition deliverables:
- `benchmarks/release_manifest.json`
- `demo/PrismGuard_V40_Demo_Transcript.json` + `demo/PrismGuard_V40_Demo.mp4`
- `README.md`, `HANDOFF.md`, `NOTICE.md`, `EVOLUTION_LOG.md`
- `docs/PrismGuard_V40_作品说明书.pdf` (pypdf extracted full text)
- Frozen candidate ZIP (`PrismGuard_LingzhuCup2026_Final.zip` + `.sha256`)
- Clean-room ZIP repro audit (`.judge_runs/gen{N}/clean_zip_repro_audit.json`)
- Immutable `scripts/judge_prompt.txt` (`git diff` == empty)

Exits non-zero if ANY `0.0` metric bug, test-count drift, stale `1,043`/`190+`/`192`/`20+` drift,
or candidate vs clean-repro ZIP SHA256 mismatch exists!
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "benchmarks" / "release_manifest.json"
TRANSCRIPT_PATH = ROOT / "demo" / "PrismGuard_V40_Demo_Transcript.json"
DEMO_MP4_PATH = ROOT / "demo" / "PrismGuard_V40_Demo.mp4"
PDF_PATH = ROOT / "docs" / "PrismGuard_V40_作品说明书.pdf"
README_PATH = ROOT / "README.md"
HANDOFF_PATH = ROOT / "HANDOFF.md"
NOTICE_PATH = ROOT / "NOTICE.md"
EVOLUTION_PATH = ROOT / "EVOLUTION_LOG.md"
DEFAULT_ZIP = ROOT.parent / "PrismGuard_LingzhuCup2026_Final.zip"


def _resolve_latest_clean_zip_audit() -> Path:
    """Resolve the highest-generation `.judge_runs/gen*/clean_zip_repro_audit.json` dynamically."""
    runs_dir = ROOT / ".judge_runs"
    if runs_dir.is_dir():
        candidates: list[tuple[int, float, Path]] = []
        for p in runs_dir.glob("gen*/clean_zip_repro_audit.json"):
            m = re.fullmatch(r"gen(\d+)", p.parent.name)
            gen_num = int(m.group(1)) if m else -1
            try:
                mtime = p.stat().st_mtime
            except OSError:
                mtime = 0.0
            candidates.append((gen_num, mtime, p))
        if candidates:
            candidates.sort(key=lambda item: (item[0], item[1]))
            return candidates[-1][2]
    return ROOT / ".judge_runs" / "gen12" / "clean_zip_repro_audit.json"


DEFAULT_CLEAN_AUDIT = _resolve_latest_clean_zip_audit()


def _extract_pdf_text(pdf_path: Path) -> tuple[int, str]:
    from pypdf import PdfReader  # type: ignore[import-not-found]

    reader = PdfReader(str(pdf_path))
    text = "\n".join((p.extract_text() or "") for p in reader.pages)
    return len(reader.pages), text


def _check_zero_bugs_in_dict(obj: Any, path: str, allowed_zero_keys: set[str], errors: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else k
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                if float(v) == 0.0 and k not in allowed_zero_keys and not any(
                    tok in k for tok in ("fpr", "fn_", "_fn", "leak", "false_403", "viol", "error_count")
                ):
                    errors.append(f"Unexpected 0.0 metric at {sub}")
            else:
                _check_zero_bugs_in_dict(v, sub, allowed_zero_keys, errors)


def _check_demo(man: dict[str, Any], errors: list[str], pt_s: str, vt_s: str, pw_s: str) -> None:
    # 2. Verify Demo Transcript JSON & MP4 alignment + ZERO 0.0 bugs + ZERO stale numbers
    if not TRANSCRIPT_PATH.is_file():
        errors.append(f"Missing {TRANSCRIPT_PATH}")
    else:
        tr_raw = TRANSCRIPT_PATH.read_text(encoding="utf-8")
        tr = json.loads(tr_raw)
        vm = tr.get("v40_verified_metrics") or {}
        _check_zero_bugs_in_dict(
            vm,
            "transcript.v40_verified_metrics",
            allowed_zero_keys={
                "strict_fpr_pct",
                "prismguard_strict_fpr",
                "exact_numeric_bytes_leaked_after_escalation",
                "alpha_0_05_post_arbiter_fn_rate_pct",
                "alpha_0_01_post_arbiter_fn_rate_pct",
                "round5_untouched_alpha_0_05_post_arbiter_fn_pct",
            },
            errors=errors,
        )
        av = vm.get("automated_verification") or {}
        if pt_s not in str(av.get("backend_pytest", "")):
            errors.append(f"Transcript pytest mismatch: {av.get('backend_pytest')!r} vs manifest {pt_s}")
        if vt_s not in str(av.get("frontend_vitest", "")):
            errors.append(f"Transcript vitest mismatch: {av.get('frontend_vitest')!r} vs manifest {vt_s}")
        if pw_s not in str(av.get("playwright_e2e", "")):
            errors.append(f"Transcript playwright mismatch: {av.get('playwright_e2e')!r} vs manifest {pw_s}")
        # Prevent pre-repro false vs post-repro true mismatch on clean_zip_repro_verified
        if "clean_zip_repro_verified" in av:
            if bool(av["clean_zip_repro_verified"]) != bool(man.get("clean_zip_repro_verified", False)):
                errors.append(
                    f"Transcript clean_zip_repro_verified ({av['clean_zip_repro_verified']}) "
                    f"disagrees with release_manifest.json ({man.get('clean_zip_repro_verified')})"
                )
        elif not str(av.get("clean_zip_repro_audit_ref", "")).endswith("clean_zip_repro_audit.json"):
            errors.append(
                "Transcript automated_verification omits clean_zip_repro_verified without clean_zip_repro_audit_ref"
            )
        if DEMO_MP4_PATH.is_file():
            actual_mp4_sha = hashlib.sha256(DEMO_MP4_PATH.read_bytes()).hexdigest()
            if (tr.get("media_metadata") or {}).get("sha256") != actual_mp4_sha:
                errors.append("Transcript media_metadata.sha256 does not match demo/PrismGuard_V40_Demo.mp4 on disk")
            if man.get("demo_sha256") != actual_mp4_sha:
                errors.append("release_manifest.json demo_sha256 does not match demo/PrismGuard_V40_Demo.mp4 on disk")
        # Stale Gen 10/11 strings must NEVER remain in Transcript voiceover/subtitles/sync statement!
        stale_transcript_patterns = [
            (r"190\+\s*pytest", "stale '190+ pytest'"),
            (r"20\+\s*(?:E2E|Playwright)", "stale '20+ E2E/Playwright'"),
            (r"98\.77%", "stale Gen10 OOD 98.77%"),
            (r"九十八点七七", "stale Gen10 voiceover 九十八点七七"),
            (r"1,043", "stale 1,043 total web count"),
            (r"183\.77", "stale Gen11 Redline 2 183.77ms"),
            (r"192/192", "stale 192/192 pytest"),
        ]
        for pat, desc in stale_transcript_patterns:
            if re.search(pat, tr_raw):
                errors.append(f"Transcript contains {desc} (matched /{pat}/)")


def _check_docs(errors: list[str], tp_tot: int, tp_tot_comma: str, pt_s: str, vt_s: str, pw_s: str, pt_n: int, vt_n: int) -> None:
    # 3. Verify README.md, HANDOFF.md, NOTICE.md, EVOLUTION_LOG.md
    for doc_name, doc_path in (
        ("README.md", README_PATH),
        ("HANDOFF.md", HANDOFF_PATH),
        ("NOTICE.md", NOTICE_PATH),
    ):
        if not doc_path.is_file():
            errors.append(f"Missing {doc_name}")
            continue
        txt = doc_path.read_text(encoding="utf-8")
        if pt_s not in txt and str(pt_n) not in txt:
            errors.append(f"{doc_name} missing current pytest count ({pt_s})")
        if vt_s not in txt and f"{vt_n} 项" not in txt:
            errors.append(f"{doc_name} missing current Vitest count ({vt_s})")
        if pw_s not in txt:
            errors.append(f"{doc_name} missing current Playwright count ({pw_s})")
        if tp_tot_comma not in txt and str(tp_tot) not in txt:
            errors.append(f"{doc_name} missing current thirdparty total ({tp_tot_comma})")
        if "Round 5" not in txt:
            errors.append(f"{doc_name} missing Round 5 blind split disclosure")
        if doc_name in ("README.md", "HANDOFF.md"):
            if "Strict" not in txt or "14" not in txt or "FinGPT" not in txt:
                errors.append(f"{doc_name} missing explicit R5 Smart vs Strict (14 BLOCK: 10 FinGPT + 4 zh.wikipedia) clarification")
        # Check for stale test counts & stale Gen11 4T 183.77ms failure
        for pat, desc in [
            (r"\b190/190\b|\b190\+\s*pytest\b", "stale 190 pytest"),
            (r"\b192/192\b|\b192\s*项\*\*后端", "stale 192 pytest"),
            (r"Playwright[^0-9\n]{0,12}\b20/20\b|Playwright[^0-9\n]{0,12}\b22/22\b", "stale 20/22 Playwright"),
            (r"183\.77\s*ms", "stale Gen11 Redline 2 183.77 ms"),
            (r"benchmarks/clean_zip_repro_audit\.json", "stale in-benchmarks clean_zip_repro_audit.json path"),
            (r"1,470\s*条(?:真实)?公网", f"stale 1,470 total web count (should be {tp_tot_comma})"),
            (r"1,043\s*条(?:真实)?公网", f"stale 1,043 total web count (should be {tp_tot_comma})"),
        ]:
            if re.search(pat, txt):
                errors.append(f"{doc_name} contains {desc}")
        # If pytest count grew beyond 197, ensure no stale 197/197 remains in current-state docs
        if pt_n != 197 and re.search(r"\b197/197\b|\*\*197\s*项\*\*", txt):
            errors.append(f"{doc_name} contains stale 197 pytest count (current={pt_s})")
        if vt_n != 28 and re.search(r"\b28/28\b|28\s*项", txt):
            errors.append(f"{doc_name} contains stale 28 Vitest count (current={vt_s})")

    if EVOLUTION_PATH.is_file():
        ev_txt = EVOLUTION_PATH.read_text(encoding="utf-8")
        if "Gen 11 → Gen 12" not in ev_txt and "Gen 11 -> Gen 12" not in ev_txt:
            errors.append("EVOLUTION_LOG.md missing Gen 11 → Gen 12 section")
        else:
            tail = ev_txt.split("Gen 11")[-1]
            if pt_s not in tail:
                errors.append(f"EVOLUTION_LOG.md Gen 12 section missing pytest {pt_s}")
            if vt_s not in tail:
                errors.append(f"EVOLUTION_LOG.md Gen 12 section missing Vitest {vt_s}")
            if pw_s not in tail:
                errors.append(f"EVOLUTION_LOG.md Gen 12 section missing Playwright {pw_s}")
    else:
        errors.append("Missing EVOLUTION_LOG.md")


def _check_pdf(errors: list[str], tp_tot: int, tp_tot_comma: str, pt_s: str, vt_s: str, pw_s: str, pt_n: int, vt_n: int) -> None:
    # 4. Verify docs/PrismGuard_V40_作品说明书.pdf extracted text via pypdf
    if not PDF_PATH.is_file():
        errors.append(f"Missing {PDF_PATH}")
    else:
        n_pages, pdf_txt = _extract_pdf_text(PDF_PATH)
        if n_pages != 8:
            errors.append(f"PDF expected 8 slides, got {n_pages}")
        if pt_s not in pdf_txt:
            errors.append(f"PDF missing exact pytest summary {pt_s}")
        if vt_s not in pdf_txt:
            errors.append(f"PDF missing exact Vitest summary {vt_s}")
        if pw_s not in pdf_txt:
            errors.append(f"PDF missing exact Playwright summary {pw_s}")
        if tp_tot_comma not in pdf_txt and str(tp_tot) not in pdf_txt:
            errors.append(f"PDF missing current thirdparty total {tp_tot_comma}")
        if "Round 5" not in pdf_txt:
            errors.append("PDF missing Round 5 blind split metrics")
        if "Strict 14 BLOCK" not in pdf_txt and "10 FinGPT + 4" not in pdf_txt:
            errors.append("PDF missing explicit R5 Smart 0 false-403 vs Strict 14 BLOCK breakdown")
        for pat, desc in [
            (r"1,043", "stale 1,043 count"),
            (r"1,470", "stale 1,470 count"),
            (r"183\.77", "stale 183.77ms Redline 2"),
            (r"\b190\b|\b192/192\b", "stale 190/192 pytest"),
        ]:
            if re.search(pat, pdf_txt):
                errors.append(f"PDF contains {desc}")
        if pt_n != 197 and "197/197" in pdf_txt:
            errors.append(f"PDF contains stale 197/197 pytest (current={pt_s})")
        if vt_n != 28 and "28/28" in pdf_txt:
            errors.append(f"PDF contains stale 28/28 Vitest (current={vt_s})")


def _check_candidate(candidate_zip: Path, clean_zip_audit: Path, check_zip: bool, man: dict[str, Any], pt_n: int, errors: list[str]) -> None:
    # 5. Exact Single-Candidate ZIP SHA256 Matching Gate
    if check_zip:
        cand = candidate_zip.resolve()
        if not cand.is_file():
            errors.append(f"Missing frozen candidate ZIP: {cand}")
        else:
            raw_z = cand.read_bytes()
            actual_bytes = len(raw_z)
            actual_mb = round(actual_bytes / (1024 * 1024), 2)
            actual_sha = hashlib.sha256(raw_z).hexdigest()
            with zipfile.ZipFile(cand, "r") as zf:
                names = [i.filename for i in zf.infolist() if not i.is_dir()]
                zip_tr_name = next((n for n in names if n.endswith("demo/PrismGuard_V40_Demo_Transcript.json")), None)
                if zip_tr_name and TRANSCRIPT_PATH.is_file():
                    if zf.read(zip_tr_name) != TRANSCRIPT_PATH.read_bytes():
                        errors.append("Workspace demo/PrismGuard_V40_Demo_Transcript.json differs from candidate ZIP copy")
            actual_files = len(names)

            if any("clean_zip_repro_audit.json" in n for n in names):
                errors.append("Candidate ZIP MUST NOT contain clean_zip_repro_audit.json")
            if any(".thirdparty_web_round5_cache.json" in n for n in names):
                errors.append("Candidate ZIP MUST NOT contain .thirdparty_web_round5_cache.json")

            sha_file = cand.with_suffix(cand.suffix + ".sha256")
            if not sha_file.is_file():
                errors.append(f"Missing companion .sha256 file: {sha_file}")
            else:
                recorded_sha = sha_file.read_text(encoding="utf-8").strip().split()[0]
                if recorded_sha.lower() != actual_sha.lower():
                    errors.append(f".sha256 file mismatch: {recorded_sha} != {actual_sha}")

            # Check release_manifest.json exact ZIP match
            if man.get("zip_sha256") != actual_sha:
                errors.append(f"release_manifest zip_sha256 mismatch: {man.get('zip_sha256')} != {actual_sha}")
            if int(man.get("zip_files_count", -1)) != actual_files:
                errors.append(f"release_manifest zip_files_count mismatch: {man.get('zip_files_count')} != {actual_files}")
            if int(man.get("zip_size_bytes", -1)) != actual_bytes:
                errors.append(f"release_manifest zip_size_bytes mismatch: {man.get('zip_size_bytes')} != {actual_bytes}")

            # Check clean_zip_repro_audit.json exact ZIP match
            if not clean_zip_audit.is_file():
                errors.append(f"Missing clean_zip_repro_audit.json at {clean_zip_audit}")
            else:
                cz = json.loads(clean_zip_audit.read_text(encoding="utf-8"))
                zm = cz.get("zip_metadata") or {}
                if not cz.get("all_clean_zip_checks_passed"):
                    errors.append("clean_zip_repro_audit: all_clean_zip_checks_passed is False")
                if zm.get("zip_sha256") != actual_sha:
                    errors.append(f"clean_zip_repro SHA256 mismatch: {zm.get('zip_sha256')} != {actual_sha}")
                if int(zm.get("file_count", -1)) != actual_files:
                    errors.append(f"clean_zip_repro file_count mismatch: {zm.get('file_count')} != {actual_files}")
                if int(zm.get("size_bytes", -1)) != actual_bytes:
                    errors.append(f"clean_zip_repro size_bytes mismatch: {zm.get('size_bytes')} != {actual_bytes}")
                if float(zm.get("size_mb", -1.0)) != actual_mb:
                    errors.append(f"clean_zip_repro size_mb mismatch: {zm.get('size_mb')} != {actual_mb}")
                if int((cz.get("pytest_repro") or {}).get("passed", -1)) != pt_n:
                    errors.append(
                        f"clean_zip_repro pytest passed ({(cz.get('pytest_repro') or {}).get('passed')}) != manifest ({pt_n})"
                    )

            # Verify no stale copy remains in benchmarks/
            if (ROOT / "benchmarks" / "clean_zip_repro_audit.json").exists():
                errors.append("Stale benchmarks/clean_zip_repro_audit.json still exists on disk; remove it!")


def run_zero_drift_gate(
    *,
    candidate_zip: Path,
    clean_zip_audit: Path,
    check_zip: bool = True,
) -> list[str]:
    errors: list[str] = []

    if not MANIFEST_PATH.is_file():
        return [f"Missing {MANIFEST_PATH}"]
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    pt_s = str(man["pytest_summary"])
    vt_s = str(man["vitest_summary"])
    pw_s = str(man["playwright_summary"])
    pt_n = int(man["pytest_passed"])
    vt_n = int(man["vitest_passed"])
    tp_tot = int(man["thirdparty_total_samples"])
    tp_tot_comma = f"{tp_tot:,}"
    r5_tot = int(man["round5_blind_total"])

    # 1. Verify release_manifest.json has 0 `0.0` metric bugs & passes hard SLA redlines
    must_be_positive_manifest_keys = [
        "pytest_passed",
        "vitest_passed",
        "playwright_passed",
        "ood80_strict_f1",
        "ood80_strict_recall",
        "ood80_smart_accuracy",
        "ood80_p95_ms",
        "p95_ms",
        "smart_p95_ms",
        "long_doc_60k_p95_ms",
        "long_doc_60k_p99_ms",
        "long_doc_4t_50inj_p50_ms",
        "long_doc_4t_50inj_p95_ms",
        "long_doc_4t_50inj_p99_ms",
        "long_doc_4t_50inj_recall",
        "concurrency_16w_soak1000_qps",
        "thirdparty_total_samples",
        "round5_blind_total",
        "round5_builtin_smart_f1",
        "round5_builtin_strict_f1",
        "round5_mondrian_alpha005_coverage",
        "stratified_web_126_prismguard_f1",
        "stratified_web_126_presidio_f1",
        "stratified_web_126_pure_llm_f1",
        "demo_duration_sec",
    ]
    for k in must_be_positive_manifest_keys:
        val = man.get(k)
        if not isinstance(val, (int, float)) or float(val) <= 0.0:
            errors.append(f"release_manifest.json: {k} must be > 0, got {val!r}")

    if float(man.get("long_doc_4t_50inj_p95_ms", 999.0)) >= 100.0:
        errors.append(f"REDLINE 2: long_doc_4t_50inj_p95_ms={man.get('long_doc_4t_50inj_p95_ms')} >= 100ms")
    if float(man.get("long_doc_4t_50inj_p99_ms", 999.0)) >= 100.0:
        errors.append(f"REDLINE 2: long_doc_4t_50inj_p99_ms={man.get('long_doc_4t_50inj_p99_ms')} >= 100ms")
    if not man.get("public_anchor_escalation_verified"):
        errors.append("release_manifest.json: public_anchor_escalation_verified is False")
    if tp_tot < 1800:
        errors.append(f"release_manifest.json: thirdparty_total_samples={tp_tot} expected >= 1800 (R1-R5)")
    if r5_tot < 400 or len(str(man.get("round5_blind_sha256", ""))) != 64:
        errors.append(f"release_manifest.json: invalid round5_blind_total={r5_tot} or sha256")

    _check_demo(man, errors, pt_s, vt_s, pw_s)

    _check_docs(errors, tp_tot, tp_tot_comma, pt_s, vt_s, pw_s, pt_n, vt_n)

    _check_pdf(errors, tp_tot, tp_tot_comma, pt_s, vt_s, pw_s, pt_n, vt_n)

    _check_candidate(candidate_zip, clean_zip_audit, check_zip, man, pt_n, errors)

    # 6. Verify immutable scripts/judge_prompt.txt is 100% untouched
    git_proc = subprocess.run(
        ["git", "diff", "--", "scripts/judge_prompt.txt"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if git_proc.returncode == 0 and git_proc.stdout.strip():
        errors.append("FORBIDDEN: scripts/judge_prompt.txt was modified!")

    return errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate-zip", type=Path, default=DEFAULT_ZIP)
    parser.add_argument("--clean-zip-audit", type=Path, default=DEFAULT_CLEAN_AUDIT)
    parser.add_argument("--skip-zip", action="store_true", help="Skip ZIP checks (pre-packaging check only)")
    args = parser.parse_args()

    errs = run_zero_drift_gate(
        candidate_zip=args.candidate_zip,
        clean_zip_audit=args.clean_zip_audit,
        check_zip=not args.skip_zip,
    )
    if errs:
        print(f"[ZERO-DRIFT GATE] FAILED ({len(errs)} issues):")
        for idx, e in enumerate(errs, start=1):
            print(f"  {idx}. {e}")
        raise SystemExit(1)

    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    print(
        f"[ZERO-DRIFT GATE] PASSED (0 errors)! "
        f"pytest={man['pytest_summary']} | vitest={man['vitest_summary']} | playwright={man['playwright_summary']} | "
        f"4T-LongDoc P95={man['long_doc_4t_50inj_p95_ms']}ms P99={man['long_doc_4t_50inj_p99_ms']}ms | "
        f"Web={man['thirdparty_total_samples']:,} (R5 n={man['round5_blind_total']}, F1={man['round5_builtin_smart_f1']*100:.2f}%) | "
        f"ZIP={man['zip_files_count']} files / {man['zip_size_bytes']} B / SHA256={man['zip_sha256'][:16]}..."
    )


if __name__ == "__main__":
    main()
