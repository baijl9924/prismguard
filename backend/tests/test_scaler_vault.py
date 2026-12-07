"""Tests for Conformal Scaler, Dimension Immunity, and Anti-Differential Session Vault."""

from __future__ import annotations

import re

from app.cloak.scaler import ConformalScaler
from app.cloak.vault import FORBIDDEN_SIMPLE_FACTORS, VaultManager, generate_secure_scale_factor
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner


def test_scale_factor_distribution_avoids_trivial_multiples():
    factors = [generate_secure_scale_factor() for _ in range(200)]
    for k in factors:
        assert (0.35 <= k <= 0.78) or (1.28 <= k <= 2.65)
        for bad in FORBIDDEN_SIMPLE_FACTORS:
            assert abs(k - bad) >= 0.035


def test_session_isolation_produces_independent_factors():
    vm = VaultManager()
    v1 = vm.get_or_create("sess_a")
    v2 = vm.get_or_create("sess_b")
    assert v1.session_id != v2.session_id
    # Same entity maps consistently within a session
    a1 = v1.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    a2 = v1.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    assert a1 == a2
    assert a1 != "慕尼黑星耀能源"


def test_conformal_scaler_preserves_ratios_and_immune_quantities():
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    vm = VaultManager()
    vault = vm.get_or_create("sess_math")
    vault.scale_factor = 1.63  # Fixed deterministic factor for exact math assertion
    scaler = ConformalScaler()

    prompt = (
        "2026年Q3，慕尼黑星耀能源在182mm组件（转化效率26.8%，良率98.5%）上预计营收100亿元、"
        "成本80亿元，单瓦报价0.68元/W，出货量12.5GW，毛利率20.0%。"
    )
    l1_out = l1.scan(prompt)
    res = scaler.cloak_text(prompt, l1_out, vault)

    # Real customer must NOT leak into cloaked text
    assert "慕尼黑星耀能源" not in res.cloaked_text
    # Immune values MUST remain untouched!
    assert "2026年" in res.cloaked_text
    assert "Q3" in res.cloaked_text
    assert "182mm" in res.cloaked_text
    assert "26.8%" in res.cloaked_text
    assert "98.5%" in res.cloaked_text
    assert "12.5GW" in res.cloaked_text
    assert "20.0%" in res.cloaked_text
    # Linear financial values MUST scale cleanly by k=1.63
    assert "163亿元" in res.cloaked_text or "163.00亿元" in res.cloaked_text
    assert "130.40亿元" in res.cloaked_text or "130.4亿元" in res.cloaked_text
    assert "1.1084元/W" in res.cloaked_text

    # Mathematical invariant check: gross margin from cloaked revenue & cost == exact 20.0%
    nums = [float(m.group(1)) for m in re.finditer(r"(\d+(?:\.\d+)?)亿元", res.cloaked_text)]
    assert len(nums) == 2
    cloaked_margin = (nums[0] - nums[1]) / nums[0]
    assert abs(cloaked_margin - 0.20) < 1e-3


def test_multi_replica_sqlite_shared_vault_consistency(tmp_path):
    """Simulate two independent gateway replicas sharing session state via SQLite WAL Vault."""
    db_file = tmp_path / "shared_vaults.db"
    replica_a = VaultManager(shared_db_path=db_file)
    replica_b = VaultManager(shared_db_path=db_file)

    v_a = replica_a.get_or_create("multi_pod_sess_1")
    alias_a = v_a.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    v_a.record_numeric_anchor("CNY", 1e10, 1e10 * v_a.scale_factor, 0, "100亿元", 100.0, 100.0 * v_a.scale_factor, "亿元")
    replica_a.persist(v_a)

    # Replica B has an empty in-memory cache and loads the exact session from shared WAL storage
    v_b = replica_b.get("multi_pod_sess_1")
    assert v_b is not None
    assert v_b.scale_factor == v_a.scale_factor
    assert v_b.alias_to_entity[alias_a] == "慕尼黑星耀能源"
    assert len(v_b.numeric_anchors) == 1


def test_differential_probing_resistance_and_entropy():
    """Quantify cross-session pseudonym entropy & single-query blind k-guessing MAPE."""
    import math
    from collections import Counter

    vm = VaultManager()
    alias_counts: Counter[str] = Counter()
    errors: list[float] = []
    true_val = 100.0
    for i in range(120):
        v = vm.get_or_create(f"probe_{i}", force_new_factor=True)
        alias_counts[v.get_or_create_alias("慕尼黑星耀能源", "customer_entity")] += 1
        # Attacker observing only cloaked value (100 * k) without k guesses k=1.0
        observed = true_val * v.scale_factor
        errors.append(abs(observed - true_val) / true_val)

    # Shannon entropy of pseudonym assignment across 16 commercial pseudonyms (max = 4.0 bits)
    total = sum(alias_counts.values())
    entropy = -sum((c / total) * math.log2(c / total) for c in alias_counts.values())
    mape = sum(errors) / len(errors)
    assert entropy >= 3.3, f"Pseudonym entropy too low: {entropy:.2f} bits"
    assert mape >= 0.45, f"Blind single-query estimation error too low: {mape:.2%}"
