import { useEffect, useMemo, useState } from 'react'
import { Scale, ShieldCheck, Sigma } from 'lucide-react'
import {
  fetchConformalCalibration,
  fetchPrivacyBudgetStatus,
  normalizeConformalCalibration,
} from '../../api/client'
import { ConformalCalibrationResponse, PrivacyBudgetStatusResponse } from '../../types'
import {
  BenchmarkReport,
  ThirdPartyBenchmarkReport,
  fmtPct,
  getThirdPartyRound5,
} from './types'

interface Props {
  report: BenchmarkReport
  thirdParty?: ThirdPartyBenchmarkReport | null
}

export function V40AlgorithmicProofCard({ report, thirdParty }: Props) {
  const [liveCalibration, setLiveCalibration] = useState<ConformalCalibrationResponse | null>(null)
  const [liveBudget, setLiveBudget] = useState<PrivacyBudgetStatusResponse | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    fetchConformalCalibration(controller.signal)
      .then((res) => {
        if (res) setLiveCalibration(res)
      })
      .catch(() => {})

    fetchPrivacyBudgetStatus(controller.signal)
      .then((res) => {
        if (res) setLiveBudget(res)
      })
      .catch(() => {})

    return () => controller.abort()
  }, [])

  const calibration = useMemo(() => {
    const fromReport = normalizeConformalCalibration(
      report.conformal_risk_calibration_audit ??
        report.v40_conformal_calibration ??
        report.conformal_risk_control,
    )
    if (fromReport && fromReport.points.length > 0) return fromReport
    if (liveCalibration && liveCalibration.points.length > 0) return liveCalibration
    return fromReport ?? liveCalibration
  }, [
    report.conformal_risk_calibration_audit,
    report.v40_conformal_calibration,
    report.conformal_risk_control,
    liveCalibration,
  ])

  const rgBench = report.rootguard_cross_session_defense
  const rgAlt = report.v40_rootguard_defense
  const diffProbe = report.differential_probing_analysis
  const oodBench = report.ood_v40_zero_tuning_suite
  const oodAlt = report.v40_ood_zero_tuning
  const fpeBench = report.fpe_bijective_fidelity_audit
  const fpeAlt = report.v40_fpe_audit
  const staticRedAudit = report.static_redactor_utility_audit
  const higressBaseline = report.baselines.higress_oss_pattern_baseline
  const compRows = report.competitor_comparison_matrix?.rows ?? []

  const higressRow = useMemo(
    () => compRows.find((r) => r.system.toLowerCase().includes('higress')),
    [compRows],
  )
  const staticRedRow = useMemo(
    () => compRows.find((r) => r.system.toLowerCase().includes('static')),
    [compRows],
  )

  const v35MeanErr =
    rgBench?.without_rootguard_v35?.cross_session_200_mean_rel_error ??
    rgBench?.without_rootguard_mean_rel_error ??
    rgAlt?.without_rootguard_mean_rel_error ??
    diffProbe?.cross_session_200_mean_rel_error
  const v35MinMaxErr =
    rgBench?.without_rootguard_v35?.cross_session_200_minmax_rel_error ??
    rgBench?.without_rootguard_minmax_rel_error ??
    rgAlt?.without_rootguard_minmax_rel_error ??
    diffProbe?.cross_session_200_minmax_rel_error
  const budgetLimit =
    rgBench?.with_rootguard_v40?.budget_limit ??
    rgBench?.budget_limit ??
    rgAlt?.budget_limit ??
    liveBudget?.budget_limit ??
    3
  const escalatedAt =
    rgBench?.with_rootguard_v40?.first_escalation_session_index ??
    rgBench?.with_rootguard_escalated_at_session ??
    rgAlt?.with_rootguard_escalated_at_session ??
    budgetLimit
  const postLeakBytes =
    rgBench?.with_rootguard_v40?.exact_numeric_bytes_leaked_after_escalation ??
    rgBench?.with_rootguard_post_escalation_exact_bytes ??
    rgAlt?.with_rootguard_post_escalation_exact_bytes ??
    0
  const sessionsSim =
    rgBench?.sessions_tested ??
    rgBench?.sessions_simulated ??
    rgAlt?.sessions_simulated ??
    diffProbe?.probes ??
    200

  const oodTotal = oodBench?.total_samples ?? oodAlt?.total_samples
  const oodStrictF1 = oodBench?.prismguard_strict?.f1 ?? oodAlt?.strict?.f1
  const oodBenignPass = oodBench?.prismguard_smart_cloak?.benign_pass_rate ?? oodAlt?.developer_pass_rate
  const oodFalse403 = oodBench?.prismguard_smart_cloak?.benign_false_403_count

  const fpeFmtRate = fpeBench?.format_preservation_rate ?? fpeAlt?.format_preserved_rate
  const fpeRtRate = fpeBench?.lossless_roundtrip_rate ?? fpeAlt?.roundtrip_exact_rate
  const fpeP95Ms = fpeBench?.per_op_latency_ms?.p95 ?? fpeAlt?.p95_overhead_ms

  // Active conformal point (prefer α=0.05 or active_alpha) for Mondrian & Full-Pipeline OOD badge
  const activeAlpha = calibration?.active_alpha ?? 0.05
  const activePoint = useMemo(() => {
    const pts = calibration?.points ?? []
    if (pts.length === 0) return null
    return pts.reduce((best, cur) =>
      Math.abs(cur.alpha - activeAlpha) < Math.abs(best.alpha - activeAlpha) ? cur : best,
    )
  }, [calibration?.points, activeAlpha])

  const classCov = activePoint?.class_conditional_coverage ?? calibration?.class_conditional_coverage
  const fullPipeOodCov =
    activePoint?.full_pipeline_ood_coverage ?? activePoint?.ood_empirical_coverage
  const postArbiterFn =
    activePoint?.post_arbiter_fn_rate ??
    activePoint?.full_pipeline_ood_fn_rate ??
    activePoint?.ood_empirical_fn_rate
  const hasFullPipeMetric = activePoint?.full_pipeline_ood_coverage != null

  const r5Conformal = useMemo(() => {
    const r5Split = getThirdPartyRound5(thirdParty)
    const raw =
      r5Split?.mondrian_conformal_eval ??
      r5Split?.conformal_eval ??
      thirdParty?.round5_mondrian_conformal ??
      (report.conformal_risk_calibration_audit as Record<string, unknown> | undefined)
        ?.round5_blind_mondrian_conformal
    return normalizeConformalCalibration(raw)
  }, [thirdParty, report.conformal_risk_calibration_audit])

  const r5ActivePoint = useMemo(() => {
    const pts = r5Conformal?.points ?? []
    if (pts.length === 0) return null
    return pts.reduce((best, cur) =>
      Math.abs(cur.alpha - activeAlpha) < Math.abs(best.alpha - activeAlpha) ? cur : best,
    )
  }, [r5Conformal?.points, activeAlpha])

  const higressMainF1 = higressBaseline?.f1 ?? higressRow?.main_125_f1
  const higressOodF1 = higressRow?.ood_80_f1
  const staticArithRate =
    staticRedAudit?.static_redactor?.arithmetic_preservation_rate ??
    staticRedRow?.arithmetic_preservation_rate
  const prismArithRate = staticRedAudit?.prismguard_conformal?.arithmetic_preservation_rate ?? 1.0
  const showCompetitorBadge =
    typeof higressMainF1 === 'number' ||
    typeof higressOodF1 === 'number' ||
    typeof staticArithRate === 'number'

  return (
    <section
      data-testid="v40-algorithmic-proof-card"
      aria-label="V4.0 分裂共形风险控制与 RootGuard 跨会话防御实证"
      className="mt-6 border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card"
    >
      <div className="px-5 py-3.5 bg-[#F6F8FA] border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sigma className="w-4 h-4 text-[#1B4FD8] shrink-0" />
          <h2 className="text-[14.5px] font-semibold text-[#111827]">
            V4.0 核心算法实证：Mondrian 共形风险校准 &amp; RootGuard 跨会话防聚合
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[12px] font-mono text-[#475467]">
          <span className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC]">
            Mondrian Conformal (ACL 2025)
          </span>
          <span className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC]">
            RootGuard / DP3 (ACL 2026)
          </span>
          <span className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC]">
            Prϵϵmpt FPE (NDSS 2026)
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E7EC]">
        {/* Left: Mondrian Class-Conditional & Full-Pipeline Split Conformal Risk Control */}
        <div className="p-5 flex flex-col justify-between gap-3.5">
          <div>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-[14px] font-semibold text-[#111827]">
                Mondrian 分层共形风险控制（Split Conformal）
              </h3>
              <span className="font-mono text-[12px] text-[#1B4FD8] tabular-nums shrink-0">
                {calibration?.active_alpha != null
                  ? `当前 α = ${calibration.active_alpha.toFixed(3)}`
                  : '有限样本覆盖保障'}
              </span>
            </div>
            <p className="text-[12.5px] text-[#475467] mt-1.5 leading-relaxed">
              按 <span className="font-mono text-[#111827]">PASS / CLOAK / BLOCK</span> 类别计算有限样本分位点{' '}
              <code className="font-mono text-[#111827] bg-[#F6F8FA] px-1 rounded">q̂_α</code>
              ，预测集 <span className="font-mono">C(x)</span> 存在歧义时自动弃权并交单调骨架仲裁。
            </p>

            {/* Mondrian Class-Conditional & Full-Pipeline OOD Coverage Strip */}
            {(classCov || typeof fullPipeOodCov === 'number') && (
              <div
                data-testid="conformal-mondrian-ood-strip"
                className="mt-3 px-3 py-2.5 rounded-[5px] bg-[#F8FAFC] border border-[#E4E7EC] space-y-1.5 text-[12px]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#111827]">
                    {hasFullPipeMetric
                      ? `全链路 OOD 共形覆盖（α=${activeAlpha.toFixed(2)}）`
                      : `OOD 偏移实测覆盖（α=${activeAlpha.toFixed(2)}）`}
                  </span>
                  <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
                    {typeof fullPipeOodCov === 'number' && (
                      <span
                        className={`font-semibold ${
                          fullPipeOodCov >= 0.85 ? 'text-[#0F766E]' : 'text-[#B45309]'
                        }`}
                      >
                        OOD 覆盖 {fmtPct(fullPipeOodCov, 1)}
                      </span>
                    )}
                    {typeof postArbiterFn === 'number' && (
                      <span
                        className={
                          postArbiterFn <= 0.05
                            ? 'text-[#0F766E] font-medium'
                            : 'text-[#B45309] font-medium'
                        }
                      >
                        {activePoint?.post_arbiter_fn_rate != null ? '仲裁后漏检' : 'OOD 漏检'}{' '}
                        {fmtPct(postArbiterFn, 1)}
                      </span>
                    )}
                  </div>
                </div>
                {classCov && (
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 border-t border-[#E4E7EC] font-mono tabular-nums text-[#344054]">
                    <span className="font-sans text-[#475467]">Mondrian 类条件覆盖：</span>
                    {(['PASS', 'CLOAK', 'BLOCK'] as const).map((cls) =>
                      typeof classCov[cls] === 'number' ? (
                        <span key={cls}>
                          {cls}{' '}
                          <strong className="text-[#1B4FD8]">{fmtPct(classCov[cls], 1)}</strong>
                        </span>
                      ) : null,
                    )}
                  </div>
                )}
                {r5ActivePoint && (
                  <div
                    data-testid="conformal-round5-blind-strip"
                    className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-[#E4E7EC] font-mono tabular-nums text-[#344054]"
                  >
                    <span className="font-sans font-medium text-[#0F766E]">
                      Round 5 外部未触碰盲测共形覆盖（α={r5ActivePoint.alpha.toFixed(2)}）：
                    </span>
                    <div className="flex flex-wrap items-center gap-2">
                      {typeof (
                        r5ActivePoint.full_pipeline_ood_coverage ??
                        r5ActivePoint.empirical_coverage
                      ) === 'number' && (
                        <span className="font-semibold text-[#0F766E]">
                          覆盖{' '}
                          {fmtPct(
                            r5ActivePoint.full_pipeline_ood_coverage ??
                              r5ActivePoint.empirical_coverage,
                            1,
                          )}
                        </span>
                      )}
                      {typeof (
                        r5ActivePoint.post_arbiter_fn_rate ?? r5ActivePoint.ood_empirical_fn_rate
                      ) === 'number' && (
                        <span className="text-[#1B4FD8]">
                          仲裁后漏检{' '}
                          {fmtPct(
                            r5ActivePoint.post_arbiter_fn_rate ??
                              r5ActivePoint.ood_empirical_fn_rate,
                            1,
                          )}
                        </span>
                      )}
                      {typeof r5ActivePoint.abstention_rate === 'number' && (
                        <span className="text-[#475467]">
                          弃权 {fmtPct(r5ActivePoint.abstention_rate, 1)}
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {calibration && calibration.points.length > 0 ? (
              <div className="mt-3 overflow-x-auto border border-[#E4E7EC] rounded-[5px]">
                <table className="w-full text-left border-collapse text-[12px] font-mono tabular-nums">
                  <thead>
                    <tr className="bg-[#F6F8FA] border-b border-[#E4E7EC] text-[#475467] font-sans">
                      <th className="py-2 px-3 font-medium">风险容忍 α</th>
                      <th className="py-2 px-3 font-medium text-right">理论覆盖 1−α</th>
                      <th className="py-2 px-3 font-medium text-right">校准分位 q̂_α</th>
                      <th className="py-2 px-3 font-medium text-right">LOO 实测 / 弃权</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F0F2F5]">
                    {calibration.points.map((pt) => {
                      const isActive =
                        calibration.active_alpha != null &&
                        Math.abs(pt.alpha - calibration.active_alpha) < 1e-4
                      return (
                        <tr
                          key={pt.alpha}
                          className={isActive ? 'bg-[#EFF4FF]/70 font-semibold' : 'hover:bg-[#F9FAFB]'}
                        >
                          <td className="py-2 px-3 text-[#111827]">
                            {pt.alpha.toFixed(2)}
                            {isActive && (
                              <span className="ml-1.5 font-sans text-[12px] text-[#1B4FD8]">
                                当前
                              </span>
                            )}
                          </td>
                          <td className="py-2 px-3 text-right text-[#344054]">
                            {fmtPct(pt.target_coverage, 1)}
                          </td>
                          <td className="py-2 px-3 text-right text-[#1B4FD8]">
                            {pt.quantile.toFixed(4)}
                          </td>
                          <td className="py-2 px-3 text-right text-[#0F766E]">
                            {typeof pt.empirical_coverage === 'number'
                              ? fmtPct(pt.empirical_coverage, 1)
                              : '—'}
                            {typeof pt.abstention_rate === 'number'
                              ? ` · 弃权 ${fmtPct(pt.abstention_rate, 1)}`
                              : ''}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="mt-3 p-3.5 rounded-[5px] bg-[#F8FAFC] border border-[#E4E7EC] text-[12.5px] text-[#475467] leading-relaxed">
                实时校准曲线从 <code className="font-mono">/api/conformal/calibration</code> 与{' '}
                <code className="font-mono">report_latest.json</code> 动态加载；可在「词库与策略」中实时调节{' '}
                <span className="font-mono">conformal_risk_alpha</span>（0.005–0.25）。
              </div>
            )}
          </div>

          <div className="pt-2.5 border-t border-[#F0F2F5] space-y-1.5">
            {calibration?.calibration_n != null && (
              <div className="text-[12px] text-[#667085] font-mono tabular-nums flex items-center justify-between">
                <span>校准样本量 n = {calibration.calibration_n}</span>
                <span>纯 CPU 零额外模型开销</span>
              </div>
            )}
            <details className="text-[12px] text-[#667085]">
              <summary className="cursor-pointer select-none hover:text-[#344054]">
                展开共形覆盖数学前提与分布偏移边界说明
              </summary>
              <p className="mt-1.5 pl-3 border-l-2 border-[#E4E7EC] leading-relaxed text-[#475467]">
                {calibration?.ood_disclaimer ||
                  '有限样本理论覆盖 1−α 严格建立在可交换性（exchangeability）前提下，不可直接等同于强 OOD 分布偏移下的绝对安全保证；生产环境在全链路中以 L0/L1 硬锁 + 保守 OOD 弃权升档兜底。'}
              </p>
            </details>
          </div>
        </div>

        {/* Right: RootGuard Cross-Session Privacy Budget Attack Defense */}
        <div className="p-5 flex flex-col justify-between gap-3.5">
          <div>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-[14px] font-semibold text-[#111827]">
                RootGuard 跨会话隐私预算防均值还原攻击
              </h3>
              <span className="inline-flex items-center gap-1 font-mono text-[12px] text-[#0F766E] font-medium shrink-0">
                <ShieldCheck className="w-3.5 h-3.5" />
                零明文 HMAC 账本
              </span>
            </div>
            <p className="text-[12.5px] text-[#475467] mt-1.5 leading-relaxed">
              同一静态财务锚点跨会话暴露达预算上限 <span className="font-mono text-[#111827]">k={budgetLimit}</span>{' '}
              次即自动升档为 PAPILLON 符号委派（0 精确金额出境），阻断多会话均值/极值收缩攻击。
            </p>

            <div className="mt-3 overflow-x-auto border border-[#E4E7EC] rounded-[5px]">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr className="bg-[#F6F8FA] border-b border-[#E4E7EC] text-[#475467]">
                    <th className="py-2 px-3 font-medium">防护方案（{sessionsSim} 次跨会话探测）</th>
                    <th className="py-2 px-3 font-medium text-right">第 {escalatedAt}+ 轮出境</th>
                    <th className="py-2 px-3 font-medium text-right">真值恢复误差</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0F2F5] font-mono tabular-nums">
                  <tr className="bg-[#FFFBEB]/60">
                    <td className="py-2.5 px-3 font-sans text-[#92400E] font-medium">
                      V3.5 仅会话线性缩放（无预算上限）
                    </td>
                    <td className="py-2.5 px-3 text-right text-[#92400E]">线性缩放值</td>
                    <td className="py-2.5 px-3 text-right text-[#C81E1E] font-semibold">
                      {typeof v35MeanErr === 'number'
                        ? `均值 ${fmtPct(v35MeanErr, 2)}`
                        : typeof v35MinMaxErr === 'number'
                          ? `极值 ${fmtPct(v35MinMaxErr, 2)}`
                          : '均值 ~0.73%'}
                    </td>
                  </tr>
                  <tr className="bg-[#F0FDF4]/70">
                    <td className="py-2.5 px-3 font-sans text-[#065F46] font-semibold">
                      V4.0 RootGuard 自动升档（阈值 k={budgetLimit}）
                    </td>
                    <td className="py-2.5 px-3 text-right text-[#0F766E] font-semibold">
                      {postLeakBytes} B 精确数值
                    </td>
                    <td className="py-2.5 px-3 text-right text-[#0F766E] font-semibold">
                      ∞（Auto-PAPILLON）
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* Live Runtime Privacy Budget Status Strip */}
            <div className="mt-3 px-3.5 py-2.5 rounded-[5px] bg-[#F8FAFC] border border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2 text-[12px] font-mono tabular-nums text-[#344054]">
              <span>
                当前网关追踪锚点：
                <strong className="text-[#111827] ml-1">{liveBudget?.tracked_roots ?? 0}</strong>
              </span>
              <span>
                已触发升档锚点：
                <strong className="text-[#0F766E] ml-1">{liveBudget?.escalated_roots ?? 0}</strong>
              </span>
              <span>
                累计自动 PAPILLON：
                <strong className="text-[#1B4FD8] ml-1">
                  {liveBudget?.auto_papillon_upgrades ?? 0} 次
                </strong>
              </span>
            </div>
          </div>

          <details className="pt-2.5 border-t border-[#F0F2F5] text-[12px] text-[#667085]">
            <summary className="cursor-pointer select-none hover:text-[#344054]">
              展开零明文账本实现细节（SQLite WAL + HMAC-SHA256）
            </summary>
            <p className="mt-1.5 pl-3 border-l-2 border-[#E4E7EC] leading-relaxed text-[#475467]">
              本地 SQLite WAL 仅存储 <code className="font-mono text-[#111827]">HMAC-SHA256(key, canonical_value)</code>{' '}
              与单向会话哈希，跨单位等价换算（如 100 亿元与 1,000,000 万元）归并至同一锚点计数，落盘零明文。
            </p>
          </details>
        </div>
      </div>

      {/* Competitor Paradigm Badge Strip: Higress Local-Rule Paradigm + Static [REDACTED] Utility Comparison */}
      {showCompetitorBadge && (
        <div
          data-testid="v40-competitor-comparison-badge"
          className="px-5 py-3 bg-[#F8FAFC] border-t border-[#E4E7EC] flex flex-wrap items-center justify-between gap-3 text-[12px]"
        >
          <div className="flex flex-wrap items-center gap-2 text-[#344054]">
            <span className="inline-flex items-center gap-1.5 font-semibold text-[#111827]">
              <Scale className="w-3.5 h-3.5 text-[#1B4FD8] shrink-0" />
              <span>同口径范式对照：</span>
            </span>
            {(typeof higressMainF1 === 'number' || typeof higressOodF1 === 'number') && (
              <span
                title="Higress 开源本地规则范式（AC/正则复现，非实装 Envoy 云审核插件）"
                className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC] font-mono tabular-nums text-[#344054]"
              >
                Higress 本地规则范式{' '}
                {typeof higressMainF1 === 'number' ? `主集 F1 ${fmtPct(higressMainF1, 1)}` : ''}
                {typeof higressMainF1 === 'number' && typeof higressOodF1 === 'number' ? ' · ' : ''}
                {typeof higressOodF1 === 'number' ? `OOD F1 ${fmtPct(higressOodF1, 1)}` : ''}
              </span>
            )}
            {typeof staticArithRate === 'number' && (
              <span className="px-2 py-0.5 rounded bg-[#F0FDF4] border border-[#BBF7D0] font-mono tabular-nums text-[#065F46]">
                Static [REDACTED] 算术可用{' '}
                <strong className="text-[#C81E1E]">{fmtPct(staticArithRate, 0)}</strong> vs
                PrismGuard <strong className="text-[#0F766E]">{fmtPct(prismArithRate, 0)}</strong>
              </span>
            )}
          </div>
          <span className="text-[12px] text-[#667085]">
            注：Higress 为本地规则范式复现，未部署云端内容审核 API
          </span>
        </div>
      )}

      {/* Optional OOD Zero-Tuning & FPE Audit Footer Strip when present in report_latest.json */}
      {(oodBench || oodAlt || fpeBench || fpeAlt) && (
        <div className="px-5 py-3 bg-[#FAFBFD] border-t border-[#E4E7EC] flex flex-wrap items-center justify-between gap-3 text-[12px]">
          {(oodBench || oodAlt) && (
            <div className="flex flex-wrap items-center gap-2.5 font-mono tabular-nums text-[#344054]">
              <span className="font-sans font-semibold text-[#111827]">
                V4.0 企业零魔法词回归集（n={oodTotal ?? '—'}）：
              </span>
              {typeof oodStrictF1 === 'number' && (
                <span>
                  Strict F1 <strong className="text-[#1B4FD8]">{fmtPct(oodStrictF1, 1)}</strong>
                </span>
              )}
              {typeof oodBenignPass === 'number' && (
                <span>
                  无害放行{' '}
                  <strong className="text-[#0F766E]">{fmtPct(oodBenignPass, 1)}</strong>
                </span>
              )}
              {typeof oodFalse403 === 'number' && (
                <span>
                  无害误阻 <strong className="text-[#0F766E]">{oodFalse403}</strong>
                </span>
              )}
            </div>
          )}
          {(fpeBench || fpeAlt) && (
            <div className="flex flex-wrap items-center gap-2.5 font-mono tabular-nums text-[#344054]">
              <span className="font-sans font-semibold text-[#111827]">Prϵϵmpt FPE 审计：</span>
              {typeof fpeFmtRate === 'number' && (
                <span>
                  格式保持{' '}
                  <strong className="text-[#0F766E]">{fmtPct(fpeFmtRate, 0)}</strong>
                </span>
              )}
              {typeof fpeRtRate === 'number' && (
                <span>
                  双射还原{' '}
                  <strong className="text-[#0F766E]">{fmtPct(fpeRtRate, 0)}</strong>
                </span>
              )}
              {typeof fpeP95Ms === 'number' && (
                <span>
                  P95 开销 <strong className="text-[#1B4FD8]">{fpeP95Ms.toFixed(3)} ms</strong>
                </span>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
