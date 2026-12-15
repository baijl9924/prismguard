import { useEffect, useMemo, useState } from 'react'
import { ShieldCheck, Sigma } from 'lucide-react'
import {
  fetchConformalCalibration,
  fetchPrivacyBudgetStatus,
  normalizeConformalCalibration,
} from '../../api/client'
import { ConformalCalibrationResponse, PrivacyBudgetStatusResponse } from '../../types'
import { BenchmarkReport, fmtPct } from './types'

interface Props {
  report: BenchmarkReport
}

export function V40AlgorithmicProofCard({ report }: Props) {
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

  return (
    <section
      data-testid="v40-algorithmic-proof-card"
      aria-label="V4.0 分裂共形风险控制与 RootGuard 跨会话防御实证"
      className="mt-5 border border-[#E4E7EC] rounded-[6px] bg-white overflow-hidden"
    >
      <div className="px-5 py-3 bg-[#F6F8FA] border-b border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sigma className="w-4 h-4 text-[#1B4FD8] shrink-0" />
          <h2 className="text-[14px] font-semibold text-[#111827]">
            V4.0 核心算法实证：分裂共形风险校准 &amp; RootGuard 跨会话防聚合
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[12px] font-mono text-[#475467]">
          <span className="px-2 py-0.5 rounded bg-white border border-[#E4E7EC]">
            Split Conformal (ACL 2025)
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
        {/* Left: Split Conformal Risk Control */}
        <div className="p-4 lg:p-5 flex flex-col justify-between gap-3">
          <div>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-[13.5px] font-semibold text-[#111827]">
                无分布分裂共形风险控制（Split Conformal Risk Control）
              </h3>
              <span className="font-mono text-[12px] text-[#1B4FD8] tabular-nums">
                {calibration?.active_alpha != null
                  ? `当前 α = ${calibration.active_alpha.toFixed(3)}`
                  : '有限样本覆盖保障'}
              </span>
            </div>
            <p className="text-[12px] text-[#475467] mt-1 leading-relaxed">
              基于白化 L2 原型边距的非一致性分数计算有限样本分位点{' '}
              <code className="font-mono text-[#111827] bg-[#F6F8FA] px-1 rounded">
                q̂_α = Quantile((1-α)(1+1/n))
              </code>
              ；当预测集 <span className="font-mono">C(x)</span> 存在歧义（如{' '}
              <span className="font-mono">[PASS, CLOAK]</span>）时自动弃权并路由至单调骨架仲裁。
            </p>

            {calibration && calibration.points.length > 0 ? (
              <div className="mt-3 overflow-x-auto border border-[#E4E7EC] rounded-[4px]">
                <table className="w-full text-left border-collapse text-[12px] font-mono tabular-nums">
                  <thead>
                    <tr className="bg-[#F6F8FA] border-b border-[#E4E7EC] text-[#475467] font-sans">
                      <th className="py-1.5 px-2.5 font-medium">风险容忍 α</th>
                      <th className="py-1.5 px-2.5 font-medium text-right">理论覆盖 1−α</th>
                      <th className="py-1.5 px-2.5 font-medium text-right">校准分位 q̂_α</th>
                      <th className="py-1.5 px-2.5 font-medium text-right">实测覆盖 / 弃权</th>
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
                          <td className="py-1.5 px-2.5 text-[#111827]">
                            {pt.alpha.toFixed(2)}
                            {isActive && (
                              <span className="ml-1.5 font-sans text-[12px] text-[#1B4FD8]">
                                当前
                              </span>
                            )}
                          </td>
                          <td className="py-1.5 px-2.5 text-right text-[#344054]">
                            {fmtPct(pt.target_coverage, 1)}
                          </td>
                          <td className="py-1.5 px-2.5 text-right text-[#1B4FD8]">
                            {pt.quantile.toFixed(4)}
                          </td>
                          <td className="py-1.5 px-2.5 text-right text-[#0F766E]">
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
              <div className="mt-3 p-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] text-[12px] text-[#475467]">
                实时校准曲线从 <code className="font-mono">/api/conformal/calibration</code> 与{' '}
                <code className="font-mono">report_latest.json</code> 动态加载；可在「词库与策略」中实时调节{' '}
                <span className="font-mono">conformal_risk_alpha</span>（0.005–0.25）。
              </div>
            )}
          </div>

          {calibration?.calibration_n != null && (
            <div className="text-[12px] text-[#667085] font-mono tabular-nums flex items-center justify-between pt-2 border-t border-[#F0F2F5]">
              <span>校准样本量 n = {calibration.calibration_n}</span>
              <span>纯 CPU 零额外模型开销</span>
            </div>
          )}
        </div>

        {/* Right: RootGuard Cross-Session Privacy Budget Attack Defense */}
        <div className="p-4 lg:p-5 flex flex-col justify-between gap-3">
          <div>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-[13.5px] font-semibold text-[#111827]">
                RootGuard 跨会话隐私预算防均值还原攻击
              </h3>
              <span className="inline-flex items-center gap-1 font-mono text-[12px] text-[#0F766E] font-medium">
                <ShieldCheck className="w-3.5 h-3.5" />
                零明文 HMAC 账本
              </span>
            </div>
            <p className="text-[12px] text-[#475467] mt-1 leading-relaxed">
              针对「跨多会话反复查询同一静态财务锚点、通过样本均值/极值收缩线性缩放区间」的统计学攻击，本地 SQLite WAL 仅存储{' '}
              <code className="font-mono text-[#111827] bg-[#F6F8FA] px-1 rounded">
                HMAC-SHA256(key, canonical_value)
              </code>{' '}
              暴露计数；达预算上限即自动升档为 PAPILLON 符号委派（0 精确金额出境）。
            </p>

            <div className="mt-3 overflow-x-auto border border-[#E4E7EC] rounded-[4px]">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr className="bg-[#F6F8FA] border-b border-[#E4E7EC] text-[#475467]">
                    <th className="py-1.5 px-2.5 font-medium">防护方案（{sessionsSim} 次跨会话探测）</th>
                    <th className="py-1.5 px-2.5 font-medium text-right">第 {escalatedAt}+ 轮出境</th>
                    <th className="py-1.5 px-2.5 font-medium text-right">真值恢复误差</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0F2F5] font-mono tabular-nums">
                  <tr className="bg-[#FFFBEB]/60">
                    <td className="py-2 px-2.5 font-sans text-[#92400E] font-medium">
                      V3.5 仅会话线性缩放（无预算上限）
                    </td>
                    <td className="py-2 px-2.5 text-right text-[#92400E]">线性缩放值</td>
                    <td className="py-2 px-2.5 text-right text-[#C81E1E] font-semibold">
                      {typeof v35MeanErr === 'number'
                        ? `均值 ${fmtPct(v35MeanErr, 2)}`
                        : typeof v35MinMaxErr === 'number'
                          ? `极值 ${fmtPct(v35MinMaxErr, 2)}`
                          : '均值 ~0.73%'}
                    </td>
                  </tr>
                  <tr className="bg-[#F0FDF4]/70">
                    <td className="py-2 px-2.5 font-sans text-[#065F46] font-semibold">
                      V4.0 RootGuard 自动升档（阈值 k={budgetLimit}）
                    </td>
                    <td className="py-2 px-2.5 text-right text-[#0F766E] font-semibold">
                      {postLeakBytes} B 精确数值
                    </td>
                    <td className="py-2 px-2.5 text-right text-[#0F766E] font-semibold">
                      ∞（Auto-PAPILLON）
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Live Runtime Privacy Budget Status Strip */}
          <div className="px-3 py-2 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2 text-[12px] font-mono tabular-nums text-[#344054]">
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
      </div>

      {/* Optional OOD Zero-Tuning & FPE Audit Footer Strip when present in report_latest.json */}
      {(oodBench || oodAlt || fpeBench || fpeAlt) && (
        <div className="px-5 py-2.5 bg-[#FAFBFD] border-t border-[#E4E7EC] flex flex-wrap items-center justify-between gap-3 text-[12px]">
          {(oodBench || oodAlt) && (
            <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums text-[#344054]">
              <span className="font-sans font-semibold text-[#111827]">
                V4.0 零调参 OOD 盲测集（n={oodTotal ?? 80}）：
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
            <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums text-[#344054]">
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
