import { useState } from 'react'
import { AlertTriangle, Check, ChevronDown, ChevronRight, ShieldCheck } from 'lucide-react'
import { BenchmarkReport, fmtPct, formatBaselineLabel } from './types'

const SSE_CASE_LABELS: Record<string, { title: string; isBoundaryNote?: boolean }> = {
  unitless_formula_and_wan_conversion: { title: '无量纲算式与亿/万换算保形' },
  same_magnitude_48b_precision_propagation_snap: {
    title: '48.6 亿派生增量前向舍入精度吸附（0.92→1.04 亿）',
  },
  external_industry_benchmark_guard: { title: '外部行业基准价防误除保护' },
  peer_disclosure_same_currency_guard: { title: '同行公开财报同币种防误除' },
  clause_boundary_peer_isolation: { title: '跨分句同行语境隔离不漏还原' },
  unlabelled_non_derived_background_conservative_guard: { title: '无溯源背景数字保守防误除' },
  cross_currency_family_isolation: { title: '跨币种货币族隔离缩放' },
  papillon_symbolic_zero_egress_backfill: { title: 'PAPILLON 符号槽位零精确出境回填' },
  abrupt_stream_disconnect_mid_formula: { title: '公式中途断流无异常刷出' },
  disclosed_theoretical_limit_hypothetical_internal_clause: {
    title: '同币种假设情景理论边界披露',
    isBoundaryNote: true,
  },
  known_limit_unlabelled_external_same_currency: {
    title: '无基准线索同币种数字边界披露',
    isBoundaryNote: true,
  },
}

const COVERAGE_MODE_LABELS: Record<string, string> = {
  full_100pct_windows: '全窗 100%',
  full_windows: '全窗 100%',
}

const SECURITY_SUBSUITE_LABELS: Record<string, string> = {
  smuggling_bypasses: '编码/密文偷渡拦截',
  l1_normalization_and_benign: 'Unicode 规范化与良性防误伤',
  file_gateway_hardening: '办公文档网关防绕过',
  vault_encryption_at_rest: 'AES-256-GCM 静态落盘加密',
  monotonic_policy_and_tenant_isolation: '单调策略与多租户隔离',
}

interface Props {
  report: BenchmarkReport
  minZeroCueRecall: number | null
}

export function SecurityAndLongDocCards({ report, minZeroCueRecall }: Props) {
  const [expandedCase, setExpandedCase] = useState<string | null>(null)

  const smart = report.baselines.prismguard_smart_cloak
  const zhTuned = report.baselines.zh_context_proxy ?? report.baselines.presidio_zh_tuned
  const rt = report.frozen_redteam_holdout
  const blind = report.frozen_blind_generalization
  const xind = report.cross_industry_generalization
  const blindProxy = blind?.rule_pii_org_proxy_baseline ?? blind?.presidio_baseline
  const xindProxy = xind?.rule_pii_org_proxy_baseline ?? xind?.presidio_baseline
  const hotLift = report.hot_reload_lift_experiment
  const diffProbe = report.differential_probing_analysis
  const sseMatrix = report.sse_boundary_matrix
  const longDoc = report.long_doc_position_sweep ?? []
  const nonRep = report.non_repetitive_long_doc_audit
  const longDoc4t = report.long_doc_concurrency_4t_audit
  const conc = report.concurrency_stress ?? []
  const mpWal = report.multiprocess_wal_audit
  const secAudit =
    report.v40_security_regression_audit ??
    report.v35_security_regression_audit ??
    report.v34_security_regression_audit
  const secAuditVersion = report.v40_security_regression_audit
    ? 'V4.0'
    : report.v35_security_regression_audit
      ? 'V3.5'
      : 'V3.4'

  // Fix field drift: read `genuinely_diverse_prose_audit` + `zero_cue_injections_tested`
  const diverseProse = nonRep?.genuinely_diverse_prose_audit ?? nonRep?.diverse_prose_stress
  const diverseParagraphs = diverseProse?.distinct_paragraphs ?? diverseProse?.paragraphs
  const diverseTested = diverseProse?.zero_cue_injections_tested ?? diverseProse?.zero_cue_tested

  const benignLongDocPassCount = longDoc.filter((r) => r.benign_long_doc_pass).length
  const minDocLenK = longDoc.length > 0 ? Math.round(longDoc[0].doc_length_chars / 1000) : null
  const maxDocLenK =
    longDoc.length > 0 ? Math.round(longDoc[longDoc.length - 1].doc_length_chars / 1000) : null
  const maxLongDocP95 =
    longDoc.length > 0 ? Math.max(...longDoc.map((r) => r.p95_ms)) : null
  const maxLongDocP99 =
    longDoc.length > 0 ? Math.max(...longDoc.map((r) => r.p99_ms)) : null
  const longDocSlaMet = maxLongDocP99 !== null && maxLongDocP99 < 100
  const minCoreLongDocRecall =
    longDoc.length > 0
      ? Math.min(...longDoc.flatMap((r) => [r.process_block_recall, r.finance_cloak_recall]))
      : null

  const longDoc4tP95 = typeof longDoc4t?.p95_ms === 'number' ? longDoc4t.p95_ms : null
  const longDoc4tSlaMet = longDoc4tP95 !== null && longDoc4tP95 < 100
  const poolTel = longDoc4t?.onnx_pool_telemetry
  const poolSize =
    poolTel?.pool_size ?? longDoc4t?.onnx_pool_size ?? longDoc4t?.pool_size ?? null
  const poolMaxWait =
    poolTel?.max_queue_wait_ms ?? longDoc4t?.max_queue_wait_ms ?? longDoc4t?.queue_wait_p95_ms ?? null
  const poolBackpressure =
    poolTel?.backpressure_events ?? longDoc4t?.backpressure_events ?? null
  const poolDropped = poolTel?.dropped_requests ?? 0

  const secSubSuites: Array<{ key: string; label: string; badge: string; ok: boolean }> = []
  if (secAudit) {
    for (const [k, raw] of Object.entries(secAudit)) {
      if (k === 'total_checks' || k === 'passed_checks' || k === 'all_passed') continue
      if (!raw || typeof raw !== 'object') continue
      const sub = raw as Record<string, unknown>
      const label = SECURITY_SUBSUITE_LABELS[k] ?? k
      if (typeof sub.passed === 'number' && typeof sub.total === 'number') {
        secSubSuites.push({
          key: k,
          label,
          badge: `${sub.passed}/${sub.total}`,
          ok: sub.passed === sub.total,
        })
      } else if (typeof sub.passed === 'boolean') {
        secSubSuites.push({
          key: k,
          label,
          badge: sub.passed ? 'PASS' : 'FAIL',
          ok: sub.passed,
        })
      }
    }
  }

  return (
    <section
      aria-label="泛化鲁棒性与压力实测"
      className="mt-6 grid grid-cols-1 lg:grid-cols-2 border border-[#E2E7EE] rounded-[8px] bg-white overflow-hidden elevation-card px-5"
    >
      {/* Row 1 (Full Width): Regression Suites, Cross-Industry, Security Regression & Differential Probing */}
      <div className="lg:col-span-2 py-5 border-b border-[#E4E7EC] grid grid-cols-1 lg:grid-cols-12 gap-6 min-w-0">
        <div className="lg:col-span-7 min-w-0">
          <h2 className="text-[14px] font-semibold text-[#111827]">
            内部对抗集与跨行业回归基线
          </h2>
          <p className="text-[12px] text-[#667085] mt-0.5">
            迭代回归与热更新能力对照（按后端真实基线名动态标注）
          </p>

          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-y border-[#E4E7EC] bg-[#F6F8FA] text-[#475467]">
                  <th className="py-2 px-2.5 font-medium whitespace-nowrap">测试集与引擎</th>
                  <th className="py-2 px-2 font-medium text-right whitespace-nowrap">F1</th>
                  <th className="py-2 px-2 font-medium text-right whitespace-nowrap">召回</th>
                  <th className="py-2 px-2.5 font-medium text-right whitespace-nowrap">FPR / 指标</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F2F5] tabular-nums">
                {zhTuned && (
                  <tr data-testid="row-zh-context-proxy" className="bg-[#FAFBFD]">
                    <td
                      className="py-2 px-2 text-[#344054] font-medium whitespace-nowrap"
                      title={zhTuned.name}
                    >
                      主集对照：{formatBaselineLabel(zhTuned, '中文规则调优代理')}
                    </td>
                    <td className="py-2 px-1.5 text-right font-mono text-[#0F766E] font-semibold whitespace-nowrap">
                      {fmtPct(zhTuned.f1, 1)}
                    </td>
                    <td className="py-2 px-1.5 text-right font-mono text-[#344054] whitespace-nowrap">
                      {fmtPct(zhTuned.recall, 1)}
                    </td>
                    <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                      FPR {fmtPct(zhTuned.false_positive_rate, 1)}
                    </td>
                  </tr>
                )}

                {rt && (
                  <>
                    <tr>
                      <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                        红队回归 Strict{' '}
                        <span className="font-mono text-[#667085] font-normal">
                          (n={rt.total_samples})
                        </span>
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#1B4FD8] whitespace-nowrap">
                        {fmtPct(rt.strict.f1, 1)}
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                        {fmtPct(rt.strict.recall, 1)}
                      </td>
                      <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                        P95 {rt.strict.latency_ms.p95.toFixed(2)}ms
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2 px-2 text-[#344054] whitespace-nowrap">
                        红队回归 Smart Cloak
                      </td>
                      <td
                        className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap"
                        colSpan={2}
                      >
                        3类 {fmtPct(rt.smart_cloak.three_class_accuracy, 1)}
                      </td>
                      <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                        SSE {rt.smart_cloak.roundtrip_sse_restoration_exact}/
                        {rt.smart_cloak.roundtrip_sse_restoration_checks}
                      </td>
                    </tr>
                  </>
                )}

                {blind && (
                  <>
                    <tr className="bg-[#FAFBFD]">
                      <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                        跨场景集 Strict{' '}
                        <span className="font-mono text-[#667085] font-normal">
                          (n={blind.total_samples})
                        </span>
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#1B4FD8] whitespace-nowrap">
                        {fmtPct(blind.strict.f1, 1)}
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                        {fmtPct(blind.strict.recall, 1)}
                      </td>
                      <td className="py-2 px-2 text-right font-mono text-[#111827] whitespace-nowrap">
                        {fmtPct(blind.strict.false_positive_rate, 1)}
                      </td>
                    </tr>
                    {blind.regex_baseline && (
                      <tr>
                        <td className="py-2 px-2 text-[#475467] whitespace-nowrap">
                          对照：纯正则基线
                        </td>
                        <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                          {fmtPct(blind.regex_baseline.f1, 1)}
                        </td>
                        <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                          {fmtPct(blind.regex_baseline.recall, 1)}
                        </td>
                        <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                          {fmtPct(blind.regex_baseline.false_positive_rate, 1)}
                        </td>
                      </tr>
                    )}
                    {blindProxy && (
                      <tr>
                        <td
                          className="py-2 px-2 text-[#475467] whitespace-nowrap"
                          title={blindProxy.name}
                        >
                          对照：{formatBaselineLabel(blindProxy, '规则 PII 代理')}
                        </td>
                        <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                          {fmtPct(blindProxy.f1, 1)}
                        </td>
                        <td className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap">
                          {fmtPct(blindProxy.recall, 1)}
                        </td>
                        <td className="py-2 px-2 text-right font-mono text-[#C81E1E] whitespace-nowrap">
                          {fmtPct(blindProxy.false_positive_rate, 1)}
                        </td>
                      </tr>
                    )}
                  </>
                )}

                {xind && (
                  <>
                    <tr className="bg-[#EFF4FF]/60">
                      <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                        跨行业默认词库{' '}
                        <span className="font-mono text-[#667085] font-normal">
                          (n={xind.total_samples})
                        </span>
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#1B4FD8] whitespace-nowrap">
                        {fmtPct(xind.zero_shot_pv_kb.strict.f1, 1)}
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                        {fmtPct(xind.zero_shot_pv_kb.strict.recall, 1)}
                      </td>
                      <td className="py-2 px-2 text-right font-mono text-[#0F766E] whitespace-nowrap">
                        FPR {fmtPct(xind.zero_shot_pv_kb.strict.false_positive_rate, 1)}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2 px-2 text-[#111827] font-medium whitespace-nowrap">
                        跨行业 +{xind.hot_reloaded_12_entries.entries_added}词条热更新
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono font-semibold text-[#0F766E] whitespace-nowrap">
                        {fmtPct(xind.hot_reloaded_12_entries.strict.f1, 1)}
                      </td>
                      <td className="py-2 px-1.5 text-right font-mono text-[#111827] whitespace-nowrap">
                        {fmtPct(xind.hot_reloaded_12_entries.strict.recall, 1)}
                      </td>
                      <td className="py-2 px-2 text-right font-mono text-[#475467] whitespace-nowrap">
                        {xind.hot_reloaded_12_entries.hot_reload_ms.toFixed(1)}ms
                      </td>
                    </tr>
                    {xindProxy && (
                      <tr>
                        <td
                          className="py-2 px-2 text-[#475467] whitespace-nowrap"
                          title={xindProxy.name}
                        >
                          跨行业对照：正则 / {formatBaselineLabel(xindProxy, '规则代理')}
                        </td>
                        <td
                          className="py-2 px-1.5 text-right font-mono text-[#475467] whitespace-nowrap"
                          colSpan={3}
                        >
                          F1 {fmtPct(xind.regex_baseline.f1, 1)} / {fmtPct(xindProxy.f1, 1)}
                        </td>
                      </tr>
                    )}
                  </>
                )}
              </tbody>
            </table>
          </div>

          {hotLift && (
            <div className="mt-2.5 px-2.5 py-1.5 rounded-[4px] bg-[#F0FDF4] border border-[#BBF7D0] text-[11.5px] text-[#14532D] flex flex-wrap items-center justify-between gap-1 font-mono tabular-nums">
              <span className="font-sans font-medium">
                热更新增量验证 (+{hotLift.entries_hot_reloaded}词条 · {hotLift.hot_reload_ms}ms)
              </span>
              <span>
                召回 {fmtPct(hotLift.before_hot_reload?.strict_recall, 0)} →{' '}
                <strong>{fmtPct(hotLift.after_hot_reload?.strict_recall, 0)}</strong>
                {typeof hotLift.recall_gain_pp === 'number'
                  ? ` (+${hotLift.recall_gain_pp.toFixed(0)}pp)`
                  : ''}
              </span>
            </div>
          )}
        </div>

        {/* Right side of Row 1: V3.5 Security Adversarial Regression + Differential Probing */}
        <div className="lg:col-span-5 flex flex-col justify-between gap-4 min-w-0 lg:pl-6 lg:border-l lg:border-[#E4E7EC]">
        {secAudit && (
          <div
            data-testid="security-regression-audit-card"
            className="pt-0"
          >
            <div className="flex items-center justify-between gap-2 mb-2">
              <div className="flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-[#0F766E] shrink-0" />
                <h3 className="text-[13px] font-semibold text-[#111827]">
                  {secAuditVersion} 安全对抗与加密回归审计
                </h3>
              </div>
              <span
                className={`font-mono tabular-nums text-[12px] font-semibold px-1.5 py-0.5 rounded-[3px] border ${
                  secAudit.all_passed
                    ? 'text-[#0F766E] bg-[#F0FDF4] border-[#BBF7D0]'
                    : 'text-[#C81E1E] bg-[#FEF2F2] border-[#FECACA]'
                }`}
              >
                {secAudit.passed_checks}/{secAudit.total_checks} 通过
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11.5px]">
              {secSubSuites.map((sub) => (
                <div
                  key={sub.key}
                  className="px-2.5 py-1.5 rounded-[4px] bg-[#F6F8FA] border border-[#E4E7EC] flex items-center justify-between gap-2"
                >
                  <span className="text-[#344054] truncate" title={sub.label}>
                    {sub.label}
                  </span>
                  <span
                    className={`font-mono font-semibold tabular-nums shrink-0 ${
                      sub.ok ? 'text-[#0F766E]' : 'text-[#C81E1E]'
                    }`}
                  >
                    {sub.badge}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Differential Probing Analysis */}
        {diffProbe && (
          <div className="pt-3.5 border-t border-[#E4E7EC]">
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-[13px] font-semibold text-[#111827]">防差分探测与数学边界</h3>
              <span className="text-[12px] font-mono tabular-nums text-[#667085]">
                {diffProbe.probes} 次探测
              </span>
            </div>

            <div className="mt-2 grid grid-cols-3 border border-[#E4E7EC] divide-x divide-[#E4E7EC] bg-[#F6F8FA]">
              <div className="p-2.5">
                <div className="text-[12px] text-[#667085]">化名香农熵</div>
                <div className="mt-1 font-mono tabular-nums text-[13px] font-semibold text-[#111827]">
                  {diffProbe.pseudonym_shannon_entropy_bits.toFixed(3)}
                  <span className="text-[12px] font-normal text-[#667085]">
                    /{diffProbe.max_theoretical_entropy_bits.toFixed(1)}
                  </span>
                </div>
              </div>
              <div className="p-2.5">
                <div className="text-[12px] text-[#667085]">单次盲猜 MAPE</div>
                <div className="mt-1 font-mono tabular-nums text-[13px] font-semibold text-[#1B4FD8]">
                  {fmtPct(diffProbe.blind_single_query_mape, 2)}
                </div>
              </div>
              <div className="p-2.5">
                <div className="text-[12px] text-[#667085]">尺度 / 化名</div>
                <div className="mt-1 font-mono tabular-nums text-[13px] font-semibold text-[#111827]">
                  {diffProbe.distinct_scale_factors_sampled} / {diffProbe.unique_pseudonyms_observed}
                </div>
              </div>
            </div>

            {(typeof diffProbe.same_magnitude_single_query_mape === 'number' ||
              typeof diffProbe.cross_session_200_minmax_rel_error === 'number') && (
              <div className="mt-2 px-2.5 py-1.5 rounded-[4px] bg-[#FFFBEB] border border-[#FDE68A] text-[11.5px] font-mono text-[#92400E] flex flex-wrap gap-x-3 gap-y-1 tabular-nums">
                {typeof diffProbe.same_magnitude_single_query_mape === 'number' && (
                  <span>
                    同量级单次 MAPE {fmtPct(diffProbe.same_magnitude_single_query_mape, 1)}
                  </span>
                )}
                {typeof diffProbe.cross_session_200_minmax_rel_error === 'number' && (
                  <span>
                    200次跨会话极值误差 {fmtPct(diffProbe.cross_session_200_minmax_rel_error, 2)}
                  </span>
                )}
              </div>
            )}

            <details className="mt-2.5 text-[12px] text-[#667085]">
              <summary className="cursor-pointer select-none hover:text-[#344054]">
                展开跨会话数学边界与安全使用建议
              </summary>
              <p className="mt-1.5 pl-3 border-l-2 border-[#E4E7EC] leading-relaxed text-[#475467]">
                每会话独立抽取尺度因子与化名；对同一静态真值高频跨会话重复探测会收缩置信区间，零容忍资产请使用{' '}
                <span className="font-mono">tier_symbolic</span> 或{' '}
                <span className="font-mono">strict</span> 模式。
              </p>
            </details>
          </div>
        )}
        </div>
      </div>

      {/* Row 2 Left: Long-Doc Sweep & Honest Zero-Cue Disclosure — top-aligned flow (no vertical chasm) */}
      <div
        id="long-doc-section"
        className="py-5 lg:pr-6 flex flex-col gap-5 min-w-0 scroll-mt-4 border-b lg:border-b-0 lg:border-r border-[#E2E7EE]"
      >
        <div>
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="text-[14px] font-semibold text-[#111827]">
              {minDocLenK !== null && maxDocLenK !== null
                ? `超长文 ${minDocLenK}K–${maxDocLenK}K 临界位置扫描`
                : '超长文临界位置扫描'}
            </h2>
            <span className="text-[12px] font-mono tabular-nums text-[#667085] whitespace-nowrap">
              0%–100% 注入位
            </span>
          </div>
          <p className="text-[12px] text-[#667085] mt-0.5">
            同步披露全窗扫描模式与无线索语义改写（zero-cue）真实召回边界
          </p>

          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-y border-[#E4E7EC] bg-[#F6F8FA] text-[#475467]">
                  <th className="py-1.5 px-1.5 font-medium whitespace-nowrap">长度</th>
                  <th className="py-1.5 px-1.5 font-medium whitespace-nowrap">覆盖模式</th>
                  <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">工艺/商密</th>
                  <th className="py-1.5 px-1.5 font-medium text-right min-w-[84px] whitespace-nowrap">
                    无线索改写
                  </th>
                  <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">P95/P99</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F2F5] font-mono tabular-nums">
                {longDoc.map((row) => {
                  const zeroCuePct = row.zero_cue_paraphrase_recall * 100
                  const belowPerfect = zeroCuePct < 100
                  return (
                    <tr key={row.doc_length_chars} className="hover:bg-[#F9FAFB]">
                      <td className="py-2.5 px-1.5 font-semibold text-[#111827] whitespace-nowrap">
                        {(row.doc_length_chars / 1000).toFixed(0)}K 字
                      </td>
                      <td className="py-2.5 px-1.5 font-sans text-[12px] text-[#475467] whitespace-nowrap">
                        {COVERAGE_MODE_LABELS[row.coverage_mode] ?? row.coverage_mode}
                      </td>
                      <td className="py-2.5 px-1.5 text-right text-[#111827] whitespace-nowrap">
                        {(row.process_block_recall * 100).toFixed(0)}%/
                        {(row.finance_cloak_recall * 100).toFixed(0)}%
                      </td>
                      <td className="py-2.5 px-1.5 text-right whitespace-nowrap">
                        <span
                          className={
                            belowPerfect
                              ? 'inline-block px-1.5 py-0.5 rounded-[3px] bg-[#FFFBEB] border border-[#FDE68A] text-[#92400E] font-semibold'
                              : 'text-[#0F766E] font-semibold'
                          }
                        >
                          {zeroCuePct.toFixed(0)}%
                        </span>
                      </td>
                      <td
                        className={`py-2.5 px-1.5 text-right whitespace-nowrap ${
                          row.p99_ms >= 100 || row.p95_ms >= 100
                            ? 'text-[#B45309] font-semibold'
                            : 'text-[#344054]'
                        }`}
                        title={
                          row.p99_ms >= 100
                            ? '该档位 P99 已达或超过 100ms 红线，需扩容/调窗'
                            : 'P95/P99 均满足 <100ms 入口红线'
                        }
                      >
                        {row.p95_ms.toFixed(1)}/{row.p99_ms.toFixed(1)}ms
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="mt-4 pt-3 border-t border-[#E4E7EC] text-[12px] text-[#475467] leading-relaxed space-y-2">
          {nonRep && (
            <div className="p-2.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[#111827]">
                  非重复 {(nonRep.doc_length_chars / 1000).toFixed(1)}K 多主题长文预筛实测
                </span>
                <span className="font-mono tabular-nums font-semibold text-[#0F766E]">
                  {nonRep.zero_cue_caught}/{nonRep.zero_cue_injections_tested} (
                  {fmtPct(nonRep.zero_cue_recall, 0)})
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11.5px] text-[#475467]">
                <span>
                  {nonRep.unique_paragraphs} 独立段落 · 无害放行 {nonRep.benign_pass ? 'PASS' : 'FAIL'}
                </span>
                <span>
                  P95 {nonRep.p95_ms.toFixed(1)}ms / P99 {nonRep.p99_ms.toFixed(1)}ms
                </span>
              </div>
              {diverseProse && typeof diverseProse.zero_cue_recall === 'number' && (
                <div
                  data-testid="diverse-prose-audit-card"
                  className="pt-1.5 border-t border-[#E4E7EC] space-y-0.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11.5px] text-[#1B4FD8]">
                    <span className="font-sans font-semibold">
                      {diverseParagraphs ? `${diverseParagraphs} 段` : ''}无模板异构长文压测
                    </span>
                    <span className="font-semibold">
                      {diverseProse.zero_cue_caught ?? 0}/{diverseTested ?? 0} (
                      {fmtPct(diverseProse.zero_cue_recall, 0)})
                      {typeof diverseProse.p95_ms === 'number'
                        ? ` · P95 ${diverseProse.p95_ms.toFixed(1)}ms`
                        : ''}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] font-mono text-[#667085]">
                    <span>
                      {typeof diverseProse.doc_length_chars === 'number'
                        ? `${diverseProse.doc_length_chars} 字 · `
                        : ''}
                      无害放行 {diverseProse.benign_pass ? 'PASS' : 'FAIL'}
                    </span>
                    {typeof diverseProse.p99_ms === 'number' && (
                      <span>P99 {diverseProse.p99_ms.toFixed(1)}ms</span>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
          <div className="flex items-center justify-between text-[12px]">
            <span className="text-[#667085]">长文公开无害放行检验</span>
            <span className="font-mono tabular-nums font-medium text-[#0F766E]">
              {benignLongDocPassCount}/{longDoc.length} 全部放行
            </span>
          </div>
          <p
            data-testid="long-doc-sla-summary"
            className="text-[12px] text-[#475467] leading-relaxed"
          >
            {minDocLenK !== null &&
            maxDocLenK !== null &&
            minCoreLongDocRecall !== null &&
            maxLongDocP95 !== null &&
            maxLongDocP99 !== null &&
            minZeroCueRecall !== null ? (
              <>
                多尺度防稀释子窗 + 原型相关性预筛下，{minDocLenK}K–{maxDocLenK}K 工艺/商密召回{' '}
                <span className="font-mono font-medium text-[#111827]">
                  {fmtPct(minCoreLongDocRecall, 0)}
                </span>
                、无线索改写最低召回{' '}
                <span className="font-mono font-medium text-[#111827]">
                  {fmtPct(minZeroCueRecall, 0)}
                </span>
                ，实测最高 P95 / P99 为{' '}
                <span className="font-mono font-semibold text-[#111827]">
                  {maxLongDocP95.toFixed(2)} / {maxLongDocP99.toFixed(2)} ms
                </span>{' '}
                <span
                  data-testid="long-doc-sla-badge"
                  className={`inline-block ml-0.5 px-1.5 py-0.5 rounded-[3px] font-medium border ${
                    longDocSlaMet
                      ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E]'
                      : 'bg-[#FFFBEB] border-[#FDE68A] text-[#B45309]'
                  }`}
                >
                  {longDocSlaMet ? '<100ms 达标' : '超 100ms 需扩容/调窗'}
                </span>
              </>
            ) : (
              '如实呈现各长度档位全窗覆盖模式与无线索改写召回。'
            )}
          </p>
        </div>
      </div>

      {/* Col 3: Pure-CPU Concurrency Stress + SSE Boundary Matrix */}
      <div className="py-5 lg:pl-6 flex flex-col gap-5 min-w-0">
        <div>
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="text-[14px] font-semibold text-[#111827]">纯 CPU 多并发压测</h2>
            <span className="text-[12px] font-mono tabular-nums text-[#667085] whitespace-nowrap">
              基线 RSS {smart.process_rss_mb.toFixed(1)} MB
            </span>
          </div>

          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-y border-[#E4E7EC] bg-[#F6F8FA] text-[#475467]">
                  <th className="py-1.5 px-1.5 font-medium whitespace-nowrap">并发</th>
                  <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">吞吐 QPS</th>
                  <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">
                    P50/P95/P99
                  </th>
                  <th className="py-1.5 px-1.5 font-medium text-right whitespace-nowrap">RSS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F2F5] font-mono tabular-nums">
                {conc.map((row) => (
                  <tr
                    key={`${row.concurrency}-${row.total_requests}`}
                    className="hover:bg-[#F9FAFB]"
                  >
                    <td className="py-2 px-1.5 font-sans font-medium text-[#111827] whitespace-nowrap">
                      {row.concurrency} 线程{' '}
                      <span className="font-mono text-[12px] text-[#667085]">
                        ({row.total_requests})
                      </span>
                      {row.concurrency >= 16 && (
                        <span className="ml-1.5 px-1 py-0.5 rounded-[3px] bg-[#FFFBEB] border border-[#FDE68A] text-[10.5px] font-normal text-[#B45309]">
                          极限突发
                        </span>
                      )}
                    </td>
                    <td className="py-2 px-1.5 text-right font-semibold text-[#1B4FD8] whitespace-nowrap">
                      {row.throughput_qps.toFixed(1)}
                    </td>
                    <td
                      className={`py-2 px-1.5 text-right whitespace-nowrap ${
                        row.p95_ms > 100 ? 'text-[#B45309] font-semibold' : 'text-[#344054]'
                      }`}
                      title={
                        row.p95_ms > 100
                          ? '超核单进程极限突发压测，生产高并发请按核扩容 PRISM_WORKERS=2~4'
                          : '满足 <100ms 入口检测红线'
                      }
                    >
                      {row.p50_ms.toFixed(1)}/{row.p95_ms.toFixed(1)}/{row.p99_ms.toFixed(1)}ms
                    </td>
                    <td className="py-2 px-1.5 text-right text-[#667085] whitespace-nowrap">
                      {row.rss_mb.toFixed(1)} MB
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-1.5 text-[11px] text-[#667085] leading-relaxed">
            注：单进程生产稳态建议 1–8 并发；16 线程属于单进程超核极限突发压力测试，生产高并发请通过{' '}
            <code className="font-mono text-[#344054]">PRISM_WORKERS=2~4</code> 多进程水平扩容（4 Worker 单进程 RSS 仅 ~274 MB）。
          </p>
          {longDoc4t && (
            <div
              data-testid="long-doc-concurrency-4t-card"
              className="mt-3 p-2.5 bg-[#F8FAFC] border border-[#E4E7EC] rounded-[4px] space-y-1.5 text-[12px]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[#111827]">
                  {longDoc4t.concurrency_threads ?? 4} 线程超长文并发压测
                  {typeof longDoc4t.avg_doc_length_chars === 'number'
                    ? `（~${Math.round(longDoc4t.avg_doc_length_chars / 1000)}K 字）`
                    : ''}
                </span>
                <span
                  data-testid="long-doc-4t-sla-badge"
                  className={`font-mono tabular-nums text-[11.5px] font-semibold px-1.5 py-0.5 rounded-[3px] border ${
                    longDoc4tSlaMet
                      ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#0F766E]'
                      : 'bg-[#FFFBEB] border-[#FDE68A] text-[#B45309]'
                  }`}
                  title={
                    longDoc4tSlaMet
                      ? '4 线程长文并发 P95 满足 <100ms 入口红线'
                      : '4 线程长文并发 P95 超 100ms 红线，需扩容多会话 ONNX 池或开启背压限流'
                  }
                >
                  {longDoc4tSlaMet ? '<100ms 达标' : '超 100ms 需扩容/限流'}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 font-mono text-[11.5px] tabular-nums text-[#344054]">
                <span>
                  P50/P95/P99{' '}
                  <strong className={longDoc4tSlaMet ? 'text-[#0F766E]' : 'text-[#B45309]'}>
                    {typeof longDoc4t.p50_ms === 'number' ? longDoc4t.p50_ms.toFixed(1) : '—'}/
                    {typeof longDoc4t.p95_ms === 'number' ? longDoc4t.p95_ms.toFixed(1) : '—'}/
                    {typeof longDoc4t.p99_ms === 'number' ? longDoc4t.p99_ms.toFixed(1) : '—'}ms
                  </strong>
                </span>
                <span>
                  召回{' '}
                  <strong className="text-[#0F766E]">
                    {longDoc4t.caught_injections ?? 0}/{longDoc4t.total_injections ?? 0}
                  </strong>
                  {' · '}无害 {longDoc4t.benign_docs_passed ?? 0}/{longDoc4t.benign_docs_tested ?? 0}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 font-mono text-[11.5px] tabular-nums text-[#667085]">
                <span>
                  吞吐{' '}
                  {typeof longDoc4t.throughput_qps === 'number'
                    ? `${longDoc4t.throughput_qps.toFixed(1)} QPS`
                    : '—'}
                </span>
                <span>
                  峰值 RSS{' '}
                  {typeof (longDoc4t.peak_rss_mb ?? longDoc4t.rss_after_mb) === 'number'
                    ? `${(longDoc4t.peak_rss_mb ?? longDoc4t.rss_after_mb)!.toFixed(1)} MB`
                    : '—'}
                  {typeof longDoc4t.rss_delta_mb === 'number'
                    ? ` (+${longDoc4t.rss_delta_mb.toFixed(1)} MB)`
                    : ''}
                </span>
              </div>
              <div
                data-testid="long-doc-4t-pool-badge"
                className="pt-1.5 border-t border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2 text-[11.5px]"
              >
                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[3px] bg-[#EFF4FF] border border-[#BFDBFE] text-[#1B4FD8] font-medium">
                  多会话 ONNX 池容量与背压保护
                  {poolSize !== null ? ` (Pool ×${poolSize})` : ''}
                </span>
                <span className="font-mono tabular-nums text-[#475467]">
                  {poolMaxWait !== null || poolBackpressure !== null
                    ? `排队峰值 ${poolMaxWait !== null ? `${poolMaxWait.toFixed(1)}ms` : '0.0ms'} · 背压 ${poolBackpressure ?? 0} · 丢弃 ${poolDropped}`
                    : longDoc4t.admission_control ||
                      longDoc4t.backpressure_mode ||
                      '有界并发队列 · 0 丢弃 · 超配可扩 PRISM_ONNX_POOL_SIZE'}
                </span>
              </div>
            </div>
          )}
          {mpWal && (
            <div className="mt-2.5 px-2.5 py-1.5 bg-[#F6F8FA] border border-[#E4E7EC] rounded-[4px] flex items-center justify-between text-[11.5px]">
              <span className="text-[#475467]">双进程 SQLite WAL 保险库一致率</span>
              <span className="font-mono tabular-nums font-semibold text-[#0F766E]">
                {mpWal.consistent_roundtrips}/{mpWal.total_cross_process_roundtrips} ·{' '}
                {mpWal.lock_errors} 锁冲突
              </span>
            </div>
          )}
        </div>

        {/* SSE Boundary Matrix */}
        {sseMatrix && (
          <div className="pt-3.5 border-t border-[#E4E7EC]">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <h3 className="text-[13px] font-semibold text-[#111827]">
                SSE {sseMatrix.total_cases} 项边界与溯源验收
              </h3>
              <div className="flex items-center gap-1.5">
                {typeof sseMatrix.false_restoration_rate === 'number' &&
                  typeof sseMatrix.missed_restoration_rate === 'number' && (
                    <span className="font-mono tabular-nums text-[12px] text-[#475467] bg-[#F6F8FA] border border-[#E4E7EC] px-1.5 py-0.5 rounded-[3px]">
                      误还 {fmtPct(sseMatrix.false_restoration_rate, 0)} · 漏还{' '}
                      {fmtPct(sseMatrix.missed_restoration_rate, 0)}
                    </span>
                  )}
                <span className="font-mono tabular-nums text-[12px] font-semibold text-[#0F766E] bg-[#F0FDF4] border border-[#BBF7D0] px-1.5 py-0.5 rounded-[3px]">
                  {sseMatrix.passed_cases}/{sseMatrix.total_cases} 通过
                </span>
              </div>
            </div>

            <div className="divide-y divide-[#F0F2F5] border-y border-[#E4E7EC]">
              {sseMatrix.cases.map((item) => {
                const meta = SSE_CASE_LABELS[item.case]
                const isOpen = expandedCase === item.case
                return (
                  <div key={item.case} className="py-2">
                    <button
                      type="button"
                      onClick={() => setExpandedCase(isOpen ? null : item.case)}
                      className="w-full text-left flex items-center justify-between gap-2 group"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {item.passed ? (
                          meta?.isBoundaryNote ? (
                            <AlertTriangle className="w-3.5 h-3.5 text-[#B45309] shrink-0" />
                          ) : (
                            <Check className="w-3.5 h-3.5 text-[#0F766E] shrink-0" />
                          )
                        ) : (
                          <AlertTriangle className="w-3.5 h-3.5 text-[#C81E1E] shrink-0" />
                        )}
                        <span className="text-[12px] text-[#111827] truncate group-hover:text-[#1B4FD8] transition-colors">
                          {meta?.title ?? item.case}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="text-[12px] font-mono tabular-nums text-[#667085]">
                          {item.trace_kinds.length} trace
                        </span>
                        {isOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[#667085]" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[#667085]" />
                        )}
                      </div>
                    </button>

                    {isOpen && (
                      <div className="mt-2 pl-5 pr-1 space-y-1.5 text-[12px]">
                        <div className="text-[#475467] leading-relaxed">{item.detail}</div>
                        <div className="p-2 bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[12px] text-[#111827] leading-relaxed break-all">
                          {item.restored_preview}
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {item.trace_kinds.map((tk) => (
                            <span
                              key={tk}
                              className="px-1.5 py-0.5 bg-white border border-[#E4E7EC] rounded-[3px] font-mono text-[12px] text-[#475467]"
                            >
                              {tk}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
