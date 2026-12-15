import { useEffect, useMemo, useState } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'
import {
  ArbiterMode,
  ConformalCalibrationResponse,
  EnginesStatusResponse,
  MultimodalImageGuard,
  NumericCloakProfile,
  OssNerBackend,
  PolicyMode,
  PrivacyBudgetStatusResponse,
} from '../../types'
import { clampNumeric } from './constants'

export interface PolicyDraftState {
  mode: PolicyMode
  l2Enabled: boolean
  blockSim: number
  cloakSim: number
  publicAlpha: number
  entropyGuard: boolean
  ossNer: OssNerBackend
  arbiterMode: ArbiterMode
  numericProfile: NumericCloakProfile
  imageGuard: MultimodalImageGuard
  conformalRiskAlpha: number
  crossSessionBudgetLimit: number
  fpeEnabled: boolean
}

interface NumericStepperInputProps {
  ariaLabel: string
  value: number
  min: number
  max: number
  step: number
  disabled?: boolean
  onChange: (next: number) => void
}

function NumericStepperInput({
  ariaLabel,
  value,
  min,
  max,
  step,
  disabled,
  onChange,
}: NumericStepperInputProps) {
  const [text, setText] = useState(() => value.toFixed(2))
  const [focused, setFocused] = useState(false)

  useEffect(() => {
    if (!focused) {
      setText(value.toFixed(2))
    }
  }, [value, focused])

  return (
    <input
      type="number"
      aria-label={ariaLabel}
      min={min}
      max={max}
      step={step}
      disabled={disabled}
      value={focused ? text : value.toFixed(2)}
      onFocus={() => {
        setFocused(true)
        setText(value.toFixed(2))
      }}
      onChange={(e) => {
        const raw = e.target.value
        setText(raw)
        const parsed = parseFloat(raw)
        if (!Number.isNaN(parsed) && parsed >= min && parsed <= max) {
          onChange(Number(parsed.toFixed(2)))
        }
      }}
      onBlur={() => {
        setFocused(false)
        const parsed = parseFloat(text)
        const clamped = Number.isNaN(parsed) ? value : clampNumeric(parsed, min, max)
        onChange(clamped)
        setText(clamped.toFixed(2))
      }}
      className="w-[68px] h-7 px-1.5 text-right font-mono tabular-nums text-[12px] text-[#111827] bg-white border border-[#D0D5DD] rounded-[4px] focus:outline-none focus:border-[#1B4FD8] focus:ring-2 focus:ring-[#1B4FD8]/20 disabled:bg-[#F3F4F6] disabled:text-[#667085]"
    />
  )
}

interface Props {
  draft: PolicyDraftState
  isDirty: boolean
  engineStatus: EnginesStatusResponse | null
  conformalCalibration?: ConformalCalibrationResponse | null
  privacyBudgetStatus?: PrivacyBudgetStatusResponse | null
  onChange: (patch: Partial<PolicyDraftState>) => void
}

export function PolicyControlsPanel({
  draft,
  isDirty,
  engineStatus,
  conformalCalibration,
  privacyBudgetStatus,
  onChange,
}: Props) {
  const [advancedOpen, setAdvancedOpen] = useState(false)

  const nearestCalPoint = useMemo(() => {
    const pts = conformalCalibration?.points ?? []
    if (pts.length === 0) return null
    return pts.reduce((best, cur) =>
      Math.abs(cur.alpha - draft.conformalRiskAlpha) <
      Math.abs(best.alpha - draft.conformalRiskAlpha)
        ? cur
        : best,
    )
  }, [conformalCalibration?.points, draft.conformalRiskAlpha])

  return (
    <section className="px-4 py-3 pb-4">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-[13px] font-semibold text-[#111827]">核心防护策略</h2>
        {isDirty && (
          <span className="text-[12px] font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 rounded-[3px] leading-none">
            未保存
          </span>
        )}
      </div>

      <div className="mt-2 space-y-2.5">
        {/* 1. Primary Control: Numeric Cloaking Profile */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label htmlFor="select-numeric-profile" className="text-[12px] font-medium text-[#344054]">
              数值保形与量级档位
            </label>
            <span
              className={`text-[12px] font-medium ${
                draft.numericProfile === 'tier_symbolic'
                  ? 'text-[#0F766E]'
                  : draft.numericProfile === 'wide_anonymous'
                    ? 'text-[#475467]'
                    : 'text-[#1B4FD8]'
              }`}
            >
              {draft.numericProfile === 'auto_intent'
                ? '汇报自动同量级'
                : draft.numericProfile === 'same_magnitude'
                  ? '不跨量级台阶'
                  : draft.numericProfile === 'tier_symbolic'
                    ? '0 精确金额出境'
                    : '抗差分宽因子'}
            </span>
          </div>
          <select
            id="select-numeric-profile"
            data-testid="select-policy-numeric-profile"
            value={draft.numericProfile}
            onChange={(e) => onChange({ numericProfile: e.target.value as NumericCloakProfile })}
            title="静态高频重复查询的高敏账目或含已知公开锚点时，请切换 PAPILLON 符号委派或顶栏严格阻断"
            className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
          >
            <option value="auto_intent">意图自适应（默认 · 汇报同量级 / 测算宽因子）</option>
            <option value="tier_symbolic">PAPILLON 符号委派（高敏推荐 · 0 精确金额出境）</option>
            <option value="same_magnitude">同量级台阶守护（±10–24% 微扰 · 绝不跨百亿台阶）</option>
            <option value="wide_anonymous">宽因子强匿名（0.35–2.65× · 单次抗差分保护）</option>
          </select>
        </div>

        {/* 2. L0 + L2 Core Guard Switches */}
        <div className="divide-y divide-[#E4E7EC] bg-white border border-[#E4E7EC] rounded-[5px]">
          <div
            className="flex items-center justify-between gap-3 py-2 px-3"
            title="NFKC / PEM / DSN / JWT + Shannon 熵 + Luhn/GB11643"
          >
            <div className="min-w-0">
              <div className="text-[12.5px] font-medium text-[#111827] leading-tight">
                L0 确定性硬锁与高熵守卫
              </div>
              <div className="text-[12px] text-[#667085] leading-tight mt-0.5 truncate">
                NFKC / PEM / DSN / Shannon 熵 + 校验和
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={draft.entropyGuard}
              aria-label="切换 L0 高熵密钥硬锁"
              onClick={() => onChange({ entropyGuard: !draft.entropyGuard })}
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                draft.entropyGuard
                  ? 'bg-[#1B4FD8] border-[#1B4FD8]'
                  : 'bg-[#D0D5DD] border-[#D0D5DD]'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                  draft.entropyGuard ? 'translate-x-[18px]' : 'translate-x-[2px]'
                }`}
              />
            </button>
          </div>

          <div
            className="flex items-center justify-between gap-3 py-2 px-3"
            title="22.9 MB int8 ONNX 中文语义改写召回与公开边距防误杀"
          >
            <div className="min-w-0">
              <div className="text-[12.5px] font-medium text-[#111827] leading-tight">
                L2 本地语义指纹引擎
              </div>
              <div className="text-[12px] text-[#667085] leading-tight mt-0.5 truncate">
                22.9 MB int8 ONNX 语义改写召回与防误杀
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={draft.l2Enabled}
              aria-label="切换 L2 本地语义引擎"
              onClick={() => onChange({ l2Enabled: !draft.l2Enabled })}
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors focus:outline-none focus:ring-2 focus:ring-[#1B4FD8]/30 ${
                draft.l2Enabled
                  ? 'bg-[#1B4FD8] border-[#1B4FD8]'
                  : 'bg-[#D0D5DD] border-[#D0D5DD]'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                  draft.l2Enabled ? 'translate-x-[18px]' : 'translate-x-[2px]'
                }`}
              />
            </button>
          </div>
        </div>

        {/* 4. Multimodal Screenshot / Image Bypass Guard */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label htmlFor="select-image-guard" className="text-[12px] font-medium text-[#344054]">
              多模态图像防绕过
            </label>
            <span
              className={`text-[12px] font-medium ${
                draft.imageGuard === 'block'
                  ? 'text-[#C81E1E]'
                  : draft.imageGuard === 'audit'
                    ? 'text-[#1B4FD8]'
                    : 'text-[#667085]'
              }`}
            >
              {draft.imageGuard === 'block'
                ? 'Fail-Closed 403'
                : draft.imageGuard === 'audit'
                  ? '审计告警留痕'
                  : '允许直放'}
            </span>
          </div>
          <select
            id="select-image-guard"
            data-testid="select-policy-image-guard"
            value={draft.imageGuard}
            onChange={(e) => onChange({ imageGuard: e.target.value as MultimodalImageGuard })}
            className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
          >
            <option value="audit">审计追踪（默认 · 记未扫描图像告警）</option>
            <option value="block">严控阻断（Fail-Closed · 拦截截图绕过，HTTP 403）</option>
            <option value="allow">直放图像（跳过图像块门控）</option>
          </select>
        </div>

        {/* 4.5 V4.0 Research Controls: Prϵϵmpt FPE, RootGuard Budget, Split Conformal Alpha */}
        <div className="pt-2 border-t border-[#E4E7EC] space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12.5px] font-semibold text-[#111827]">
              V4.0 密码学与共形风险控制
            </span>
            <span className="font-mono text-[12px] text-[#1B4FD8]">NDSS/ACL 2026</span>
          </div>

          {/* Prϵϵmpt Format-Preserving Encryption Toggle */}
          <div
            className="flex items-center justify-between gap-3 py-2 px-3 bg-white border border-[#E4E7EC] rounded-[5px]"
            title="6 轮 Feistel HMAC-SHA256，保留卡号/工号/手机号格式无损可逆"
          >
            <div className="min-w-0">
              <div className="text-[12.5px] font-medium text-[#111827] leading-tight">
                Prϵϵmpt 格式保持加密（FPE）
              </div>
              <div className="text-[12px] text-[#667085] leading-tight mt-0.5 truncate">
                6 轮 Feistel · 卡号/工号/手机号无损可逆
              </div>
            </div>
            <button
              type="button"
              role="switch"
              data-testid="switch-fpe-enabled"
              aria-checked={draft.fpeEnabled}
              aria-label="切换 Prϵϵmpt 格式保持加密"
              onClick={() => onChange({ fpeEnabled: !draft.fpeEnabled })}
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                draft.fpeEnabled
                  ? 'bg-[#1B4FD8] border-[#1B4FD8]'
                  : 'bg-[#D0D5DD] border-[#D0D5DD]'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform ${
                  draft.fpeEnabled ? 'translate-x-[18px]' : 'translate-x-[2px]'
                }`}
              />
            </button>
          </div>

          {/* RootGuard Cross-Session Privacy Budget Limit */}
          <div className="p-2.5 bg-white border border-[#E4E7EC] rounded-[5px] space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="input-budget-limit"
                title="同一敏感财务锚点跨会话暴露达阈值次即自动升档 0 精确金额 PAPILLON（0 = 关闭）"
                className="text-[12.5px] font-medium text-[#111827]"
              >
                RootGuard 跨会话升档阈值
              </label>
              <input
                id="input-budget-limit"
                data-testid="input-budget-limit"
                type="number"
                min={0}
                max={50}
                step={1}
                value={draft.crossSessionBudgetLimit}
                onChange={(e) => {
                  const v = parseInt(e.target.value, 10)
                  if (!Number.isNaN(v)) {
                    onChange({ crossSessionBudgetLimit: Math.max(0, Math.min(50, v)) })
                  }
                }}
                className="w-[64px] h-7 px-2 text-right font-mono tabular-nums text-[12px] text-[#111827] bg-white border border-[#D0D5DD] rounded-[4px] focus:outline-none focus:border-[#1B4FD8]"
              />
            </div>
            {privacyBudgetStatus ? (
              <div
                data-testid="policy-privacy-budget-live"
                className="pt-1 border-t border-[#F0F2F5] flex items-center justify-between text-[12px] font-mono tabular-nums text-[#0F766E]"
              >
                <span>已追踪锚点 {privacyBudgetStatus.tracked_roots}</span>
                <span>自动升档 {privacyBudgetStatus.auto_papillon_upgrades} 次</span>
              </div>
            ) : (
              <div className="text-[12px] text-[#667085] leading-snug">
                暴露 ≥ <span className="font-mono font-medium text-[#111827]">{draft.crossSessionBudgetLimit}</span> 次自动切换 PAPILLON（0 = 关）
              </div>
            )}
          </div>

          {/* Split Conformal Risk Alpha Slider + Live Calibration Preview */}
          <div className="p-2.5 bg-white border border-[#E4E7EC] rounded-[5px] space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-[12px]">
              <label
                htmlFor="slider-conformal-alpha"
                className="font-medium text-[#111827]"
                title="内部字段: conformal_risk_alpha"
              >
                Split Conformal 风险容忍度 α
              </label>
              <span className="font-mono tabular-nums font-semibold text-[#1B4FD8]">
                α={draft.conformalRiskAlpha.toFixed(3)}（{((1 - draft.conformalRiskAlpha) * 100).toFixed(1)}%）
              </span>
            </div>
            <input
              id="slider-conformal-alpha"
              data-testid="slider-conformal-alpha"
              type="range"
              min={0.005}
              max={0.25}
              step={0.005}
              value={draft.conformalRiskAlpha}
              onChange={(e) =>
                onChange({ conformalRiskAlpha: Number(parseFloat(e.target.value).toFixed(3)) })
              }
              className="w-full h-3.5 accent-[#1B4FD8] cursor-pointer"
            />
            {nearestCalPoint && (
              <div
                data-testid="policy-conformal-preview"
                className="pt-1 border-t border-[#F0F2F5] flex flex-wrap items-center justify-between gap-1 text-[12px] font-mono tabular-nums text-[#344054]"
              >
                <span>校准分位 q̂={nearestCalPoint.quantile.toFixed(4)}</span>
                <span className="text-[#0F766E]">
                  理论 {(nearestCalPoint.target_coverage * 100).toFixed(1)}%
                  {typeof nearestCalPoint.empirical_coverage === 'number'
                    ? ` · 实测 ${(nearestCalPoint.empirical_coverage * 100).toFixed(1)}%`
                    : ''}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* 5. Progressive Disclosure: Advanced Engine & Expert Thresholds Drawer */}
        <div className="pt-2 border-t border-[#E4E7EC]">
          <button
            type="button"
            data-testid="btn-toggle-advanced-policy"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((v) => !v)}
            className="w-full py-1.5 px-2.5 rounded-[4px] bg-white hover:bg-[#F9FAFB] border border-[#E4E7EC] flex items-center justify-between gap-2 text-[12px] font-medium text-[#344054] transition-colors"
          >
            <span>高级引擎参数与可选插件（6 项）</span>
            {advancedOpen ? (
              <ChevronDown className="w-3.5 h-3.5 text-[#667085]" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5 text-[#667085]" />
            )}
          </button>

          {advancedOpen && (
            <div className="mt-2.5 space-y-3 pl-2.5 border-l-2 border-[#E4E7EC]">
              {/* Global Runtime Policy Mode */}
              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <label htmlFor="select-policy-mode" className="text-[12px] font-medium text-[#344054]">
                    网关运行模式
                  </label>
                  <span className="text-[12px] font-mono text-[#667085]">与顶栏实时同步</span>
                </div>
                <select
                  id="select-policy-mode"
                  data-testid="select-policy-mode"
                  value={draft.mode}
                  onChange={(e) => onChange({ mode: e.target.value as PolicyMode })}
                  className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                >
                  <option value="smart_cloak">智能保形 · 商密保形还原 + 工艺/密钥硬阻断</option>
                  <option value="strict">严格阻断 · 命中任意敏感商密或工艺一律 403</option>
                  <option value="shadow">影子审计 · 仅留痕，100% 原样透传（慎用）</option>
                </select>
              </div>

              {/* Pluggable Open-Source NER Selector */}
              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <label htmlFor="select-oss-ner" className="text-[12px] font-medium text-[#344054]">
                    实体识别后端
                  </label>
                  {engineStatus && (
                    <span
                      className={`text-[12px] font-mono ${
                        draft.ossNer === 'off'
                          ? 'text-[#667085]'
                          : engineStatus.oss_ner.backends[draft.ossNer]?.available
                            ? 'text-[#0F766E]'
                            : 'text-[#B45309]'
                      }`}
                    >
                      {(() => {
                        const b = engineStatus.oss_ner.backends[draft.ossNer]
                        if (draft.ossNer === 'off') return '已关闭'
                        if (!b) return ''
                        return b.available ? '已就绪' : '未安装·自动回退'
                      })()}
                    </span>
                  )}
                </div>
                <select
                  id="select-oss-ner"
                  value={draft.ossNer}
                  onChange={(e) => onChange({ ossNer: e.target.value as OssNerBackend })}
                  className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                >
                  <option value="builtin_zero_shot">内置规则/上下文实体检测（默认 · &lt;2ms）</option>
                  <option value="presidio">
                    Microsoft Presidio{' '}
                    {engineStatus?.oss_ner.backends.presidio?.version
                      ? `v${engineStatus.oss_ner.backends.presidio.version}（已就绪）`
                      : engineStatus?.oss_ner.backends.presidio?.available
                        ? '（已就绪）'
                        : '（可选安装）'}
                  </option>
                  <option value="gliner_onnx">
                    GLiNER-PII ONNX{' '}
                    {engineStatus?.oss_ner.backends.gliner_onnx?.available
                      ? '（权重就绪）'
                      : '（需下载权重·自动回退）'}
                  </option>
                  <option value="off">关闭扩展实体检测</option>
                </select>
                {engineStatus &&
                  draft.ossNer !== 'off' &&
                  engineStatus.oss_ner.backends[draft.ossNer] &&
                  !engineStatus.oss_ner.backends[draft.ossNer].available && (
                    <div className="mt-1.5 px-2.5 py-1.5 rounded-[4px] bg-[#FFFBEB] border border-[#FDE68A] text-[12px] text-[#92400E] leading-relaxed">
                      当前服务器未安装该插件权重，保存后将自动回退到内置实体检测。
                      {draft.ossNer === 'presidio'
                        ? ' 启用命令：pip install presidio-analyzer spacy && python -m spacy download en_core_web_sm'
                        : ' 启用命令：python scripts/download_gliner_onnx.py'}
                    </div>
                  )}
              </div>

              {/* Monotonic Skeleton Arbiter Selector */}
              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <label htmlFor="select-arbiter-mode" className="text-[12px] font-medium text-[#344054]">
                    单调安全骨架仲裁
                  </label>
                  <span
                    className={`text-[12px] font-medium ${
                      draft.arbiterMode === 'off' ? 'text-[#667085]' : 'text-[#15803D]'
                    }`}
                  >
                    {draft.arbiterMode === 'off'
                      ? '已关闭'
                      : draft.arbiterMode === 'llm_skeleton'
                        ? '仅发脱敏骨架'
                        : '0 字节外发'}
                  </span>
                </div>
                <select
                  id="select-arbiter-mode"
                  value={draft.arbiterMode}
                  onChange={(e) => onChange({ arbiterMode: e.target.value as ArbiterMode })}
                  className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
                >
                  <option value="deterministic_local">本地确定性骨架仲裁（默认 · &lt;1ms 零外发）</option>
                  <option value="llm_skeleton">云端骨架 AI 仲裁（严禁降级/解封硬锁）</option>
                  <option value="off">关闭骨架仲裁</option>
                </select>
              </div>

              {/* Calibrated L2 Threshold Sliders */}
              <div className={`space-y-2.5 pt-1 ${draft.l2Enabled ? '' : 'opacity-60'}`}>
                <div>
                  <div className="flex items-center justify-between gap-2 text-[12px]">
                    <label
                      htmlFor="slider-block-sim"
                      className="text-[#344054] font-medium"
                      title="内部字段: l2_block_sim_threshold"
                    >
                      工艺阻断阈值
                    </label>
                    <NumericStepperInput
                      ariaLabel="工艺阻断阈值数值"
                      min={0.3}
                      max={0.9}
                      step={0.01}
                      disabled={!draft.l2Enabled}
                      value={draft.blockSim}
                      onChange={(v) => onChange({ blockSim: v })}
                    />
                  </div>
                  <input
                    id="slider-block-sim"
                    type="range"
                    min={0.3}
                    max={0.9}
                    step={0.01}
                    disabled={!draft.l2Enabled}
                    value={draft.blockSim}
                    onChange={(e) => onChange({ blockSim: parseFloat(e.target.value) })}
                    className="w-full h-3.5 mt-0.5 accent-[#1B4FD8] cursor-pointer disabled:cursor-not-allowed"
                  />
                  <div className="flex items-center justify-between text-[12px] text-[#667085] tabular-nums">
                    <span>0.30（严）</span>
                    <span className="text-[#475467]">推荐 0.52–0.65</span>
                    <span>0.90（宽）</span>
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between gap-2 text-[12px]">
                    <label
                      htmlFor="slider-cloak-sim"
                      className="text-[#344054] font-medium"
                      title="内部字段: l2_cloak_sim_threshold"
                    >
                      商密保形阈值
                    </label>
                    <NumericStepperInput
                      ariaLabel="商密保形阈值数值"
                      min={0.3}
                      max={0.9}
                      step={0.01}
                      disabled={!draft.l2Enabled}
                      value={draft.cloakSim}
                      onChange={(v) => onChange({ cloakSim: v })}
                    />
                  </div>
                  <input
                    id="slider-cloak-sim"
                    type="range"
                    min={0.3}
                    max={0.9}
                    step={0.01}
                    disabled={!draft.l2Enabled}
                    value={draft.cloakSim}
                    onChange={(e) => onChange({ cloakSim: parseFloat(e.target.value) })}
                    className="w-full h-3.5 mt-0.5 accent-[#1B4FD8] cursor-pointer disabled:cursor-not-allowed"
                  />
                  <div className="flex items-center justify-between text-[12px] text-[#667085] tabular-nums">
                    <span>0.30（严）</span>
                    <span className="text-[#475467]">推荐 0.50–0.62</span>
                    <span>0.90（宽）</span>
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between gap-2 text-[12px]">
                    <label
                      htmlFor="slider-public-alpha"
                      className="text-[#344054] font-medium"
                      title="内部字段: l2_public_alpha"
                    >
                      公开抑制权重
                    </label>
                    <NumericStepperInput
                      ariaLabel="公开抑制权重数值"
                      min={0.2}
                      max={1.5}
                      step={0.05}
                      disabled={!draft.l2Enabled}
                      value={draft.publicAlpha}
                      onChange={(v) => onChange({ publicAlpha: v })}
                    />
                  </div>
                  <input
                    id="slider-public-alpha"
                    type="range"
                    min={0.2}
                    max={1.5}
                    step={0.05}
                    disabled={!draft.l2Enabled}
                    value={draft.publicAlpha}
                    onChange={(e) => onChange({ publicAlpha: parseFloat(e.target.value) })}
                    className="w-full h-3.5 mt-0.5 accent-[#1B4FD8] cursor-pointer disabled:cursor-not-allowed"
                  />
                  <div className="flex items-center justify-between text-[12px] text-[#667085] tabular-nums">
                    <span>0.20（弱抑制）</span>
                    <span className="text-[#475467]">推荐 0.85–1.10</span>
                    <span>1.50（强抑制）</span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
