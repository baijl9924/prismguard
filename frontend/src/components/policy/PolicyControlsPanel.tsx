import { useEffect, useState } from 'react'
import {
  ArbiterMode,
  EnginesStatusResponse,
  MultimodalImageGuard,
  NumericCloakProfile,
  OssNerBackend,
  PolicyMode,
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
  onChange: (patch: Partial<PolicyDraftState>) => void
}

export function PolicyControlsPanel({ draft, isDirty, engineStatus, onChange }: Props) {
  return (
    <section className="px-4 py-3">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-[13px] font-semibold text-[#111827]">V3.5 分层检测与保形策略</h2>
        {isDirty && (
          <span className="text-[11px] font-medium text-[#92400E] bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 rounded-[3px] leading-none">
            未保存
          </span>
        )}
      </div>

      <div className="mt-2.5 space-y-2.5">
        {/* Global Runtime Policy Mode (3-way: shadow / smart_cloak / strict) */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label htmlFor="select-policy-mode" className="text-[12px] font-medium text-[#344054]">
              网关运行模式 <span className="font-mono text-[#667085] font-normal">mode</span>
            </label>
            <span
              className={`text-[11px] font-medium ${
                draft.mode === 'strict'
                  ? 'text-[#C81E1E]'
                  : draft.mode === 'shadow'
                    ? 'text-[#B45309]'
                    : 'text-[#1B4FD8]'
              }`}
            >
              {draft.mode === 'shadow'
                ? '影子审计·仅留痕'
                : draft.mode === 'strict'
                  ? '全量 403 阻断'
                  : '保形+工艺硬锁'}
            </span>
          </div>
          <select
            id="select-policy-mode"
            data-testid="select-policy-mode"
            value={draft.mode}
            onChange={(e) => onChange({ mode: e.target.value as PolicyMode })}
            className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
          >
            <option value="shadow">影子审计 (shadow) · 全量检测落库，0 阻断 0 改写透传</option>
            <option value="smart_cloak">智能保形 (smart_cloak) · 商密保形还原 + 工艺/密钥硬阻断</option>
            <option value="strict">严格阻断 (strict) · 命中任意敏感商密或工艺一律 403 阻断</option>
          </select>
        </div>

        {/* L0 Hard-Lock Entropy Guard */}
        <div className="flex items-center justify-between gap-3 py-1.5 px-2.5 bg-white border border-[#E4E7EC] rounded-[4px]">
          <div className="min-w-0">
            <div className="text-[12px] font-medium text-[#111827] leading-tight">
              L0 确定性硬锁与高熵守卫
            </div>
            <div className="text-[11px] text-[#667085] leading-tight mt-0.5">
              NFKC / PEM / DSN / JWT + Shannon 熵 + Luhn/GB11643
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

        {/* Pluggable Open-Source NER Selector */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label htmlFor="select-oss-ner" className="text-[12px] font-medium text-[#344054]">
              开源零样本实体引擎 <span className="font-mono text-[#667085] font-normal">oss_ner</span>
            </label>
            {engineStatus && (
              <span
                className={`text-[11px] font-mono ${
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
                  return b.available ? '已就绪' : '需下载权重·自动回退'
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
            <option value="builtin_zero_shot">内置零样本 NER（默认 · &lt;2ms 零权重）</option>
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
            <option value="off">关闭开源零样本 NER</option>
          </select>
          {engineStatus &&
            draft.ossNer !== 'off' &&
            engineStatus.oss_ner.backends[draft.ossNer] &&
            !engineStatus.oss_ner.backends[draft.ossNer].available && (
              <div className="mt-1.5 px-2.5 py-1.5 rounded-[4px] bg-[#FFFBEB] border border-[#FDE68A] text-[11px] text-[#92400E] leading-relaxed">
                当前服务器未安装该插件权重，保存后将自动回退到「内置零样本 NER」。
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
              单调安全骨架仲裁 <span className="font-mono text-[#667085] font-normal">arbiter</span>
            </label>
            <span
              className={`text-[11px] font-medium ${
                draft.arbiterMode === 'off' ? 'text-[#667085]' : 'text-[#15803D]'
              }`}
            >
              {draft.arbiterMode === 'off'
                ? '已关闭'
                : draft.arbiterMode === 'llm_skeleton'
                  ? '仅发脱敏骨架'
                  : '0字节外发'}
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

        {/* Numeric Cloaking Profile */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label htmlFor="select-numeric-profile" className="text-[12px] font-medium text-[#344054]">
              数值保形与量级档位 <span className="font-mono text-[#667085] font-normal">numeric</span>
            </label>
            <span
              className={`text-[11px] font-medium ${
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
                    ? '0精确金额出境'
                    : '抗差分宽因子'}
            </span>
          </div>
          <select
            id="select-numeric-profile"
            data-testid="select-policy-numeric-profile"
            value={draft.numericProfile}
            onChange={(e) => onChange({ numericProfile: e.target.value as NumericCloakProfile })}
            className="w-full h-8 px-2 rounded-[4px] bg-white border border-[#D0D5DD] text-[12px] text-[#111827] focus:outline-none focus:border-[#1B4FD8]"
          >
            <option value="auto_intent">意图自适应（默认 · 汇报同量级 / 测算宽因子）</option>
            <option value="same_magnitude">同量级台阶守护（±10–24% 微扰 · 绝不跨百亿台阶）</option>
            <option value="tier_symbolic">PAPILLON 符号委派（0精确金额出境 · 本地预计算）</option>
            <option value="wide_anonymous">宽因子强匿名（0.35–2.65× · 最大抗差分保护）</option>
          </select>
        </div>

        {/* Multimodal Screenshot / Image Bypass Guard */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label htmlFor="select-image-guard" className="text-[12px] font-medium text-[#344054]">
              多模态图像防绕过 <span className="font-mono text-[#667085] font-normal">image_guard</span>
            </label>
            <span
              className={`text-[11px] font-medium ${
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
            <option value="audit">审计追踪（默认 · 记 multimodal_image_unscanned 告警）</option>
            <option value="block">严控阻断（Fail-Closed · 拦截截图绕过，HTTP 403）</option>
            <option value="allow">直放图像（跳过图像块门控）</option>
          </select>
        </div>

        {/* L2 Semantic Toggle + Compact Calibrated Sliders */}
        <div className="pt-2 border-t border-[#E4E7EC] space-y-2.5">
          <div className="flex items-center justify-between gap-3 py-1.5 px-2.5 bg-white border border-[#E4E7EC] rounded-[4px]">
            <div className="min-w-0">
              <div className="text-[12px] font-medium text-[#111827] leading-tight">
                L2 本地语义引擎
              </div>
              <div className="text-[11px] text-[#667085] leading-tight mt-0.5">
                int8 ONNX 语义改写召回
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

          <div className={`space-y-2 ${draft.l2Enabled ? '' : 'opacity-60'}`}>
            {/* 1. block_sim */}
            <div>
              <div className="flex items-center justify-between gap-2 text-[12px]">
                <label htmlFor="slider-block-sim" className="text-[#344054] font-medium">
                  工艺阻断阈值 <span className="font-mono text-[#667085] font-normal">block_sim</span>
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
              <div className="flex items-center justify-between text-[11px] text-[#667085] tabular-nums">
                <span>0.30（严）</span>
                <span className="text-[#475467]">推荐 0.52–0.65</span>
                <span>0.90（宽）</span>
              </div>
            </div>

            {/* 2. cloak_sim */}
            <div>
              <div className="flex items-center justify-between gap-2 text-[12px]">
                <label htmlFor="slider-cloak-sim" className="text-[#344054] font-medium">
                  商密保形阈值 <span className="font-mono text-[#667085] font-normal">cloak_sim</span>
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
              <div className="flex items-center justify-between text-[11px] text-[#667085] tabular-nums">
                <span>0.30（严）</span>
                <span className="text-[#475467]">推荐 0.50–0.62</span>
                <span>0.90（宽）</span>
              </div>
            </div>

            {/* 3. public_alpha */}
            <div>
              <div className="flex items-center justify-between gap-2 text-[12px]">
                <label htmlFor="slider-public-alpha" className="text-[#344054] font-medium">
                  公开抑制权重 <span className="font-mono text-[#667085] font-normal">public_alpha</span>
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
              <div className="flex items-center justify-between text-[11px] text-[#667085] tabular-nums">
                <span>0.20（弱抑制）</span>
                <span className="text-[#475467]">推荐 0.85–1.10</span>
                <span>1.50（强抑制）</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
