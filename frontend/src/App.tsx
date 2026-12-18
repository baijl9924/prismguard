import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  FileBarChart2,
  Info,
  Lock,
  Play,
  Plug,
  SlidersHorizontal,
  Unlock,
  X,
} from 'lucide-react'
import {
  ApiError,
  fetchAuthStatus,
  fetchHealth,
  fetchPolicy,
  subscribeAuthRequired,
  updatePolicy as apiUpdatePolicy,
} from './api/client'
import { AuthStatusResponse, PolicyConfig, PolicyMode } from './types'
import { getEffectivePolicy } from './api/pagesDemoRuntime'
import { AdminAuthModal } from './components/AdminAuthModal'
import { ByokUpstreamModal } from './components/ByokUpstreamModal'
import { ConsolePage } from './pages/ConsolePage'

type TabKey = 'console' | 'policy' | 'benchmark' | 'integrations'

interface ToastMessage {
  tone: 'error' | 'success' | 'info'
  text: string
}

interface PolicyHubProps {
  policy: PolicyConfig | null
  authEpoch?: number
  onPolicyChange: (patch: Partial<PolicyConfig>) => Promise<void>
  onKBChanged: () => void
}

const preloadPolicyHub = () => import('./pages/PolicyHubPage')
const preloadBenchmark = () => import('./pages/BenchmarkPage')
const preloadIntegrations = () => import('./pages/IntegrationsPage')

const PolicyHubPage = lazy(() =>
  preloadPolicyHub().then((m) => {
    const mod = m as unknown as {
      default?: React.ComponentType<PolicyHubProps>
      PolicyHubPage?: React.ComponentType<PolicyHubProps>
    }
    return { default: (mod.default ?? mod.PolicyHubPage)! }
  }),
)

const BenchmarkPage = lazy(() =>
  preloadBenchmark().then((m) => {
    const mod = m as unknown as {
      default?: React.ComponentType
      BenchmarkPage?: React.ComponentType
    }
    return { default: (mod.default ?? mod.BenchmarkPage)! }
  }),
)

const IntegrationsPage = lazy(() =>
  preloadIntegrations().then((m) => {
    const mod = m as unknown as {
      default?: React.ComponentType
      IntegrationsPage?: React.ComponentType
    }
    return { default: (mod.default ?? mod.IntegrationsPage)! }
  }),
)

function parseHashToTab(hash: string): TabKey {
  const cleaned = hash.replace(/^#\/?/, '').split('?')[0].trim().toLowerCase()
  if (cleaned === 'policy' || cleaned === 'kb') return 'policy'
  if (cleaned === 'benchmark') return 'benchmark'
  if (cleaned === 'integrations') return 'integrations'
  return 'console'
}

function tabToHash(tab: TabKey): string {
  return `#/${tab}`
}

function PrismEmblem({ size = 22 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      {/* Left daylight facet */}
      <polygon points="12,3 12,20 3.2,20" fill="#FFFFFF" />
      {/* Right refracted optical cobalt facet */}
      <polygon points="12,3 20.8,20 12,20" fill="#DBEAFE" />
      {/* Subtle optical cobalt inner edge */}
      <line x1="12" y1="3.4" x2="12" y2="19.6" stroke="#1D4ED8" strokeWidth="1.6" />
      {/* Outer precision triangular frame */}
      <polygon
        points="12,3 20.8,20 3.2,20"
        stroke="#0F172A"
        strokeWidth="1.6"
        strokeLinejoin="miter"
        fill="none"
      />
      {/* Outbound cobalt refraction micro-ray */}
      <line x1="16.4" y1="11.8" x2="21.2" y2="10.4" stroke="#1D4ED8" strokeWidth="1.3" strokeLinecap="round" />
    </svg>
  )
}

function PageLoadingFallback() {
  return (
    <div className="h-[calc(100vh-54px)] flex items-center justify-center bg-[#F6F8FB]">
      <div className="flex items-center gap-2.5 text-[13px] text-[#425066]">
        <span className="w-1.5 h-1.5 rounded-full bg-[#1D4ED8]" />
        <span>正在加载工作区模块...</span>
      </div>
    </div>
  )
}

const MODE_OPTIONS: ReadonlyArray<{
  value: PolicyMode
  label: string
  shortLabel: string
  testId: string
  activeClass: string
  title: string
}> = [
  {
    value: 'shadow',
    label: '影子审计',
    shortLabel: '影子',
    testId: 'mode-shadow',
    activeClass: 'bg-[#B45309] text-white border border-[#B45309] shadow-xs',
    title: '影子旁路模式：全量执行检测并写入审计日志，但 100% 透传不拦截不改写',
  },
  {
    value: 'smart_cloak',
    label: '智能保形',
    shortLabel: '保形',
    testId: 'mode-smart',
    activeClass: 'bg-[#1D4ED8] text-white border border-[#1D4ED8] shadow-xs',
    title: '智能保形模式：商密/财务自动等比缩放与符号委派，核心工艺与密钥 403 硬阻断',
  },
  {
    value: 'strict',
    label: '严格阻断',
    shortLabel: '严格',
    testId: 'mode-strict',
    activeClass: 'bg-[#DC2626] text-white border border-[#DC2626] shadow-xs',
    title: '严格阻断模式：所有敏感商密、工艺与高危凭据一律在入口 HTTP 403 拦截',
  },
]

export default function App() {
  const isPagesDemo = import.meta.env.VITE_GITHUB_PAGES === 'true'
  const [tab, setTab] = useState<TabKey>(() =>
    typeof window !== 'undefined' ? parseHashToTab(window.location.hash) : 'console',
  )
  const [policy, setPolicy] = useState<PolicyConfig | null>(() =>
    isPagesDemo ? getEffectivePolicy() : null,
  )
  const [appVersionLabel, setAppVersionLabel] = useState<string>('V4.0')
  const [demoAvailable, setDemoAvailable] = useState<boolean>(true)
  const [showDemoModal, setShowDemoModal] = useState<boolean>(false)
  const [demoVideoSrc, setDemoVideoSrc] = useState<string>('/demo/prismguard-v40-demo.mp4')
  const [videoDurationSec, setVideoDurationSec] = useState<number | null>(null)

  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null)
  const [showAuthModal, setShowAuthModal] = useState<boolean>(false)
  const [showByokModal, setShowByokModal] = useState<boolean>(false)
  const [showLocalAuthPopover, setShowLocalAuthPopover] = useState<boolean>(false)
  const [authModalReason, setAuthModalReason] = useState<string | null>(null)
  const [authEpoch, setAuthEpoch] = useState<number>(0)

  const [toast, setToast] = useState<ToastMessage | null>(null)
  const toastTimerRef = useRef<number | null>(null)
  const [mobileControlsOpen, setMobileControlsOpen] = useState<boolean>(false)

  const showToast = useCallback((tone: ToastMessage['tone'], text: string) => {
    setToast({ tone, text })
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current)
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null)
      toastTimerRef.current = null
    }, 4500)
  }, [])

  const navigateTab = useCallback((next: TabKey) => {
    setTab(next)
    setMobileControlsOpen(false)
    if (typeof window !== 'undefined') {
      const targetHash = tabToHash(next)
      if (window.location.hash !== targetHash) {
        window.location.hash = targetHash
      }
    }
  }, [])

  useEffect(() => {
    if (typeof window === 'undefined') return
    if (!window.location.hash) {
      window.history.replaceState(null, '', tabToHash(tab))
    }
    const onHashChange = () => {
      setTab(parseHashToTab(window.location.hash))
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [tab])

  const refreshAuthStatus = useCallback(async () => {
    try {
      const status = await fetchAuthStatus()
      setAuthStatus(status)
    } catch {
      // keep previous status if backend is still booting
    }
  }, [])

  const refreshMeta = useCallback(async () => {
    try {
      const [pRes, hRes, aRes] = await Promise.allSettled([
        fetchPolicy(),
        fetchHealth(),
        fetchAuthStatus(),
      ])
      if (pRes.status === 'fulfilled') setPolicy(pRes.value)
      if (hRes.status === 'fulfilled') {
        const h = hRes.value
        if (typeof h.version === 'string' && h.version.trim()) {
          const m = h.version.trim().match(/^v?(\d+\.\d+)/i)
          if (m) setAppVersionLabel(`V${m[1]}`)
        }
        if (typeof h.demo_video_available === 'boolean') {
          setDemoAvailable(h.demo_video_available)
        }
      }
      if (aRes.status === 'fulfilled') setAuthStatus(aRes.value)
    } catch {
      // ignore initial boot poll errors
    }
  }, [])

  useEffect(() => {
    void refreshMeta()
  }, [refreshMeta])

  useEffect(() => {
    const unsubscribe = subscribeAuthRequired((detail) => {
      setAuthStatus((prev) =>
        prev
          ? { ...prev, auth_required: true, authenticated: false }
          : { auth_required: true, authenticated: false, client_is_loopback: false },
      )
      setAuthModalReason(
        detail || '当前管理操作受 PRISM_ADMIN_TOKEN 保护（HTTP 401），请输入管理令牌解锁。',
      )
      setShowAuthModal(true)
    })
    return unsubscribe
  }, [])

  useEffect(() => {
    if (!showDemoModal && !showLocalAuthPopover) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowDemoModal(false)
        setShowLocalAuthPopover(false)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [showDemoModal, showLocalAuthPopover])

  const updatePolicy = useCallback(
    async (patch: Partial<PolicyConfig>) => {
      try {
        const next = await apiUpdatePolicy(patch)
        setPolicy(next)
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          showToast('error', '修改策略需要管理员令牌，请在弹出的认证框中解锁。')
        } else {
          showToast(
            'error',
            err instanceof Error ? `策略更新失败：${err.message}` : '策略更新失败，请检查网关连接。',
          )
        }
        throw err
      }
    },
    [showToast],
  )

  const handleHeaderPolicyPatch = useCallback(
    async (patch: Partial<PolicyConfig>) => {
      try {
        await updatePolicy(patch)
      } catch {
        // Error already toasted & 401 modal already triggered by updatePolicy
      }
    },
    [updatePolicy],
  )

  const handleAuthenticated = useCallback(
    (status: AuthStatusResponse) => {
      setAuthStatus(status)
      setAuthModalReason(null)
      setAuthEpoch((v) => v + 1)
      void refreshMeta()
      showToast('success', '管理员令牌认证通过，已解锁策略、词库与审计导出权限。')
    },
    [refreshMeta, showToast],
  )

  const handleLoggedOut = useCallback(
    (status: AuthStatusResponse | null) => {
      setAuthStatus(status)
      setAuthEpoch((v) => v + 1)
      void refreshAuthStatus()
      showToast('info', '已清除当前会话的管理令牌。')
    },
    [refreshAuthStatus, showToast],
  )

  const needsAdminUnlock = Boolean(authStatus?.auth_required && !authStatus.authenticated)

  const renderPolicyModeGroup = (compact = false) =>
    policy ? (
      <div
        className="inline-flex items-center bg-[#EEF2F7] border border-[#DCE3EC] rounded-[6px] p-0.5"
        role="group"
        aria-label="运行与拦截策略模式"
      >
        {MODE_OPTIONS.map((opt) => (
          <button
            key={opt.value}
            type="button"
            data-testid={compact ? `${opt.testId}-mobile` : opt.testId}
            title={opt.title}
            onClick={() => void handleHeaderPolicyPatch({ mode: opt.value })}
            className={`h-7 px-2.5 rounded-[4px] text-[12px] font-medium transition-colors whitespace-nowrap ${
              policy.mode === opt.value
                ? opt.activeClass
                : 'text-[#425066] hover:text-[#0B1220] border border-transparent'
            }`}
          >
            {compact ? opt.shortLabel : opt.label}
          </button>
        ))}
      </div>
    ) : null

  const renderUpstreamGroup = (compact = false) =>
    policy ? (
      <div
        data-testid={compact ? 'upstream-status-mobile' : 'upstream-status'}
        role="group"
        aria-label="推理通道切换"
        className="inline-flex items-center bg-[#EEF2F7] border border-[#DCE3EC] rounded-[6px] p-0.5 whitespace-nowrap"
      >
        <button
          type="button"
          data-testid={compact ? 'upstream-mode-mock-mobile' : 'upstream-mode-mock'}
          onClick={() => {
            if (policy.upstream_mode !== 'mock') {
              void handleHeaderPolicyPatch({ upstream_mode: 'mock' })
            }
          }}
          title="离线验证模式：在本地校验判决与脱敏链路，不发起外部云端请求"
          className={`h-7 px-2 rounded-[4px] text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors ${
            policy.upstream_mode === 'mock'
              ? 'bg-white text-[#0B1220] border border-[#CBD5E1] shadow-xs'
              : 'text-[#64748B] hover:text-[#0B1220] border border-transparent'
          }`}
        >
          <span>{compact ? '离线' : '离线验证'}</span>
        </button>
        <button
          type="button"
          data-testid={compact ? 'upstream-mode-live-mobile' : 'upstream-mode-live'}
          disabled={!policy.has_live_api_key}
          onClick={() => {
            if (policy.has_live_api_key && policy.upstream_mode !== 'live') {
              void handleHeaderPolicyPatch({ upstream_mode: 'live' })
            }
          }}
          title={
            policy.has_live_api_key
              ? `切换直连生产上游大模型：${policy.upstream_model}`
              : '未配置 UPSTREAM_API_KEY，请在服务端 .env 配置后启用生产上游通道'
          }
          className={`h-7 px-2.5 rounded-[4px] text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-45 disabled:cursor-not-allowed ${
            policy.upstream_mode === 'live'
              ? 'bg-[#0D9488] text-white border border-[#0D9488] shadow-xs'
              : 'text-[#425066] hover:text-[#0B1220] border border-transparent'
          }`}
        >
          <span>
            {policy.upstream_mode === 'live'
              ? compact
                ? '实时'
                : `实时 · ${policy.upstream_model}`
              : compact
                ? '上游'
                : '生产上游'}
          </span>
        </button>
      </div>
    ) : null

  return (
    <div className="min-h-screen flex flex-col bg-[#F6F8FB] text-[#0B1220]">
      {/* 54px Dual-Domain Optical Instrument Navigation Header */}
      <header className="relative h-[54px] bg-white border-b border-[#E2E7EE] px-4 lg:px-5 flex items-center justify-between gap-3 shrink-0 z-30">
        <div className="flex items-center gap-4 lg:gap-6 min-w-0 h-full flex-1">
          {/* Brand Mark */}
          <div className="flex items-center gap-2 shrink-0 select-none">
            <PrismEmblem size={22} />
            <div className="flex items-baseline gap-1.5">
              <span className="font-semibold text-[15px] text-[#0B1220] tracking-[-0.02em]">
                PrismGuard
              </span>
              <span className="hidden sm:inline text-[12.5px] text-[#425066] font-medium">
                棱镜护盾
              </span>
            </div>
            <span
              data-testid="app-version-badge"
              className="px-1.5 py-0.5 rounded-[4px] bg-[#EEF2F7] text-[#425066] font-mono text-[11px] font-medium leading-none"
            >
              {appVersionLabel}
            </span>
          </div>

          <div className="h-4 w-px bg-[#E2E7EE] shrink-0" aria-hidden="true" />

          {/* Primary Navigation Tabs (3 Core Operational Workspaces) */}
          <nav
            className="flex items-center gap-4 lg:gap-6 h-full overflow-x-auto min-w-0"
            aria-label="主导航"
          >
            {(
              [
                { key: 'console', testId: 'nav-console', label: '安全控制台' },
                { key: 'policy', testId: 'nav-kb', label: '策略与规则', preload: preloadPolicyHub },
                { key: 'integrations', testId: 'nav-integrations', label: '协议接入', preload: preloadIntegrations },
              ] as const
            ).map((item) => {
              const active = tab === item.key
              return (
                <button
                  key={item.key}
                  type="button"
                  data-testid={item.testId}
                  onMouseEnter={'preload' in item ? () => void item.preload() : undefined}
                  onFocus={'preload' in item ? () => void item.preload() : undefined}
                  onClick={() => navigateTab(item.key)}
                  className={`relative h-full flex items-center text-[13.5px] transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'text-[#0B1220] font-semibold'
                      : 'text-[#526075] font-medium hover:text-[#0B1220]'
                  }`}
                >
                  {item.label}
                  {active && (
                    <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1D4ED8]" />
                  )}
                </button>
              )
            })}
          </nav>
        </div>

        {/* Right Controls: Inline from lg (>=1024px) to prevent premature collapse on laptop screens */}
        <div className="flex items-center gap-2 shrink-0">
          <div className="hidden lg:flex items-center gap-2">
            {policy ? (
              <>
                {renderPolicyModeGroup(false)}
                {renderUpstreamGroup(false)}
              </>
            ) : (
              <div className="text-[12px] text-[#64748B]">连接网关中...</div>
            )}

            {isPagesDemo && (
              <button
                type="button"
                data-testid="btn-byok-upstream"
                onClick={() => setShowByokModal(true)}
                className="h-8 px-2.5 rounded-[6px] border border-[#CBD5E1] bg-white hover:bg-[#F6F8FB] hover:border-[#1D4ED8] text-[12px] font-medium text-[#0B1220] hover:text-[#1D4ED8] inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                title="切换内置阿里云百炼模型（qwen-plus / qwen-max / qwen-turbo / deepseek-v3）或配置自备 API Key"
              >
                <Plug className="w-3.5 h-3.5 text-[#1D4ED8] shrink-0" />
                <span>模型配置</span>
              </button>
            )}

            <span className="h-4 w-px bg-[#E2E8F0] shrink-0" aria-hidden="true" />

            {/* Secondary Report Utility Entry (demoted from primary business nav) */}
            <button
              type="button"
              data-testid="nav-benchmark"
              onMouseEnter={() => void preloadBenchmark()}
              onFocus={() => void preloadBenchmark()}
              onClick={() => navigateTab('benchmark')}
              title="查看 PrismGuard 离线评测基线、盲测对比与算法证明报告"
              aria-current={tab === 'benchmark' ? 'page' : undefined}
              className={`h-8 px-2.5 rounded-[6px] border text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors shrink-0 ${
                tab === 'benchmark'
                  ? 'bg-[#EFF6FF] border-[#93C5FD] text-[#1D4ED8] font-semibold'
                  : 'bg-white hover:bg-[#F8FAFC] border-[#E2E8F0] hover:border-[#CBD5E1] text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              <FileBarChart2
                className={`w-3.5 h-3.5 shrink-0 ${
                  tab === 'benchmark' ? 'text-[#1D4ED8]' : 'text-[#64748B]'
                }`}
              />
              <span className="hidden xl:inline">评测报告</span>
            </button>

            {demoAvailable && (
              <button
                type="button"
                data-testid="btn-demo-video"
                aria-label="查看系统运行录像"
                onClick={() => {
                  const base = import.meta.env.BASE_URL || '/'
                  setDemoVideoSrc(`${base.endsWith('/') ? base : `${base}/`}demo/prismguard-v40-demo.mp4`)
                  setShowDemoModal(true)
                }}
                className="w-8 h-8 rounded-[6px] bg-white hover:bg-[#EEF2F7] border border-[#E2E7EE] text-[#425066] hover:text-[#0B1220] transition-colors inline-flex items-center justify-center shrink-0"
                title={`查看 PrismGuard ${appVersionLabel} 运行录像`}
              >
                <Play className="w-3.5 h-3.5 fill-current" />
              </button>
            )}
          </div>

          {/* Narrow viewport (<1024px) collapsible controls trigger */}
          <button
            type="button"
            data-testid="btn-header-overflow"
            aria-expanded={mobileControlsOpen}
            aria-label="展开策略模式与通道控制菜单"
            onClick={() => setMobileControlsOpen((v) => !v)}
            className="lg:hidden h-8 px-2.5 rounded-[6px] bg-[#EEF2F7] hover:bg-[#E2E7EE] border border-[#CBD5E1] text-[#0B1220] text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-[#1D4ED8]" />
            <span className="hidden sm:inline">
              {policy
                ? policy.mode === 'shadow'
                  ? '影子审计'
                  : policy.mode === 'strict'
                    ? '严格阻断'
                    : '智能保形'
                : '策略'}
            </span>
          </button>

          {/* Global Admin Auth Lock Status Badge */}
          {(!isPagesDemo || needsAdminUnlock || authStatus?.auth_required) && (
            <div className="relative">
              <button
                type="button"
                data-testid="btn-auth-badge"
                onClick={() => {
                  if (authStatus && !authStatus.auth_required) {
                    setShowLocalAuthPopover((v) => !v)
                    setMobileControlsOpen(false)
                  } else {
                    setAuthModalReason(null)
                    setShowAuthModal(true)
                  }
                }}
                title={
                  needsAdminUnlock
                    ? '需要输入 PRISM_ADMIN_TOKEN 解锁管理接口'
                    : authStatus?.auth_required
                      ? '管理员令牌已认证（点击查看或退出）'
                      : '本地开发回环免鉴权模式（点击查看安全配置说明）'
                }
                aria-label={
                  needsAdminUnlock
                    ? '需管理令牌'
                    : authStatus?.auth_required
                      ? '已解锁'
                      : '本地开发免鉴权'
                }
                className={`h-8 rounded-[6px] border text-[12px] font-medium inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors ${
                  needsAdminUnlock
                    ? 'px-2.5 bg-[#FEF2F2] hover:bg-[#FEE2E2] border-[#FECACA] text-[#DC2626]'
                    : authStatus?.auth_required
                      ? 'px-2.5 bg-[#F0FDFA] hover:bg-[#CCFBF1] border-[#99F6E4] text-[#0D9488]'
                      : 'w-8 bg-white hover:bg-[#EEF2F7] border-[#E2E7EE] text-[#425066]'
                }`}
              >
                {needsAdminUnlock ? (
                  <>
                    <Lock className="w-3.5 h-3.5 shrink-0" />
                    <span>需管理令牌</span>
                  </>
                ) : authStatus?.auth_required ? (
                  <>
                    <Unlock className="w-3.5 h-3.5 shrink-0" />
                    <span>已解锁</span>
                  </>
                ) : (
                  <Unlock className="w-3.5 h-3.5 shrink-0 text-[#0D9488]" />
                )}
              </button>

              {showLocalAuthPopover && authStatus && !authStatus.auth_required && (
                <div
                  data-testid="local-dev-auth-popover"
                  role="dialog"
                  aria-label="本地开发免鉴权说明"
                  className="absolute right-0 top-[42px] z-40 w-[328px] bg-white border border-[#CBD5E1] rounded-[8px] elevation-popover p-4 space-y-2.5 text-[12.5px] animate-surface-in"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-semibold text-[#0B1220]">
                      <CheckCircle2 className="w-4 h-4 text-[#0D9488] shrink-0" />
                      <span>本地开发免鉴权</span>
                    </div>
                    <button
                      type="button"
                      aria-label="关闭说明"
                      onClick={() => setShowLocalAuthPopover(false)}
                      className="p-0.5 text-[#64748B] hover:text-[#0B1220]"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <p className="text-[#425066] leading-relaxed">
                    当前通过本机回环地址访问且服务端未强制开启{' '}
                    <code className="font-mono text-[#0B1220] bg-[#EEF2F7] px-1 py-0.5 rounded text-[12px]">
                      PRISM_ADMIN_TOKEN
                    </code>
                    ，策略修改、词库热更新与审计导出可直接免密操作。
                  </p>
                  <p className="text-[#64748B] leading-relaxed text-[12px]">
                    生产环境部署至非回环地址时，建议在 <code className="font-mono">.env</code>{' '}
                    配置 <code className="font-mono">PRISM_ADMIN_TOKEN</code> 与{' '}
                    <code className="font-mono">PRISM_CLIENT_KEYS</code> 开启强制鉴权。
                  </p>
                  <div className="pt-2 border-t border-[#E2E7EE] flex items-center justify-between">
                    <span className="font-mono text-[12px] text-[#0D9488]">
                      {authStatus.client_is_loopback ? 'loopback: true' : 'dev mode'}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setShowLocalAuthPopover(false)
                        setAuthModalReason(null)
                        setShowAuthModal(true)
                      }}
                      className="text-[#1D4ED8] hover:underline font-medium"
                    >
                      高级：手动配置令牌
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Collapsible Secondary Controls Popover for <1024px viewports */}
        {mobileControlsOpen && (
          <div
            data-testid="header-overflow-menu"
            className="lg:hidden absolute right-4 top-[58px] z-40 w-[min(360px,calc(100vw-24px))] bg-white border border-[#CBD5E1] rounded-[8px] elevation-popover p-3.5 space-y-3 animate-surface-in"
          >
            <div className="flex items-center justify-between text-[12.5px] font-semibold text-[#0B1220]">
              <span>网关模式与通道控制</span>
              <button
                type="button"
                aria-label="关闭菜单"
                onClick={() => setMobileControlsOpen(false)}
                className="p-0.5 text-[#64748B] hover:text-[#0B1220]"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            {policy ? (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] text-[#425066]">运行模式</span>
                  {renderPolicyModeGroup(true)}
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] text-[#425066]">推理通道</span>
                  {renderUpstreamGroup(true)}
                </div>
                {isPagesDemo && (
                  <button
                    type="button"
                    onClick={() => {
                      setMobileControlsOpen(false)
                      setShowByokModal(true)
                    }}
                    className="w-full h-8 px-2.5 rounded-[6px] bg-white hover:bg-[#F6F8FB] border border-[#CBD5E1] text-[#0B1220] text-[12px] font-medium inline-flex items-center justify-center gap-1.5"
                  >
                    <Plug className="w-3.5 h-3.5 text-[#1D4ED8]" />
                    <span>切换模型 / 自备上游 Key</span>
                  </button>
                )}
              </div>
            ) : (
              <div className="text-[12px] text-[#64748B]">正在连接网关后端...</div>
            )}
            <button
              type="button"
              onClick={() => navigateTab('benchmark')}
              className={`w-full h-8 px-2.5 rounded-[6px] border text-[12px] font-medium inline-flex items-center justify-center gap-1.5 transition-colors ${
                tab === 'benchmark'
                  ? 'bg-[#EFF6FF] border-[#93C5FD] text-[#1D4ED8]'
                  : 'bg-white hover:bg-[#F6F8FB] border-[#CBD5E1] text-[#0B1220]'
              }`}
            >
              <FileBarChart2 className="w-3.5 h-3.5 text-[#1D4ED8]" />
              <span>查看离线评测报告（Benchmark）</span>
            </button>
            {demoAvailable && (
              <button
                type="button"
                onClick={() => {
                  setMobileControlsOpen(false)
                  const base = import.meta.env.BASE_URL || '/'
                  setDemoVideoSrc(`${base.endsWith('/') ? base : `${base}/`}demo/prismguard-v40-demo.mp4`)
                  setShowDemoModal(true)
                }}
                className="w-full h-8 px-2.5 rounded-[6px] bg-[#0B1220] hover:bg-[#1E293B] text-white text-[12px] font-medium inline-flex items-center justify-center gap-1.5"
              >
                <Play className="w-3 h-3 fill-current" />
                <span>播放 PrismGuard {appVersionLabel} 官方实拍演示片</span>
              </button>
            )}
          </div>
        )}
      </header>

      {/* Prominent Global Safety Strip whenever Shadow (monitor-only bypass) mode is active */}
      {policy?.mode === 'shadow' && (
        <div
          role="status"
          data-testid="global-shadow-warning-strip"
          className="bg-[#FFFBEB] border-b border-[#FDE68A] px-4 lg:px-5 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[12.5px] text-[#92400E] shrink-0"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-4 h-4 text-[#B45309] shrink-0" />
            <span>
              <strong>影子审计模式（仅留痕不阻断）：</strong>
              当前请求仅执行检测与审计落盘，将 100% 原样透传上游，生产防护请切换至智能保形或严格阻断。
            </span>
          </div>
          <button
            type="button"
            onClick={() => void handleHeaderPolicyPatch({ mode: 'smart_cloak' })}
            className="h-6 px-2.5 rounded-[4px] bg-[#0B1220] hover:bg-[#1E293B] text-white text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors"
          >
            切回智能保形
          </button>
        </div>
      )}

      {/* Global Toast Notification */}
      {toast && (
        <div
          role="status"
          data-testid="global-toast"
          className="fixed bottom-4 right-4 z-50 max-w-[440px] rounded-[8px] border px-3.5 py-2.5 elevation-popover flex items-start gap-2.5 text-[12.5px] animate-surface-in bg-white"
          style={{
            borderColor:
              toast.tone === 'error'
                ? '#FCA5A5'
                : toast.tone === 'success'
                  ? '#99F6E4'
                  : '#BFDBFE',
            color: '#0B1220',
          }}
        >
          {toast.tone === 'error' ? (
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#DC2626]" />
          ) : toast.tone === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#0D9488]" />
          ) : (
            <Info className="w-4 h-4 shrink-0 mt-0.5 text-[#1D4ED8]" />
          )}
          <span className="leading-snug flex-1">{toast.text}</span>
          <button
            type="button"
            aria-label="关闭提示"
            onClick={() => setToast(null)}
            className="p-0.5 text-[#64748B] hover:text-[#0B1220] shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Main Workspace */}
      <main className="flex-1 min-h-0">
        <div className={tab === 'console' ? 'h-full' : 'hidden'} aria-hidden={tab !== 'console'}>
          <ConsolePage
            policy={policy}
            authEpoch={authEpoch}
            onOpenLiveProof={() => navigateTab('benchmark')}
            onOpenPolicy={() => navigateTab('policy')}
            onOpenIntegrations={() => navigateTab('integrations')}
            onOpenUpstreamConfig={isPagesDemo ? () => setShowByokModal(true) : undefined}
          />
        </div>

        {tab === 'policy' && (
          <Suspense fallback={<PageLoadingFallback />}>
            <PolicyHubPage
              policy={policy}
              authEpoch={authEpoch}
              onPolicyChange={updatePolicy}
              onKBChanged={() => void refreshMeta()}
            />
          </Suspense>
        )}

        {tab === 'benchmark' && (
          <Suspense fallback={<PageLoadingFallback />}>
            <BenchmarkPage />
          </Suspense>
        )}

        {tab === 'integrations' && (
          <Suspense fallback={<PageLoadingFallback />}>
            <IntegrationsPage />
          </Suspense>
        )}
      </main>

      {/* Global Admin Token Authentication Modal */}
      <AdminAuthModal
        open={showAuthModal}
        reason={authModalReason}
        authStatus={authStatus}
        onClose={() => setShowAuthModal(false)}
        onAuthenticated={handleAuthenticated}
        onLoggedOut={handleLoggedOut}
      />

      {/* Upstream Model Selector & Optional BYOK Modal */}
      <ByokUpstreamModal
        open={showByokModal}
        policy={policy}
        onClose={() => setShowByokModal(false)}
        onSelectManagedModel={(model) => {
          void handleHeaderPolicyPatch({ upstream_mode: 'live', upstream_model: model }).then(() => {
            showToast('success', `已切换内置阿里云百炼模型：${model}`)
          })
        }}
        onChanged={(cfg) => {
          if (cfg.enabled && cfg.apiKey) {
            void handleHeaderPolicyPatch({ upstream_mode: 'live' }).then(() => {
              showToast('success', `已切换自备上游：${cfg.model}（密钥仅存于当前标签页 sessionStorage）`)
            })
          } else {
            void handleHeaderPolicyPatch({ upstream_mode: 'live' }).then(() => {
              showToast('info', '已清除自备密钥，切回内置阿里云百炼实时通道。')
            })
          }
        }}
      />

      {/* Official Promo Video Modal */}
      {showDemoModal && (
        <div
          data-testid="demo-video-modal"
          className="fixed inset-0 z-50 bg-[#0A0F1A]/80 flex items-center justify-center p-4 lg:p-8 animate-backdrop-in"
          onClick={() => setShowDemoModal(false)}
          role="dialog"
          aria-modal="true"
          aria-label={`PrismGuard ${appVersionLabel} 官方实拍演示片`}
        >
          <div
            className="w-full max-w-[1040px] bg-white rounded-[8px] border border-[#CBD5E1] elevation-modal overflow-hidden animate-surface-in"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-12 px-4 border-b border-[#E2E7EE] bg-[#F6F8FB] flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <PrismEmblem size={18} />
                <span className="text-[13.5px] font-semibold text-[#0B1220] truncate">
                  PrismGuard {appVersionLabel} 官方实拍演示片
                  {videoDurationSec != null ? `（${videoDurationSec.toFixed(1)} 秒 · 1080p）` : '（1080p 实拍）'}
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href={demoVideoSrc}
                  download="PrismGuard_V40_Demo.mp4"
                  className="h-7 px-2.5 rounded-[5px] bg-white hover:bg-[#EEF2F7] border border-[#CBD5E1] text-[12px] font-medium text-[#0B1220] inline-flex items-center transition-colors"
                >
                  下载 MP4
                </a>
                <button
                  type="button"
                  data-testid="btn-close-demo-modal"
                  onClick={() => setShowDemoModal(false)}
                  className="h-7 px-2.5 rounded-[5px] bg-white hover:bg-[#FEF2F2] border border-[#CBD5E1] text-[12px] font-medium text-[#425066] hover:text-[#DC2626] transition-colors"
                >
                  关闭 (Esc)
                </button>
              </div>
            </div>

            <div
              data-testid="video-v40-highlights-banner"
              className="px-4 py-2.5 bg-[#F0FDFA] border-b border-[#99F6E4] text-[12.5px] text-[#115E59] flex items-center gap-2 leading-relaxed"
            >
              <Info className="w-4 h-4 text-[#0D9488] shrink-0" />
              <span>
                <strong className="font-semibold text-[#0F766E]">PrismGuard {appVersionLabel} 官方实拍演示片：</strong>
                涵盖多轮保形脱敏与算力降本、403 工艺/凭据硬阻断、RootGuard 跨会话自动升档 PAPILLON、Split Conformal 风险校准、Prϵϵmpt FPE、6 向量红队演练、SHA-256 审计哈希链核验及零明文打标语料 JSONL 导出。
              </span>
            </div>

            <div className="bg-[#0A0F1A] aspect-video w-full">
              <video
                data-testid="demo-video-player"
                src={demoVideoSrc}
                controls
                autoPlay
                playsInline
                onError={() => {
                  if (demoVideoSrc !== '/api/v1/demo-video') {
                    setDemoVideoSrc('/api/v1/demo-video')
                  }
                }}
                onLoadedMetadata={(e) => {
                  const d = e.currentTarget.duration
                  if (Number.isFinite(d) && d > 0) setVideoDurationSec(d)
                }}
                className="w-full h-full object-contain"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
