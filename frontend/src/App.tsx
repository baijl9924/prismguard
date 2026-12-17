import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  Info,
  Lock,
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

function PrismEmblem() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 20 20"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <polygon
        points="10,2 18,16.5 2,16.5"
        stroke="#111827"
        strokeWidth="1.5"
        strokeLinejoin="miter"
        fill="#FFFFFF"
      />
      <polygon points="10,2 18,16.5 10,16.5" fill="#EFF4FF" />
      <line x1="10" y1="2.5" x2="10" y2="16.5" stroke="#1B4FD8" strokeWidth="1.4" />
    </svg>
  )
}

function PageLoadingFallback() {
  return (
    <div className="h-[calc(100vh-52px)] flex items-center justify-center bg-white">
      <div className="flex items-center gap-2.5 text-[13px] text-[#475467]">
        <span className="w-2 h-2 rounded-full bg-[#1B4FD8]" />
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
    activeClass: 'bg-[#D97706] text-white border border-[#D97706] shadow-sm',
    title: '影子旁路模式：全量执行检测并写入审计日志，但 100% 透传不拦截不改写',
  },
  {
    value: 'smart_cloak',
    label: '智能保形',
    shortLabel: '保形',
    testId: 'mode-smart',
    activeClass: 'bg-[#1B4FD8] text-white border border-[#1B4FD8] shadow-sm',
    title: '智能保形模式：商密/财务自动等比缩放与符号委派，核心工艺与密钥 403 硬阻断',
  },
  {
    value: 'strict',
    label: '严格阻断',
    shortLabel: '严格',
    testId: 'mode-strict',
    activeClass: 'bg-[#C81E1E] text-white border border-[#C81E1E] shadow-sm',
    title: '严格阻断模式：所有敏感商密、工艺与高危凭据一律在入口 HTTP 403 拦截',
  },
]

export default function App() {
  const isPagesDemo = import.meta.env.VITE_GITHUB_PAGES === 'true'
  const [tab, setTab] = useState<TabKey>(() =>
    typeof window !== 'undefined' ? parseHashToTab(window.location.hash) : 'console',
  )
  const [policy, setPolicy] = useState<PolicyConfig | null>(null)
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
        className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-md p-0.5"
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
            className={`h-7 px-2 rounded-[4px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
              policy.mode === opt.value
                ? opt.activeClass
                : 'text-[#475467] hover:text-[#111827] border border-transparent'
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
        className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-md p-0.5 whitespace-nowrap"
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
              ? 'bg-white text-[#344054] border border-[#D0D5DD]'
              : 'text-[#667085] hover:text-[#111827] border border-transparent'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full shrink-0 ${
              policy.upstream_mode === 'mock' ? 'bg-[#D97706]' : 'bg-[#CBD5E1]'
            }`}
          />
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
          className={`h-7 px-2 rounded-[4px] text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-45 disabled:cursor-not-allowed ${
            policy.upstream_mode === 'live'
              ? 'bg-[#0F766E] text-white border border-[#0F766E] shadow-sm'
              : 'text-[#475467] hover:text-[#111827] border border-transparent'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full shrink-0 ${
              policy.upstream_mode === 'live'
                ? 'bg-white'
                : policy.has_live_api_key
                  ? 'bg-[#0F766E]'
                  : 'bg-[#98A2B3]'
            }`}
          />
          <span>
            {policy.upstream_mode === 'live'
              ? compact
                ? '上游'
                : `生产上游 · ${policy.upstream_model}`
              : compact
                ? '上游'
                : '生产上游'}
          </span>
        </button>
      </div>
    ) : null

  return (
    <div className="min-h-screen flex flex-col bg-white text-[#111827]">
      {/* 52px Cleanroom Optical Navigation Header */}
      <header className="relative h-[52px] bg-white border-b border-[#E4E7EC] px-3 lg:px-5 flex items-center justify-between gap-2 shrink-0 z-30">
        <div className="flex items-center gap-3 lg:gap-5 min-w-0 h-full flex-1">
          {/* Geometric Prism Emblem & Brand */}
          <div className="flex items-center gap-1.5 shrink-0 select-none">
            <PrismEmblem />
            <span className="font-semibold text-[14px] text-[#111827] tracking-[-0.01em]">
              PrismGuard
            </span>
            <span className="hidden sm:inline text-[12.5px] text-[#475467] font-normal">
              棱镜护盾
            </span>
            <span
              data-testid="app-version-badge"
              className="px-1.5 py-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC] font-mono text-[11px] font-medium text-[#475467] leading-none"
            >
              {appVersionLabel}
            </span>
          </div>

          <div className="h-4 w-px bg-[#E4E7EC] shrink-0" aria-hidden="true" />

          {/* Hairline Text Navigation Tabs (horizontally scrollable on narrow mobile screens) */}
          <nav
            className="flex items-center gap-3 lg:gap-5 h-full overflow-x-auto min-w-0"
            aria-label="主导航"
          >
            <button
              type="button"
              data-testid="nav-console"
              onClick={() => navigateTab('console')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'console' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              安全控制台
              {tab === 'console' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-kb"
              onMouseEnter={() => void preloadPolicyHub()}
              onFocus={() => void preloadPolicyHub()}
              onClick={() => navigateTab('policy')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'policy' ? 'text-[#0F172A]' : 'text-[#475467] hover:text-[#0F172A]'
              }`}
            >
              策略与规则
              {tab === 'policy' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-benchmark"
              onMouseEnter={() => void preloadBenchmark()}
              onFocus={() => void preloadBenchmark()}
              onClick={() => navigateTab('benchmark')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'benchmark' ? 'text-[#0F172A]' : 'text-[#475467] hover:text-[#0F172A]'
              }`}
            >
              评测基线
              {tab === 'benchmark' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-integrations"
              onMouseEnter={() => void preloadIntegrations()}
              onFocus={() => void preloadIntegrations()}
              onClick={() => navigateTab('integrations')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'integrations' ? 'text-[#0F172A]' : 'text-[#475467] hover:text-[#0F172A]'
              }`}
            >
              协议接入
              {tab === 'integrations' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>
          </nav>
        </div>

        {/* Right Controls: Desktop Inline (>= 1280px) + Compact Overflow Drawer (< 1280px) */}
        <div className="flex items-center gap-2 shrink-0">
          <div className="hidden xl:flex items-center gap-2">
            {policy ? (
              <>
                {renderPolicyModeGroup(false)}
                {!isPagesDemo && renderUpstreamGroup(false)}
              </>
            ) : (
              <div className="text-[12px] text-[#667085]">连接网关中...</div>
            )}

            {isPagesDemo && (
              <button
                type="button"
                data-testid="btn-byok-upstream"
                onClick={() => setShowByokModal(true)}
                className={`h-8 px-2.5 rounded-md border text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                  policy?.upstream_mode === 'live' && policy.has_live_api_key
                    ? 'bg-[#F0FDF4] hover:bg-[#DCFCE7] border-[#BBF7D0] text-[#0F766E]'
                    : 'bg-white hover:bg-[#F8FAFC] border-[#CBD5E1] hover:border-[#1B4FD8] text-[#344054] hover:text-[#1B4FD8]'
                }`}
                title="配置阿里云百炼（通义千问）或 OpenAI 兼容 API Key，仅暂存于当前浏览器标签页 sessionStorage"
              >
                {policy?.upstream_mode === 'live' && policy.has_live_api_key ? (
                  <>
                    <span className="w-1.5 h-1.5 rounded-full bg-[#0F766E] shrink-0" />
                    <span>实时上游 · {policy.upstream_model}</span>
                  </>
                ) : (
                  <>
                    <Plug className="w-3.5 h-3.5 text-[#1B4FD8] shrink-0" />
                    <span>接入百炼 / 上游 API</span>
                  </>
                )}
              </button>
            )}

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
                className="w-8 h-8 rounded-md bg-white hover:bg-[#F6F8FA] border border-[#E4E7EC] text-[#667085] hover:text-[#111827] transition-colors inline-flex items-center justify-center shrink-0"
                title={`查看 PrismGuard ${appVersionLabel} 运行录像`}
              >
                <svg width="10" height="10" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
                  <polygon points="2.5,1.5 10.5,6 2.5,10.5" />
                </svg>
              </button>
            )}
          </div>

          {/* Narrow viewport (<1280px) collapsible controls trigger */}
          <button
            type="button"
            data-testid="btn-header-overflow"
            aria-expanded={mobileControlsOpen}
            aria-label="展开策略模式与通道控制菜单"
            onClick={() => setMobileControlsOpen((v) => !v)}
            className="xl:hidden h-8 px-2.5 rounded-md bg-[#F6F8FA] hover:bg-[#EEF2F6] border border-[#D0D5DD] text-[#344054] text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-[#1B4FD8]" />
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

          {/* Global Admin Auth Lock Status Badge (hidden in static Pages showcase unless auth required) */}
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
                className={`h-8 rounded-md border text-[12px] font-medium inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors ${
                  needsAdminUnlock
                    ? 'px-2.5 bg-[#FEF2F2] hover:bg-[#FEE2E2] border-[#FECACA] text-[#C81E1E]'
                    : authStatus?.auth_required
                      ? 'px-2.5 bg-[#F0FDF4] hover:bg-[#DCFCE7] border-[#BBF7D0] text-[#0F766E]'
                      : 'w-8 bg-white hover:bg-[#F6F8FA] border-[#E4E7EC] text-[#475467]'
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
                  <Unlock className="w-3.5 h-3.5 shrink-0 text-[#0F766E]" />
                )}
              </button>

              {showLocalAuthPopover && authStatus && !authStatus.auth_required && (
                <div
                  data-testid="local-dev-auth-popover"
                  role="dialog"
                  aria-label="本地开发免鉴权说明"
                  className="absolute right-0 top-[40px] z-40 w-[320px] bg-white border border-[#D0D5DD] rounded-[6px] elevation-popover p-3.5 space-y-2.5 text-[12px] animate-surface-in"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-semibold text-[#111827]">
                      <CheckCircle2 className="w-4 h-4 text-[#0F766E] shrink-0" />
                      <span>本地开发免鉴权</span>
                    </div>
                    <button
                      type="button"
                      aria-label="关闭说明"
                      onClick={() => setShowLocalAuthPopover(false)}
                      className="p-0.5 text-[#667085] hover:text-[#111827]"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <p className="text-[#475467] leading-relaxed">
                    当前通过本机回环地址访问且服务端未强制开启{' '}
                    <code className="font-mono text-[#111827] bg-[#F6F8FA] px-1 rounded">
                      PRISM_ADMIN_TOKEN
                    </code>
                    ，策略修改、词库热更新与审计导出可直接免密操作。
                  </p>
                  <p className="text-[#667085] leading-relaxed">
                    生产环境部署至非回环地址时，建议在 <code className="font-mono">.env</code>{' '}
                    配置 <code className="font-mono">PRISM_ADMIN_TOKEN</code> 与{' '}
                    <code className="font-mono">PRISM_CLIENT_KEYS</code> 开启强制鉴权。
                  </p>
                  <div className="pt-1.5 border-t border-[#E4E7EC] flex items-center justify-between">
                    <span className="font-mono text-[#0F766E]">
                      {authStatus.client_is_loopback ? 'loopback: true' : 'dev mode'}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setShowLocalAuthPopover(false)
                        setAuthModalReason(null)
                        setShowAuthModal(true)
                      }}
                      className="text-[#1B4FD8] hover:underline font-medium"
                    >
                      高级：手动配置令牌
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Collapsible Secondary Controls Popover for <1280px viewports */}
        {mobileControlsOpen && (
          <div
            data-testid="header-overflow-menu"
            className="xl:hidden absolute right-3 top-[54px] z-40 w-[min(360px,calc(100vw-24px))] bg-white border border-[#D0D5DD] rounded-[6px] elevation-popover p-3 space-y-2.5 animate-surface-in"
          >
            <div className="flex items-center justify-between text-[12px] font-semibold text-[#111827]">
              <span>网关模式与通道控制</span>
              <button
                type="button"
                aria-label="关闭菜单"
                onClick={() => setMobileControlsOpen(false)}
                className="p-0.5 text-[#667085] hover:text-[#111827]"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            {policy ? (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] text-[#475467]">运行模式</span>
                  {renderPolicyModeGroup(true)}
                </div>
                {!isPagesDemo ? (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12px] text-[#475467]">推理通道</span>
                    {renderUpstreamGroup(true)}
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => {
                      setMobileControlsOpen(false)
                      setShowByokModal(true)
                    }}
                    className="w-full h-8 px-2.5 rounded-md bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[#344054] text-[12px] font-medium inline-flex items-center justify-center gap-1.5"
                  >
                    <Plug className="w-3.5 h-3.5 text-[#1B4FD8]" />
                    <span>
                      {policy?.upstream_mode === 'live' && policy.has_live_api_key
                        ? `实时上游 · ${policy.upstream_model}（管理）`
                        : '接入百炼 / 上游 API'}
                    </span>
                  </button>
                )}
              </div>
            ) : (
              <div className="text-[12px] text-[#667085]">正在连接网关后端...</div>
            )}
            {demoAvailable && (
              <button
                type="button"
                onClick={() => {
                  setMobileControlsOpen(false)
                  const base = import.meta.env.BASE_URL || '/'
                  setDemoVideoSrc(`${base.endsWith('/') ? base : `${base}/`}demo/prismguard-v40-demo.mp4`)
                  setShowDemoModal(true)
                }}
                className="w-full h-8 px-2.5 rounded-md bg-[#EFF4FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#1B4FD8] text-[12px] font-medium inline-flex items-center justify-center gap-1.5"
              >
                <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
                  <polygon points="2.5,1.5 10.5,6 2.5,10.5" />
                </svg>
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
          className="bg-[#FFFBEB] border-b border-[#FDE68A] px-4 lg:px-6 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#92400E] shrink-0"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-3.5 h-3.5 text-[#D97706] shrink-0" />
            <span>
              <strong>影子审计模式（仅留痕不阻断）：</strong>
              当前请求仅执行检测与审计落盘，将 100% 原样透传上游，生产防护请切换至智能保形或严格阻断。
            </span>
          </div>
          <button
            type="button"
            onClick={() => void handleHeaderPolicyPatch({ mode: 'smart_cloak' })}
            className="h-6 px-2.5 rounded bg-[#1B4FD8] hover:bg-[#1641B3] text-white text-[11.5px] font-medium whitespace-nowrap shrink-0 transition-colors"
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
          className="fixed bottom-4 right-4 z-50 max-w-[420px] elevation-popover rounded-[6px] border px-3.5 py-2.5 flex items-start gap-2.5 text-[12.5px] animate-surface-in"
          style={{
            backgroundColor:
              toast.tone === 'error'
                ? '#FEF2F2'
                : toast.tone === 'success'
                  ? '#F0FDF4'
                  : '#EFF4FF',
            borderColor:
              toast.tone === 'error'
                ? '#FECACA'
                : toast.tone === 'success'
                  ? '#BBF7D0'
                  : '#BFDBFE',
            color:
              toast.tone === 'error'
                ? '#991B1B'
                : toast.tone === 'success'
                  ? '#14532D'
                  : '#1E3A8A',
          }}
        >
          {toast.tone === 'error' ? (
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#C81E1E]" />
          ) : toast.tone === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#15803D]" />
          ) : (
            <Info className="w-4 h-4 shrink-0 mt-0.5 text-[#1B4FD8]" />
          )}
          <span className="leading-snug flex-1">{toast.text}</span>
          <button
            type="button"
            aria-label="关闭提示"
            onClick={() => setToast(null)}
            className="p-0.5 opacity-70 hover:opacity-100 shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Main Workspace — ConsolePage stays mounted via CSS hidden so tab switches never kill active SSE streams or drafts */}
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

      {/* Session-Only Browser BYOK Upstream Config Modal (GitHub Pages Sandbox) */}
      <ByokUpstreamModal
        open={showByokModal}
        onClose={() => setShowByokModal(false)}
        onChanged={(cfg) => {
          void refreshMeta()
          if (cfg.enabled && cfg.apiKey) {
            showToast('success', `已接入实时上游：${cfg.model}（密钥仅存于当前标签页 sessionStorage）`)
          } else {
            showToast('info', '已断开实时上游并清除当前会话密钥，切回离线验证通道。')
          }
        }}
      />

      {/* Cleanroom Official Promo Video Modal */}
      {showDemoModal && (
        <div
          data-testid="demo-video-modal"
          className="fixed inset-0 z-50 bg-[#0F172A]/75 flex items-center justify-center p-4 lg:p-8 animate-backdrop-in"
          onClick={() => setShowDemoModal(false)}
          role="dialog"
          aria-modal="true"
          aria-label={`PrismGuard ${appVersionLabel} 官方实拍演示片`}
        >
          <div
            className="w-full max-w-[1040px] bg-white rounded-[6px] border border-[#D0D5DD] elevation-modal overflow-hidden animate-surface-in"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-11 px-4 border-b border-[#E4E7EC] bg-[#F6F8FA] flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <PrismEmblem />
                <span className="text-[13px] font-semibold text-[#111827] truncate">
                  PrismGuard {appVersionLabel} 官方实拍演示片
                  {videoDurationSec != null ? `（${videoDurationSec.toFixed(1)} 秒 · 1080p）` : '（1080p 实拍）'}
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href={demoVideoSrc}
                  download="PrismGuard_V40_Demo.mp4"
                  className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#F6F8FA] border border-[#D0D5DD] text-[12px] font-medium text-[#344054] inline-flex items-center"
                >
                  下载 MP4
                </a>
                <button
                  type="button"
                  data-testid="btn-close-demo-modal"
                  onClick={() => setShowDemoModal(false)}
                  className="h-7 px-2.5 rounded-[4px] bg-white hover:bg-[#FEF2F2] border border-[#D0D5DD] text-[12px] font-medium text-[#344054] hover:text-[#C81E1E]"
                >
                  关闭 (Esc)
                </button>
              </div>
            </div>

            {/* V4.0 Official Demo Highlights Strip */}
            <div
              data-testid="video-v40-highlights-banner"
              className="px-4 py-2 bg-[#F0FDF4] border-b border-[#BBF7D0] text-[12px] text-[#065F46] flex items-center gap-2 leading-relaxed"
            >
              <Info className="w-4 h-4 text-[#0F766E] shrink-0" />
              <span>
                <strong className="font-semibold text-[#064E3B]">PrismGuard {appVersionLabel} 官方实拍演示片：</strong>
                涵盖多轮保形脱敏与算力降本、403 工艺/凭据硬阻断、RootGuard 跨会话自动升档 PAPILLON、Split Conformal 风险校准、Prϵϵmpt FPE、6 向量红队演练、SHA-256 审计哈希链核验及零明文打标语料 JSONL 导出。
              </span>
            </div>

            <div className="bg-[#0F172A] aspect-video w-full">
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
