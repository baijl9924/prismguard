import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  Info,
  Lock,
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

const PolicyHubPage = lazy(() =>
  import('./pages/PolicyHubPage').then((m) => {
    const mod = m as unknown as {
      default?: React.ComponentType<PolicyHubProps>
      PolicyHubPage?: React.ComponentType<PolicyHubProps>
    }
    return { default: (mod.default ?? mod.PolicyHubPage)! }
  }),
)

const BenchmarkPage = lazy(() =>
  import('./pages/BenchmarkPage').then((m) => {
    const mod = m as unknown as {
      default?: React.ComponentType
      BenchmarkPage?: React.ComponentType
    }
    return { default: (mod.default ?? mod.BenchmarkPage)! }
  }),
)

const IntegrationsPage = lazy(() =>
  import('./pages/IntegrationsPage').then((m) => {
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
    activeClass: 'bg-white text-[#B45309] border border-[#FCD34D]',
    title: '影子旁路模式：全量执行检测并写入审计日志，但 100% 透传不拦截不改写',
  },
  {
    value: 'smart_cloak',
    label: '智能保形',
    shortLabel: '保形',
    testId: 'mode-smart',
    activeClass: 'bg-white text-[#111827] border border-[#D0D5DD]',
    title: '智能保形模式：商密/财务自动等比缩放与符号委派，核心工艺与密钥 403 硬阻断',
  },
  {
    value: 'strict',
    label: '严格阻断',
    shortLabel: '严格',
    testId: 'mode-strict',
    activeClass: 'bg-white text-[#C81E1E] border border-[#FECACA]',
    title: '严格阻断模式：所有敏感商密、工艺与高危凭据一律在入口 HTTP 403 拦截',
  },
]

export default function App() {
  const [tab, setTab] = useState<TabKey>(() =>
    typeof window !== 'undefined' ? parseHashToTab(window.location.hash) : 'console',
  )
  const [policy, setPolicy] = useState<PolicyConfig | null>(null)
  const [kbCount, setKbCount] = useState<number>(0)
  const [demoAvailable, setDemoAvailable] = useState<boolean>(true)
  const [showDemoModal, setShowDemoModal] = useState<boolean>(false)

  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null)
  const [showAuthModal, setShowAuthModal] = useState<boolean>(false)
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
        setKbCount(h.kb_entries ?? 0)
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
    if (!showDemoModal) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowDemoModal(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [showDemoModal])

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
        className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-md p-0.5"
        role="group"
        aria-label="上游推理通道"
      >
        <button
          type="button"
          data-testid={compact ? 'upstream-mock-mobile' : 'upstream-mock'}
          onClick={() => void handleHeaderPolicyPatch({ upstream_mode: 'mock' })}
          className={`h-7 px-2 rounded-[4px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
            policy.upstream_mode === 'mock'
              ? 'bg-white text-[#111827] border border-[#D0D5DD]'
              : 'text-[#475467] hover:text-[#111827] border border-transparent'
          }`}
        >
          离线 Mock
        </button>
        <button
          type="button"
          data-testid={compact ? 'upstream-live-mobile' : 'upstream-live'}
          onClick={() => void handleHeaderPolicyPatch({ upstream_mode: 'live' })}
          disabled={!policy.has_live_api_key}
          title={
            policy.has_live_api_key
              ? `直连云端模型 ${policy.upstream_model}`
              : '未配置 UPSTREAM_API_KEY，当前仅可使用离线 Mock'
          }
          className={`h-7 px-2 rounded-[4px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
            policy.upstream_mode === 'live'
              ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
              : 'text-[#475467] hover:text-[#111827] border border-transparent disabled:opacity-55 disabled:cursor-not-allowed'
          }`}
        >
          云端 Live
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
              className="px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] font-mono text-[10.5px] font-semibold text-[#1B4FD8] leading-none"
            >
              V3.5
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
              实时透视台
              {tab === 'console' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-kb"
              onClick={() => navigateTab('policy')}
              className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'policy' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              <span>词库与策略</span>
              <span className="px-1.5 py-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC] text-[11.5px] font-mono text-[#475467] tabular-nums leading-none">
                {kbCount}
              </span>
              {tab === 'policy' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-benchmark"
              onClick={() => navigateTab('benchmark')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'benchmark' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              实测基准
              {tab === 'benchmark' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-integrations"
              onClick={() => navigateTab('integrations')}
              className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                tab === 'integrations' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              <span>工具接入</span>
              <span className="px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] text-[10.5px] font-mono text-[#1B4FD8] leading-none">
                MCP
              </span>
              {tab === 'integrations' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>
          </nav>
        </div>

        {/* Right Controls: Desktop Inline (>= 1280px) + Compact Overflow Drawer (< 1280px) */}
        <div className="flex items-center gap-1.5 shrink-0">
          <div className="hidden xl:flex items-center gap-2">
            {demoAvailable && (
              <button
                type="button"
                data-testid="btn-demo-video"
                onClick={() => setShowDemoModal(true)}
                className="h-8 px-2.5 rounded-md bg-[#EFF4FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#1B4FD8] text-[12px] font-medium transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
                title="播放 91 秒宣传片（含 V3.5 版本与口径对账提示）"
              >
                <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
                  <polygon points="2.5,1.5 10.5,6 2.5,10.5" />
                </svg>
                <span>90s 宣传片</span>
              </button>
            )}

            {policy ? (
              <>
                {renderPolicyModeGroup(false)}
                {renderUpstreamGroup(false)}
              </>
            ) : (
              <div className="text-[12px] text-[#667085]">连接网关中...</div>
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

          {/* Global Admin Auth Lock Status Badge (Always visible at right) */}
          <button
            type="button"
            data-testid="btn-auth-badge"
            onClick={() => {
              setAuthModalReason(null)
              setShowAuthModal(true)
            }}
            title={
              needsAdminUnlock
                ? '需要输入 PRISM_ADMIN_TOKEN 解锁管理接口'
                : authStatus?.auth_required
                  ? '管理员令牌已认证（点击查看或退出）'
                  : '当前管理会话已解锁（点击配置或切换管理员令牌）'
            }
            className={`h-8 px-2.5 rounded-md border text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
              needsAdminUnlock
                ? 'bg-[#FEF2F2] hover:bg-[#FEE2E2] border-[#FECACA] text-[#C81E1E]'
                : 'bg-[#F0FDF4] hover:bg-[#DCFCE7] border-[#BBF7D0] text-[#0F766E]'
            }`}
          >
            {needsAdminUnlock ? (
              <>
                <Lock className="w-3.5 h-3.5 shrink-0" />
                <span>需管理令牌</span>
              </>
            ) : (
              <>
                <Unlock className="w-3.5 h-3.5 shrink-0" />
                <span>已解锁</span>
              </>
            )}
          </button>
        </div>

        {/* Collapsible Secondary Controls Popover for <1280px viewports */}
        {mobileControlsOpen && (
          <div
            data-testid="header-overflow-menu"
            className="xl:hidden absolute right-3 top-[54px] z-40 w-[min(360px,calc(100vw-24px))] bg-white border border-[#D0D5DD] rounded-[8px] shadow-xl p-3 space-y-2.5"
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
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] text-[#475467]">推理通道</span>
                  {renderUpstreamGroup(true)}
                </div>
              </div>
            ) : (
              <div className="text-[12px] text-[#667085]">正在连接网关后端...</div>
            )}
            {demoAvailable && (
              <button
                type="button"
                onClick={() => {
                  setMobileControlsOpen(false)
                  setShowDemoModal(true)
                }}
                className="w-full h-8 px-2.5 rounded-md bg-[#EFF4FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#1B4FD8] text-[12px] font-medium inline-flex items-center justify-center gap-1.5"
              >
                <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
                  <polygon points="2.5,1.5 10.5,6 2.5,10.5" />
                </svg>
                <span>播放 90s 官方宣传片（附 V3.5 口径对账）</span>
              </button>
            )}
          </div>
        )}
      </header>

      {/* Global Toast Notification */}
      {toast && (
        <div
          role="status"
          data-testid="global-toast"
          className="fixed bottom-4 right-4 z-50 max-w-[420px] shadow-lg rounded-[6px] border px-3.5 py-2.5 flex items-start gap-2.5 text-[12.5px]"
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
          <ConsolePage policy={policy} authEpoch={authEpoch} />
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

      {/* Cleanroom 91s Promo Video Modal with V3.5 Version & Claim Reconciliation Notice */}
      {showDemoModal && (
        <div
          data-testid="demo-video-modal"
          className="fixed inset-0 z-50 bg-[#0F172A]/80 backdrop-blur-[2px] flex items-center justify-center p-4 lg:p-8"
          onClick={() => setShowDemoModal(false)}
          role="dialog"
          aria-modal="true"
          aria-label="PrismGuard 91 秒官方宣传片（附 V3.5 版本对账）"
        >
          <div
            className="w-full max-w-[1040px] bg-white rounded-[8px] border border-[#E4E7EC] shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-11 px-4 border-b border-[#E4E7EC] bg-[#F6F8FA] flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <PrismEmblem />
                <span className="text-[13px] font-semibold text-[#111827] truncate">
                  PrismGuard 91 秒架构演示片（录制于 V3.3 · 当前运行版本 V3.5）
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href="/demo/prismguard-v33-demo.mp4"
                  download="PrismGuard_V33_Demo.mp4"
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

            {/* V3.5 Version & Claim Reconciliation Strip */}
            <div
              data-testid="video-v35-reconciliation-banner"
              className="px-4 py-2.5 bg-[#FFFBEB] border-b border-[#FDE68A] text-[12px] text-[#78350F] flex items-start gap-2.5 leading-relaxed"
            >
              <Info className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <div>
                  <strong className="font-semibold text-[#92400E]">
                    V3.5 版本与实测口径对账提示：
                  </strong>
                  本演示片录制于 <strong>V3.3</strong>，以下口径已在 V3.4 / V3.5 诚实更新或撤回，请以「实测基准」页面实时 JSON 为准：
                </div>
                <ul className="list-disc pl-4 space-y-0.5 text-[11.5px] text-[#78350F]">
                  <li>
                    <strong>已撤回旧口径</strong>：片中「六大行业零样本满分防误伤」已撤回，现完整披露 1,043 条第三方真实网页留出集（含英文无结构 PII 与百科 FPR 短板）；
                  </li>
                  <li>
                    <strong>图像多模态门控口径</strong>：默认策略为 <code className="font-mono">audit</code>（审计记 <code className="font-mono">multimodal_image_unscanned</code>），可在策略中心切换 <code className="font-mono">block</code> 强制 HTTP 403 拦截；
                  </li>
                  <li>
                    <strong>V3.5 新增能力</strong>：影子审计（<code className="font-mono">shadow</code>）模式、未加密 PDF/PPTX 脱敏、Unicode NFKC 与编码偷渡加固、单调策略防降级、多租户 Vault AAD 与前后端全量自动化测试。
                  </li>
                </ul>
              </div>
            </div>

            <div className="bg-[#0F172A] aspect-video w-full">
              <video
                src="/demo/prismguard-v33-demo.mp4"
                controls
                autoPlay
                playsInline
                className="w-full h-full object-contain"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
