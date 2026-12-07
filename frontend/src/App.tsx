import React, { Suspense, lazy, useCallback, useEffect, useState } from 'react'
import { PolicyConfig } from './types'
import { ConsolePage } from './pages/ConsolePage'

type TabKey = 'console' | 'kb' | 'benchmark' | 'integrations'

interface PolicyHubProps {
  policy: PolicyConfig | null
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

export default function App() {
  const [tab, setTab] = useState<TabKey>('console')
  const [policy, setPolicy] = useState<PolicyConfig | null>(null)
  const [kbCount, setKbCount] = useState<number>(0)
  const [demoAvailable, setDemoAvailable] = useState<boolean>(true)
  const [showDemoModal, setShowDemoModal] = useState<boolean>(false)

  const refreshMeta = useCallback(async () => {
    try {
      const [pRes, hRes] = await Promise.all([fetch('/api/policy'), fetch('/api/health')])
      if (pRes.ok) setPolicy(await pRes.json())
      if (hRes.ok) {
        const h = await hRes.json()
        setKbCount(h.kb_entries ?? 0)
        if (typeof h.demo_video_available === 'boolean') {
          setDemoAvailable(h.demo_video_available)
        }
      }
    } catch {
      // ignore initial boot poll errors
    }
  }, [])

  useEffect(() => {
    refreshMeta()
  }, [refreshMeta])

  useEffect(() => {
    if (!showDemoModal) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowDemoModal(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [showDemoModal])

  const updatePolicy = useCallback(async (patch: Partial<PolicyConfig>) => {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    })
    if (!res.ok) {
      let detail = `HTTP ${res.status}`
      try {
        const errBody = await res.json()
        if (errBody?.detail) detail = String(errBody.detail)
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail)
    }
    setPolicy(await res.json())
  }, [])

  return (
    <div className="min-h-screen flex flex-col bg-white text-[#111827] overflow-x-hidden">
      {/* 52px Cleanroom Optical Navigation Header */}
      <header className="h-[52px] bg-white border-b border-[#E4E7EC] px-4 lg:px-6 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-4 lg:gap-6 min-w-0 h-full">
          {/* Geometric Prism Emblem & Brand */}
          <div className="flex items-center gap-2 shrink-0 select-none">
            <PrismEmblem />
            <span className="font-semibold text-[14px] text-[#111827] tracking-[-0.01em]">
              PrismGuard
            </span>
            <span className="text-[13px] text-[#475467] font-normal">棱镜护盾</span>
          </div>

          <div className="h-4 w-px bg-[#E4E7EC] shrink-0" aria-hidden="true" />

          {/* Hairline Text Navigation Tabs */}
          <nav className="flex items-center gap-4 lg:gap-6 h-full" aria-label="主导航">
            <button
              type="button"
              data-testid="nav-console"
              onClick={() => setTab('console')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap ${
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
              onClick={() => setTab('kb')}
              className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                tab === 'kb' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              <span>词库与策略</span>
              <span className="px-1.5 py-0.5 rounded bg-[#F6F8FA] border border-[#E4E7EC] text-[12px] font-mono text-[#475467] tabular-nums leading-none">
                {kbCount}
              </span>
              {tab === 'kb' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>

            <button
              type="button"
              data-testid="nav-benchmark"
              onClick={() => setTab('benchmark')}
              className={`relative h-full flex items-center text-[13px] font-medium transition-colors whitespace-nowrap ${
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
              onClick={() => setTab('integrations')}
              className={`relative h-full flex items-center gap-1.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
                tab === 'integrations' ? 'text-[#111827]' : 'text-[#475467] hover:text-[#111827]'
              }`}
            >
              <span>工具接入</span>
              <span className="px-1.5 py-0.5 rounded bg-[#EFF4FF] border border-[#BFDBFE] text-[11px] font-mono text-[#1B4FD8] leading-none">
                MCP
              </span>
              {tab === 'integrations' && (
                <span className="absolute left-0 right-0 bottom-0 h-[2px] bg-[#1B4FD8]" />
              )}
            </button>
          </nav>
        </div>

        {/* Right Controls: Demo Video Trigger, Policy Mode & Upstream Channel (32px hit targets) */}
        <div className="flex items-center gap-2 shrink-0">
          {demoAvailable && (
            <button
              type="button"
              data-testid="btn-demo-video"
              onClick={() => setShowDemoModal(true)}
              className="h-8 px-2.5 rounded-md bg-[#EFF4FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#1B4FD8] text-[12.5px] font-medium transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
              title="播放 91 秒 V3.3 带旁白与同步字幕官方宣传片"
            >
              <svg width="12" height="12" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
                <polygon points="2.5,1.5 10.5,6 2.5,10.5" />
              </svg>
              <span>90s 宣传片</span>
            </button>
          )}
          {policy ? (
            <>
              <div
                className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-md p-0.5"
                role="group"
                aria-label="拦截策略模式"
              >
                <button
                  type="button"
                  data-testid="mode-smart"
                  onClick={() => updatePolicy({ mode: 'smart_cloak' })}
                  className={`h-8 px-2.5 rounded-[5px] text-[13px] font-medium transition-colors whitespace-nowrap ${
                    policy.mode === 'smart_cloak'
                      ? 'bg-white text-[#111827] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  智能保形
                </button>
                <button
                  type="button"
                  data-testid="mode-strict"
                  onClick={() => updatePolicy({ mode: 'strict' })}
                  className={`h-8 px-2.5 rounded-[5px] text-[13px] font-medium transition-colors whitespace-nowrap ${
                    policy.mode === 'strict'
                      ? 'bg-white text-[#C81E1E] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  严格阻断
                </button>
              </div>

              <div
                className="inline-flex items-center bg-[#F6F8FA] border border-[#E4E7EC] rounded-md p-0.5"
                role="group"
                aria-label="上游推理通道"
              >
                <button
                  type="button"
                  data-testid="upstream-mock"
                  onClick={() => updatePolicy({ upstream_mode: 'mock' })}
                  className={`h-8 px-2.5 rounded-[5px] text-[13px] font-medium transition-colors whitespace-nowrap ${
                    policy.upstream_mode === 'mock'
                      ? 'bg-white text-[#111827] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent'
                  }`}
                >
                  离线 Mock
                </button>
                <button
                  type="button"
                  data-testid="upstream-live"
                  onClick={() => updatePolicy({ upstream_mode: 'live' })}
                  disabled={!policy.has_live_api_key}
                  title={
                    policy.has_live_api_key
                      ? `直连云端模型 ${policy.upstream_model}`
                      : '未配置 UPSTREAM_API_KEY，当前仅可使用离线 Mock'
                  }
                  className={`h-8 px-2.5 rounded-[5px] text-[13px] font-medium transition-colors whitespace-nowrap ${
                    policy.upstream_mode === 'live'
                      ? 'bg-white text-[#1B4FD8] border border-[#D0D5DD]'
                      : 'text-[#475467] hover:text-[#111827] border border-transparent disabled:opacity-55 disabled:cursor-not-allowed'
                  }`}
                >
                  云端 Live
                </button>
              </div>
            </>
          ) : (
            <div className="text-[12px] text-[#667085]">连接网关中...</div>
          )}
        </div>
      </header>

      {/* Main Workspace */}
      <main className="flex-1 min-h-0 overflow-x-hidden">
        {tab === 'console' ? (
          <ConsolePage policy={policy} />
        ) : tab === 'kb' ? (
          <Suspense fallback={<PageLoadingFallback />}>
            <PolicyHubPage
              policy={policy}
              onPolicyChange={updatePolicy}
              onKBChanged={refreshMeta}
            />
          </Suspense>
        ) : tab === 'benchmark' ? (
          <Suspense fallback={<PageLoadingFallback />}>
            <BenchmarkPage />
          </Suspense>
        ) : (
          <Suspense fallback={<PageLoadingFallback />}>
            <IntegrationsPage />
          </Suspense>
        )}
      </main>

      {/* Cleanroom 91s V3.3 Voiced Promo Video Modal */}
      {showDemoModal && (
        <div
          data-testid="demo-video-modal"
          className="fixed inset-0 z-50 bg-[#0F172A]/80 backdrop-blur-[2px] flex items-center justify-center p-4 lg:p-8"
          onClick={() => setShowDemoModal(false)}
          role="dialog"
          aria-modal="true"
          aria-label="PrismGuard V3.3 91 秒官方宣传片"
        >
          <div
            className="w-full max-w-[1040px] bg-white rounded-[8px] border border-[#E4E7EC] shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-11 px-4 border-b border-[#E4E7EC] bg-[#F6F8FA] flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <PrismEmblem />
                <span className="text-[13px] font-semibold text-[#111827] truncate">
                  PrismGuard V3.3 91 秒官方宣传片 · 全协议架构 + 播音旁白与实时同步字幕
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
