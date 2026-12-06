import { useState, useEffect, useMemo, useCallback } from 'react'
import {
  Shield,
  Settings,
  Lock,
  RefreshCw,
  ChevronRight,
  Search,
} from 'lucide-react'
import './index.css'
import { apiRequest, bucketTrafficHistory, cleanDomainInput } from './components/ApiClient.js'
import { DomainMonogram, DomainName } from './components/DomainMonogram.jsx'
import { TrafficAreaChart, QueryTypeBarChart } from './components/Charts.jsx'
import { LockScreen } from './components/PasscodeModal.jsx'
import { ThreatLab } from './components/ThreatLab.jsx'
import { DomainInspectorModal } from './components/DomainInspectorModal.jsx'
import { ExceptionsModal } from './components/ExceptionsModal.jsx'
import { ListsModal } from './components/ListsModal.jsx'
import { SettingsModal } from './components/SettingsModal.jsx'

const EXTRA_LISTS = [
  {
    name: 'Adult content',
    desc: 'Blocks adult and explicit domains via OISD NSFW.',
    url: 'https://nsfw.oisd.nl/',
  },
  {
    name: 'Gambling',
    desc: 'Blocks betting, casinos, and wagering networks.',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt',
  },
  {
    name: 'Social apps',
    desc: 'Blocks major social-network domains.',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/social.txt',
  },
]

const PROTECTION_MODES = [
  {
    label: 'Standard',
    value: '1.1.1.1:853,8.8.8.8:853',
    summary: 'Concurrent Cloudflare + Google DoT for balanced daily browsing.',
  },
  {
    label: 'Family',
    value: '94.140.14.14:853,1.1.1.3:853',
    summary: 'AdGuard + Cloudflare Family DoT filtering adult domains upstream.',
  },
  {
    label: 'Strict',
    value: '9.9.9.9:853,94.140.14.14:853',
    summary: 'Quad9 threat intelligence + AdGuard DNS over TLS.',
  },
]

const VALID_VIEWS = new Set(['overview', 'threats', 'logs'])
const VALID_FILTERS = new Set(['all', 'allowed', 'blocked', 'nxdomain'])
const VALID_HOURS = new Set([1, 24, 48, 72, 720])

function readInitialQueryState() {
  try {
    const params = new URLSearchParams(window.location.search)
    const view = params.get('view')
    const filter = params.get('filter')
    const hours = Number(params.get('hours'))
    return {
      view: VALID_VIEWS.has(view) ? view : 'overview',
      filter: VALID_FILTERS.has(filter) ? filter : 'all',
      hours: VALID_HOURS.has(hours) ? hours : 24,
    }
  } catch {
    return { view: 'overview', filter: 'all', hours: 24 }
  }
}

export default function App() {
  const initialQuery = readInitialQueryState()
  const [activeView, setActiveView] = useState(initialQuery.view)
  const [authStatus, setAuthStatus] = useState({ enabled: false, authenticated: true, checked: false })
  const [backendOnline, setBackendOnline] = useState(true)
  const [coreLoaded, setCoreLoaded] = useState(false)
  const [coreError, setCoreError] = useState('')
  const [notice, setNotice] = useState(null)

  const [stats, setStats] = useState({
    total_queries: 0,
    blocked: 0,
    block_rate: 0,
    nxdomain_count: 0,
    avg_latency_ms: 0,
    p95_latency_ms: 0,
    top_queried: [],
    top_blocked: [],
    history: [],
    query_type_stats: [],
    rcode_stats: [],
  })
  const [logs, setLogs] = useState([])
  const [visibleLogs, setVisibleLogs] = useState(25)
  const [logSearch, setLogSearch] = useState('')
  const [logFilter, setLogFilter] = useState(initialQuery.filter)
  const [timeframe, setTimeframe] = useState(initialQuery.hours)

  const [config, setConfig] = useState(null)
  const [knownLists, setKnownLists] = useState([])
  const [updaterStatus, setUpdaterStatus] = useState(null)

  // Modals
  const [selectedDomain, setSelectedDomain] = useState(null)
  const [domainStats, setDomainStats] = useState(null)
  const [domainFeatures, setDomainFeatures] = useState(null)
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [showExceptions, setShowExceptions] = useState(false)
  const [showSettings, setShowSettings] = useState(false)

  // Python ML Analytics State
  const [mlOnline, setMlOnline] = useState(false)
  const [nowMs, setNowMs] = useState(() => Date.now())
  const [mlSummary, setMlSummary] = useState(null)
  const [mlTimeseries, setMlTimeseries] = useState([])
  const [anomalies, setAnomalies] = useState([])
  const [beacons, setBeacons] = useState([])
  const [changepoints, setChangepoints] = useState([])
  const [tunneling, setTunneling] = useState([])
  const [clients, setClients] = useState([])
  const [taxonomy, setTaxonomy] = useState([])
  const [retraining, setRetraining] = useState(false)

  const showNotice = useCallback((text, tone = 'ok') => {
    setNotice({ text, tone })
  }, [])

  const checkAuth = useCallback(async () => {
    try {
      const st = await apiRequest('/api/auth/status')
      setAuthStatus({ enabled: !!st.enabled, authenticated: !!st.authenticated, checked: true })
      setBackendOnline(true)
      return st
    } catch {
      setBackendOnline(false)
      setAuthStatus((prev) => ({ ...prev, checked: true }))
      return null
    }
  }, [])

  const fetchCore = useCallback(async () => {
    try {
      const [statsData, logsData] = await Promise.all([
        apiRequest(`/api/stats?hours=${timeframe}`),
        apiRequest('/api/logs?limit=200'),
      ])
      if (statsData) setStats(statsData)
      if (logsData) setLogs(logsData)
      setBackendOnline(true)
      setCoreLoaded(true)
      setCoreError('')

      try {
        const up = await apiRequest('/api/updater/status')
        if (up) setUpdaterStatus(up)
      } catch {
        // updater status optional during startup
      }

      if (!config) {
        const cfg = await apiRequest('/api/config')
        if (cfg) {
          setConfig({
            ...cfg,
            blocklists: cfg.blocklists || [],
            custom_rules: cfg.custom_rules || [],
          })
        }
      }

      if (knownLists.length === 0) {
        const cat = await apiRequest('/api/catalog')
        if (cat) setKnownLists(cat)
      }
    } catch (err) {
      if (err.status === 401) {
        setAuthStatus((prev) => ({ ...prev, enabled: true, authenticated: false }))
      } else {
        setBackendOnline(false)
        setCoreError(err.message || 'Unable to reach local resolver API.')
      }
    }
  }, [timeframe, config, knownLists.length])

  useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search)
      params.set('view', activeView)
      if (timeframe !== 24) {
        params.set('hours', String(timeframe))
      } else {
        params.delete('hours')
      }
      if (logFilter !== 'all') {
        params.set('filter', logFilter)
      } else {
        params.delete('filter')
      }
      const query = params.toString()
      const nextUrl = `${window.location.pathname}${query ? `?${query}` : ''}`
      window.history.replaceState(null, '', nextUrl)
    } catch {
      // ignore if history replace is blocked
    }
  }, [activeView, timeframe, logFilter])

  const fetchAnalytics = useCallback(async () => {
    try {
      const [summary, ts, anom, bcn, cp, tun, cli, tax] = await Promise.all([
        apiRequest(`/api/analytics/summary?hours=${timeframe}`),
        apiRequest(`/api/analytics/timeseries?hours=${timeframe}`),
        apiRequest('/api/analytics/anomalies?limit=50'),
        apiRequest('/api/analytics/beacons?limit=30'),
        apiRequest(`/api/analytics/changepoints?hours=${timeframe}&limit=30`),
        apiRequest('/api/analytics/tunneling?limit=20'),
        apiRequest('/api/analytics/clients?limit=20'),
        apiRequest(`/api/analytics/taxonomy?hours=${timeframe}`),
      ])
      if (summary && summary.available === false) {
        setMlOnline(false)
        return
      }
      setMlOnline(true)
      setMlSummary(summary)
      setMlTimeseries(Array.isArray(ts) ? ts : ts?.buckets || ts?.series || [])
      setAnomalies(Array.isArray(anom) ? anom : anom?.anomalies || [])
      setBeacons(Array.isArray(bcn) ? bcn : bcn?.beacons || [])
      setChangepoints(Array.isArray(cp) ? cp : cp?.changepoints || [])
      setTunneling(Array.isArray(tun) ? tun : tun?.domains || tun?.candidates || [])
      setClients(Array.isArray(cli) ? cli : cli?.clients || [])
      setTaxonomy(Array.isArray(tax) ? tax : tax?.categories || [])
    } catch {
      setMlOnline(false)
    }
  }, [timeframe])

  useEffect(() => {
    let active = true
    const run = async () => {
      const st = await checkAuth()
      if (!active || !st) return
      setNowMs(Date.now())
    }
    void Promise.resolve().then(run)
    return () => {
      active = false
    }
  }, [checkAuth])

  useEffect(() => {
    if (!authStatus.checked || !authStatus.authenticated) return undefined
    let active = true
    const tick = async () => {
      if (!active) return
      setNowMs(Date.now())
      await Promise.all([fetchCore(), fetchAnalytics()])
    }
    void Promise.resolve().then(tick)
    const id = setInterval(tick, 4000)
    return () => {
      active = false
      clearInterval(id)
    }
  }, [authStatus.checked, authStatus.authenticated, fetchCore, fetchAnalytics])

  // Live SSE query stream subscription
  useEffect(() => {
    if (!authStatus.checked || !authStatus.authenticated) return undefined
    let source
    try {
      source = new EventSource('/api/stream/queries')
      const onStreamFrame = (event) => {
        try {
          const entry = JSON.parse(event.data)
          if (!entry || !entry.domain) return
          setLogs((prev) => {
            if (entry.id && prev.some((item) => item.id === entry.id)) {
              return prev
            }
            return [entry, ...prev].slice(0, 500)
          })
        } catch {
          // ignore malformed event frames
        }
      }
      source.onmessage = onStreamFrame
      source.addEventListener('query', onStreamFrame)
    } catch {
      return undefined
    }
    return () => {
      if (source) source.close()
    }
  }, [authStatus.checked, authStatus.authenticated])

  const handleUnlock = async (passcode) => {
    await apiRequest('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ passcode }),
    })
    setAuthStatus({ enabled: true, authenticated: true, checked: true })
    setNotice(null)
  }

  const handleLock = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' })
      if (authStatus.enabled) {
        setAuthStatus({ enabled: true, authenticated: false, checked: true })
      } else {
        setShowSettings(true)
        showNotice('Set a console passcode in Settings to lock access.', 'accent')
      }
    } catch (err) {
      showNotice(err.message, 'bad')
    }
  }

  const saveConfigToServer = async (nextConfig, okMsg) => {
    const prevConfig = config
    setConfig(nextConfig)
    try {
      const saved = await apiRequest('/api/config', {
        method: 'POST',
        body: JSON.stringify(nextConfig),
      })
      if (saved) {
        setConfig({
          ...saved,
          blocklists: saved.blocklists || [],
          custom_rules: saved.custom_rules || [],
        })
      }
      if (okMsg) showNotice(okMsg, 'ok')
      fetchCore()
    } catch (err) {
      setConfig(prevConfig)
      showNotice(err.message, 'bad')
      throw err
    }
  }

  const toggleList = async (listUrl) => {
    if (!config) return
    const active = config.blocklists.includes(listUrl)
    const nextLists = active
      ? config.blocklists.filter((u) => u !== listUrl)
      : [...config.blocklists, listUrl]
    await saveConfigToServer({ ...config, blocklists: nextLists }, 'Blocklist selection updated and reloading.')
  }

  const updateUpstreamDNS = async (value) => {
    if (!config) return
    await saveConfigToServer({ ...config, upstream_dns: value }, 'Upstream DNS updated.')
  }

  const addCustomRule = async (rawDomain, isBlock) => {
    if (!config) return
    const clean = cleanDomainInput(rawDomain)
    if (!clean) {
      showNotice('Enter a valid domain name before adding a rule.', 'bad')
      return
    }
    const blockRule = `||${clean}^`
    const allowRule = `@@||${clean}^`
    const targetRule = isBlock ? blockRule : allowRule
    const oppositeRule = isBlock ? allowRule : blockRule

    const filtered = (config.custom_rules || []).filter((r) => r !== oppositeRule && r !== targetRule)
    const nextRules = [...filtered, targetRule]
    if (domainStats && selectedDomain === clean) {
      setDomainStats((prev) => (prev ? { ...prev, is_blocked: isBlock, rule: targetRule, list_id: 9999 } : prev))
    }
    await saveConfigToServer({ ...config, custom_rules: nextRules }, `${isBlock ? 'Blocked' : 'Allowed'} ${clean}.`)
  }

  const toggleCustomRuleState = async (ruleStr) => {
    if (!config) return
    const nextRule = ruleStr.startsWith('! ') ? ruleStr.slice(2) : `! ${ruleStr}`
    const nextRules = (config.custom_rules || []).map((r) => (r === ruleStr ? nextRule : r))
    await saveConfigToServer({ ...config, custom_rules: nextRules }, 'Custom rule state updated.')
  }

  const removeCustomRule = async (ruleStr) => {
    if (!config) return
    const nextRules = (config.custom_rules || []).filter((r) => r !== ruleStr)
    await saveConfigToServer({ ...config, custom_rules: nextRules }, 'Removed custom rule.')
  }

  const bulkImportRules = async (lines) => {
    if (!config) return
    const normalized = []
    for (const line of lines) {
      if (line.startsWith('@@||') || line.startsWith('||') || line.startsWith('! ')) {
        normalized.push(line)
      } else {
        const clean = cleanDomainInput(line)
        if (clean) normalized.push(`||${clean}^`)
      }
    }
    const merged = Array.from(new Set([...(config.custom_rules || []), ...normalized]))
    await saveConfigToServer({ ...config, custom_rules: merged }, `Added ${normalized.length} imported rules.`)
  }

  const handleUpdatePasscode = async (currentPasscode, newPasscode) => {
    const res = await apiRequest('/api/auth/passcode', {
      method: 'POST',
      body: JSON.stringify({ current_passcode: currentPasscode, new_passcode: newPasscode }),
    })
    setAuthStatus((prev) => ({ ...prev, enabled: !!res?.enabled, authenticated: true }))
  }

  const forceUpdate = async () => {
    try {
      await apiRequest('/api/updater/force', { method: 'POST' })
      showNotice('Blocklist feed sync triggered.', 'ok')
      setTimeout(fetchCore, 1200)
    } catch (err) {
      showNotice(err.message, 'bad')
    }
  }

  const handleRetrain = async () => {
    setRetraining(true)
    try {
      await apiRequest('/api/analytics/retrain', { method: 'POST' })
      showNotice('Isolation Forest model refitted on latest DuckDB feature matrix.', 'ok')
      await fetchAnalytics()
    } catch (err) {
      showNotice(err.message, 'bad')
    } finally {
      setRetraining(false)
    }
  }

  const openDomainModal = async (domain) => {
    const clean = (domain || '').replace(/\.$/, '')
    setSelectedDomain(clean)
    setDomainStats(null)
    setDomainFeatures(null)
    try {
      const ds = await apiRequest(`/api/domain/${encodeURIComponent(clean)}`)
      setDomainStats(ds)
    } catch {
      // leave fallback null
    }
    try {
      const df = await apiRequest(`/api/analytics/features/domain/${encodeURIComponent(clean)}`)
      if (df && df.available !== false) setDomainFeatures(df)
    } catch {
      // analytics optional
    }
  }

  const chartData = useMemo(() => bucketTrafficHistory(stats.history, timeframe), [stats.history, timeframe])
  const domainChartData = useMemo(() => bucketTrafficHistory(domainStats?.history, timeframe), [domainStats?.history, timeframe])

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase()
    return (logs || []).filter((l) => {
      if (logFilter === 'blocked' && l.action !== 'BLOCKED') return false
      if (logFilter === 'allowed' && l.action !== 'ALLOWED') return false
      if (logFilter === 'nxdomain' && l.rcode !== 'NXDOMAIN') return false
      if (q && !(l.domain || '').toLowerCase().includes(q)) return false
      return true
    })
  }, [logs, logSearch, logFilter])

  const formatTimeUntil = (nextTs) => {
    if (!nextTs) return 'Pending'
    const diff = nextTs * 1000 - nowMs
    if (diff <= 0) return 'Due now'
    const h = Math.floor(diff / 3600000)
    const m = Math.floor((diff % 3600000) / 60000)
    return `${h}h ${m}m`
  }

  const formatLastUpdate = (ts) => {
    if (!ts) return 'Never'
    return new Date(ts * 1000).toLocaleString()
  }

  const activeProtection = PROTECTION_MODES.find((m) => m.value === config?.upstream_dns)

  if (authStatus.checked && !authStatus.authenticated) {
    return <LockScreen onUnlock={handleUnlock} />
  }

  return (
    <>
      <header className="console-topbar">
        <div className="console-topbar__inner">
          <div className="wordmark">
            <span className="wordmark__badge" aria-hidden="true">
              <Shield size={17} aria-hidden="true" />
            </span>
            <span>uBlockDNS</span>
          </div>

          <nav className="topbar-nav" aria-label="Console views">
            {[
              { id: 'overview', label: 'Overview' },
              { id: 'threats', label: 'Threat lab', count: anomalies.length },
              { id: 'logs', label: 'Query stream' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                className="nav-tab"
                aria-current={activeView === tab.id ? 'page' : undefined}
                onClick={() => setActiveView(tab.id)}
              >
                <span>{tab.label}</span>
                {tab.count > 0 && <span className="nav-tab__count">{tab.count}</span>}
              </button>
            ))}
          </nav>

          <div className="topbar-actions">
            <span className={`state-pill ${backendOnline ? 'state-pill--ok' : 'state-pill--bad'}`}>
              {backendOnline ? 'DNS online' : 'DNS unreachable'}
            </span>
            <span className={`state-pill state-pill--hide-sm ${mlOnline ? 'state-pill--cool' : 'state-pill--warn'}`}>
              {mlOnline ? 'DuckDB ML active' : 'ML offline'}
            </span>
            <button type="button" className="btn btn--quiet" onClick={() => setShowSettings(true)}>
              <Settings size={15} aria-hidden="true" />
              Settings
            </button>
            <button type="button" className="btn btn--quiet" onClick={handleLock}>
              <Lock size={15} aria-hidden="true" />
              {authStatus.enabled ? 'Lock' : 'Passcode'}
            </button>
          </div>
        </div>
      </header>

      <main className="console-shell">
        <div className="console-main">
          {coreError && (
            <div className="notice-banner notice-banner--bad" role="alert">
              <span>{coreError}</span>
              <button type="button" className="btn btn--sm" onClick={fetchCore}>
                Retry
              </button>
            </div>
          )}

          {notice && (
            <div className={`notice-banner notice-banner--${notice.tone}`} role="status" aria-live="polite">
              <span>{notice.text}</span>
              <button type="button" className="btn btn--quiet btn--sm" onClick={() => setNotice(null)}>
                Dismiss
              </button>
            </div>
          )}

          {activeView === 'overview' && (
            <>
              <div className="view-head">
                <div>
                  <h1 className="view-title">Resolver overview</h1>
                  <p className="panel__meta">Live traffic telemetry, anomaly alerts, and domain leaderboards</p>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-sm)' }}>
                  <label htmlFor="timeframe-select" className="visually-hidden">Timeframe</label>
                  <select
                    id="timeframe-select"
                    className="select"
                    style={{ width: 'auto' }}
                    value={timeframe}
                    onChange={(e) => setTimeframe(Number(e.target.value))}
                  >
                    <option value={1}>Past hour</option>
                    <option value={24}>24 hours</option>
                    <option value={48}>48 hours</option>
                    <option value={72}>72 hours</option>
                    <option value={720}>Past month</option>
                  </select>
                </div>
              </div>

              <section className="readings-strip" aria-label="Resolver telemetry summary">
                <div className="reading-cell">
                  <span className="reading-cell__label">Total queries</span>
                  <span className="reading-cell__value reading-cell__value--cool">
                    {coreLoaded ? (stats.total_queries ?? 0).toLocaleString() : '—'}
                  </span>
                  <span className="reading-cell__sub">Window {timeframe}h</span>
                </div>
                <div className="reading-cell">
                  <span className="reading-cell__label">Blocked</span>
                  <span className="reading-cell__value reading-cell__value--bad">
                    {coreLoaded ? (stats.blocked ?? 0).toLocaleString() : '—'}
                  </span>
                  <span className="reading-cell__sub">{(stats.block_rate ?? 0).toFixed(1)}% filtered</span>
                </div>
                <div className="reading-cell">
                  <span className="reading-cell__label">Anomaly alerts</span>
                  <span className={`reading-cell__value ${anomalies.length > 0 ? 'reading-cell__value--accent' : ''}`}>
                    {mlOnline ? anomalies.length : '—'}
                  </span>
                  <span className="reading-cell__sub">Isolation Forest</span>
                </div>
                <div className="reading-cell">
                  <span className="reading-cell__label">NXDOMAIN hits</span>
                  <span className="reading-cell__value">
                    {coreLoaded ? (stats.nxdomain_count ?? 0).toLocaleString() : '—'}
                  </span>
                  <span className="reading-cell__sub">
                    {mlOnline ? `z ${(mlSummary?.max_nxdomain_z ?? 0).toFixed(2)}` : 'Resolver metric'}
                  </span>
                </div>
                <div className="reading-cell">
                  <span className="reading-cell__label">Mean / p95</span>
                  <span className="reading-cell__value">
                    {coreLoaded ? `${(stats.avg_latency_ms ?? 0).toFixed(1)}\u00A0ms` : '—'}
                  </span>
                  <span className="reading-cell__sub">p95 {(stats.p95_latency_ms ?? 0).toFixed(1)}{'\u00A0'}ms</span>
                </div>
              </section>

              <section className="panel">
                <div className="panel__head">
                  <div>
                    <h2 className="panel__title">DNS query activity</h2>
                    <p className="panel__meta">Allowed resolutions compared against sinkholed requests</p>
                  </div>
                </div>
                {!coreLoaded ? (
                  <div className="skeleton-stack" aria-busy="true" aria-label="Loading query chart">
                    <div className="skeleton-line" style={{ width: '48%' }} />
                    <div className="skeleton-line" style={{ width: '100%', height: '160px' }} />
                  </div>
                ) : (
                  <>
                    <div className="chart-legend">
                      <span className="legend-item">
                        <span className="legend-swatch legend-swatch--cool" aria-hidden="true" />
                        Queries
                      </span>
                      <span className="legend-item">
                        <span className="legend-swatch legend-swatch--bad" aria-hidden="true" />
                        Blocked
                      </span>
                    </div>
                    <TrafficAreaChart data={chartData} />
                  </>
                )}
              </section>

              <div className="split-panels">
                <section className="panel panel--flush">
                  <div className="panel__head">
                    <h2 className="panel__title">Top blocked domains</h2>
                    <span className="panel__meta">Sinkholed hits</span>
                  </div>
                  {(stats.top_blocked || []).length === 0 ? (
                    <div className="empty-state">
                      <p className="empty-state__title">No blocked queries yet</p>
                    </div>
                  ) : (
                    <ul className="domain-rows">
                      {stats.top_blocked.slice(0, 6).map((item, idx) => (
                        <li key={item.domain}>
                          <button
                            type="button"
                            className="domain-row-btn"
                            onClick={() => openDomainModal(item.domain)}
                          >
                            <span className="domain-rank">{idx + 1}</span>
                            <DomainMonogram domain={item.domain} blocked />
                            <DomainName domain={item.domain} className="domain-name" maxLen={28} />
                            <span className="domain-count domain-count--bad">{item.count}</span>
                            <ChevronRight size={15} aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="panel panel--flush">
                  <div className="panel__head">
                    <h2 className="panel__title">Most visited domains</h2>
                    <span className="panel__meta">Total resolutions</span>
                  </div>
                  {(stats.top_queried || []).length === 0 ? (
                    <div className="empty-state">
                      <p className="empty-state__title">No queries recorded yet</p>
                    </div>
                  ) : (
                    <ul className="domain-rows">
                      {stats.top_queried.slice(0, 6).map((item, idx) => (
                        <li key={item.domain}>
                          <button
                            type="button"
                            className="domain-row-btn"
                            onClick={() => openDomainModal(item.domain)}
                          >
                            <span className="domain-rank">{idx + 1}</span>
                            <DomainMonogram domain={item.domain} />
                            <DomainName domain={item.domain} className="domain-name" maxLen={28} />
                            <span className="domain-count">{item.count}</span>
                            <ChevronRight size={15} aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>

              {((stats.query_type_stats || []).length > 0 || (stats.rcode_stats || []).length > 0) && (
                <div className="split-panels">
                  <section className="panel">
                    <div className="panel__head">
                      <h2 className="panel__title">Query record types</h2>
                      <span className="panel__meta">Distribution across lookups</span>
                    </div>
                    <QueryTypeBarChart data={stats.query_type_stats} />
                  </section>

                  <section className="panel panel--flush">
                    <div className="panel__head">
                      <h2 className="panel__title">Response codes</h2>
                      <span className="panel__meta">Resolver reply status</span>
                    </div>
                    {(stats.rcode_stats || []).length === 0 ? (
                      <div className="empty-state">
                        <p className="empty-state__title">No response code stats yet</p>
                      </div>
                    ) : (
                      <div className="rcode-list">
                        {stats.rcode_stats.map((r) => {
                          const total = Math.max(1, stats.total_queries || 1)
                          const pct = Math.min(100, Math.round((r.count / total) * 100))
                          const fillCls = r.rcode === 'NXDOMAIN' ? 'rcode-bar-fill--accent' : r.rcode === 'SERVFAIL' ? 'rcode-bar-fill--bad' : 'rcode-bar-fill--cool'
                          return (
                            <div key={r.rcode} className="rcode-row">
                              <span className="mono-cell">{r.rcode}</span>
                              <span className="mono-cell" style={{ color: 'var(--color-muted)' }}>
                                {r.count.toLocaleString()} ({pct}%)
                              </span>
                              <div className="rcode-bar-track" aria-hidden="true">
                                <div className={`rcode-bar-fill ${fillCls}`} style={{ width: `${Math.max(3, pct)}%` }} />
                              </div>
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </section>
                </div>
              )}
            </>
          )}

          {activeView === 'threats' && (
            <ThreatLab
              mlOnline={mlOnline}
              mlSummary={mlSummary}
              mlTimeseries={mlTimeseries}
              anomalies={anomalies}
              beacons={beacons}
              changepoints={changepoints}
              tunneling={tunneling}
              clients={clients}
              taxonomy={taxonomy}
              onRetrain={handleRetrain}
              retraining={retraining}
              onSelectDomain={openDomainModal}
              onBlockDomain={(dom) => addCustomRule(dom, true)}
            />
          )}

          {(activeView === 'overview' || activeView === 'logs') && (
            <>
              {activeView === 'logs' && (
                <div className="view-head">
                  <div>
                    <h1 className="view-title">DNS query stream</h1>
                    <p className="panel__meta">Live resolver ledger via SQLite WAL and SSE</p>
                  </div>
                </div>
              )}
              <section className="panel panel--flush">
                <div className="panel__head">
                  <div>
                    <h2 className="panel__title">Recent DNS stream</h2>
                    <p className="panel__meta">{filteredLogs.length} matching entries</p>
                  </div>
                <div className="seg-group" role="group" aria-label="Filter query outcome">
                  {[
                    { id: 'all', label: 'All' },
                    { id: 'allowed', label: 'Allowed' },
                    { id: 'blocked', label: 'Blocked' },
                    { id: 'nxdomain', label: 'NXDOMAIN' },
                  ].map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      className="seg-btn"
                      aria-pressed={logFilter === f.id}
                      onClick={() => setLogFilter(f.id)}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              <div style={{ padding: 'var(--space-sm) var(--space-lg)', borderBottom: 'var(--rule-hair) solid var(--color-rule)' }}>
                <div className="input-row" style={{ alignItems: 'center' }}>
                  <Search size={16} aria-hidden="true" style={{ color: 'var(--color-muted)', flexShrink: 0 }} />
                  <label htmlFor="log-search-input" className="visually-hidden">Search domains in recent queries</label>
                  <input
                    id="log-search-input"
                    type="search"
                    className="input input--mono"
                    value={logSearch}
                    onChange={(e) => setLogSearch(e.target.value)}
                    placeholder="Filter by domain substring…"
                  />
                </div>
              </div>

              {filteredLogs.length === 0 ? (
                <div className="empty-state">
                  <Shield size={28} aria-hidden="true" />
                  <p className="empty-state__title">Waiting for DNS queries…</p>
                  <p>Point your device DNS to 127.0.0.1:10053 or enable the Windows proxy to stream queries.</p>
                </div>
              ) : (
                <>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Domain</th>
                          <th>Type</th>
                          <th>Rcode</th>
                          <th>Action</th>
                          <th>Latency</th>
                          <th>Seen</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredLogs.slice(0, activeView === 'logs' ? Math.max(visibleLogs, 50) : visibleLogs).map((log, idx) => {
                          const chipCls =
                            log.action === 'BLOCKED'
                              ? 'chip--bad'
                              : log.action === 'ERROR'
                                ? 'chip--accent'
                                : 'chip--ok'
                          const seenShort = (log.seen || '').split('T')[1]?.split('Z')[0] || log.seen
                          return (
                            <tr
                              key={log.id || `${log.domain}-${log.seen}-${idx}`}
                              className="row-interactive"
                              onClick={() => openDomainModal(log.domain)}
                            >
                              <td>
                                <DomainName domain={log.domain} maxLen={28} />
                              </td>
                              <td className="mono-cell" data-label="Type">{log.type}</td>
                              <td className="mono-cell" data-label="Rcode">{log.rcode || 'NOERROR'}</td>
                              <td data-label="Action">
                                <span className={`chip ${chipCls}`}>{log.action}</span>
                              </td>
                              <td className="mono-cell" data-label="Latency">{log.speed}</td>
                              <td className="mono-cell" data-label="Seen">{seenShort}</td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                  {filteredLogs.length > visibleLogs && (
                    <div style={{ padding: 'var(--space-md)', textAlign: 'center', borderTop: 'var(--rule-hair) solid var(--color-rule)' }}>
                      <button type="button" className="btn" onClick={() => setVisibleLogs((v) => v + 25)}>
                        Load 25 more rows
                      </button>
                    </div>
                  )}
                </>
              )}
              </section>
            </>
          )}
        </div>

        <aside className="console-rail" aria-label="Resolver configuration and feeds">
          <section className="panel">
            <div className="panel__head">
              <h2 className="panel__title">Connection</h2>
              <span className="chip chip--cool mono-cell">127.0.0.1:10053</span>
            </div>

            <div className="field-group" style={{ marginBottom: 'var(--space-md)' }}>
              <label htmlFor="upstream-select" className="field-label">DNS upstream route</label>
              <select
                id="upstream-select"
                className="select"
                value={config?.upstream_dns || '1.1.1.1:853,8.8.8.8:853'}
                onChange={(e) => updateUpstreamDNS(e.target.value)}
              >
                <optgroup label="Concurrent DoT presets">
                  <option value="1.1.1.1:853,8.8.8.8:853">Automatic (Cloudflare + Google)</option>
                  <option value="1.1.1.1:853,9.9.9.9:853">Privacy Focus (Cloudflare + Quad9)</option>
                  <option value="9.9.9.9:853,94.140.14.14:853">Security Focus (Quad9 + AdGuard)</option>
                  <option value="94.140.14.14:853,1.1.1.3:853">Filtering Focus (AdGuard + Cloudflare Family)</option>
                </optgroup>
                <optgroup label="Single DoT providers">
                  <option value="8.8.8.8:853">Google Public DNS</option>
                  <option value="1.1.1.1:853">Cloudflare</option>
                  <option value="9.9.9.9:853">Quad9</option>
                  <option value="94.140.14.14:853">AdGuard DNS</option>
                </optgroup>
              </select>
            </div>

            <div className="input-row" style={{ marginBottom: 'var(--space-xs)' }}>
              <a href="ublockdns://enable" className="btn" style={{ flex: 1 }}>
                Enable proxy
              </a>
              <a href="ublockdns://disable" className="btn" style={{ flex: 1 }}>
                Disable proxy
              </a>
            </div>
            <p className="field-help">Windows system DNS protocol toggle (127.0.0.2:53 to 10053).</p>
          </section>

          <section className="panel">
            <div className="panel__head">
              <h2 className="panel__title">Protection posture</h2>
            </div>

            <div className="seg-group seg-group--three" style={{ width: '100%', marginBottom: 'var(--space-sm)' }} role="group" aria-label="Protection presets">
              {PROTECTION_MODES.map((mode) => (
                <button
                  key={mode.label}
                  type="button"
                  className="seg-btn"
                  style={{ flex: 1 }}
                  aria-pressed={config?.upstream_dns === mode.value}
                  onClick={() => updateUpstreamDNS(mode.value)}
                >
                  {mode.label}
                </button>
              ))}
            </div>
            <p className="panel__meta" style={{ marginBottom: 'var(--space-md)' }}>
              {activeProtection?.summary || 'Custom DNS upstream configuration active.'}
            </p>

            {EXTRA_LISTS.map((item) => (
              <div key={item.url} className="toggle-row">
                <div className="toggle-row__info">
                  <div className="toggle-row__title">{item.name}</div>
                  <p className="toggle-row__desc">{item.desc}</p>
                </div>
                <label className="switch" aria-label={`Toggle ${item.name}`}>
                  <input
                    type="checkbox"
                    checked={config?.blocklists?.includes(item.url) || false}
                    onChange={() => toggleList(item.url)}
                  />
                  <span className="slider" />
                </label>
              </div>
            ))}

            <div style={{ marginTop: 'var(--space-md)', display: 'flex', flexDirection: 'column', gap: 'var(--space-xs)' }}>
              <button type="button" className="btn" style={{ justifyContent: 'space-between' }} onClick={() => setShowExceptions(true)}>
                <span>Site exceptions</span>
                <span className="mono-cell">{config?.custom_rules?.length || 0} rules</span>
              </button>
              <button type="button" className="btn" style={{ justifyContent: 'space-between' }} onClick={() => setShowAdvanced(true)}>
                <span>Blocklist catalog</span>
                <span className="mono-cell">{config?.blocklists?.length || 0}/{knownLists.length}</span>
              </button>
            </div>
          </section>

          <section className="panel">
            <div className="panel__head">
              <h2 className="panel__title">Feed synchronization</h2>
              <span className="chip mono-cell">{config?.blocklists?.length || 0} active</span>
            </div>
            <div className="toggle-row">
              <span className="panel__meta">Next sync</span>
              <span className="mono-cell">{formatTimeUntil(updaterStatus?.nextUpdate)}</span>
            </div>
            <div className="toggle-row" style={{ marginBottom: 'var(--space-md)' }}>
              <span className="panel__meta">Last sync</span>
              <span className="mono-cell">{formatLastUpdate(updaterStatus?.lastUpdate)}</span>
            </div>
            <button type="button" className="btn btn--primary" style={{ width: '100%' }} onClick={forceUpdate}>
              <RefreshCw size={15} aria-hidden="true" />
              Sync feeds now
            </button>
          </section>
        </aside>
      </main>

      <DomainInspectorModal
        domain={selectedDomain}
        domainStats={domainStats}
        domainFeatures={domainFeatures}
        chartData={domainChartData}
        timeframe={timeframe}
        knownLists={knownLists}
        onClose={() => setSelectedDomain(null)}
        onAddCustomRule={addCustomRule}
      />

      <ListsModal
        open={showAdvanced}
        knownLists={knownLists}
        activeLists={config?.blocklists}
        onToggleList={toggleList}
        onClose={() => setShowAdvanced(false)}
      />

      <ExceptionsModal
        open={showExceptions}
        rules={config?.custom_rules}
        onClose={() => setShowExceptions(false)}
        onAddRule={addCustomRule}
        onToggleRule={toggleCustomRuleState}
        onRemoveRule={removeCustomRule}
        onBulkImport={bulkImportRules}
      />

      {showSettings && (
        <SettingsModal
          open={showSettings}
          upstreamDns={config?.upstream_dns}
          authEnabled={authStatus.enabled}
          onSaveUpstream={updateUpstreamDNS}
          onUpdatePasscode={handleUpdatePasscode}
          onClose={() => setShowSettings(false)}
        />
      )}
    </>
  )
}
