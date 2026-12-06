import { useEffect } from 'react'
import { X, ShieldAlert, ShieldCheck } from 'lucide-react'
import { TrafficAreaChart } from './Charts.jsx'
import { DomainMonogram } from './DomainMonogram.jsx'

export function DomainInspectorModal({
  domain,
  domainStats,
  domainFeatures,
  chartData,
  timeframe,
  knownLists,
  onClose,
  onAddCustomRule,
}) {
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  if (!domain) return null

  const cleanName = domain.replace(/\.$/, '')
  const listAttribution = (() => {
    if (!domainStats?.is_blocked) return null
    if (domainStats.list_id === 9999) return 'Custom rule'
    if (domainStats.list_id > 0 && domainStats.list_id <= knownLists.length) {
      return knownLists[domainStats.list_id - 1].name
    }
    return domainStats.rule || 'Blocklist match'
  })()

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="domain-modal-title">
      <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-panel__head">
          <div className="wordmark" style={{ minWidth: 0 }}>
            <DomainMonogram domain={cleanName} blocked={domainStats?.is_blocked} />
            <h2 id="domain-modal-title" className="panel__title mono-cell domain-truncate">
              {cleanName}
            </h2>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close domain inspector">
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-panel__body">
          <div className="readings-strip" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
            <div className="reading-cell">
              <span className="reading-cell__label">Queries</span>
              <span className="reading-cell__value">{domainStats ? domainStats.queries : '…'}</span>
            </div>
            <div className="reading-cell">
              <span className="reading-cell__label">Blocked</span>
              <span className="reading-cell__value reading-cell__value--bad">
                {domainStats ? domainStats.blocked : '…'}
              </span>
            </div>
            <div className="reading-cell">
              <span className="reading-cell__label">Block rate</span>
              <span className="reading-cell__value">
                {domainStats ? `${(domainStats.block_rate ?? 0).toFixed(1)}%` : '…'}
              </span>
            </div>
          </div>

          {domainFeatures && (() => {
            const features = domainFeatures.features || {}
            const beacon = domainFeatures.beacon || {}
            const anomaly = domainFeatures.anomaly || {}
            const outlierScore = anomaly.anomaly_score ?? 0
            return (
              <div className="panel" style={{ backgroundColor: 'var(--color-paper-3)' }}>
                <div className="panel__head">
                  <div>
                    <h3 className="panel__title">Statistical telemetry</h3>
                    {domainFeatures.taxonomy && <p className="panel__meta">Class: {domainFeatures.taxonomy}</p>}
                  </div>
                  <span className={`chip ${outlierScore >= 0.6 ? 'chip--bad' : 'chip--cool'}`}>
                    Outlier {outlierScore.toFixed(2)}
                  </span>
                </div>
                <div className="split-panels">
                  <div className="toggle-row__desc">
                    Subdomain entropy: <span className="mono-cell">{(features.subdomain_entropy ?? 0).toFixed(2)} bits</span>
                  </div>
                  <div className="toggle-row__desc">
                    Digit ratio: <span className="mono-cell">{((features.digit_ratio ?? 0) * 100).toFixed(1)}%</span>
                  </div>
                  <div className="toggle-row__desc">
                    Beacon CV: <span className="mono-cell">{beacon.sample_count >= 2 && beacon.cv != null ? beacon.cv.toFixed(3) : '—'}</span>
                  </div>
                  <div className="toggle-row__desc">
                    Max label length: <span className="mono-cell">{features.max_label_len ?? 0} ch</span>
                  </div>
                </div>
                {(anomaly.reasons || []).length > 0 && (
                  <p className="field-help" style={{ marginTop: 'var(--space-xs)' }}>
                    Signals: {anomaly.reasons.join(', ')}
                  </p>
                )}
              </div>
            )
          })()}

          {domainStats?.is_blocked && (
            <div className="notice-banner notice-banner--bad">
              <span>Blocked by {listAttribution}</span>
              {domainStats.rule && <span className="mono-cell">{domainStats.rule}</span>}
            </div>
          )}

          <div>
            <p className="panel__meta" style={{ marginBottom: 'var(--space-xs)' }}>
              Traffic history (last {timeframe > 72 ? `${timeframe / 24} days` : `${timeframe} hours`})
            </p>
            <TrafficAreaChart data={chartData} />
          </div>

          <div className="input-row">
            <button
              type="button"
              className="btn btn--danger"
              style={{ flex: 1 }}
              onClick={() => onAddCustomRule(cleanName, true)}
            >
              <ShieldAlert size={16} aria-hidden="true" />
              Block domain
            </button>
            <button
              type="button"
              className="btn btn--ok"
              style={{ flex: 1 }}
              onClick={() => onAddCustomRule(cleanName, false)}
            >
              <ShieldCheck size={16} aria-hidden="true" />
              Allow domain
            </button>
          </div>
          <p className="field-help">
            Custom rules match this domain and all subdomains immediately on the next DNS lookup.
          </p>
        </div>
      </div>
    </div>
  )
}
