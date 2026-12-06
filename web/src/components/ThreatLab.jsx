import { RefreshCw, ShieldAlert, Radio, Activity } from 'lucide-react'
import { EntropySpikeChart } from './Charts.jsx'
import { DomainMonogram, DomainName } from './DomainMonogram.jsx'

export function ThreatLab({
  mlOnline,
  mlSummary,
  mlTimeseries,
  anomalies,
  beacons,
  changepoints,
  tunneling,
  clients,
  taxonomy,
  onRetrain,
  retraining,
  onSelectDomain,
  onBlockDomain,
}) {
  const formatTime = (tsMs) => {
    if (!tsMs) return '—'
    return new Date(tsMs).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  }

  const tsData = (mlTimeseries || []).map((row) => ({
    time: row.ts_ms
      ? new Date(row.ts_ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : row.time || '',
    mean_entropy: Number((row.mean_entropy || 0).toFixed(2)),
    nxdomain: row.nxdomain || 0,
  }))

  if (!mlOnline) {
    return (
      <div className="console-main">
        <div className="view-head">
          <div>
            <h1 className="view-title">Real-time threat lab</h1>
            <p className="panel__meta">DuckDB streaming features, Isolation Forest outliers, and change-point detection</p>
          </div>
        </div>
        <section className="panel" aria-label="Threat detection engine status">
          <div className="empty-state">
            <Activity size={28} aria-hidden="true" />
            <p className="empty-state__title">Python ML analytics sidecar is offline</p>
            <p>Start the DuckDB anomaly service on port 8090 or run docker compose up to stream live Isolation Forest, entropy, beaconing, and change-point telemetry.</p>
          </div>
        </section>
      </div>
    )
  }

  return (
    <div className="console-main">
      <div className="view-head">
        <div>
          <h1 className="view-title">Real-time threat lab</h1>
          <p className="panel__meta">DuckDB streaming features, Isolation Forest outliers, and change-point detection</p>
        </div>
        <button type="button" className="btn btn--quiet" onClick={onRetrain} disabled={retraining}>
          <RefreshCw size={15} aria-hidden="true" />
          {retraining ? 'Refitting model…' : 'Refit Isolation Forest'}
        </button>
      </div>

      <div className="readings-strip" aria-label="Statistical ML telemetry readings">
        <div className="reading-cell">
          <span className="reading-cell__label">Mean entropy</span>
          <span className="reading-cell__value reading-cell__value--cool">
            {(mlSummary?.mean_entropy ?? 0).toFixed(2)}{'\u00A0'}b
          </span>
          <span className="reading-cell__sub">Subdomain bits</span>
        </div>
        <div className="reading-cell">
          <span className="reading-cell__label">NXDOMAIN spike</span>
          <span className={`reading-cell__value ${(mlSummary?.max_nxdomain_z ?? 0) >= 2.5 ? 'reading-cell__value--accent' : ''}`}>
            {(mlSummary?.max_nxdomain_z ?? 0) >= 0 ? '+' : ''}
            {(mlSummary?.max_nxdomain_z ?? 0).toFixed(2)}{'\u00A0'}z
          </span>
          <span className="reading-cell__sub">{mlSummary?.nxdomain_count ?? 0} recent hits</span>
        </div>
        <div className="reading-cell">
          <span className="reading-cell__label">Active beacons</span>
          <span className={`reading-cell__value ${(mlSummary?.active_beacon_count ?? 0) > 0 ? 'reading-cell__value--bad' : ''}`}>
            {mlSummary?.active_beacon_count ?? 0}
          </span>
          <span className="reading-cell__sub">Low-jitter intervals</span>
        </div>
        <div className="reading-cell">
          <span className="reading-cell__label">NOD velocity</span>
          <span className="reading-cell__value reading-cell__value--cool">
            {(mlSummary?.nod_rate_per_min ?? 0).toFixed(1)}/m
          </span>
          <span className="reading-cell__sub">New domains/min</span>
        </div>
        <div className="reading-cell">
          <span className="reading-cell__label">Resolver p95 / p99</span>
          <span className="reading-cell__value">
            {(mlSummary?.latency_p95_ms ?? 0).toFixed(0)}{'\u00A0'}ms
          </span>
          <span className="reading-cell__sub">
            p99 {(mlSummary?.latency_p99_ms ?? 0).toFixed(0)}{'\u00A0'}ms / cache {((mlSummary?.cache_hit_rate ?? 0) * 100).toFixed(0)}%
          </span>
        </div>
      </div>

      <section className="panel">
        <div className="panel__head">
          <div>
            <h2 className="panel__title">Entropy and NXDOMAIN drift</h2>
            <p className="panel__meta">Rolling window subdomain entropy paired with non-existent domain bursts</p>
          </div>
        </div>
        <EntropySpikeChart data={tsData} />
      </section>

      <section className="panel panel--flush">
        <div className="panel__head">
          <div>
            <h2 className="panel__title">Unsupervised anomaly feed</h2>
            <p className="panel__meta">Isolation Forest scoring on entropy, lexical DGA, tunneling, and rate features</p>
          </div>
          <span className="chip chip--accent">{(anomalies || []).length} alerts</span>
        </div>
        {(anomalies || []).length === 0 ? (
          <div className="empty-state">
            <p className="empty-state__title">No anomalous domains detected</p>
            <p>High-entropy subdomains, DGA bursts, and unusual tunneling spikes appear here automatically.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Score</th>
                  <th>Severity</th>
                  <th>Contributing features</th>
                  <th>Seen</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {anomalies.map((item) => {
                  const score = item.anomaly_score ?? 0
                  const pct = Math.min(100, Math.round(score * 100))
                  const fillMod = item.severity === 'critical' || item.severity === 'high' ? 'score-meter__fill--bad' : 'score-meter__fill--warn'
                  const chipMod = item.severity === 'critical' || item.severity === 'high' ? 'chip--bad' : 'chip--accent'
                  const reasonSummary = (item.reasons || []).join(', ') || item.taxonomy || 'Multi-feature outlier'
                  return (
                    <tr key={item.alert_id || `${item.domain}-${item.ts_ms}`}>
                      <td>
                        <button
                          type="button"
                          className="domain-cell-btn"
                          onClick={() => onSelectDomain(item.domain)}
                        >
                          <DomainMonogram domain={item.domain} warn />
                          <DomainName domain={item.domain} maxLen={28} />
                        </button>
                      </td>
                      <td data-label="Score">
                        <div className="score-meter">
                          <div className="score-meter__track" aria-hidden="true">
                            <div className={`score-meter__fill ${fillMod}`} style={{ width: `${pct}%` }} />
                          </div>
                          <span className="mono-cell">{score.toFixed(2)}</span>
                        </div>
                      </td>
                      <td data-label="Severity">
                        <span className={`chip ${chipMod}`}>{item.severity || 'medium'}</span>
                      </td>
                      <td className="panel__meta" data-label="Signals">{reasonSummary}</td>
                      <td className="mono-cell" data-label="Seen">{formatTime(item.ts_ms)}</td>
                      <td data-label="Action">
                        <button
                          type="button"
                          className="btn btn--danger btn--sm"
                          onClick={() => onBlockDomain(item.domain)}
                        >
                          <ShieldAlert size={14} aria-hidden="true" />
                          Block
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="split-panels">
        <section className="panel panel--flush">
          <div className="panel__head">
            <div>
              <h2 className="panel__title">Periodic beaconing candidates</h2>
              <p className="panel__meta">Low-CV inter-arrival intervals and FFT periodicity</p>
            </div>
            <span className="chip chip--cool">{(beacons || []).length} tracked</span>
          </div>
          {(beacons || []).length === 0 ? (
            <div className="empty-state">
              <Radio size={22} aria-hidden="true" />
              <p className="empty-state__title">No periodic C2 beacons detected</p>
              <p>Requires at least 6 evenly spaced queries per client-domain pair.</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Samples</th>
                    <th>Interval</th>
                    <th>Jitter CV</th>
                    <th>Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {beacons.map((b, idx) => (
                    <tr
                      key={`${b.domain}-${b.apex_domain || 'local'}-${idx}`}
                      className="row-interactive"
                      onClick={() => onSelectDomain(b.domain)}
                    >
                      <td>
                        <DomainName domain={b.domain} maxLen={28} />
                      </td>
                      <td className="mono-cell" data-label="Samples">{b.client_ip || b.sample_count || 0}</td>
                      <td className="mono-cell" data-label="Interval">{(b.mean_interval_s ?? 0).toFixed(1)}{'\u00A0'}s</td>
                      <td className="mono-cell" data-label="Jitter CV">{(b.cv ?? 0).toFixed(3)}</td>
                      <td data-label="Confidence">
                        <span className={`chip ${(b.beacon_score ?? 0) >= 0.8 ? 'chip--bad' : 'chip--accent'}`}>
                          {((b.beacon_score ?? 0) * 100).toFixed(0)}%
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel panel--flush">
          <div className="panel__head">
            <div>
              <h2 className="panel__title">Online change-points</h2>
              <p className="panel__meta">Page-Hinkley and BOCPD regime shifts across query streams</p>
            </div>
            <span className="chip">{(changepoints || []).length} events</span>
          </div>
          {(changepoints || []).length === 0 ? (
            <div className="empty-state">
              <p className="empty-state__title">Traffic baseline steady</p>
              <p>Regime shifts in query velocity, NXDOMAIN rate, or entropy appear here.</p>
            </div>
          ) : (
            <ul className="trail-list">
              {changepoints.map((cp) => (
                <li key={cp.cp_id || `${cp.metric}-${cp.ts_ms}`} className="trail-item">
                  <span className="mono-cell panel__meta">{formatTime(cp.ts_ms)}</span>
                  <div>
                    <div className="toggle-row__title">{cp.metric} shift via {cp.detector}</div>
                    <div className="toggle-row__desc mono-cell">
                      Baseline {(cp.baseline_mean ?? 0).toFixed(2)} to {(cp.observed_mean ?? 0).toFixed(2)}
                    </div>
                  </div>
                  <span className={`chip ${(cp.delta_pct ?? 0) >= 0 ? 'chip--accent' : 'chip--cool'}`}>
                    {(cp.delta_pct ?? 0) >= 0 ? '+' : ''}{(cp.delta_pct ?? 0).toFixed(0)}%
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <div className="split-panels">
        <section className="panel panel--flush">
          <div className="panel__head">
            <h2 className="panel__title">DNS tunneling signals</h2>
            <span className="panel__meta">Apex unique-subdomain cardinality</span>
          </div>
          {(tunneling || []).length === 0 ? (
            <div className="empty-state">
              <p className="empty-state__title">No tunneling patterns flagged</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Apex domain</th>
                    <th>Unique subs</th>
                    <th>TXT/NULL ratio</th>
                    <th>Tunnel score</th>
                  </tr>
                </thead>
                <tbody>
                  {tunneling.map((t) => (
                    <tr key={t.apex_domain} className="row-interactive" onClick={() => onSelectDomain(t.apex_domain)}>
                      <td className="mono-cell">{t.apex_domain}</td>
                      <td className="mono-cell" data-label="Unique subs">{t.unique_subdomains}</td>
                      <td className="mono-cell" data-label="TXT/NULL">{((t.tunnel_record_ratio ?? 0) * 100).toFixed(0)}%</td>
                      <td data-label="Tunnel score">
                        <span className={`chip ${(t.tunneling_score ?? 0) >= 0.6 ? 'chip--bad' : 'chip--cool'}`}>
                          {(t.tunneling_score ?? 0).toFixed(2)}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel panel--flush">
          <div className="panel__head">
            <h2 className="panel__title">Client risk & taxonomy</h2>
            <span className="panel__meta">Per-source device profile</span>
          </div>
          {(clients || []).length === 0 ? (
            <div className="empty-state">
              <p className="empty-state__title">No client IP profiles recorded yet</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Client IP</th>
                    <th>Queries</th>
                    <th>Block rate</th>
                    <th>Mean entropy</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.map((c) => (
                    <tr key={c.client_ip}>
                      <td className="mono-cell">{c.client_ip}</td>
                      <td className="mono-cell" data-label="Queries">{c.query_count}</td>
                      <td className="mono-cell" data-label="Block rate">{((c.block_rate ?? 0) * 100).toFixed(1)}%</td>
                      <td className="mono-cell" data-label="Entropy">{(c.mean_entropy ?? 0).toFixed(2)} b</td>
                      <td data-label="Risk">
                        <span className={`chip ${(c.risk_score ?? 0) >= 0.6 ? 'chip--bad' : 'chip--ok'}`}>
                          {(c.risk_score ?? 0).toFixed(2)}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {(taxonomy || []).length > 0 && (
            <div style={{ padding: 'var(--space-md) var(--space-lg)', borderTop: 'var(--rule-hair) solid var(--color-rule)', display: 'flex', flexWrap: 'wrap', gap: 'var(--space-xs)' }}>
              {taxonomy.map((cat) => (
                <span key={cat.taxonomy} className="chip">
                  {cat.taxonomy} <strong className="mono-cell">{cat.query_count}</strong>
                </span>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
