import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'

const AXIS_TICK_STYLE = {
  fontFamily: 'var(--font-outlier)',
  fontSize: 12,
  fill: 'var(--color-muted)',
}

export function ConsoleTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) return null
  return (
    <div className="chart-tooltip">
      <div className="chart-tooltip__time">{label}</div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="chart-tooltip__row">
          <span>{entry.name || entry.dataKey}</span>
          <span>{typeof entry.value === 'number' ? entry.value.toLocaleString() : entry.value}</span>
        </div>
      ))}
    </div>
  )
}

export function TrafficAreaChart({ data, showAnomalies = false }) {
  if (!data || data.length === 0) {
    return (
      <div className="empty-state">
        <p className="empty-state__title">No time-series readings yet</p>
        <p>DNS activity appears once queries arrive on the local resolver.</p>
      </div>
    )
  }

  return (
    <div className="chart-box" role="img" aria-label="DNS query volume and blocked traffic over time">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
          <defs>
            <linearGradient id="colorQueries" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="var(--color-cool)" stopOpacity={0.28} />
              <stop offset="95%" stopColor="var(--color-cool)" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="colorBlocked" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="var(--color-bad)" stopOpacity={0.32} />
              <stop offset="95%" stopColor="var(--color-bad)" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="var(--color-grid)" vertical={false} />
          <XAxis
            dataKey="time"
            stroke="var(--color-muted)"
            tick={AXIS_TICK_STYLE}
            tickLine={false}
            axisLine={{ stroke: 'var(--color-rule)' }}
            minTickGap={24}
          />
          <YAxis
            stroke="var(--color-muted)"
            tick={AXIS_TICK_STYLE}
            tickLine={false}
            axisLine={false}
            width={40}
          />
          <Tooltip content={<ConsoleTooltip />} />
          <Area
            type="monotone"
            dataKey="queries"
            name="Queries"
            stroke="var(--color-cool)"
            strokeWidth={2}
            fill="url(#colorQueries)"
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey="blocked"
            name="Blocked"
            stroke="var(--color-bad)"
            strokeWidth={2}
            fill="url(#colorBlocked)"
            isAnimationActive={false}
          />
          {showAnomalies && (
            <Area
              type="monotone"
              dataKey="anomalies"
              name="Anomalies"
              stroke="var(--color-accent)"
              strokeWidth={2}
              fillOpacity={0}
              isAnimationActive={false}
            />
          )}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function EntropySpikeChart({ data }) {
  if (!data || data.length === 0) {
    return (
      <div className="empty-state">
        <p className="empty-state__title">Waiting for ML window telemetry</p>
        <p>Subdomain Shannon entropy and NXDOMAIN z-scores populate as queries stream.</p>
      </div>
    )
  }

  return (
    <div className="chart-box" role="img" aria-label="Mean subdomain entropy and NXDOMAIN spike series">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--color-grid)" vertical={false} />
          <XAxis
            dataKey="time"
            stroke="var(--color-muted)"
            tick={AXIS_TICK_STYLE}
            tickLine={false}
            axisLine={{ stroke: 'var(--color-rule)' }}
            minTickGap={24}
          />
          <YAxis
            stroke="var(--color-muted)"
            tick={AXIS_TICK_STYLE}
            tickLine={false}
            axisLine={false}
            width={40}
          />
          <Tooltip content={<ConsoleTooltip />} />
          <Line
            type="monotone"
            dataKey="mean_entropy"
            name="Mean entropy (bits)"
            stroke="var(--color-accent)"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="nxdomain"
            name="NXDOMAIN count"
            stroke="var(--color-cool)"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}

export function QueryTypeBarChart({ data }) {
  if (!data || data.length === 0) {
    return (
      <div className="empty-state">
        <p className="empty-state__title">No record type samples</p>
      </div>
    )
  }

  return (
    <div className="chart-box--compact" role="img" aria-label="DNS query distribution by record type">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--color-grid)" vertical={false} />
          <XAxis
            dataKey="type"
            stroke="var(--color-muted)"
            tick={AXIS_TICK_STYLE}
            tickLine={false}
            axisLine={{ stroke: 'var(--color-rule)' }}
          />
          <YAxis
            stroke="var(--color-muted)"
            tick={AXIS_TICK_STYLE}
            tickLine={false}
            axisLine={false}
            width={40}
          />
          <Tooltip content={<ConsoleTooltip />} />
          <Bar dataKey="count" name="Queries" fill="var(--color-cool)" radius={[2, 2, 0, 0]} maxBarSize={24} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}
