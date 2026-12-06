export async function apiRequest(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    headers: {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
  })

  if (res.status === 401) {
    const err = new Error('Authentication required')
    err.status = 401
    throw err
  }

  const text = await res.text()
  let data
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = null
  }

  if (!res.ok) {
    const msg = (data && (data.error || data.message)) || text || `Request failed (${res.status})`
    const err = new Error(msg)
    err.status = res.status
    err.data = data
    throw err
  }

  return data
}

export function cleanDomainInput(raw) {
  let text = (raw || '').trim()
  if (!text) return ''
  text = text.replace(/^(?:!+\s*)?(?:@@)?(?:\|\|)?(.*?)\^?$/, '$1').trim()
  if (text.startsWith('http://') || text.startsWith('https://')) {
    try {
      text = new URL(text).hostname
    } catch {
      return ''
    }
  } else if (text.includes('/')) {
    text = text.split('/')[0]
  }
  return text.replace(/\.$/, '').toLowerCase()
}

export function parseRuleForDisplay(ruleStr) {
  const isEnabled = !ruleStr.startsWith('! ')
  const text = ruleStr.replace(/^!\s*/, '')
  const isAllowed = text.startsWith('@@')
  const domain = text.replace(/^(?:@@)?\|\|(.*?)\^?$/, '$1')
  return { domain, isAllowed, isEnabled, raw: ruleStr }
}

export function bucketTrafficHistory(historyList, hours) {
  const hist = historyList || []
  const nowSec = Math.floor(Date.now() / 1000)
  const buckets = []

  if (hours > 72) {
    const currentDay = Math.floor(nowSec / 86400) * 86400
    const days = Math.max(1, Math.round(hours / 24))
    for (let i = days - 1; i >= 0; i--) {
      const ts = currentDay - i * 86400
      const d = new Date(ts * 1000)
      buckets.push({
        timestamp: ts,
        time: `${d.getMonth() + 1}/${d.getDate()}`,
        queries: 0,
        blocked: 0,
      })
    }
    hist.forEach((h) => {
      const dayTs = Math.floor(h.timestamp / 86400) * 86400
      const b = buckets.find((x) => x.timestamp === dayTs)
      if (b) {
        b.queries += h.queries || 0
        b.blocked += h.blocked || 0
      }
    })
  } else if (hours > 1) {
    const currentHour = Math.floor(nowSec / 3600) * 3600
    for (let i = hours - 1; i >= 0; i--) {
      const ts = currentHour - i * 3600
      const d = new Date(ts * 1000)
      buckets.push({
        timestamp: ts,
        time: d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        queries: 0,
        blocked: 0,
      })
    }
    hist.forEach((h) => {
      const hourTs = Math.floor(h.timestamp / 3600) * 3600
      const b = buckets.find((x) => x.timestamp === hourTs)
      if (b) {
        b.queries += h.queries || 0
        b.blocked += h.blocked || 0
      }
    })
  } else {
    const current5Min = Math.floor(nowSec / 300) * 300
    for (let i = 11; i >= 0; i--) {
      const ts = current5Min - i * 300
      const d = new Date(ts * 1000)
      buckets.push({
        timestamp: ts,
        time: d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        queries: 0,
        blocked: 0,
      })
    }
    hist.forEach((h) => {
      const minTs = Math.floor(h.timestamp / 300) * 300
      const b = buckets.find((x) => x.timestamp === minTs)
      if (b) {
        b.queries += h.queries || 0
        b.blocked += h.blocked || 0
      }
    })
  }

  return buckets
}
