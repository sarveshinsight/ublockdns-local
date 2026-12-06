import { ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react'

function middleEllipsisDomain(clean, maxLen = 28) {
  if (!clean || clean.length <= maxLen) return clean
  const parts = clean.split('.')
  if (parts.length >= 2) {
    const apex = `.${parts.slice(-2).join('.')}`
    const prefixBudget = maxLen - apex.length - 1
    if (prefixBudget >= 4) {
      return `${clean.slice(0, prefixBudget)}…${apex}`
    }
  }
  const head = Math.max(6, Math.floor(maxLen * 0.42))
  const tail = Math.max(8, maxLen - head - 1)
  return `${clean.slice(0, head)}…${clean.slice(-tail)}`
}

export function DomainName({ domain, className = '', maxLen = 28 }) {
  const clean = (domain || '').replace(/\.$/, '').trim()
  if (!clean) return <span className={className}>unknown</span>
  const display = middleEllipsisDomain(clean, maxLen)
  return (
    <span className={`mono-cell ${className}`.trim()} title={clean}>
      {display}
    </span>
  )
}

export function DomainMonogram({ domain, blocked = false, warn = false }) {
  const clean = (domain || '').replace(/\.$/, '').trim()
  const parts = clean.split('.')
  const label = parts.length >= 2 ? parts[parts.length - 2] : clean
  const ch = (label.charAt(0) || '?').toUpperCase()
  const mod = blocked ? 'domain-monogram--blocked' : warn ? 'domain-monogram--warn' : ''
  return (
    <span className={`domain-monogram ${mod}`} aria-hidden="true">
      {ch}
    </span>
  )
}

export function StatusIcon({ state }) {
  if (state === 'bad') return <ShieldAlert size={16} aria-hidden="true" />
  if (state === 'warn') return <AlertTriangle size={16} aria-hidden="true" />
  return <ShieldCheck size={16} aria-hidden="true" />
}
