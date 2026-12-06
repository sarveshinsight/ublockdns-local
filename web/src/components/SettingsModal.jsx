import { useState, useEffect } from 'react'
import { X } from 'lucide-react'

export function SettingsModal({
  open,
  upstreamDns,
  authEnabled,
  onSaveUpstream,
  onUpdatePasscode,
  onClose,
}) {
  const [upstream, setUpstream] = useState(upstreamDns || '')
  const [currentPass, setCurrentPass] = useState('')
  const [newPass, setNewPass] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  const handleUpstreamSubmit = async (e) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    setNotice('')
    try {
      await onSaveUpstream(upstream)
      setNotice('Upstream DNS configuration saved.')
    } catch (err) {
      setError(err.message || 'Upstream address rejected by server validation.')
    } finally {
      setSaving(false)
    }
  }

  const handlePasscodeSubmit = async (e) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    setNotice('')
    try {
      await onUpdatePasscode(currentPass, newPass)
      setCurrentPass('')
      setNewPass('')
      setNotice(newPass.trim() ? 'Console passcode updated.' : 'Console passcode removed.')
    } catch (err) {
      setError(err.message || 'Failed to update console passcode.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="settings-modal-title">
      <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-panel__head">
          <h2 id="settings-modal-title" className="panel__title">Console settings</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close console settings">
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-panel__body">
          {error && <div className="notice-banner notice-banner--bad" role="alert">{error}</div>}
          {notice && <div className="notice-banner notice-banner--ok" aria-live="polite">{notice}</div>}

          <form onSubmit={handleUpstreamSubmit} className="field-group">
            <label htmlFor="upstream-dns-input" className="field-label">Upstream DNS servers (comma-separated)</label>
            <input
              id="upstream-dns-input"
              name="upstream_dns"
              type="text"
              className="input input--mono"
              value={upstream}
              onChange={(e) => setUpstream(e.target.value)}
              placeholder="1.1.1.1:853,9.9.9.9:853"
              required
            />
            <p className="field-help">Port 853 uses DNS-over-TLS. Loopback addresses are rejected to avoid self-loops.</p>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn--primary" disabled={saving}>
                Save upstream
              </button>
            </div>
          </form>

          <form
            onSubmit={handlePasscodeSubmit}
            className="field-group"
            style={{ paddingTop: 'var(--space-md)', borderTop: 'var(--rule-hair) solid var(--color-rule)' }}
          >
            <div className="panel__head" style={{ marginBottom: 0 }}>
              <h3 className="panel__title">Dashboard passcode lock</h3>
              <span className={`chip ${authEnabled ? 'chip--ok' : ''}`}>
                {authEnabled ? 'Enabled' : 'Disabled'}
              </span>
            </div>
            {authEnabled && (
              <div className="field-group">
                <label htmlFor="cur-passcode" className="field-label">Current passcode</label>
                <input
                  id="cur-passcode"
                  type="password"
                  className="input input--mono"
                  value={currentPass}
                  onChange={(e) => setCurrentPass(e.target.value)}
                  autoComplete="current-password"
                />
              </div>
            )}
            <div className="field-group">
              <label htmlFor="new-passcode" className="field-label">
                {authEnabled ? 'New passcode (leave empty to disable)' : 'Set passcode (minimum 6 characters)'}
              </label>
              <input
                id="new-passcode"
                type="password"
                className="input input--mono"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                autoComplete="new-password"
              />
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 'var(--space-xs)' }}>
              <button type="button" className="btn btn--quiet" onClick={onClose}>Close</button>
              <button type="submit" className="btn" disabled={saving}>
                {newPass.trim() ? 'Save passcode' : authEnabled ? 'Disable lock' : 'Enable lock'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  )
}
