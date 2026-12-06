import { useState } from 'react'
import { Lock } from 'lucide-react'

export function LockScreen({ onUnlock }) {
  const [passcode, setPasscode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (!passcode.trim()) {
      setError('Enter your console passcode to unlock.')
      return
    }
    setBusy(true)
    setError('')
    try {
      await onUnlock(passcode)
    } catch (err) {
      setError(err.message || 'Invalid passcode. Try again.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="lock-screen">
      <section className="panel lock-card" aria-labelledby="lock-heading">
        <div className="panel__head">
          <div className="wordmark">
            <span className="wordmark__badge" aria-hidden="true">
              <Lock size={16} aria-hidden="true" />
            </span>
            <h1 id="lock-heading" className="panel__title">uBlockDNS Console</h1>
          </div>
          <span className="chip chip--accent">Locked</span>
        </div>
        <form onSubmit={handleSubmit} className="field-group" noValidate>
          <label htmlFor="console-passcode" className="field-label">
            Operator passcode
          </label>
          <input
            id="console-passcode"
            name="passcode"
            type="password"
            autoComplete="current-password"
            className="input input--mono"
            value={passcode}
            onChange={(e) => setPasscode(e.target.value)}
            aria-invalid={error ? 'true' : undefined}
            aria-describedby="lock-help"
            autoFocus
          />
          <p id="lock-help" className={`field-help ${error ? 'field-help--error' : ''}`} aria-live="polite">
            {error || 'Enter your passcode to inspect local DNS logs and threat telemetry.'}
          </p>
          <button type="submit" className="btn btn--primary" disabled={busy}>
            {busy ? 'Verifying…' : 'Open console'}
          </button>
        </form>
      </section>
    </main>
  )
}
