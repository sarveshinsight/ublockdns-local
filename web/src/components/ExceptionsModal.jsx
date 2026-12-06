import { useState, useEffect, useRef } from 'react'
import { X, Upload, Copy, Check } from 'lucide-react'
import { parseRuleForDisplay } from './ApiClient.js'

export function ExceptionsModal({
  open,
  rules,
  onClose,
  onAddRule,
  onToggleRule,
  onRemoveRule,
  onBulkImport,
}) {
  const [input, setInput] = useState('')
  const [search, setSearch] = useState('')
  const [showImportBox, setShowImportBox] = useState(false)
  const [importText, setImportText] = useState('')
  const [copied, setCopied] = useState(false)
  const [feedback, setFeedback] = useState('')
  const fileRef = useRef(null)

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  const filteredRules = (rules || []).filter((r) =>
    r.toLowerCase().includes(search.trim().toLowerCase()),
  )

  const handleCopyAll = async () => {
    const content = (rules || []).join('\n')
    try {
      await navigator.clipboard.writeText(content)
      setCopied(true)
      setFeedback(`Copied ${(rules || []).length} rules to clipboard.`)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      setFeedback('Clipboard access was denied by the browser.')
    }
  }

  const handleImportSubmit = async () => {
    const lines = importText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
    if (lines.length === 0) {
      setFeedback('Paste at least one domain or rule line to import.')
      return
    }
    await onBulkImport(lines)
    setImportText('')
    setShowImportBox(false)
    setFeedback(`Imported ${lines.length} rules.`)
  }

  const handleFileChange = (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      setImportText(String(reader.result || ''))
      setShowImportBox(true)
    }
    reader.readAsText(file)
  }

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="exceptions-modal-title">
      <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-panel__head">
          <h2 id="exceptions-modal-title" className="panel__title">Site exceptions and custom rules</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close site exceptions">
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-panel__body">
          <div className="field-group">
            <label htmlFor="custom-rule-input" className="field-label">Domain or AdBlock DNS rule</label>
            <div className="input-row">
              <input
                id="custom-rule-input"
                type="text"
                className="input input--mono"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="example.com or ||ads.example.com^"
              />
              <button
                type="button"
                className="btn btn--danger"
                onClick={() => {
                  if (input.trim()) {
                    onAddRule(input, true)
                    setInput('')
                  }
                }}
              >
                Block
              </button>
              <button
                type="button"
                className="btn btn--ok"
                onClick={() => {
                  if (input.trim()) {
                    onAddRule(input, false)
                    setInput('')
                  }
                }}
              >
                Allow
              </button>
            </div>
          </div>

          <div className="field-group">
            <label htmlFor="rule-search" className="field-label">Filter active rules</label>
            <input
              id="rule-search"
              type="search"
              className="input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search rules…"
            />
          </div>

          {feedback && (
            <div className="notice-banner notice-banner--ok" aria-live="polite">
              <span>{feedback}</span>
            </div>
          )}

          {showImportBox && (
            <div className="field-group">
              <label htmlFor="bulk-import-text" className="field-label">Paste rules (one per line)</label>
              <textarea
                id="bulk-import-text"
                className="textarea textarea--mono"
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder={"||tracker.example^\n@@||trusted.example^"}
              />
              <div className="input-row">
                <button type="button" className="btn btn--primary" onClick={handleImportSubmit}>
                  Apply imported rules
                </button>
                <button type="button" className="btn btn--quiet" onClick={() => setShowImportBox(false)}>
                  Cancel
                </button>
              </div>
            </div>
          )}

          <div className="panel panel--flush" style={{ backgroundColor: 'var(--color-paper-3)' }}>
            {filteredRules.length === 0 ? (
              <div className="empty-state">
                <p className="empty-state__title">No custom rules match</p>
                <p>Custom rules take precedence over all blocklist feeds.</p>
              </div>
            ) : (
              <ul className="domain-rows">
                {filteredRules.map((ruleStr) => {
                  const { domain, isAllowed, isEnabled, raw } = parseRuleForDisplay(ruleStr)
                  return (
                    <li key={raw} className="toggle-row" style={{ paddingInline: 'var(--space-md)' }}>
                      <div className="toggle-row__info" style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-sm)', opacity: isEnabled ? 1 : 0.55 }}>
                        <span className={`chip ${isAllowed ? 'chip--ok' : 'chip--bad'}`}>
                          {isAllowed ? 'Allow' : 'Block'}
                        </span>
                        <span className="mono-cell domain-truncate" style={{ textDecoration: isEnabled ? 'none' : 'line-through' }}>
                          {domain}
                        </span>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-sm)' }}>
                        <label className="switch" aria-label={`Toggle rule ${domain}`}>
                          <input
                            type="checkbox"
                            checked={isEnabled}
                            onChange={() => onToggleRule(raw)}
                          />
                          <span className="slider" />
                        </label>
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() => onRemoveRule(raw)}
                          aria-label={`Delete rule ${domain}`}
                        >
                          <X size={16} aria-hidden="true" />
                        </button>
                      </div>
                    </li>
                  )
                })}
              </ul>
            )}
          </div>

          <div className="input-row">
            <input
              ref={fileRef}
              type="file"
              accept=".txt,.list,.rules"
              hidden
              onChange={handleFileChange}
            />
            <button type="button" className="btn" style={{ flex: 1 }} onClick={() => setShowImportBox((v) => !v)}>
              <Upload size={15} aria-hidden="true" />
              Import text
            </button>
            <button type="button" className="btn" style={{ flex: 1 }} onClick={() => fileRef.current?.click()}>
              Import file
            </button>
            <button type="button" className="btn" style={{ flex: 1 }} onClick={handleCopyAll} disabled={(rules || []).length === 0}>
              {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
              {copied ? 'Copied' : 'Copy all'}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
