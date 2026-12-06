import { useState, useEffect } from 'react'
import { X } from 'lucide-react'

export function ListsModal({ open, knownLists, activeLists, onToggleList, onClose }) {
  const [search, setSearch] = useState('')

  useEffect(() => {
    if (!open) return
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  const filtered = (knownLists || []).filter(
    (l) =>
      l.name.toLowerCase().includes(search.trim().toLowerCase()) ||
      l.desc.toLowerCase().includes(search.trim().toLowerCase()),
  )

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="lists-modal-title">
      <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-panel__head">
          <div>
            <h2 id="lists-modal-title" className="panel__title">Blocklist catalog</h2>
            <p className="panel__meta">
              {(activeLists || []).length} of {(knownLists || []).length} curated feeds enabled
            </p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close blocklist catalog">
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-panel__body">
          <div className="field-group">
            <label htmlFor="list-search" className="field-label">Filter blocklists</label>
            <input
              id="list-search"
              type="search"
              className="input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search HaGeZi, OISD, AdGuard…"
            />
          </div>

          <div className="panel panel--flush" style={{ backgroundColor: 'var(--color-paper-3)' }}>
            {filtered.map((list) => {
              const checked = (activeLists || []).includes(list.url)
              return (
                <div key={list.url} className="toggle-row" style={{ paddingInline: 'var(--space-md)' }}>
                  <div className="toggle-row__info">
                    <div className="toggle-row__title">{list.name}</div>
                    <p className="toggle-row__desc">{list.desc}</p>
                  </div>
                  <label className="switch" aria-label={`Toggle ${list.name}`}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => onToggleList(list.url)}
                    />
                    <span className="slider" />
                  </label>
                </div>
              )
            })}
          </div>
        </div>
      </div>
    </div>
  )
}
