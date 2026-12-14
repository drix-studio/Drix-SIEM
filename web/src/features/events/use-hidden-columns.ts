import { useState } from 'react'

const KEY = 'event-columns'
export type Hidden = Record<string, boolean>

/** Which columns are shown, remembered in this browser. `false` means hidden. */
export function useHiddenColumns(): [Hidden, (id: string, visible: boolean) => void] {
  const [hidden, setHidden] = useState<Hidden>(() => {
    try {
      const saved: unknown = JSON.parse(localStorage.getItem(KEY) ?? '[]')
      return Object.fromEntries(Array.isArray(saved) ? saved.map((id) => [String(id), false]) : [])
    } catch {
      return {}
    }
  })
  const setVisible = (id: string, visible: boolean) => {
    const next = { ...hidden, [id]: visible }
    setHidden(next)
    try {
      localStorage.setItem(KEY, JSON.stringify(Object.keys(next).filter((key) => next[key] === false)))
    } catch {
      // Works until the page is closed.
    }
  }
  return [hidden, setVisible]
}
