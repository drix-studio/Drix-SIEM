import { type MouseEvent, useSyncExternalStore } from 'react'

/** Two pages do not need a routing library: this is the browser's own history. */
const listeners = new Set<() => void>()
const notify = () => listeners.forEach((listener) => listener())
window.addEventListener('popstate', notify)

export function navigate(url: string) {
  if (url === location.pathname + location.search) return
  const samePage = new URL(url, location.href).pathname === location.pathname
  history.pushState(null, '', url)
  if (!samePage) window.scrollTo(0, 0)
  notify()
}

const subscribe = (listener: () => void) => {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export const usePath = () => useSyncExternalStore(subscribe, () => location.pathname)
export const useSearch = () => useSyncExternalStore(subscribe, () => location.search)

/** Props for a real link, so that open-in-new-tab and copy-link keep working. */
export function link(url: string) {
  return {
    href: url,
    onClick(event: MouseEvent) {
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      event.preventDefault()
      navigate(url)
    },
  }
}
