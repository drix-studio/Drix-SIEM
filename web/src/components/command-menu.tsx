import { GlobeIcon, LogOutIcon, MonitorIcon, MoonIcon, NetworkIcon, SearchIcon, SunIcon, UserIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import {
  Command,
  CommandDialog,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command'
import { DEFAULT_FILTERS, type Filters, parseSearch, toUrl } from '@/lib/filters'
import { navigate } from '@/lib/router'
import { setTheme } from '@/lib/theme'
import type { PageLink } from './app-sidebar'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  pages: PageLink[]
  onLogout: () => void
}

/** Go anywhere or look something up from the keyboard, with Cmd+K or Ctrl+K. */
export function CommandMenu({ open, onOpenChange, pages, onLogout }: Props) {
  const [text, setText] = useState('')
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== 'k' || !(event.metaKey || event.ctrlKey)) return
      event.preventDefault()
      onOpenChange(!open)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, onOpenChange])

  const run = (action: () => void) => () => {
    onOpenChange(false)
    setText('')
    action()
  }
  const search = (change: Partial<Filters>) => run(() => navigate(`/events${toUrl({ ...DEFAULT_FILTERS, ...change })}`))
  const input = text.trim()
  return (
    <CommandDialog open={open} onOpenChange={onOpenChange} title="Command menu" description="Go to a page or search for a value">
      <Command>
        <CommandInput placeholder="Go to a page, or enter an address, port or user" value={text} onValueChange={setText} />
        <CommandList>
          {input && (
            // `forceMount`: these always fit what was typed, so they are never filtered out.
            <CommandGroup heading="Search the last 24 hours" forceMount>
              {/^[0-9a-f:.]*[.:][0-9a-f:.]*$/i.test(input) && (
                <CommandItem forceMount value="lookup-ip" onSelect={search({ ip: input })}>
                  <GlobeIcon aria-hidden /> Address <span className="font-mono">{input}</span>
                </CommandItem>
              )}
              {/^\d{1,5}$/.test(input) && Number(input) <= 65535 && (
                <CommandItem forceMount value="lookup-port" onSelect={search({ port: input })}>
                  <NetworkIcon aria-hidden /> Destination port <span className="font-mono">{input}</span>
                </CommandItem>
              )}
              {/^[a-z][\w.@-]*$/i.test(input) && (
                <CommandItem forceMount value="lookup-user" onSelect={search({ user: input })}>
                  <UserIcon aria-hidden /> User <span>{input}</span>
                </CommandItem>
              )}
              <CommandItem forceMount value="lookup-text" onSelect={search(parseSearch(input))}>
                <SearchIcon aria-hidden /> Events matching <span className="truncate">{input}</span>
              </CommandItem>
            </CommandGroup>
          )}
          <CommandGroup heading="Go to">
            {pages.map(({ name, icon: Icon, url }) => (
              <CommandItem key={name} onSelect={run(() => navigate(url))}>
                <Icon aria-hidden /> {name}
              </CommandItem>
            ))}
          </CommandGroup>
          <CommandGroup heading="Actions">
            <CommandItem onSelect={run(() => setTheme('light'))}>
              <SunIcon aria-hidden /> Use light theme
            </CommandItem>
            <CommandItem onSelect={run(() => setTheme('dark'))}>
              <MoonIcon aria-hidden /> Use dark theme
            </CommandItem>
            <CommandItem onSelect={run(() => setTheme('system'))}>
              <MonitorIcon aria-hidden /> Use system theme
            </CommandItem>
            <CommandItem onSelect={run(onLogout)}>
              <LogOutIcon aria-hidden /> Log out
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
