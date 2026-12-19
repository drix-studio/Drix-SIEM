import { ActivityIcon, BellIcon, ClipboardListIcon, GlobeIcon, LayoutDashboardIcon, MonitorSmartphoneIcon, SearchIcon, SettingsIcon, UsersIcon } from 'lucide-react'
import { type CSSProperties, lazy, Suspense, useEffect, useState } from 'react'
import { toast } from 'sonner'
import { AppSidebar, type PageLink } from '@/components/app-sidebar'
import { CommandMenu } from '@/components/command-menu'
import { PageHeader } from '@/components/page-header'
import { Button } from '@/components/ui/button'
import { SidebarInset, SidebarProvider, SidebarTrigger } from '@/components/ui/sidebar'
import { Skeleton } from '@/components/ui/skeleton'
import { Toaster } from '@/components/ui/sonner'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ApiError, api, errorText, type User } from '@/lib/api'
import { fromUrl, timeOnly, toUrl } from '@/lib/filters'
import { useCan } from '@/lib/auth'
import { usePath, useSearch } from '@/lib/router'

// Loaded when first opened, so that logging in does not wait for the chart library.
// `need` is the permission required to see the page; null means always visible.
const PAGES = [
  { path: '/', name: 'Overview', icon: LayoutDashboardIcon, timed: true, need: 'view_events', page: lazy(() => import('@/features/overview/overview-page')) },
  { path: '/alerts', name: 'Alerts', icon: BellIcon, timed: false, need: 'view_alerts', page: lazy(() => import('@/features/alerts/alerts-page')) },
  { path: '/events', name: 'Events', icon: ActivityIcon, timed: true, need: 'view_events', page: lazy(() => import('@/features/events/events-page')) },
  { path: '/map', name: 'Attack map', icon: GlobeIcon, timed: true, need: 'view_events', page: lazy(() => import('@/features/map/attack-map')) },
  { path: '/devices', name: 'Devices', icon: MonitorSmartphoneIcon, timed: false, need: 'view_devices', page: lazy(() => import('@/features/devices/devices-page')) },
  { path: '/audit', name: 'Audit log', icon: ClipboardListIcon, timed: false, need: 'view_audit', page: lazy(() => import('@/features/audit/audit-page')) },
  { path: '/users', name: 'Users', icon: UsersIcon, timed: false, need: 'manage_users', page: lazy(() => import('@/features/users/users-page')) },
  { path: '/settings', name: 'Settings', icon: SettingsIcon, timed: false, need: null, page: lazy(() => import('@/features/settings/settings-page')) },
] as const

export function AppShell({ user, onLogout }: { user: User; onLogout: () => void }) {
  const path = usePath()
  const period = toUrl(timeOnly(fromUrl(useSearch())))
  const can = useCan()
  const visible = PAGES.filter((p) => p.need === null || can(p.need))
  // Settings has no permission, so `visible` always contains at least it. A page the
  // user may not see (e.g. a stale link) falls back to the first they can.
  const current = visible.find((p) => p.path === path) ?? visible[0] ?? PAGES[7]
  const links: PageLink[] = visible.map(({ path, name, icon, timed }) => ({ path, name, icon, url: timed ? path + period : path }))
  const [searching, setSearching] = useState(false)

  useEffect(() => {
    document.title = `${current.name} – Drix SIEM`
  }, [current])

  async function logout() {
    try {
      await api.logout()
    } catch (cause) {
      // Do not pretend: without an answer, the session may still be valid.
      if (!(cause instanceof ApiError && cause.status === 401)) {
        toast.error('Could not log out', { description: errorText(cause) })
        return
      }
    }
    onLogout()
  }
  return (
    <TooltipProvider>
      <SidebarProvider defaultOpen={!document.cookie.includes('sidebar_state=false')} style={{ '--sidebar-width': '14rem' } as CSSProperties}>
        <AppSidebar pages={links} path={current.path} username={user.username} onSearch={() => setSearching(true)} onLogout={logout} />
        <SidebarInset className="min-w-0">
          <div className="flex h-12 items-center justify-between border-b px-2 md:hidden">
            <SidebarTrigger className="size-9" />
            <span className="font-semibold tracking-tight">Drix SIEM</span>
            <Button variant="ghost" size="icon" className="size-9" aria-label="Search" onClick={() => setSearching(true)}>
              <SearchIcon aria-hidden />
            </Button>
          </div>
          <div className="mx-auto grid w-full max-w-[96rem] grid-cols-[minmax(0,1fr)] content-start gap-4 px-4 py-5 md:px-6">
            <Suspense fallback={<PageLoading title={current.name} />}>
              <current.page />
            </Suspense>
          </div>
        </SidebarInset>
        <CommandMenu open={searching} onOpenChange={setSearching} pages={links} onLogout={logout} />
        <Toaster position="bottom-right" />
      </SidebarProvider>
    </TooltipProvider>
  )
}

function PageLoading({ title }: { title: string }) {
  return (
    <>
      <PageHeader title={title} />
      <Skeleton className="h-40" />
      <Skeleton className="h-80" />
    </>
  )
}
