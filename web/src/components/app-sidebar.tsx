import { LogOutIcon, type LucideIcon, SearchIcon } from 'lucide-react'
import { Logo } from '@/components/logo'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from '@/components/ui/sidebar'
import { link } from '@/lib/router'

export interface PageLink {
  name: string
  icon: LucideIcon
  path: string
  /** With the chosen period, so that it follows you from page to page. */
  url: string
}

interface Props {
  pages: PageLink[]
  path: string
  username: string
  onSearch: () => void
  onLogout: () => void
}

const shortcut = /Mac|iPhone|iPad/.test(navigator.userAgent) ? '⌘K' : 'Ctrl K'

export function AppSidebar({ pages, path, username, onSearch, onLogout }: Props) {
  const { setOpenMobile } = useSidebar()
  const close = () => setOpenMobile(false)
  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <div className="flex h-8 items-center gap-2 overflow-hidden px-2 whitespace-nowrap group-data-[collapsible=icon]:px-1.5">
          <Logo className="size-5 shrink-0" />
          <span className="font-semibold tracking-tight group-data-[collapsible=icon]:hidden">Drix SIEM</span>
        </div>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarMenu className="gap-0.5">
            <SidebarMenuItem className="mb-2">
              <SidebarMenuButton
                variant="outline"
                tooltip="Search"
                className="text-muted-foreground"
                onClick={() => {
                  close()
                  onSearch()
                }}
              >
                <SearchIcon aria-hidden />
                <span className="flex-1">Search</span>
                <kbd className="font-sans text-xs group-data-[collapsible=icon]:hidden">{shortcut}</kbd>
              </SidebarMenuButton>
            </SidebarMenuItem>
            {pages.map(({ name, icon: Icon, path: target, url }) => {
              const { href, onClick } = link(url)
              return (
                <SidebarMenuItem key={name}>
                  <SidebarMenuButton asChild tooltip={name} isActive={path === target}>
                    <a
                      href={href}
                      aria-current={path === target ? 'page' : undefined}
                      onClick={(event) => {
                        close()
                        onClick(event)
                      }}
                    >
                      <Icon aria-hidden />
                      <span>{name}</span>
                    </a>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              )
            })}
          </SidebarMenu>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter className="border-t">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton tooltip={`Log out ${username}`} aria-label={`Log out ${username}`} onClick={onLogout}>
              <LogOutIcon aria-hidden />
              <span className="flex-1 truncate">{username}</span>
              <span className="text-xs text-muted-foreground group-data-[collapsible=icon]:hidden">Log out</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  )
}
