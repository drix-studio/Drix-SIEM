import { MonitorIcon, MoonIcon, SunIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { setTheme, THEMES, type Theme, useTheme } from '@/lib/theme'
import { useCan } from '@/lib/auth'
import { IntelSources } from './intel-sources'
import { PasswordForm } from './password-form'
import { Sessions } from './sessions'

export default function SettingsPage() {
  const canDevices = useCan()('view_devices')
  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid max-w-4xl gap-8 pt-2">
        <Section title="Appearance" text="Saved in this browser only.">
          <Panel className="p-4">
            <ThemeChoice />
          </Panel>
        </Section>
        <Section title="Password" text="Changing it ends your sessions on other devices.">
          <Panel className="p-4">
            <PasswordForm />
          </Panel>
        </Section>
        <Section title="Sessions" text="Where you are logged in. A session ends after an hour without use, or after 12 hours.">
          <Sessions />
        </Section>
        {canDevices && (
          <Section
            title="Threat intelligence"
            text="Public data that tells where addresses are and which are known to be bad. Updated automatically; shown on events and used by the detection rules."
          >
            <IntelSources />
          </Section>
        )}
      </div>
    </>
  )
}

function Section({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <section className="grid grid-cols-[minmax(0,1fr)] gap-x-8 gap-y-3 lg:grid-cols-[15rem_minmax(0,1fr)]">
      <div>
        <h2 className="font-medium">{title}</h2>
        <p className="mt-1 text-xs text-muted-foreground">{text}</p>
      </div>
      {children}
    </section>
  )
}

const THEME_OPTIONS: Record<Theme, { name: string; icon: typeof SunIcon }> = {
  system: { name: 'System', icon: MonitorIcon },
  light: { name: 'Light', icon: SunIcon },
  dark: { name: 'Dark', icon: MoonIcon },
}

function ThemeChoice() {
  const theme = useTheme()
  return (
    <ToggleGroup
      type="single"
      variant="outline"
      aria-label="Theme"
      className="max-w-full flex-wrap"
      value={theme}
      // An empty value means the active option was clicked again.
      onValueChange={(value) => value && setTheme(value as Theme)}
    >
      {THEMES.map((value) => {
        const { name, icon: Icon } = THEME_OPTIONS[value]
        return (
          <ToggleGroupItem key={value} value={value} className="gap-2 px-3">
            <Icon aria-hidden /> {name}
          </ToggleGroupItem>
        )
      })}
    </ToggleGroup>
  )
}
