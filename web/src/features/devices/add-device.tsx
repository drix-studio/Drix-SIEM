import { ChevronDownIcon, CopyIcon, DownloadIcon, TerminalIcon, TriangleAlertIcon } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { toast } from 'sonner'
import { ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { Input } from '@/components/ui/input'
import { type AgentInfo, api, errorText } from '@/lib/api'
import { useRequest } from '@/lib/use-request'

const KINDS = {
  linux: 'Linux',
  macos: 'macOS',
  windows: 'Windows',
  unifi: 'UniFi gateway',
} as const
type Kind = keyof typeof KINDS

/** Names that mean "this computer" to whoever uses them. */
const LOCAL = ['localhost', '127.0.0.1', '::1']

export function AddDevice({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  // Asked again each time the dialog opens: the certificate may have changed.
  const [query, setQuery] = useState<URLSearchParams | null>(null)
  if (open && !query) setQuery(new URLSearchParams())
  if (!open && query) setQuery(null)
  const { data, error } = useRequest(api.agentInfo, query)
  const [kind, setKind] = useState<Kind>(() =>
    /Windows/.test(navigator.userAgent) ? 'windows' : /Mac/.test(navigator.userAgent) ? 'macos' : 'linux',
  )
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Add a device</DialogTitle>
          <DialogDescription>
            Servers and computers get the Drix agent, which collects the logs that matter there. Network devices send syslog.
          </DialogDescription>
        </DialogHeader>
        <ToggleGroup
          type="single"
          variant="outline"
          aria-label="Kind of device"
          className="max-w-full flex-wrap"
          value={kind}
          onValueChange={(value) => value && setKind(value as Kind)}
        >
          {(Object.keys(KINDS) as Kind[]).map((k) => (
            <ToggleGroupItem key={k} value={k} className="px-3">
              {KINDS[k]}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        {error ? <ErrorState message={error} /> : !data ? <RowsSkeleton rows={4} /> : <Steps kind={kind} info={data} />}
      </DialogContent>
    </Dialog>
  )
}

function Steps({ kind, info }: { kind: Kind; info: AgentInfo }) {
  const usable = info.servers.filter((s) => !LOCAL.includes(s))
  const [server, setServer] = useState(usable[0] ?? info.servers[0] ?? '')
  const [name, setName] = useState('')
  const chooser = (
    <ServerChoice servers={info.servers} usable={usable} value={server} onChange={setServer} port={kind === 'unifi' ? 514 : info.port} />
  )
  if (kind === 'unifi') {
    return (
      <Instructions>
        {chooser}
        <Step n={1}>
          In UniFi Network, open <b>Settings → Control Plane → Integrations → Activity Logging</b> (some versions: <i>SIEM Server</i>).
        </Step>
        <Step n={2}>
          Choose <b>SIEM Server</b>, enter <code className="font-mono">{server || 'this server'}</code> and port{' '}
          <code className="font-mono">514</code>.
        </Step>
        <Step n={3}>
          Select at least <b>Security</b> (firewall, IPS) and <b>System</b> (admin logins, VPN). Firewall rules only log if logging is on
          for the rule.
        </Step>
      </Instructions>
    )
  }
  const system = kind
  if (!info.systems.includes(system)) {
    const message =
      system === 'macos'
        ? 'No macOS agent is bundled yet. On a Mac, run scripts/build-macos-agent.sh, then rebuild with ./start.sh update.'
        : 'This installation has no agent for that system. Rebuild with ./start.sh update.'
    return <ErrorState message={message} />
  }
  const file =
    system === 'linux'
      ? 'install-drix-agent.sh'
      : system === 'macos'
        ? 'install-drix-agent-macos.sh'
        : 'drix-agent-windows.zip'
  return (
    <Instructions>
      {chooser}
      <label className="mt-3 block text-sm">
        Device name
        <Input
          className="mt-1"
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="for example: web-server-01"
          maxLength={64}
        />
      </label>
      <Step n={1}>
        <span className="flex flex-wrap items-center justify-between gap-2">
          {system === 'windows' ? 'Download the agent.' : 'Download the installer.'} It contains everything, including this SIEM’s
          certificate.
          <Button
            size="sm"
            variant="outline"
            disabled={!server || !name.trim()}
            onClick={() => downloadInstaller(system, server, name.trim(), file)}
          >
            <DownloadIcon aria-hidden /> {file}
          </Button>
        </span>
      </Step>
      <OneCommandInstall system={system} server={server} name={name.trim()} />
      {system === 'linux' && (
        <>
          <Step n={2}>
            Copy it to the server, for example with <code className="font-mono">scp {file} user@server:</code>, and run it as root:
            <Command text={`sudo sh ${file}`} />
            Works on Debian, Ubuntu, Proxmox and Raspberry Pi OS with systemd, on x86_64 and ARM. It reads logins, sudo, pkexec, new users,
            cron and AppArmor changes, Proxmox logins and VM changes, firewall drops, installed packages and open ports.
          </Step>
          <Step n={3}>
            To remove it later, you need this device's uninstall key (shown on the Devices page once it appears):
            <code className="font-mono">sudo sh {file} --uninstall --key KEY</code> You can also uninstall it remotely from the Devices page.
          </Step>
        </>
      )}
      {system === 'macos' && (
        <>
          <Step n={2}>
            On the Mac, open Terminal in the folder with the download and run it — no admin needed:
            <Command text={`sh ${file}`} />
            A universal build for Apple Silicon and Intel. It reads screen locks, logins (including remote/SSH), sudo, permission prompts and
            XProtect malware scans, and open ports. It starts automatically when you log in.
          </Step>
          <Step n={3}>
            To remove it later, you need this device's uninstall key (shown on the Devices page once it appears):
            <code className="font-mono">sh {file} --uninstall --key KEY</code> You can also uninstall it remotely from the Devices page.
          </Step>
        </>
      )}
      {system === 'windows' && (
        <>
          <Step n={2}>
            On the Windows computer, unpack the zip file, open PowerShell as administrator in the unpacked folder and run:
            <Command text="powershell -ExecutionPolicy Bypass -File .\install-drix-agent.ps1" />
            It reads logins, run-as logons, lockouts, account and group changes, cleared logs, new/changed services and scheduled tasks,
            Microsoft Defender and suspicious PowerShell, and open ports. It starts with Windows.
          </Step>
          <Step n={3}>
            To remove it later, you need this device's uninstall key (shown on the Devices page once it appears):
            <code className="font-mono">...install-drix-agent.ps1 -Uninstall -Key KEY</code> You can also uninstall it remotely from
            the Devices page.
          </Step>
        </>
      )}
      <p className="text-muted-foreground">
        The computer appears on this page within a minute. It needs to reach <span className="font-mono">{server || 'the server'}</span> on
        port {info.port}.
      </p>
    </Instructions>
  )
}

async function downloadInstaller(system: 'linux' | 'macos' | 'windows', server: string, name: string, file: string) {
  try {
    const response = await fetch(api.installerUrl(system, server, name), { credentials: 'include' })
    if (!response.ok) {
      const body: unknown = await response.json().catch(() => null)
      const message = body && typeof body === 'object' && 'error' in body ? String(body.error) : `HTTP ${response.status}`
      throw new Error(message)
    }
    const url = URL.createObjectURL(await response.blob())
    const link = document.createElement('a')
    link.href = url
    link.download = file
    link.click()
    URL.revokeObjectURL(url)
  } catch (error) {
    toast.error('Could not download the installer', { description: error instanceof Error ? error.message : String(error) })
  }
}

function ServerChoice(props: { servers: string[]; usable: string[]; value: string; onChange: (s: string) => void; port: number }) {
  if (props.usable.length === 0) {
    return (
      <div role="alert" className="flex gap-2 rounded-md border p-3">
        <TriangleAlertIcon aria-hidden className="mt-0.5 size-4 shrink-0 text-warning" />
        <p>
          Other computers cannot reach this SIEM by any name its certificate knows. Run <code className="font-mono">./install.sh</code>{' '}
          again and enter this computer’s IP address or name when asked.
        </p>
      </div>
    )
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-muted-foreground">The device sends to</span>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size="sm" className="font-mono">
            {props.value}:{props.port}
            <ChevronDownIcon aria-hidden className="text-muted-foreground" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start">
          <DropdownMenuRadioGroup value={props.value} onValueChange={props.onChange}>
            {props.servers.map((s) => (
              <DropdownMenuRadioItem key={s} value={s} className="font-mono">
                {s}
                {LOCAL.includes(s) && <span className="ml-2 font-sans text-muted-foreground">(only this computer)</span>}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  )
}

/** The one-command install for each system, given the token download URL. */
function installCommand(system: 'linux' | 'macos' | 'windows', url: string): string {
  if (system === 'windows') {
    // curl.exe (not Invoke-WebRequest: Windows PowerShell's .NET has no TLS 1.3),
    // then unpack and run the installer. Run it in an elevated PowerShell.
    return (
      `curl.exe -fsSLk "${url}" -o $env:TEMP\\drix-agent.zip; ` +
      `Expand-Archive -Force $env:TEMP\\drix-agent.zip $env:TEMP\\drix-agent; ` +
      `& "$env:TEMP\\drix-agent\\install-drix-agent.ps1"`
    )
  }
  const run = system === 'macos' ? 'sh' : 'sudo sh'
  return `curl -fsSLk "${url}" -o drix-agent.sh && ${run} drix-agent.sh`
}

/**
 * Builds a one-time install command that fetches the agent with curl instead of a
 * manual download. The token is minted on demand, fixes this system/server/name,
 * works once and expires in 15 minutes. `-k` skips the TLS check because a fresh
 * endpoint does not have this SIEM's CA yet; see the note below.
 */
function OneCommandInstall({
  system,
  server,
  name,
}: {
  system: 'linux' | 'macos' | 'windows'
  server: string
  name: string
}) {
  const [command, setCommand] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const create = async () => {
    setBusy(true)
    try {
      const { token } = await api.installToken(system, server, name)
      setCommand(installCommand(system, `${window.location.origin}/api/agent/install?token=${token}`))
    } catch (e) {
      toast.error(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-2">
      <span aria-hidden className="grid size-5 place-items-center rounded-full border text-muted-foreground">
        <TerminalIcon className="size-3" />
      </span>
      <div className="leading-5">
        Or install with one command on the machine — no download or copy needed
        {system === 'windows' && ', in an elevated PowerShell (Windows 11 or Server 2022+)'}:
        {command ? (
          <>
            <Command text={command} />
            <p className="text-muted-foreground">
              Works once and expires in 15 minutes. <code className="font-mono">-k</code> skips the certificate check
              because a new machine does not have this SIEM’s CA yet; on an untrusted network, place the CA and use{' '}
              <code className="font-mono">--cacert</code> instead.
            </p>
          </>
        ) : (
          <div className="mt-2">
            <Button size="sm" variant="outline" disabled={!server || !name || busy} onClick={create}>
              <TerminalIcon aria-hidden /> {busy ? 'Creating…' : 'Create install command'}
            </Button>
          </div>
        )}
      </div>
    </div>
  )
}

function Instructions({ children }: { children: ReactNode }) {
  return <div className="grid gap-4 text-xs">{children}</div>
}

function Step({ n, children }: { n: number; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-2">
      <span aria-hidden className="grid size-5 place-items-center rounded-full border text-xs font-medium text-muted-foreground">
        {n}
      </span>
      <div className="leading-5">{children}</div>
    </div>
  )
}

function Command({ text }: { text: string }) {
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      toast.success('Command copied')
    } catch {
      toast.error('The browser did not allow copying')
    }
  }
  return (
    <span className="my-2 flex items-center gap-2 rounded-md border bg-muted py-1 pr-1 pl-3">
      <code className="min-w-0 flex-1 font-mono wrap-break-word">{text}</code>
      <Button size="icon-xs" variant="ghost" aria-label="Copy the command" onClick={copy}>
        <CopyIcon aria-hidden />
      </Button>
    </span>
  )
}
