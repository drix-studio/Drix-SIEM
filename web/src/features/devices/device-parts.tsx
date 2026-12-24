import {
  CircleAlertIcon,
  KeyIcon,
  MoreVerticalIcon,
  ShieldOffIcon,
  Trash2Icon,
  WifiIcon,
  WifiOffIcon,
  XCircleIcon,
} from 'lucide-react'
import { type MouseEvent, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { type AgentCert, api, type Device, errorText } from '@/lib/api'
import { number } from '@/lib/format'

export function DeviceStatus({ device }: { device: Device }) {
  if (device.status === 'quiet') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-warning">
        <CircleAlertIcon aria-hidden className="size-3.5" /> Quiet
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-2 text-muted-foreground">
      <span aria-hidden className="size-2 rounded-full bg-success" /> Active
    </span>
  )
}

/** Events per hour as small bars; the hour that is going on now is last. */
export function Activity({ hourly }: { hourly: number[] }) {
  const most = Math.max(1, ...hourly)
  const total = hourly.reduce((a, b) => a + b, 0)
  return (
    <span className="flex items-center gap-2" title={`${number(total)} events in the last 24 hours`}>
      <span aria-hidden className="flex h-4 items-end gap-px">
        {hourly.map((count, i) => (
          <span
            key={i}
            className={count > 0 ? 'w-[3px] rounded-[1px] bg-bar' : 'h-px w-[3px] bg-border'}
            style={count > 0 ? { height: `${Math.max(2, Math.round((count / most) * 16))}px` } : undefined}
          />
        ))}
      </span>
      <span className="text-muted-foreground">{number(total)}</span>
    </span>
  )
}

/**
 * Row actions for an agent device: ask it to uninstall itself (which also revokes
 * its certificate), copy the device's uninstall key for the local `--uninstall`, or
 * just revoke. Needs the manage_devices permission, enforced by the API too.
 */
export function DeviceActions({ cert, onChange }: { cert: AgentCert; onChange: () => void }) {
  const [dialog, setDialog] = useState<null | 'uninstall' | 'revoke' | 'cancel' | 'isolate'>(null)
  const [busy, setBusy] = useState(false)
  const pending = cert.pending_command === 'uninstall'
  const isolated = cert.pending_command === 'isolate'
  const pendingKill = cert.pending_command === 'kill'

  const run = async (action: () => Promise<void>, ok: string) => {
    setBusy(true)
    try {
      await action()
      toast.success(ok)
      setDialog(null)
      onChange()
    } catch (e) {
      toast.error(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  const copyKey = async () => {
    if (!cert.uninstall_key) return
    try {
      await navigator.clipboard.writeText(cert.uninstall_key)
      toast.success('Uninstall key copied to the clipboard')
    } catch {
      toast.error(`Could not copy; the key is ${cert.uninstall_key}`)
    }
  }

  // The row opens the host's events on click; keep action clicks to themselves.
  const stop = (e: MouseEvent) => e.stopPropagation()

  return (
    <div onClick={stop}>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon" aria-label={`Actions for ${cert.name}`} onClick={stop}>
            <MoreVerticalIcon aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          {pending ? (
            <DropdownMenuItem onSelect={() => setDialog('cancel')}>
              <XCircleIcon aria-hidden /> Cancel pending uninstall
            </DropdownMenuItem>
          ) : (
            <DropdownMenuItem variant="destructive" onSelect={() => setDialog('uninstall')}>
              <Trash2Icon aria-hidden /> Uninstall agent…
            </DropdownMenuItem>
          )}
          {pendingKill && (
            <DropdownMenuItem onSelect={() => run(() => api.cancelAgentCommand(cert.serial), `Kill cancelled for ${cert.name}`)}>
              <XCircleIcon aria-hidden /> Cancel pending kill
            </DropdownMenuItem>
          )}
          {!cert.revoked && !pending && (
            <>
              <DropdownMenuSeparator />
              {isolated ? (
                <DropdownMenuItem
                  onSelect={() => run(() => api.unisolateAgent(cert.serial), `Network restored for ${cert.name}`)}
                >
                  <WifiIcon aria-hidden /> Restore network
                </DropdownMenuItem>
              ) : (
                <DropdownMenuItem variant="destructive" onSelect={() => setDialog('isolate')}>
                  <WifiOffIcon aria-hidden /> Isolate from network…
                </DropdownMenuItem>
              )}
            </>
          )}
          {cert.uninstall_key && (
            <DropdownMenuItem onSelect={copyKey}>
              <KeyIcon aria-hidden /> Copy uninstall key
            </DropdownMenuItem>
          )}
          {!cert.revoked && !pending && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onSelect={() => setDialog('revoke')}>
                <ShieldOffIcon aria-hidden /> Revoke certificate…
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <ConfirmDialog
        open={dialog === 'uninstall'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={`Uninstall the agent on ${cert.name}?`}
        description="The SIEM asks the agent to remove itself from that machine the next time it connects, and revokes its certificate so it cannot send logs meanwhile. Events it already sent stay in the SIEM. To reinstall later, add the device again."
        confirmLabel="Uninstall agent"
        destructive
        busy={busy}
        onConfirm={() => run(() => api.uninstallAgent(cert.serial), `Uninstall requested for ${cert.name}`)}
      />
      <ConfirmDialog
        open={dialog === 'revoke'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={`Revoke ${cert.name}'s certificate?`}
        description="The collector stops accepting this agent's logs. The agent stays installed on the machine but can no longer connect. Use Uninstall to also remove it from the machine."
        confirmLabel="Revoke"
        destructive
        busy={busy}
        onConfirm={() => run(() => api.revokeAgent(cert.serial), `${cert.name} revoked`)}
      />
      <ConfirmDialog
        open={dialog === 'isolate'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={`Isolate ${cert.name} from the network?`}
        description="The agent cuts this machine off the network, blocking all traffic except the SIEM itself (so it keeps reporting and can be told to reconnect). Use this to contain a compromised host. It lifts automatically after 30 minutes if not renewed, and you can restore it sooner from this menu."
        confirmLabel="Isolate host"
        destructive
        busy={busy}
        onConfirm={() => run(() => api.isolateAgent(cert.serial), `Isolation requested for ${cert.name}`)}
      />
      <ConfirmDialog
        open={dialog === 'cancel'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={`Cancel the uninstall for ${cert.name}?`}
        description="Removes the pending uninstall so the agent will not act on it when it next connects. The certificate stays revoked; add the device again to bring it back."
        confirmLabel="Cancel uninstall"
        busy={busy}
        onConfirm={() => run(() => api.cancelAgentCommand(cert.serial), `Uninstall cancelled for ${cert.name}`)}
      />
    </div>
  )
}
