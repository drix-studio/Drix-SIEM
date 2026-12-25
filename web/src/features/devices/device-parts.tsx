import {
  ArrowUpCircleIcon,
  CircleAlertIcon,
  InfoIcon,
  KeyIcon,
  Loader2Icon,
  MoreVerticalIcon,
  PackageXIcon,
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { type AgentCert, api, type Device, errorText } from '@/lib/api'
import { full, number } from '@/lib/format'

export function DeviceStatus({ device, cert }: { device: Device; cert?: AgentCert }) {
  // An agent's lifecycle, when it has one, takes over the status cell; everything else
  // falls back to whether logs are still arriving.
  if (cert?.status === 'uninstalled') {
    return (
      <span className="inline-flex items-center gap-1.5 text-muted-foreground">
        <PackageXIcon aria-hidden className="size-3.5" /> Uninstalled
      </span>
    )
  }
  if (cert?.status === 'uninstalling') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-warning">
        <Loader2Icon aria-hidden className="size-3.5 animate-spin" /> Uninstalling
      </span>
    )
  }
  if (cert?.status === 'revoked') {
    return (
      <span className="inline-flex items-center gap-1.5 text-muted-foreground">
        <ShieldOffIcon aria-hidden className="size-3.5" /> Revoked
      </span>
    )
  }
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
export function DeviceActions({
  cert,
  updateAvailable = false,
  onChange,
}: {
  cert: AgentCert
  updateAvailable?: boolean
  onChange: () => void
}) {
  const [dialog, setDialog] = useState<null | 'uninstall' | 'revoke' | 'cancel' | 'isolate' | 'details' | 'update'>(
    null,
  )
  const [busy, setBusy] = useState(false)
  const [reason, setReason] = useState('')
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
          {updateAvailable && cert.status === 'active' && (
            <DropdownMenuItem onSelect={() => setDialog('update')}>
              <ArrowUpCircleIcon aria-hidden /> Update agent…
            </DropdownMenuItem>
          )}
          {cert.status === 'active' && (
            <DropdownMenuItem
              variant="destructive"
              onSelect={() => {
                setReason('')
                setDialog('uninstall')
              }}
            >
              <Trash2Icon aria-hidden /> Uninstall agent…
            </DropdownMenuItem>
          )}
          {pending && (
            <DropdownMenuItem onSelect={() => setDialog('cancel')}>
              <XCircleIcon aria-hidden /> Cancel pending uninstall
            </DropdownMenuItem>
          )}
          {cert.uninstall_requested_at && (
            <DropdownMenuItem onSelect={() => setDialog('details')}>
              <InfoIcon aria-hidden /> Uninstall details…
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
      <Dialog open={dialog === 'uninstall'} onOpenChange={(o) => !o && setDialog(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Uninstall the agent on {cert.name}?</DialogTitle>
            <DialogDescription>
              The SIEM asks the agent to remove itself from that machine the next time it connects, and revokes its
              certificate so it cannot send logs meanwhile. The agent reports back when it is done, and the device shows
              as uninstalled. Events it already sent stay in the SIEM. To reinstall later, add the device again.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-2">
            <Label htmlFor="uninstall-reason">Reason (optional, shown on the device afterwards)</Label>
            <Textarea
              id="uninstall-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={500}
              rows={3}
              placeholder="e.g. decommissioned, reinstalling, replaced hardware"
            />
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" disabled={busy} onClick={() => setDialog(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy}
              onClick={() => run(() => api.uninstallAgent(cert.serial, reason.trim()), `Uninstall requested for ${cert.name}`)}
            >
              {busy ? 'Working…' : 'Uninstall agent'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={dialog === 'details'} onOpenChange={(o) => !o && setDialog(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Uninstall of {cert.name}</DialogTitle>
            <DialogDescription>
              {cert.status === 'uninstalled'
                ? 'The agent confirmed it removed itself from the machine.'
                : 'Requested — waiting for the agent to connect and confirm.'}
            </DialogDescription>
          </DialogHeader>
          <dl className="grid grid-cols-[6rem_1fr] gap-x-4 gap-y-2.5 text-sm">
            <dt className="text-muted-foreground">Reason</dt>
            <dd>{cert.uninstall_reason?.trim() || <span className="text-muted-foreground">None given</span>}</dd>
            <dt className="text-muted-foreground">Requested by</dt>
            <dd>{cert.uninstall_requested_by ?? '—'}</dd>
            <dt className="text-muted-foreground">Requested</dt>
            <dd>{cert.uninstall_requested_at ? full(cert.uninstall_requested_at) : '—'}</dd>
            <dt className="text-muted-foreground">Confirmed</dt>
            <dd>
              {cert.uninstall_confirmed_at ? (
                full(cert.uninstall_confirmed_at)
              ) : (
                <span className="text-muted-foreground">Not yet</span>
              )}
            </dd>
          </dl>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setDialog(null)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <ConfirmDialog
        open={dialog === 'update'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={`Update the agent on ${cert.name}?`}
        description="The SIEM sends the latest signed agent build down to this machine; the agent checks the signature, replaces its own binary and restarts. It keeps running the current build until the new one is verified, and reports back when it has updated."
        confirmLabel="Update agent"
        busy={busy}
        onConfirm={() => run(() => api.updateAgent(cert.serial), `Update sent to ${cert.name}`)}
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
