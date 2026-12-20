import { ArrowRight, GlobeIcon, Minus, Plus, RotateCcw, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { RangePicker } from '@/components/range-picker'
import { EmptyState, ErrorState } from '@/components/states'
import DotGlobe, { type DotGlobeApi, type Pin } from '@/features/map/dot-globe'
import { api } from '@/lib/api'
import { countryCentroid, countryName, distanceKm, flagOf } from '@/lib/country-centroids'
import { type Filters, timeOnly, toUrl } from '@/lib/filters'
import { number } from '@/lib/format'
import { navigate } from '@/lib/router'
import { useQuery } from '@/lib/use-query'
import { useRequest } from '@/lib/use-request'

// Where every arc lands: the defended network's own rough location. It only
// affects the picture; change it to your site's latitude and longitude.
const HOME = { label: 'This network', lat: 55.68, lng: 12.57 }
// DotGlobe draws at most 24 arcs from the hub, so keep the busiest 23 countries.
const MAX_COUNTRIES = 23

// The globe runs in WebGL and needs concrete colours, not var(--token): read the
// live design-token values off the page so it follows the light / dark theme.
interface Look {
  dot: string
  ocean: string
  glow: string
  attack: string
  label: string
}
const FALLBACK: Look = { dot: '#7d7d87', ocean: '#1c1c1f', glow: '#6ea3f7', attack: '#e5203f', label: '#ededef' }

function readLook(el: Element): Look {
  const cs = getComputedStyle(el)
  const v = (name: string, fb: string) => cs.getPropertyValue(name).trim() || fb
  return {
    dot: v('--bar', FALLBACK.dot),
    ocean: v('--card', FALLBACK.ocean),
    glow: v('--accent-strong', FALLBACK.glow),
    attack: v('--critical', FALLBACK.attack),
    label: v('--foreground', FALLBACK.label),
  }
}

function useThemeLook(ref: React.RefObject<HTMLElement | null>): Look {
  const [look, setLook] = useState<Look>(FALLBACK)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const update = () => setLook(readLook(el))
    update()
    // re-read when the theme flips (the .dark class toggles on <html>)
    const mo = new MutationObserver(update)
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
    return () => mo.disconnect()
  }, [ref])
  return look
}

interface Located {
  country: string
  events: number
  high: number
  name: string
  at: { lat: number; lng: number }
}

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="min-w-0">
      <div className="text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted-foreground">{label}</div>
      <div className="mt-0.5 truncate font-mono text-[17px] font-semibold tabular-nums text-foreground">{value}</div>
      {sub && <div className="truncate text-[11px] text-muted-foreground">{sub}</div>}
    </div>
  )
}

export default function AttackMapPage() {
  const { filters, query, problem, refresh } = useQuery(timeOnly)
  const geo = useRequest(api.geo, query)
  const go = (change: Partial<Filters>) => navigate(`/map${toUrl({ ...filters, ...change })}`)

  const ref = useRef<HTMLDivElement | null>(null)
  const globeApi = useRef<DotGlobeApi | null>(null)
  const look = useThemeLook(ref)
  const [sel, setSel] = useState<string | null>(null)

  // Place each country at its centroid, busiest first; drop the ones we can't place.
  const { located, pins, unplaced, total } = useMemo(() => {
    const rows = [...(geo.data?.countries ?? [])].sort((a, b) => b.events - a.events)
    const located: Located[] = []
    const pins: Pin[] = [HOME]
    let unplaced = 0
    const top = rows[0]?.events || 1
    for (const c of rows) {
      const at = countryCentroid(c.country)
      if (!at) {
        unplaced += 1
        continue
      }
      if (located.length >= MAX_COUNTRIES) continue
      const onHub = Math.abs(at.lat - HOME.lat) < 1 && Math.abs(at.lng - HOME.lng) < 1
      // arc thickness follows the share of events (square root, so small ones stay visible)
      pins.push({ label: onHub ? '' : countryName(c.country), ...at, weight: Math.sqrt(c.events / top) })
      located.push({ country: c.country, events: c.events, high: c.high, name: countryName(c.country), at })
    }
    const total = rows.reduce((n, c) => n + c.events, 0)
    return { located, pins, unplaced, total }
  }, [geo.data])

  const idx = sel ? located.findIndex((c) => c.country === sel) : -1
  const cur = idx >= 0 ? located[idx] : null
  // a selection that has dropped out of the data (new window) is cleared
  useEffect(() => {
    if (sel && idx < 0 && located.length) setSel(null)
  }, [sel, idx, located.length])

  const select = (cc: string | null) => {
    setSel((prev) => (prev === cc ? null : cc))
  }
  const names = located.map((c) => c.name).join(', ')
  const share = cur && total ? cur.events / total : 0
  const km = cur ? Math.round(distanceKm(cur.at, HOME) / 10) * 10 : 0

  const error = problem || geo.error
  const loading = !geo.data && !error
  const noData = geo.data && (located.length === 0 || total === 0)
  const iconBtn =
    'inline-flex h-7 w-7 items-center justify-center rounded-md border bg-card text-muted-foreground shadow-sm transition-colors hover:border-input hover:text-foreground disabled:opacity-40'

  return (
    <>
      <PageHeader title="Attack map">
        <RangePicker
          key={`${filters.range}${filters.from}${filters.to}`}
          value={filters}
          loading={loading}
          onChange={go}
          onRefresh={refresh}
        />
      </PageHeader>
      {error ? (
        <ErrorState message={error} onRetry={problem ? undefined : refresh} />
      ) : geo.data && !geo.data.available ? (
        <Panel>
          <EmptyState icon={GlobeIcon} title="The map needs country data">
            Turn on threat intelligence so the SIEM can place addresses on the map. Run
            <code className="mx-1 font-mono">./install.sh</code> and enable the downloads, or set
            <code className="mx-1 font-mono">[intel] enabled = true</code>.
          </EmptyState>
        </Panel>
      ) : (
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_17rem]">
          <div className="grid content-start gap-4">
            <Panel className="overflow-hidden">
              <div ref={ref} className="relative bg-[color:var(--card)]">
              {/* Full-width band. The globe's canvas is a full-width square,
                  centred, so the globe reaches both side edges; the band's
                  height is capped (shorter than the width) so the detail panel
                  below stays on screen. The square overflows the band top and
                  bottom, where only faint outer glow sits, and `size` lets the
                  sphere's glow fade out over the card rather than hard-clip. */}
              <div className="relative h-[clamp(20rem,74.5svh,54.5rem)] w-full overflow-hidden">
                {!loading && !noData && (
                  <div className="absolute inset-x-0 top-1/2 aspect-square -translate-y-1/2">
                    <div className="absolute inset-[-25%]">
                    <DotGlobe
                      pins={pins}
                      selected={idx >= 0 ? idx + 1 : -1}
                      onSelect={(i) => select(located[i - 1]?.country ?? null)}
                      apiRef={globeApi}
                      arcs={{ mode: located.length > 0 ? 'hub' : 'off', color: look.attack, speed: 45 }}
                      markers={{ color: look.attack, labelColor: look.label, size: 110, pulse: true, labels: true }}
                      globe={{
                        dotColor: look.dot,
                        oceanColor: look.ocean,
                        oceanOpacity: 92,
                        glowColor: look.glow,
                        glow: 45,
                        size: 50,
                        density: 55,
                        dotSize: 55,
                      }}
                      motion={{ autoRotate: true, speed: 6, drag: true, startLng: HOME.lng, tilt: 24 }}
                      background={{ transparent: true }}
                      label={located.length ? `Attack origins: ${names}` : 'No geolocated attack sources'}
                      style={{ width: '100%', height: '100%' }}
                    />
                    </div>
                  </div>
                )}
                {loading && (
                  <div className="absolute inset-0 grid place-items-center text-sm text-muted-foreground">
                    Loading the map…
                  </div>
                )}
                {noData && (
                  <div className="absolute inset-0 grid place-items-center p-6 text-center">
                    <div className="max-w-xs">
                      <GlobeIcon className="mx-auto mb-3 size-7 text-muted-foreground/60" aria-hidden />
                      <div className="text-sm font-medium text-foreground">No public sources in this window</div>
                      <p className="mt-1.5 text-[12.5px] leading-relaxed text-muted-foreground">
                        The map only places addresses on the public internet. Traffic from inside the network
                        (private and link-local addresses) has no location, so it isn't shown. Try a longer time
                        range to see external sources.
                      </p>
                    </div>
                  </div>
                )}
              </div>

              {!loading && !noData && (
                <div className="relative z-10 flex items-center justify-between gap-3 px-4 pb-3">
                  <p className="min-w-0 text-[11.5px] text-muted-foreground">
                    Click a country · drag to turn · pinch or{' '}
                    <span className="whitespace-nowrap">Ctrl/⌘ + scroll</span> to zoom
                  </p>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      className={iconBtn}
                      onClick={() => globeApi.current?.zoomBy(1 / 1.5)}
                      aria-label="Zoom out"
                      title="Zoom out"
                    >
                      <Minus className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      className={iconBtn}
                      onClick={() => globeApi.current?.zoomBy(1.5)}
                      aria-label="Zoom in"
                      title="Zoom in"
                    >
                      <Plus className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      className={iconBtn}
                      onClick={() => {
                        setSel(null)
                        globeApi.current?.reset()
                      }}
                      aria-label="Reset view"
                      title="Reset view"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              )}
              </div>
            </Panel>

            {/* The detail card is its own panel below the globe, so the glow —
                which bleeds to the globe panel's edges — never spills into it.
                A fixed min height keeps picking a country from shifting things. */}
            {!loading && !noData && (
              <Panel>
                <div className="min-h-[128px] p-4" aria-live="polite">
                {cur ? (
                  <div>
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="truncate text-[15px] font-semibold text-foreground">
                          <span className="mr-2">{flagOf(cur.country)}</span>
                          {cur.name}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 text-[11.5px] text-muted-foreground">
                          {cur.name} <ArrowRight className="h-3 w-3" /> {HOME.label}
                          {km > 50 && <span className="opacity-70">· {number(km)} km link</span>}
                        </div>
                      </div>
                      <button
                        type="button"
                        className={iconBtn}
                        onClick={() => setSel(null)}
                        aria-label="Clear selection"
                        title="Clear (Esc)"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-4">
                      <Stat
                        label="Events"
                        value={number(cur.events)}
                        sub={`${(share * 100).toFixed(share < 0.1 ? 1 : 0)}% of located`}
                      />
                      <Stat
                        label="High / critical"
                        value={number(cur.high)}
                        sub={cur.high ? 'need attention' : 'none'}
                      />
                      <Stat label="Rank" value={`#${idx + 1}`} sub={`of ${located.length} countries`} />
                      <Stat label="Distance" value={km > 50 ? `${number(km)} km` : '—'} sub="great-circle link" />
                    </div>
                    <div
                      className="mt-3 h-1.5 rounded-full bg-muted"
                      title={`${(share * 100).toFixed(1)}% of the located events`}
                    >
                      <div
                        className="h-full rounded-full"
                        style={{ width: `${Math.max(1.5, share * 100)}%`, background: look.attack }}
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        navigate(`/events${toUrl({ ...timeOnly(filters), country: cur.country })}`)
                      }
                      className="mt-3 inline-flex items-center gap-1.5 text-[12.5px] font-medium text-muted-foreground transition-colors hover:text-foreground"
                    >
                      Show the {number(cur.events)} events from {cur.name} <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ) : (
                  <div className="flex h-full min-h-[96px] flex-col items-center justify-center text-center">
                    <div className="text-[13px] font-medium text-foreground">Pick a country to zoom in on its link</div>
                    <div className="mt-1 text-[11.5px] text-muted-foreground">
                      {number(located.length)} countr{located.length === 1 ? 'y' : 'ies'} on the map · the thicker the
                      link, the more it sent
                      {unplaced > 0 && ` · ${number(unplaced)} could not be placed`}
                    </div>
                  </div>
                )}
                </div>
              </Panel>
            )}
          </div>

          <Panel>
            <div className="flex h-11 items-center justify-between border-b px-4 text-xs text-muted-foreground">
              <span>
                <span className="font-medium text-foreground">{number(located.length)}</span> countries
              </span>
              <span>
                <span className="font-medium text-foreground">{number(total)}</span> events
              </span>
            </div>
            <ol className="divide-y">
              {located.map((c) => (
                <li key={c.country}>
                  <button
                    type="button"
                    className={`flex w-full items-center justify-between gap-3 px-4 py-2 text-left text-xs hover:bg-muted/50 ${
                      c.country === sel ? 'bg-muted/60' : ''
                    }`}
                    onClick={() => select(c.country)}
                    title={`Focus ${c.name} on the globe`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span
                        aria-hidden
                        className={`size-2 shrink-0 rounded-full ${c.high > 0 ? 'bg-destructive' : 'bg-warning'}`}
                      />
                      <span className="truncate">
                        <span className="mr-1.5">{flagOf(c.country)}</span>
                        {c.name}
                      </span>
                    </span>
                    <span className="shrink-0 tabular-nums text-muted-foreground">{number(c.events)}</span>
                  </button>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      )}
    </>
  )
}
