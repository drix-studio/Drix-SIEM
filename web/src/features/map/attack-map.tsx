import { GlobeIcon } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import Globe, { type GlobeMethods } from 'react-globe.gl'
import * as THREE from 'three'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { RangePicker } from '@/components/range-picker'
import { EmptyState, ErrorState } from '@/components/states'
import { api } from '@/lib/api'
import { place } from '@/lib/countries'
import { type Filters, timeOnly, toUrl } from '@/lib/filters'
import { number } from '@/lib/format'
import { navigate } from '@/lib/router'
import { useQuery } from '@/lib/use-query'
import { useRequest } from '@/lib/use-request'

// Where the attack arcs converge: the defended network's own location. It only
// affects the picture; change it to your site's rough latitude and longitude.
const HOME = { lat: 55.68, lng: 12.57, name: 'This network' }

// A dark ocean-blue sphere, so the glowing arcs and points stand out without needing
// an external map texture (the SIEM stays self-contained and works offline).
const GLOBE_MATERIAL = new THREE.MeshPhongMaterial({ color: '#0d1b2a', emissive: '#060d16', shininess: 6 })

interface Located {
  country: string
  events: number
  high: number
  lat: number
  lng: number
  name: string
}

export default function AttackMapPage() {
  const { filters, query, problem, refresh } = useQuery(timeOnly)
  const geo = useRequest(api.geo, query)
  const go = (change: Partial<Filters>) => navigate(`/map${toUrl({ ...filters, ...change })}`)

  const located = useMemo<Located[]>(() => {
    const rows = geo.data?.countries ?? []
    return rows.flatMap((c) => {
      const p = place(c.country)
      return p ? [{ ...c, lat: p.lat, lng: p.lng, name: p.name }] : []
    })
  }, [geo.data])

  const total = located.reduce((sum, c) => sum + c.events, 0)
  const max = located.reduce((m, c) => Math.max(m, c.events), 1)

  const points = useMemo(
    () => [
      { lat: HOME.lat, lng: HOME.lng, size: 0.8, color: '#4ade80', label: HOME.name, home: true },
      ...located.map((c) => ({
        lat: c.lat,
        lng: c.lng,
        // Area roughly proportional to the count, on a log scale so a few huge
        // sources do not dwarf everything else.
        size: 0.25 + (Math.log1p(c.events) / Math.log1p(max)) * 0.9,
        color: c.high > 0 ? '#f87171' : '#fbbf24',
        label: `${c.name}: ${number(c.events)} events${c.high ? ` (${number(c.high)} high)` : ''}`,
        home: false,
      })),
    ],
    [located, max],
  )

  const arcs = useMemo(
    () =>
      located.map((c) => ({
        startLat: c.lat,
        startLng: c.lng,
        endLat: HOME.lat,
        endLng: HOME.lng,
        // Red when any event from here was high/critical, amber otherwise.
        color: c.high > 0 ? ['#ef4444', '#fca5a5'] : ['#f59e0b', '#fcd34d'],
        stroke: 0.3 + (Math.log1p(c.events) / Math.log1p(max)) * 0.7,
      })),
    [located, max],
  )

  // Size the globe to its container, and spin it slowly.
  const box = useRef<HTMLDivElement>(null)
  const globe = useRef<GlobeMethods | undefined>(undefined)
  const [size, setSize] = useState({ w: 0, h: 0 })
  useEffect(() => {
    const el = box.current
    if (!el) return
    const measure = () => setSize({ w: el.clientWidth, h: el.clientHeight })
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  useEffect(() => {
    const controls = globe.current?.controls()
    if (controls) {
      controls.autoRotate = true
      controls.autoRotateSpeed = 0.35
      controls.enableZoom = true
    }
    globe.current?.pointOfView({ lat: 25, lng: HOME.lng, altitude: 2.4 }, 0)
  }, [size.w])

  const error = problem || geo.error
  const loading = !geo.data && !error
  const noData = geo.data && (located.length === 0 || total === 0)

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
          <Panel className="overflow-hidden">
            <div ref={box} className="relative h-[clamp(24rem,70svh,52rem)] w-full bg-[#060d16]">
              {size.w > 0 && (
                <Globe
                  ref={globe}
                  width={size.w}
                  height={size.h}
                  backgroundColor="rgba(0,0,0,0)"
                  globeMaterial={GLOBE_MATERIAL}
                  showGraticules
                  showAtmosphere
                  atmosphereColor="#38bdf8"
                  atmosphereAltitude={0.18}
                  pointsData={points}
                  pointLat="lat"
                  pointLng="lng"
                  pointColor="color"
                  pointAltitude={0.01}
                  pointRadius="size"
                  pointLabel="label"
                  pointsMerge={false}
                  arcsData={arcs}
                  arcColor="color"
                  arcStroke="stroke"
                  arcAltitudeAutoScale={0.4}
                  arcDashLength={0.5}
                  arcDashGap={0.25}
                  arcDashInitialGap={() => Math.random()}
                  arcDashAnimateTime={2200}
                  arcsTransitionDuration={0}
                />
              )}
              {loading && (
                <div className="absolute inset-0 grid place-items-center text-sm text-muted-foreground">
                  Loading the map…
                </div>
              )}
              {noData && (
                <div className="absolute inset-0 grid place-items-center text-center text-sm text-muted-foreground">
                  No located sources in this period.
                </div>
              )}
            </div>
          </Panel>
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
              {located.slice(0, 60).map((c) => (
                <li key={c.country}>
                  <button
                    type="button"
                    className="flex w-full items-center justify-between gap-3 px-4 py-2 text-left text-xs hover:bg-muted/50"
                    onClick={() => navigate(`/events${toUrl({ ...timeOnly(filters), country: c.country })}`)}
                    title={`Show events from ${c.name}`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span aria-hidden className={`size-2 shrink-0 rounded-full ${c.high > 0 ? 'bg-destructive' : 'bg-warning'}`} />
                      <span className="truncate">{c.name}</span>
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
