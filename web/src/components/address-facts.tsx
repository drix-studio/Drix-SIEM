import { ShieldAlertIcon } from 'lucide-react'
import { countryName, listNames, onlyTor } from '@/lib/format'

/**
 * What is known about an address: its country, and the blocklists it is on. The
 * warning is text with an icon, never colour alone.
 */
export function AddressFacts({ country, lists, onCountry }: { country: string; lists: string; onCountry?: (country: string) => void }) {
  if (!country && !lists) return null
  return (
    <span className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5">
      {country &&
        (onCountry ? (
          <button
            type="button"
            title={`Events with ${countryName(country)}`}
            className="value-link rounded-sm text-muted-foreground"
            onClick={() => onCountry(country)}
          >
            {countryName(country)}
          </button>
        ) : (
          <span className="text-muted-foreground">{countryName(country)}</span>
        ))}
      {lists && (
        <span className={`inline-flex items-center gap-1 ${onlyTor(lists) ? 'text-muted-foreground' : 'text-warning'}`}>
          <ShieldAlertIcon aria-hidden className="size-3.5 shrink-0" />
          {listText(lists)}
        </span>
      )}
    </span>
  )
}

/** "On CINS Army", "Tor exit node", or "On Spamhaus DROP; Tor exit node". */
function listText(lists: string): string {
  const all = lists.split(',').filter(Boolean)
  const bad = all.filter((list) => list !== 'tor_exit')
  return [bad.length > 0 && `On ${listNames(bad.join(','))}`, all.includes('tor_exit') && 'Tor exit node'].filter(Boolean).join('; ')
}

/** The short form for table cells: a country code, and a mark if listed. */
export function AddressHint({ country, lists }: { country: string; lists: string }) {
  if (!country && !lists) return null
  const title = [country && countryName(country), lists && listText(lists)].filter(Boolean).join(', ')
  return (
    <span title={title} className="ml-1.5 inline-flex items-center gap-1 font-sans text-muted-foreground">
      {country}
      {lists && !onlyTor(lists) && (
        <>
          <ShieldAlertIcon aria-hidden className="size-3.5 text-warning" />
          <span className="sr-only">on a blocklist</span>
        </>
      )}
    </span>
  )
}
