import {
  type ColumnDef,
  type ColumnVisibilityState,
  columnVisibilityFeature,
  type Row,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useWindowVirtualizer } from '@tanstack/react-virtual'
import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { cn } from '@/lib/utils'

interface Meta {
  /** Applied to the header and every cell: width, font, and from which panel width it shows. */
  className?: string
}

const features = tableFeatures({ columnVisibilityFeature, columnMeta: {} as Meta })
export type Column<T extends object> = ColumnDef<typeof features, T>
type ModelRow<T extends object> = Row<typeof features, T>

interface Props<T extends object> {
  label: string
  /** Must be a constant or memoised; a new array rebuilds the table. */
  columns: Column<T>[]
  rows: T[]
  rowId: (row: T) => string
  hidden?: ColumnVisibilityState
  selected?: string
  onOpen?: (row: T) => void
  /** Rows with the same text are put under one heading. They must already be sorted. */
  groupBy?: (row: T) => string
  /**
   * Render only the rows near the viewport, so a long table stays fast and light.
   * The table keeps the ordinary page scrollbar; off-screen rows cost nothing.
   */
  virtualize?: boolean
  /** Called while virtualising when the last rows come into view: load the next page. */
  onEndReached?: () => void
}

/** One line of the table body: a group heading, or a row. Headings are their own
 *  items so windowing and grouping work together. `first` marks the row that opens
 *  a group, which carries the divider under the heading. */
type Item<T extends object> =
  | { kind: 'head'; key: string; text: string }
  | { kind: 'row'; key: string; row: ModelRow<T>; first: boolean }

/** Extra attributes the virtual body puts on the single <tr> an item renders. */
interface RowAttrs {
  key: string
  ref?: (node: Element | null) => void
  'data-index'?: number
}

/** Markup and behaviour shared by all tables. Sorting and paging happen on the server. */
export function DataTable<T extends object>(props: Props<T>) {
  const { columns, rows, rowId, hidden = NONE, selected, onOpen, groupBy, virtualize, onEndReached } = props
  const table = useTable({ features, columns, data: rows, getRowId: rowId, state: { columnVisibility: hidden } })
  const model = table.getRowModel().rows

  const items = useMemo<Item<T>[]>(() => {
    const out: Item<T>[] = []
    let previous: string | undefined
    for (const row of model) {
      const group = groupBy?.(row.original)
      const startsGroup = group !== undefined && group !== previous
      if (startsGroup) out.push({ kind: 'head', key: `head:${group}`, text: group })
      out.push({ kind: 'row', key: row.id, row, first: startsGroup })
      previous = group
    }
    return out
  }, [model, groupBy])

  const renderItem = (item: Item<T>, attrs: RowAttrs): ReactNode => {
    if (item.kind === 'head') {
      return (
        // Two columns are always shown. Spanning more would add empty ones where the
        // others are hidden.
        <TableRow key={attrs.key} ref={attrs.ref} data-index={attrs['data-index']} className="border-b-0 hover:bg-transparent">
          <TableHead colSpan={2} scope="rowgroup" className="h-10 overflow-visible px-4 pb-1.5 align-bottom text-xs whitespace-nowrap">
            {item.text}
          </TableHead>
        </TableRow>
      )
    }
    return (
      <TableRow
        key={attrs.key}
        ref={attrs.ref}
        data-index={attrs['data-index']}
        data-row
        data-state={item.row.id === selected ? 'selected' : undefined}
        // The line under a heading belongs to this row: Safari only draws a row's border
        // under the cells it has, and a heading has fewer.
        className={cn(item.first && 'border-t', onOpen && 'cursor-pointer')}
        onClick={onOpen && (() => onOpen(item.row.original))}
      >
        {item.row.getVisibleCells().map((cell) => (
          <TableCell key={cell.id} className={cn('truncate px-2 py-2 align-top first:pl-4 last:pr-4', cell.column.columnDef.meta?.className)}>
            <table.FlexRender cell={cell} />
          </TableCell>
        ))}
      </TableRow>
    )
  }

  return (
    <Table aria-label={props.label} className="table-fixed text-xs">
      <TableHeader>
        {table.getHeaderGroups().map((group) => (
          <TableRow key={group.id} className="hover:bg-transparent">
            {group.headers.map((header) => (
              <TableHead
                key={header.id}
                className={cn(header.column.columnDef.meta?.className, 'h-9 px-2 font-sans text-muted-foreground first:pl-4 last:pr-4')}
              >
                <table.FlexRender header={header} />
              </TableHead>
            ))}
          </TableRow>
        ))}
      </TableHeader>
      {virtualize ? (
        <VirtualBody
          items={items}
          columnCount={table.getVisibleLeafColumns().length}
          renderItem={renderItem}
          onEndReached={onEndReached}
        />
      ) : (
        <TableBody>{items.map((item) => renderItem(item, { key: item.key }))}</TableBody>
      )}
    </Table>
  )
}

/** Renders only the items near the viewport, with blank space standing in for the
 *  rest, so the DOM holds a screenful of rows however many have loaded. */
function VirtualBody<T extends object>(props: {
  items: Item<T>[]
  columnCount: number
  renderItem: (item: Item<T>, attrs: RowAttrs) => ReactNode
  onEndReached?: () => void
}) {
  const { items, columnCount, renderItem, onEndReached } = props
  const bodyRef = useRef<HTMLTableSectionElement>(null)

  // Where the body starts in the page, so window scrolling maps onto the rows. It
  // moves when the timeline or filters above change height, so keep it in step.
  const [offset, setOffset] = useState(0)
  useLayoutEffect(() => {
    const el = bodyRef.current
    if (!el) return
    const measure = () => setOffset(el.getBoundingClientRect().top + window.scrollY)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(document.body)
    window.addEventListener('resize', measure)
    return () => {
      observer.disconnect()
      window.removeEventListener('resize', measure)
    }
  }, [])

  const virtualizer = useWindowVirtualizer({
    count: items.length,
    estimateSize: (i) => (items[i]?.kind === 'head' ? 40 : 33),
    overscan: 12,
    scrollMargin: offset,
    getItemKey: (i) => items[i]?.key ?? i,
  })
  const virtual = virtualizer.getVirtualItems()
  const firstItem = virtual[0]
  const lastItem = virtual[virtual.length - 1]
  // start/end are measured from the top of the page (they include scrollMargin), but
  // the spacers sit inside the body, which already begins at scrollMargin. Subtract
  // it, or the whole table is pushed down by its own distance from the top.
  const margin = virtualizer.options.scrollMargin
  const padTop = firstItem ? firstItem.start - margin : 0
  const padBottom = lastItem ? virtualizer.getTotalSize() - (lastItem.end - margin) : 0

  // Load the next page as the end approaches, not only at the very bottom.
  const lastIndex = lastItem ? lastItem.index : 0
  useEffect(() => {
    if (onEndReached && items.length > 0 && lastIndex >= items.length - 8) onEndReached()
  }, [onEndReached, lastIndex, items.length])

  return (
    <TableBody ref={bodyRef}>
      {padTop > 0 && (
        <tr aria-hidden>
          <td colSpan={columnCount} style={{ height: padTop, padding: 0, border: 0 }} />
        </tr>
      )}
      {virtual.map((v) => {
        const item = items[v.index]
        if (!item) return null
        return renderItem(item, { key: item.key, ref: virtualizer.measureElement, 'data-index': v.index })
      })}
      {padBottom > 0 && (
        <tr aria-hidden>
          <td colSpan={columnCount} style={{ height: padBottom, padding: 0, border: 0 }} />
        </tr>
      )}
    </TableBody>
  )
}

const NONE: ColumnVisibilityState = {}
