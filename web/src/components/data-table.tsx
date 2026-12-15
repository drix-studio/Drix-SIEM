import {
  type ColumnDef,
  type ColumnVisibilityState,
  columnVisibilityFeature,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { Fragment } from 'react'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { cn } from '@/lib/utils'

interface Meta {
  /** Applied to the header and every cell: width, font, and from which panel width it shows. */
  className?: string
}

const features = tableFeatures({ columnVisibilityFeature, columnMeta: {} as Meta })
export type Column<T extends object> = ColumnDef<typeof features, T>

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
}

/** Markup and behaviour shared by all tables. Sorting and paging happen on the server. */
export function DataTable<T extends object>(props: Props<T>) {
  const { columns, rows, rowId, hidden = NONE, selected, onOpen, groupBy } = props
  const table = useTable({ features, columns, data: rows, getRowId: rowId, state: { columnVisibility: hidden } })
  const model = table.getRowModel().rows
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
      <TableBody>
        {model.map((row, i) => {
          const group = groupBy?.(row.original)
          const previous = model[i - 1]
          const startsGroup = group !== undefined && (!previous || groupBy?.(previous.original) !== group)
          return (
            <Fragment key={row.id}>
              {startsGroup && (
                <TableRow className="border-b-0 hover:bg-transparent">
                  {/* Two columns are always shown. Spanning more would add empty ones where the
                      others are hidden. */}
                  <TableHead colSpan={2} scope="rowgroup" className="h-10 overflow-visible px-4 pb-1.5 align-bottom text-xs whitespace-nowrap">
                    {group}
                  </TableHead>
                </TableRow>
              )}
              <TableRow
                data-row
                data-state={row.id === selected ? 'selected' : undefined}
                // The line under a heading belongs to this row: Safari only draws a row's border
                // under the cells it has, and a heading has fewer.
                className={cn(startsGroup && 'border-t', onOpen && 'cursor-pointer')}
                onClick={onOpen && (() => onOpen(row.original))}
              >
                {row.getVisibleCells().map((cell) => (
                  <TableCell key={cell.id} className={cn('truncate px-2 py-2 align-top first:pl-4 last:pr-4', cell.column.columnDef.meta?.className)}>
                    <table.FlexRender cell={cell} />
                  </TableCell>
                ))}
              </TableRow>
            </Fragment>
          )
        })}
      </TableBody>
    </Table>
  )
}

const NONE: ColumnVisibilityState = {}
