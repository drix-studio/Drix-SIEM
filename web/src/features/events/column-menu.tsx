import { Columns3Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { OPTIONAL_COLUMNS } from './event-columns'
import type { Hidden } from './use-hidden-columns'

export function ColumnMenu({ hidden, onChange }: { hidden: Hidden; onChange: (id: string, visible: boolean) => void }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="sm" className="-mr-2 hidden text-muted-foreground @2xl:inline-flex">
          <Columns3Icon aria-hidden /> Columns
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-44">
        {OPTIONAL_COLUMNS.map(({ id, name }) => (
          <DropdownMenuCheckboxItem
            key={id}
            checked={hidden[id] !== false}
            onCheckedChange={(checked) => onChange(id, checked)}
            // Keep the menu open, to change several in one go.
            onSelect={(event) => event.preventDefault()}
          >
            {name}
          </DropdownMenuCheckboxItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
