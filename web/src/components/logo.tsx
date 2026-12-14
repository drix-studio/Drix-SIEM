/** Three columns and one mark above them: what the timeline shows. */
export function Logo({ className }: { className?: string }) {
  return (
    <svg aria-hidden viewBox="0 0 20 20" className={className}>
      <path d="M4 16v-5M10 16V4M16 16v-3" className="stroke-foreground" strokeWidth="2.5" strokeLinecap="round" />
      <circle cx="16" cy="7" r="1.75" className="fill-high" />
    </svg>
  )
}
