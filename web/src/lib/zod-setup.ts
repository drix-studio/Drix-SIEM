import { z } from 'zod'

// By default zod compiles schemas with `new Function`. Our security policy forbids
// that, as it should on a page that shows text written by attackers.
z.config({ jitless: true })
