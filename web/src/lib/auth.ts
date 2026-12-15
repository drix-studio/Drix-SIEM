import { createContext, useContext } from 'react'
import type { Permission, User } from '@/lib/api'

/** The signed-in account. Pages read it to hide what the user may not do; the API
 *  enforces permissions regardless of what the browser shows. */
const CurrentUserContext = createContext<User>({ username: '', permissions: [] })

export const CurrentUserProvider = CurrentUserContext.Provider
export const useUser = () => useContext(CurrentUserContext)

/** `const can = useCan(); can('manage_users')`. */
export function useCan(): (permission: Permission) => boolean {
  const user = useUser()
  return (permission) => user.permissions.includes(permission)
}
