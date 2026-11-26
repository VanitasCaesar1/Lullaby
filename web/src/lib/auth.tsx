import { createContext, useContext, useState, useEffect, useCallback, useRef, type ReactNode } from 'react'
import { consoleRank, isConsoleMember } from './consoleRoles'
import { currentPath, signInPath } from './returnTo'
import { authApi, migrateLegacyTokens, SIGNED_OUT_EVENT, type SignedOutReason, type User } from './api'

interface AuthState {
  user: User | null
  authenticated: boolean
  loading: boolean
  /** Admin power (Admin or Owner): platform-admin power on organization pages. Not true for Read-only or Support. */
  isAdmin: boolean
  /** Holds any console role (Read-only, Support, Admin, Owner): may open the console. */
  isConsoleMember: boolean
  /** Why the session ended on its own (refresh refused, account suspended), if it did. */
  signedOutReason: SignedOutReason | null
}

interface AuthActions {
  login: (email: string, password: string) => Promise<void>
  logout: () => Promise<void>
  refresh: () => Promise<void>
}

const AuthContext = createContext<[AuthState, AuthActions] | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [signedOutReason, setSignedOutReason] = useState<SignedOutReason | null>(null)
  const signedIn = useRef(false)
  signedIn.current = !!user

  // The API layer ends the session when the server no longer knows it or the account is suspended.
  // A visitor's 401 is just "not signed in"; only a person who was signed in is told the session expired.
  useEffect(() => {
    const onSignedOut = (e: Event) => {
      const reason = (e as CustomEvent<SignedOutReason>).detail ?? 'expired'
      if (reason === 'expired' && !signedIn.current) return
      setSignedOutReason(reason)
      setUser(null)
    }
    window.addEventListener(SIGNED_OUT_EVENT, onSignedOut)
    return () => window.removeEventListener(SIGNED_OUT_EVENT, onSignedOut)
  }, [])

  useEffect(() => {
    // Move an old localStorage session to the cookie first, then ask who is signed in: a 401 means nobody.
    migrateLegacyTokens()
      .then(() => authApi.profile())
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false))
  }, [])

  const login = useCallback(async (email: string, password: string) => {
    await authApi.login(email, password)
    const profile = await authApi.profile()
    setSignedOutReason(null)
    setUser(profile)
  }, [])

  const logout = useCallback(async () => {
    await authApi.logout()
    setUser(null)
    // A full load to the phone-capable sign-in page, so no page state of this account remains.
    window.location.href = signInPath(currentPath())
  }, [])

  const refresh = useCallback(async () => {
    try {
      const profile = await authApi.profile()
      setSignedOutReason(null)
      setUser(profile)
    } catch {
      setUser(null)
    }
  }, [])

  const state: AuthState = {
    user,
    authenticated: !!user,
    loading,
    isAdmin: consoleRank(user?.role) >= 3,
    isConsoleMember: isConsoleMember(user?.role),
    signedOutReason,
  }

  return (
    <AuthContext.Provider value={[state, { login, logout, refresh }]}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
