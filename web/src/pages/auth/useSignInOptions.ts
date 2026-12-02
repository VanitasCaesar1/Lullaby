import { useEffect, useState } from 'react'
import { loadPublicSignInExperience } from '@/lib/api-helpers'
import { DEFAULT_SIGN_IN_OPTIONS, signInOptions, type SignInOptions } from '@/lib/sign-in-options'

/** What the hosted page offers: the defaults until the server's public sign-in experience answers. */
export function useSignInOptions(): SignInOptions {
  const [options, setOptions] = useState(DEFAULT_SIGN_IN_OPTIONS)
  useEffect(() => {
    let live = true
    void loadPublicSignInExperience().then((exp) => { if (live) setOptions(signInOptions(exp)) })
    return () => { live = false }
  }, [])
  return options
}
