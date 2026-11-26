/**
 * Per-client configuration for Universal Login.
 * Determines which auth methods, UI elements, and copy to show
 * based on the OAuth client_id.
 */

export type AuthMethod = 'otp' | 'email_otp' | 'password' | 'passkey' | 'sso' | 'ldap'

export interface ClientConfig {
  clientId: string
  appName: string
  /** Auth methods to show (order = display priority) */
  methods: AuthMethod[]
  showSSO: boolean
  /**
   * Offer "Corporate Directory" (LDAP sign-in). LDAP is switched on in the server's config.toml and is not in the
   * public sign-in experience, so the page cannot ask the server: only a client that lists it here shows it.
   */
  showLDAP: boolean
  showRegister: boolean
  identifierType: 'phone' | 'email' | 'both'
  tagline: string
  /** Which forgot password flow to use */
  forgotPasswordRoute: 'email' | 'phone' | 'both'
}

const configs: Record<string, ClientConfig> = {
  'treato-website': {
    clientId: 'treato-website',
    appName: 'Treato',
    methods: ['otp', 'email_otp', 'password', 'passkey'],
    showSSO: false,
    showLDAP: false,
    showRegister: true,
    identifierType: 'both',
    tagline: 'Book appointments, find doctors',
    forgotPasswordRoute: 'both',
  },
  'treato-watch': {
    clientId: 'treato-watch',
    appName: 'Treato Watch',
    methods: ['otp', 'email_otp', 'passkey'],
    showSSO: false,
    showLDAP: false,
    showRegister: true,
    identifierType: 'both',
    tagline: 'Health videos & wellness content',
    forgotPasswordRoute: 'both',
  },
  'treato-ads': {
    clientId: 'treato-ads',
    appName: 'Treato Advertise',
    methods: ['password', 'email_otp', 'passkey'],
    showSSO: true,
    showLDAP: false,
    showRegister: false,
    identifierType: 'email',
    tagline: 'Manage your ad campaigns',
    forgotPasswordRoute: 'email',
  },
  'treato-admin': {
    clientId: 'treato-admin',
    appName: 'Treato Admin',
    methods: ['password', 'email_otp', 'passkey'],
    showSSO: true,
    showLDAP: true,
    showRegister: false,
    identifierType: 'email',
    tagline: 'Internal administration',
    forgotPasswordRoute: 'email',
  },
  'treato-clinic': {
    clientId: 'treato-clinic',
    appName: 'Treato Clinic',
    methods: ['otp', 'email_otp', 'password', 'passkey'],
    showSSO: false,
    showLDAP: false,
    showRegister: false,
    identifierType: 'both',
    tagline: 'Manage your clinic',
    forgotPasswordRoute: 'both',
  },
}

/** Default config when no client_id or unknown client */
const defaultConfig: ClientConfig = {
  clientId: '',
  appName: 'Treato ID',
  methods: ['password', 'email_otp', 'otp', 'passkey'],
  showSSO: true,
  showLDAP: false,
  showRegister: true,
  identifierType: 'both',
  tagline: 'Your Treato identity',
  forgotPasswordRoute: 'both',
}

export function getClientConfig(clientId: string): ClientConfig {
  if (!clientId) return defaultConfig
  // An app with no entry above has no name here: the page reads it from GET /clients/:id/branding, and until that
  // answers it says "this app", never the raw client id.
  return configs[clientId] || { ...defaultConfig, clientId, appName: '' }
}

/** What the identifier field says for each type, so the label never promises what the field refuses. */
export function identifierCopy(type: ClientConfig['identifierType']): { label: string; placeholder: string; empty: string } {
  if (type === 'phone') {
    return { label: 'Phone number', placeholder: '10-digit mobile number', empty: 'Enter your phone number' }
  }
  if (type === 'email') {
    return { label: 'Email address', placeholder: 'Email address', empty: 'Enter your email address' }
  }
  return { label: 'Phone number or email address', placeholder: 'Phone number or email', empty: 'Enter your phone number or email' }
}

/** Clients that get the clinic's day beside the sign-in card (`treato-clinic-mobile` is retired). */
const CLINIC_CLIENT_IDS = ['treato-clinic', 'treato-clinic-desktop']

export function isClinicClient(clientId: string): boolean {
  return CLINIC_CLIENT_IDS.includes(clientId)
}
