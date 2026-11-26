/** The shapes the BFF routes answer with (see "BFF route contract" in the README). */

export interface SessionUser {
  id?: string;
  name?: string;
  phone?: string;
  [key: string]: unknown;
}

export interface SessionInfo {
  authenticated: boolean;
  user?: SessionUser | null;
  /** Why a session ended, when it did (`idle`, `absolute`, `expired`). */
  reason?: string;
}

/** One signed-in device. */
export interface DeviceSession {
  id: string;
  is_current: boolean;
  device_name?: string | null;
  device_type?: string | null;
  browser?: string | null;
  os?: string | null;
  city?: string | null;
  country?: string | null;
  location?: string | null;
  ip_address?: string | null;
  created_at?: string | null;
  last_used_at?: string | null;
  last_used?: string | null;
  app_source?: string | null;
}

export interface TotpStatus {
  enabled: boolean;
  has_backup_codes: boolean;
  backup_codes_remaining: number;
}

export interface TotpSetup {
  /** A `data:image/…` QR picture. */
  qr_code: string;
  qr_uri: string;
  /** The same secret as text, for typing in by hand. */
  secret: string;
}

export interface PasskeySummary {
  id: string;
  name: string;
  /** Unix seconds. */
  created_at: number;
  last_used_at: number | null;
  platform?: string | null;
  aaguid?: string | null;
}

export interface ActivityEvent {
  id: string;
  event_type: string;
  description: string;
  severity?: string;
  timestamp: string;
  details?: string | null;
  icon?: string;
  device?: string | null;
  location?: string | null;
  ip_address?: string;
  user_agent?: string;
}

export interface ActivityPage {
  events: ActivityEvent[];
  next_cursor: string | null;
  total: number;
}

export interface StepUpProof {
  proof: string;
  /** Seconds. */
  expires_in: number;
  purpose: string;
}

export interface StepUpOtp {
  channel: 'sms' | 'email';
  destination_hint: string;
  request_id: string;
}

export type StepUpRequest =
  | { purpose: string; method: 'totp'; code: string }
  | { purpose: string; method: 'otp'; otp: string; request_id: string }
  | { purpose: string; method: 'passkey'; challenge_id: string; credential: unknown };
