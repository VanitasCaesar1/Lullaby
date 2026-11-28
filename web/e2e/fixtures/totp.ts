/**
 * Authenticator codes computed from the enrolled secret (RFC 6238: SHA-1, six digits, 30-second steps).
 *
 * The server accepts the step before, the current one and the next, and only a step later than any it accepted
 * before. `code()` hands out the current step, then the next, so one test can enrol and sign in once without waiting
 * for the clock. When those are used it waits for the clock.
 */
import { createHmac } from 'node:crypto'

const PERIOD = 30
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function base32Decode(input: string): Buffer {
  const clean = input.replace(/=+$/, '').replace(/\s+/g, '').toUpperCase()
  let bits = 0
  let value = 0
  const out: number[] = []
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch)
    if (idx < 0) throw new Error(`not a base32 secret: ${input}`)
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(out)
}

export function totpAt(secret: string, step: number): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const mac = createHmac('sha1', base32Decode(secret)).update(counter).digest()
  const offset = mac[mac.length - 1] & 0x0f
  const bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3]
  return String(bin % 1_000_000).padStart(6, '0')
}

export class Authenticator {
  private lastStep = 0

  constructor(readonly secret: string) {}

  /** The next acceptable code, waiting for the next step when this authenticator has used the whole window. */
  async code(): Promise<string> {
    for (;;) {
      const now = Math.floor(Date.now() / 1000 / PERIOD)
      // Start at the current step, not the one before: the server's clock may have crossed a boundary since ours, and
      // then the step before is two behind it.
      const step = Math.max(this.lastStep + 1, now)
      if (step <= now + 1) {
        this.lastStep = step
        return totpAt(this.secret, step)
      }
      await new Promise((r) => setTimeout(r, 1000))
    }
  }

  /** A six-digit code that is wrong whatever the time (it is no step of the window). */
  wrongCode(): string {
    const now = Math.floor(Date.now() / 1000 / PERIOD)
    const valid = new Set([now - 1, now, now + 1].map((s) => totpAt(this.secret, s)))
    for (let n = 111111; ; n += 111111) {
      const c = String(n % 1_000_000).padStart(6, '0')
      if (!valid.has(c)) return c
    }
  }
}
