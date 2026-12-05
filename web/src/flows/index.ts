/**
 * Every flow definition, by id. `useFlow` looks a step up here when a flow continues into another, and restores a
 * step from `history.state`; `scripts/gen-flow-docs.mjs` reads it to write `site/content/docs/reference/flows.mdx`.
 */
import { consentFlow } from './consent'
import { deviceFlow } from './device'
import { finishFlow } from './finishSignIn'
import { identifyFlow } from './identify'
import { invitationFlow } from './invitation'
import { magicLinkFlow } from './magicLink'
import { mfaFlow } from './mfa'
import { orgSetupFlow } from './orgSetup'
import { recoveryFlow } from './recovery'
import { signInFlow } from './signIn'
import { signUpFlow } from './signUp'
import { ssoReturnFlow } from './ssoReturn'
import type { FlowDefinition, FlowRegistry } from './types'

/** In the order the generated reference lists them. */
export const FLOW_LIST: FlowDefinition[] = [
  identifyFlow, signInFlow, signUpFlow, mfaFlow, magicLinkFlow, ssoReturnFlow, invitationFlow, finishFlow,
  recoveryFlow, consentFlow, deviceFlow, orgSetupFlow,
]

export const FLOWS: FlowRegistry = Object.fromEntries(FLOW_LIST.map((f) => [f.id, f]))

export {
  consentFlow, deviceFlow, finishFlow, identifyFlow, invitationFlow, magicLinkFlow, mfaFlow, orgSetupFlow, recoveryFlow, signInFlow,
  signUpFlow, ssoReturnFlow,
}
