/**
 * `org-setup`: the portal an organization's IT contact reaches from an emailed link (`/org-setup#t=<token>`, and
 * `/org-setup/test` on the way back from the identity provider), with no account here. The page reads the token from the
 * fragment once and keeps it in memory; after the emailed code is verified the `__Host-lullaby_setup` cookie is the
 * session, and the flow holds nothing secret.
 * - `open`: reads the portal's state with the cookie. No session and a token in hand: the code. No session and no token
 *   (a refresh after the fragment was dropped, a link that no longer works): `gone`. A session: the wizard's first step,
 *   or the test step on the way back from the identity provider.
 * - `code`: the one-time code, sent and then checked.
 * - the wizard (`domain`, `connection`, `test`, `submit`, `directory`, `finish`, in the order the link's intents allow):
 *   Back and Continue move between them; inside a step, a domain, a draft or a token is saved with the step's own call to
 *   the portal. `finish` ends the link.
 * Nothing here goes live: what the contact saves is a draft an owner approves.
 */
import {
  OrgSetupCodeStep, OrgSetupConnectionStep, OrgSetupDirectoryStep, OrgSetupDomainStep, OrgSetupDoneStep,
  OrgSetupFinishStep, OrgSetupGoneStep, OrgSetupOpenStep, OrgSetupSubmitStep, OrgSetupTestStep,
} from '@/pages/auth/steps/OrgSetupSteps'
import { setupApi, SetupError, type SetupState } from '@/lib/api/setup'
import { setupFailureText, stepsFor, type SetupStep } from '@/lib/setupLink'
import type { CallResult, FlowContext, FlowDefinition, Next, StepCall, StepDefinition } from './types'

/** A session: the wizard's first step, or the test step when this is the way back from the identity provider. */
function enterWizard(ctx: FlowContext, state: SetupState): CallResult {
  const steps = stepsFor(state.intents)
  const back = window.location.pathname.endsWith('/test') && steps.includes('test')
  return { outcome: `view:${back ? 'test' : steps[1] ?? 'finish'}`, data: { setup: { ...ctx.data.setup, state } } }
}

const open: StepCall = async (ctx) => {
  try {
    return enterWizard(ctx, await setupApi.state())
  } catch (err) {
    return { outcome: err instanceof SetupError && err.status === 401 && ctx.data.setup?.token ? 'view:code' : 'view:gone' }
  }
}

const code: StepCall = async (ctx, input) => {
  const setup = ctx.data.setup
  const token = setup?.token ?? ''
  try {
    if ((input as { send?: boolean }).send) {
      const res = await setupApi.open(token)
      return { outcome: 'view:sent', data: { setup: { ...setup, sent: { requestId: res.request_id, masked: res.contact_masked } } } }
    }
    await setupApi.verify(token, setup?.sent?.requestId ?? '', (input as { verify: string }).verify)
    return enterWizard(ctx, await setupApi.state())
  } catch (err) {
    throw new Error(setupFailureText(err))
  }
}

type Wizard = Exclude<SetupStep, 'code'>

/** Back and Continue (the state the step saved goes along), and `finish`'s own call. */
const wizard = (name: Wizard): StepCall => async (ctx, input) => {
  const i = input as { go?: 'prev' | 'next'; state?: SetupState; finish?: boolean }
  if (i.finish) {
    try {
      await setupApi.complete()
    } catch (err) {
      throw new Error(setupFailureText(err))
    }
    return { outcome: 'ok' }
  }
  const state = (i.state ?? ctx.data.setup?.state) as SetupState
  const steps = stepsFor(state.intents).filter((s) => s !== 'code')
  const to = steps[steps.indexOf(name) + (i.go === 'next' ? 1 : -1)] ?? name
  return { outcome: `view:${to}`, data: { setup: { ...ctx.data.setup, state } } }
}

const WIZARD: Wizard[] = ['domain', 'connection', 'test', 'submit', 'directory', 'finish']
const VIEWS = Object.fromEntries(WIZARD.map((s) => [`view:${s}`, { step: `org-setup/${s}` }])) as Record<string, Next>
const OPEN = { goTo: 'org-setup/open' }
const X = import.meta.env.PROD

function step(name: Wizard, component: StepDefinition['component'], routes: string[], on: StepDefinition['on'] = {}): StepDefinition {
  return {
    id: `org-setup/${name}`, component, call: wizard(name), routes: [...routes, 'GET /setup/state'],
    on: { ...VIEWS, ...on }, resumable: false, lostState: OPEN, wide: true,
  }
}

export const orgSetupFlow: FlowDefinition = {
  id: 'org-setup',
  page: 'org-setup',
  start: 'org-setup/open',
  defaults: {},
  steps: [
    {
      id: 'org-setup/open', component: OrgSetupOpenStep, enter: open, routes: ['GET /setup/state'],
      on: { ...VIEWS, 'view:code': { step: 'org-setup/code' }, 'view:gone': { step: 'org-setup/gone' } },
      resumable: false, lostState: OPEN, wide: true,
      exceptions: X ? undefined : { 'A refresh': 'The cookie is the session, so the portal opens again at its first step; the token is gone from the address, so without a session the link "doesn\'t work".' },
    },
    {
      id: 'org-setup/code', component: OrgSetupCodeStep, call: code, routes: ['POST /setup/open', 'POST /setup/verify', 'GET /setup/state'],
      on: VIEWS, resumable: false, lostState: OPEN,
      exceptions: X ? undefined : { 'A wrong code': 'Stay; the portal\'s words for it, and the field is emptied.' },
    },
    step('domain', OrgSetupDomainStep, ['POST /setup/domains', 'POST /setup/domains/:id/verify', 'DELETE /setup/domains/:id']),
    step('connection', OrgSetupConnectionStep, ['POST /setup/sso/saml', 'POST /setup/sso/oidc', 'POST /setup/sso/saml/prepare']),
    {
      ...step('test', OrgSetupTestStep, ['POST /setup/sso/tests']),
      exceptions: X ? undefined : { 'Start the test': 'Leaves for the identity provider and returns to `/org-setup/test`, which opens this step.' },
    },
    step('submit', OrgSetupSubmitStep, ['POST /setup/sso/draft/submit', 'DELETE /setup/sso/draft']),
    step('directory', OrgSetupDirectoryStep, [
      'POST /setup/scim/directory', 'POST /setup/scim/tokens', 'DELETE /setup/scim/tokens/:id', 'POST /setup/fresh-code', 'POST /setup/fresh-code/verify',
    ]),
    step('finish', OrgSetupFinishStep, ['POST /setup/complete'], { ok: { step: 'org-setup/done' } }),
    { id: 'org-setup/done', component: OrgSetupDoneStep, routes: [], on: {}, resumable: false, lostState: OPEN, wide: true },
    { id: 'org-setup/gone', component: OrgSetupGoneStep, routes: [], on: {}, resumable: false, lostState: OPEN, wide: true },
  ],
}
