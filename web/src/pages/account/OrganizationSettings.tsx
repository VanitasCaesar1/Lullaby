import { useState, useEffect } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Link, useNavigate, useParams } from 'react-router'
import { buttonVariants } from '@/components/shadcn/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/shadcn/tabs'
import { ShieldCheck, ShieldOff } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { accountOrgs, type AccountOrgScopes, type AccountOrgTree } from '@/lib/api-helpers'
import { OrgMembersTab } from './OrgMembersTab'
import { OrgInvitationsTab } from './OrgInvitationsTab'
import { OrgAutoJoinTab } from './OrgAutoJoinTab'
import { OrgAuditTab } from './OrgAuditTab'
import { OrgChildrenTab } from './OrgChildrenTab'
import { OrgProfileTab } from './OrgProfileTab'
import { OrgDevelopersTab } from './OrgDevelopersTab'
import RolesEditor from '@/components/dashboard/RolesEditor'
import { standing } from '@/lib/developerCredentials'
import { KindChip, StatusChip, errText } from './orgShared'
import { Card, ListSkeleton, Notice, SegmentedControl, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { cn } from '@/lib/utils'
import { ConfirmDialog } from '@/components/dashboard/shared'
import DirectorySyncCard from '@/components/dashboard/DirectorySyncCard'
import SetupLinkCard from '@/components/dashboard/SetupLinkCard'
import { OrgBrandingPanel } from '@/components/org/OrgBrandingPanel'

type TabId = 'members' | 'invitations' | 'autojoin' | 'roles' | 'security' | 'settings' | 'branding' | 'developers' | 'audit' | 'children'

/** Route element for /account/organizations/:id. */
export function OrganizationSettingsRoute() {
  const { id } = useParams()
  return <OrganizationSettings key={id} orgId={id || ''} />
}

function SecurityTab({ orgId, isAdmin }: { orgId: string; isAdmin: boolean }) {
  // Read from GET /organizations/:id; stays null if that fails, and then an admin's choice sets it.
  const [required, setRequired] = useState<boolean | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  // The choice waiting for its confirmation: changing it needs a `console_org_mfa_change` proof.
  const [pending, setPending] = useState<boolean | null>(null)

  useEffect(() => {
    let live = true
    accountOrgs.get(orgId)
      .then((org) => { if (live) setRequired(org.is_mfa_required) })
      .catch(() => { /* leave unknown */ })
    return () => { live = false }
  }, [orgId])

  const set = async (value: boolean, proof?: string) => {
    setSaving(true); setError(''); setSuccess('')
    try {
      const res = await accountOrgs.setMfaRequired(orgId, value, proof)
      setRequired(res.is_mfa_required)
      setSuccess(res.is_mfa_required ? 'Members now need a second factor to enter this organization' : 'A second factor is no longer required')
    } catch (err) {
      setError(errText(err))
    } finally {
      setSaving(false)
      setPending(null)
    }
  }

  const Icon = required === false ? ShieldOff : ShieldCheck

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />
      <SoftSection
        title="Second factor"
        footnote={
          !isAdmin
            ? 'This setting is changed by a platform administrator. Ask them if your organization needs it.'
            : required === null
              ? 'The current setting could not be loaded. Choose one to apply it.'
              : undefined
        }
      >
        <Tray>
          <Card className="flex flex-col gap-4 p-5">
            <div className="flex items-start gap-3">
              <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)]">
                <Icon size={18} />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="m-0 text-body font-medium leading-5">Require a second factor</p>
                  {required !== null && (
                    <TintTag tone={required ? 'positive' : 'neutral'}>{required ? 'Required' : 'Not required'}</TintTag>
                  )}
                </div>
                <p className="m-0 mt-0.5 text-label leading-5 text-[var(--lx-fg-muted)]">
                  When on, members switch into this organization only after signing in with a second factor.
                </p>
              </div>
            </div>
            {isAdmin && (
              <div className={cn('flex', saving && 'pointer-events-none opacity-60')}>
                <SegmentedControl
                  label="Second factor requirement"
                  value={required === true ? 'require' : required === false ? 'off' : ''}
                  onChange={(v) => { if ((v === 'require') !== required) { setError(''); setSuccess(''); setPending(v === 'require') } }}
                  items={[{ value: 'require', label: 'Require' }, { value: 'off', label: 'Do not require' }]}
                />
              </div>
            )}
          </Card>
        </Tray>
      </SoftSection>
      <ConfirmDialog
        isOpen={pending !== null}
        title={pending ? 'Require a second factor?' : 'Stop requiring a second factor?'}
        confirmLabel={pending ? 'Require' : 'Do not require'}
        danger={pending === false}
        stepUp="console_org_mfa_change"
        pending={saving}
        onConfirm={(proof) => { if (pending !== null) void set(pending, proof) }}
        onCancel={() => setPending(null)}
      >
        <p>{pending
          ? 'Members switch into this organization only after signing in with a second factor.'
          : 'Members can switch into this organization after any sign-in, without a second factor.'}</p>
      </ConfirmDialog>
    </div>
  )
}

export function OrganizationSettings({ orgId }: { orgId: string }) {
  const [auth] = useAuth()
  const navigate = useNavigate()
  const [tab, setTab] = useState<TabId>('members')
  const [tree, setTree] = useState<AccountOrgTree | null>(null)
  const [scopes, setScopes] = useState<AccountOrgScopes | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [iAmOwner, setIAmOwner] = useState(false)

  useEffect(() => {
    accountOrgs.members(orgId)
      .then((list) => setIAmOwner(list.some((m) => m.user_id === auth.user?.id && m.role === 'owner')))
      .catch(() => { /* the server still decides */ })
  }, [orgId, auth.user?.id])

  useEffect(() => {
    Promise.all([accountOrgs.tree(orgId), accountOrgs.scopes(orgId)])
      .then(([t, s]) => { setTree(t); setScopes(s) })
      .catch((err) => setError(errText(err)))
      .finally(() => setLoading(false))
  }, [orgId])

  const reloadScopes = async () => { setScopes(await accountOrgs.scopes(orgId)) }

  const back = () => navigate('/account/organizations')
  const backLink = (
    <Link to="/account/organizations" className={buttonVariants({ variant: 'outline' })}>Back to organizations</Link>
  )

  if (loading) {
    return (
      <SoftPage>
        <SoftPageHeader title="Organization" onBack={back} />
        <ListSkeleton rows={3} />
      </SoftPage>
    )
  }

  if (!tree || !scopes) {
    return (
      <SoftPage>
        <SoftPageHeader title="Organization" onBack={back} />
        <Notice tone="error" action={backLink}>{error || 'You do not have access to this organization'}</Notice>
      </SoftPage>
    )
  }

  const org = tree.tree
  const canManage = auth.isAdmin || scopes.my_scopes.some((s) => s === 'org:members:write' || s === 'org:settings:write')
  const canAudit = auth.isAdmin || scopes.my_scopes.includes('org:settings:write')
  const canDevelop = standing(scopes.my_scopes, auth.isAdmin) !== 'none'

  if (!canManage) {
    return (
      <SoftPage>
        <SoftPageHeader title={org.name} onBack={back} />
        <Notice tone="error" action={backLink}>
          You can see this organization but not manage it. Management needs a role that can edit members or settings.
        </Notice>
      </SoftPage>
    )
  }

  return (
    <SoftPage>
      <SoftPageHeader
        title={org.name}
        onBack={back}
        stamp={<span className="flex items-center gap-1.5"><KindChip kind={org.kind} /><StatusChip status={org.status} /></span>}
        subtitle={tree.ancestors.length > 0
          ? `Part of ${tree.ancestors.map((a) => a.name).join(' › ')}`
          : 'Members, invitations and structure'}
      />

      {org.status === 'archived' && (
        <Notice tone="warning">This organization is archived. Its members have lost access and its records are kept. A platform administrator can restore it.</Notice>
      )}

      <Tabs value={tab} onValueChange={(v) => setTab(v as TabId)} className="flex-col gap-5">
        <div className="-mx-1 overflow-x-auto px-1 pb-1 [scrollbar-width:none]">
          <TabsList aria-label="Organization settings">
            <TabsTrigger value="members">Members</TabsTrigger>
            <TabsTrigger value="invitations">Invitations</TabsTrigger>
            <TabsTrigger value="autojoin">Auto-join</TabsTrigger>
            <TabsTrigger value="roles">Roles</TabsTrigger>
            <TabsTrigger value="security">Security</TabsTrigger>
            <TabsTrigger value="settings">Settings</TabsTrigger>
            {canAudit && <TabsTrigger value="branding">Branding</TabsTrigger>}
            {canDevelop && <TabsTrigger value="developers">Developers</TabsTrigger>}
            {canAudit && <TabsTrigger value="audit">Audit</TabsTrigger>}
            <TabsTrigger value="children">Children</TabsTrigger>
          </TabsList>
        </div>
        <TabsContent value="members"><OrgMembersTab orgId={orgId} orgName={org.name} scopes={scopes} myUserId={auth.user?.id} onLeft={back} isOwner={iAmOwner || auth.isAdmin} /></TabsContent>
        <TabsContent value="invitations"><OrgInvitationsTab orgId={orgId} scopes={scopes} /></TabsContent>
        <TabsContent value="autojoin"><OrgAutoJoinTab orgId={orgId} scopes={scopes} /></TabsContent>
        <TabsContent value="roles">
          <RolesEditor
            orgId={orgId}
            scopes={scopes}
            canEdit={canAudit}
            isOwner={iAmOwner || auth.isAdmin}
            isPlatformAdmin={auth.isAdmin}
            onChanged={reloadScopes}
          />
        </TabsContent>
        <TabsContent value="security" className="flex flex-col gap-5">
          <SecurityTab orgId={orgId} isAdmin={auth.isAdmin} />
          {(iAmOwner || auth.isAdmin) && <SetupLinkCard orgId={orgId} orgName={org.name} canManage />}
          {(iAmOwner || auth.isAdmin) && <DirectorySyncCard orgId={orgId} orgName={org.name} canManage={iAmOwner || auth.isAdmin} />}
        </TabsContent>
        <TabsContent value="settings">
          <OrgProfileTab
            orgId={orgId}
            canArchive={auth.isAdmin || iAmOwner}
            needsStepUp={auth.isAdmin && !iAmOwner}
            archived={org.status === 'archived'}
            onRenamed={(name) => setTree((t) => (t ? { ...t, tree: { ...t.tree, name } } : t))}
            onArchived={back}
          />
        </TabsContent>
        {canAudit && (
          <TabsContent value="branding">
            <OrgBrandingPanel
              load={() => accountOrgs.branding(orgId)}
              save={(settings) => accountOrgs.saveBranding(orgId, settings)}
              reset={() => accountOrgs.resetBranding(orgId)}
              errorText={errText}
            />
          </TabsContent>
        )}
        {canDevelop && <TabsContent value="developers"><OrgDevelopersTab orgId={orgId} scopes={scopes} /></TabsContent>}
        {canAudit && <TabsContent value="audit"><OrgAuditTab orgId={orgId} /></TabsContent>}
        <TabsContent value="children"><OrgChildrenTab orgId={orgId} /></TabsContent>
      </Tabs>
    </SoftPage>
  )
}
