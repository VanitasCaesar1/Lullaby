import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { orgApi, type SsoConfig, type SsoDraft } from '@/lib/api'
import { orgAdminApi, orgPolicyApi, type OrgAdminDetail, type OrgListing, type OrgListRow, type OrgSort } from '@/lib/api/orgs'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/shadcn/sheet'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/shadcn/tabs'
import { Card, EmptyState, Notice, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'
import { accountOrgs, adminErrorText, getAdminOrgBranding, resetAdminOrgBranding, saveAdminOrgBranding, setOrgMfaRequired, type AccountOrgScopes } from '@/lib/api-helpers'
import { OrgBrandingPanel } from '@/components/org/OrgBrandingPanel'
import { useAuth } from '@/lib/auth'
import { can } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { dryRunText, policyChange, policyChangeText, policyErrorText, type OrgSettings, type PolicyField } from '@/lib/orgPolicy'
import { ChoiceSelect, ConfirmDialog, Field, FormDialog, ListSkeleton, Pager, SearchField, ToggleRow } from '@/components/dashboard/shared'
import OidcSettings from '@/components/dashboard/OidcSettings'
import SamlSettings from '@/components/dashboard/SamlSettings'
import SsoDraftBar from '@/components/dashboard/SsoDraftBar'
import OrgDomains from '@/components/dashboard/OrgDomains'
import DirectorySyncCard from '@/components/dashboard/DirectorySyncCard'
import RolesEditor from '@/components/dashboard/RolesEditor'
import SetupLinkCard from '@/components/dashboard/SetupLinkCard'
import OrgMetadata from '@/components/dashboard/OrgMetadata'
import { OrgMembersTab } from '@/pages/account/OrgMembersTab'
import { OrgInvitationsTab } from '@/pages/account/OrgInvitationsTab'
import { OrgProfileTab } from '@/pages/account/OrgProfileTab'
import { KIND_LABEL } from '@/pages/account/orgShared'
import { Plus, Building2, ArchiveRestore } from 'lucide-react'

const PAGE_SIZE = 25

const KIND_FILTER = [
  { id: '', label: 'All kinds' },
  { id: 'organization', label: 'Organizations' },
  { id: 'department', label: 'Departments' },
  { id: 'team', label: 'Teams' },
]
const STATUS_FILTER: { id: OrgListing | ''; label: string }[] = [
  { id: '', label: 'Active' },
  { id: 'archived', label: 'Archived' },
  { id: 'all', label: 'All statuses' },
]
const SORTS: { id: OrgSort; label: string }[] = [
  { id: 'newest', label: 'Newest first' },
  { id: 'oldest', label: 'Oldest first' },
  { id: 'name', label: 'Name' },
  { id: 'members', label: 'Most members' },
]

export default function Organizations() {
  const [auth] = useAuth()
  const capabilities = useConsoleCapabilities()
  // The list is Support; an organization's detail (owner's email, private metadata) and every write is Admin.
  const canManage = can(auth.user?.role, 'organizations.read', capabilities)
  // List
  const [orgs, setOrgs] = useState<OrgListRow[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('')
  const [sort, setSort] = useState<OrgSort>('newest')
  const [listing, setListing] = useState<OrgListing | ''>('')
  const [loading, setLoading] = useState(true)
  const [listError, setListError] = useState('')

  // Create
  const [showCreate, setShowCreate] = useState(false)
  const [orgName, setOrgName] = useState('')
  const [slug, setSlug] = useState('')
  const [creating, setCreating] = useState(false)
  const [createError, setCreateError] = useState('')

  // Detail
  const [selectedOrg, setSelectedOrg] = useState<OrgListRow | null>(null)
  const [orgDetail, setOrgDetail] = useState<OrgAdminDetail | null>(null)
  const [scopes, setScopes] = useState<AccountOrgScopes | null>(null)
  const [detailTab, setDetailTab] = useState('members')
  const [ssoConfig, setSsoConfig] = useState<SsoConfig | null>(null)
  // The pending draft of the connection: saving the SAML or OIDC form writes it, Publish makes it live.
  const [ssoDraft, setSsoDraft] = useState<SsoDraft | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState('')
  const [mfaSaving, setMfaSaving] = useState(false)
  const [mfaError, setMfaError] = useState<string | null>(null)
  // The MFA choice waiting for its confirmation: it needs a `console_org_mfa_change` proof.
  const [mfaPending, setMfaPending] = useState<boolean | null>(null)
  const [removingSso, setRemovingSso] = useState(false)
  const [ssoBusy, setSsoBusy] = useState(false)
  const [ssoError, setSsoError] = useState<string | null>(null)
  // How members sign in (`settings` of GET /organizations/:id) and the change waiting for its confirmation.
  const [orgSettings, setOrgSettings] = useState<OrgSettings | null>(null)
  const [policyPending, setPolicyPending] = useState<{ field: PolicyField; value: boolean } | null>(null)
  const [policySaving, setPolicySaving] = useState(false)
  const [policyError, setPolicyError] = useState<string | null>(null)
  // What a dry run of the pending change says (counts and blockers), shown in its dialog.
  const [policyDryRun, setPolicyDryRun] = useState<string[]>([])
  const [restoring, setRestoring] = useState(false)
  const [restorePending, setRestorePending] = useState(false)
  const [restoreError, setRestoreError] = useState<string | null>(null)

  useEffect(() => {
    const t = setTimeout(() => { setQuery(search.trim()); setPage(1) }, 300)
    return () => clearTimeout(t)
  }, [search])

  const fetchOrgs = useCallback(() => {
    setLoading(true)
    orgAdminApi.list({ limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE, q: query, kind, sort, status: listing || 'live' })
      .then((r) => { setOrgs(r.organizations); setTotal(r.total); setListError('') })
      .catch((err) => setListError(err?.status === 404
        ? 'The server does not list organizations for admins yet (GET /admin/organizations).'
        : err?.message || 'Could not load organizations.'))
      .finally(() => setLoading(false))
  }, [page, query, kind, sort, listing])

  useEffect(() => { fetchOrgs() }, [fetchOrgs])

  const handleCreate = async () => {
    setCreating(true); setCreateError('')
    try {
      await orgApi.create({ name: orgName.trim(), slug: slug.trim() })
      setShowCreate(false); setOrgName(''); setSlug('')
      fetchOrgs()
    } catch (err: any) {
      setCreateError(err?.message || 'Could not create the organization.')
    } finally { setCreating(false) }
  }

  const openOrg = async (org: OrgListRow) => {
    if (!canManage) return
    setMfaError(null); setDetailError('')
    setSelectedOrg(org); setOrgDetail(null); setScopes(null); setDetailTab('members'); setLoadingDetail(true)
    setSsoConfig(null); setSsoDraft(null); setOrgSettings(null); setPolicyError(null)
    const [detail, sc, sso, plain, draft] = await Promise.allSettled([
      orgAdminApi.get(org.id),
      accountOrgs.scopes(org.id),
      orgApi.ssoConfig(org.id),
      orgApi.get(org.id),
      orgApi.ssoDraft(org.id),
    ])
    if (detail.status === 'fulfilled') setOrgDetail(detail.value)
    else setDetailError(detail.reason?.message || 'Could not load this organization.')
    if (sc.status === 'fulfilled') setScopes(sc.value)
    else if (detail.status === 'fulfilled') setDetailError(sc.reason?.message || 'Could not load the roles of this organization.')
    if (sso.status === 'fulfilled') setSsoConfig(sso.value)
    if (draft.status === 'fulfilled') setSsoDraft(draft.value)
    if (plain.status === 'fulfilled') setOrgSettings(plain.value.settings ?? null)
    setLoadingDetail(false)
  }

  const toggleMfa = async (required: boolean, proof?: string) => {
    if (!selectedOrg) return
    setMfaSaving(true); setMfaError(null)
    try {
      const res = await setOrgMfaRequired(selectedOrg.id, required, proof)
      setOrgDetail((d) => (d ? { ...d, is_mfa_required: res.is_mfa_required } : d))
    } catch (err) { setMfaError(adminErrorText(err)) }
    finally { setMfaSaving(false); setMfaPending(null) }
  }

  // SSO written by platform-admin power (not as the owner) needs a `console_org_sso_change` proof. An admin who is
  // also an Owner or Admin member of the organization needs none; the proof is then not spent.
  const ssoNeedsProof = !!orgDetail && orgDetail.owner?.user_id !== auth.user?.id

  // The dialog for a policy change shows its dry run: the accounts it governs and what would refuse it.
  useEffect(() => {
    setPolicyDryRun([])
    if (!selectedOrg || !policyPending) return
    let live = true
    orgPolicyApi.dryRun(selectedOrg.id, policyChange(policyPending.field, policyPending.value))
      .then((dry) => { if (live) setPolicyDryRun(dryRunText(dry)) })
      .catch(() => { /* the change itself reports any refusal */ })
    return () => { live = false }
  }, [selectedOrg, policyPending])

  const changePolicy = async (proof?: string) => {
    if (!selectedOrg || !orgSettings || !policyPending) return
    setPolicySaving(true); setPolicyError(null)
    try {
      const res = await orgPolicyApi.put(selectedOrg.id, policyChange(policyPending.field, policyPending.value), proof)
      setOrgSettings({
        enforce_sso: res.enforce_sso,
        allow_password_login: res.allow_password_login,
        auto_provision_users: res.auto_provision_users,
        default_role: res.default_role,
      })
      setPolicyPending(null)
    } catch (err) { setPolicyError(policyErrorText(err)) }
    finally { setPolicySaving(false) }
  }

  const removeSso = async (proof?: string) => {
    if (!selectedOrg) return
    setSsoBusy(true); setSsoError(null)
    try {
      await orgApi.removeSso(selectedOrg.id, proof)
      setRemovingSso(false)
      refreshSso()
    } catch (err) { setSsoError(adminErrorText(err)) }
    finally { setSsoBusy(false) }
  }

  const refreshSso = () => {
    if (!selectedOrg) return
    orgApi.ssoConfig(selectedOrg.id).then(setSsoConfig).catch(() => setSsoConfig(null))
    orgApi.ssoDraft(selectedOrg.id).then(setSsoDraft).catch((err) => setDetailError(err?.message || 'Could not reload SSO settings.'))
    fetchOrgs()
  }

  const closeDetail = () => { setSelectedOrg(null); setRestoring(false) }

  const restore = async (proof?: string) => {
    if (!selectedOrg) return
    setRestorePending(true); setRestoreError(null)
    try {
      await orgAdminApi.restore(selectedOrg.id, proof)
      setRestoring(false)
      closeDetail()
      fetchOrgs()
    } catch (err) { setRestoreError(adminErrorText(err)) }
    finally { setRestorePending(false) }
  }

  const isArchived = orgDetail?.status === 'archived'
  const hasFilters = !!(search || kind || sort !== 'newest' || listing)
  const clearFilters = () => { setSearch(''); setQuery(''); setKind(''); setSort('newest'); setListing(''); setPage(1) }

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Organizations"
        actions={canManage ? <Button onClick={() => { setCreateError(''); setShowCreate(true) }}><Plus /> New organization</Button> : undefined}
      />

      <div className="flex flex-wrap items-center gap-3">
        <SearchField label="Search organizations" placeholder="Search by name or slug" value={search} onChange={setSearch} />
        <ChoiceSelect label="Kind filter" value={kind} onChange={(v) => { setKind(v); setPage(1) }} className="w-40" options={KIND_FILTER} />
        <ChoiceSelect label="Status filter" value={listing} onChange={(v) => { setListing(v as OrgListing | ''); setPage(1) }} className="w-40" options={STATUS_FILTER} />
        <ChoiceSelect label="Sort organizations" value={sort} onChange={(v) => { setSort(v); setPage(1) }} className="w-40" options={SORTS} />
        {hasFilters && <Button variant="ghost" onClick={clearFilters}>Clear filters</Button>}
      </div>

      <ErrorMessage error={listError} />

      {loading && orgs.length === 0 ? <ListSkeleton rows={8} label="Loading organizations" /> :
        orgs.length === 0 ? (listError ? null : (
          <EmptyState title={hasFilters ? 'No organizations match' : 'No organizations yet'}>
            {hasFilters ? 'Try a different name, slug, kind or status.' : 'Create one to group members and single sign-on.'}
          </EmptyState>
        )) : (
          <div className="flex flex-col gap-3">
            <Table className={loading ? 'opacity-60' : undefined}>
              <TableHeader>
                <TableRow>
                  <TableHead>Organization</TableHead>
                  <TableHead className="text-right">Members</TableHead>
                  <TableHead>Sign-in</TableHead>
                  <TableHead className="hidden lg:table-cell">Domains</TableHead>
                  <TableHead className="hidden xl:table-cell">Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {orgs.map((org) => (
                  <TableRow key={org.id} className={canManage ? 'cursor-pointer' : undefined} onClick={() => openOrg(org)}>
                    <TableCell className="max-w-[20rem]">
                      <div className="flex items-center gap-3">
                        <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)] [&_svg]:size-[18px]"><Building2 /></span>
                        <div className="min-w-0">
                          <div className="flex min-w-0 items-center gap-2">
                            <button type="button" onClick={(e) => { e.stopPropagation(); openOrg(org) }} className="block min-w-0 max-w-full cursor-pointer truncate rounded-md text-left text-body font-medium leading-5 outline-none hover:text-[var(--lx-accent-fg)]">{org.name}</button>
                            {org.status === 'archived' && <TintTag tone="warning">Archived</TintTag>}
                          </div>
                          <p className="m-0 truncate text-label leading-5 text-[var(--lx-fg-muted)]">/{org.slug}{org.kind ? ` · ${KIND_LABEL[org.kind]?.toLowerCase() ?? org.kind}` : ''}</p>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{fmt.number(org.member_count ?? 0)}</TableCell>
                    <TableCell>{org.has_sso ? <TintTag tone="blue">SSO</TintTag> : <span className="text-body-sm text-[var(--lx-fg-muted)]">Standard</span>}</TableCell>
                    <TableCell className="hidden max-w-[16rem] truncate text-body-sm text-[var(--lx-fg-muted)] lg:table-cell">
                      {org.domains?.[0] ? <>{org.domains[0]}{org.domains.length > 1 ? ` +${org.domains.length - 1}` : ''}</> : <span className="text-[var(--lx-fg-muted)]">None</span>}
                    </TableCell>
                    <TableCell className="hidden text-body-sm text-[var(--lx-fg-muted)] xl:table-cell">{fmt.date(org.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <Pager page={page} pageSize={PAGE_SIZE} total={total} loading={loading} noun="organizations" onPage={setPage} />
          </div>
        )}

      <FormDialog open={showCreate} title="Create organization" formId="create-org" submitLabel="Create" busy={creating} error={createError} onSubmit={handleCreate} onClose={() => setShowCreate(false)}>
        <Field label="Organization name"><Input placeholder="Organization name" value={orgName} onChange={(e) => setOrgName(e.target.value)} required /></Field>
        <Field label="Slug" hint="You become its owner. Add domains and SSO after it is created."><Input placeholder="slug (letters, numbers, dashes)" value={slug} onChange={(e) => setSlug(e.target.value)} required /></Field>
      </FormDialog>

      <Sheet open={!!selectedOrg} onOpenChange={(o) => { if (!o) closeDetail() }}>
        <SheetContent className="w-full overflow-y-auto data-[side=right]:sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle className="break-words pr-10 text-title-sm leading-6 font-semibold">{selectedOrg?.name ?? 'Organization'}</SheetTitle>
            <SheetDescription className="font-mono">{selectedOrg ? `/${selectedOrg.slug}` : ''}</SheetDescription>
          </SheetHeader>
          {selectedOrg && (
            <div className="flex flex-col gap-4 px-4 pb-6">
              <ErrorMessage error={detailError} />
              {isArchived && orgDetail && (
                <Notice
                  tone="warning"
                  action={<Button variant="outline" onClick={() => { setRestoreError(null); setRestoring(true) }}><ArchiveRestore /> Restore</Button>}
                >
                  Archived{orgDetail.archived_at ? ` ${fmt.date(orgDetail.archived_at)}` : ''}. Members have lost access and sign-in through it is off. Its records are kept.
                </Notice>
              )}
              {orgDetail && (
                <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
                  {KIND_LABEL[orgDetail.kind] ?? orgDetail.kind} · {fmt.number(orgDetail.member_count)} {orgDetail.member_count === 1 ? 'member' : 'members'}
                  {orgDetail.pending_invitations > 0 ? ` · ${orgDetail.pending_invitations} pending ${orgDetail.pending_invitations === 1 ? 'invitation' : 'invitations'}` : ''}
                  {orgDetail.owner ? ` · Owner ${orgDetail.owner.name || orgDetail.owner.email}` : ''}
                </p>
              )}

              <Tabs value={detailTab} onValueChange={(v) => setDetailTab(String(v))} className="flex-col gap-4">
                <div className="-mx-1 overflow-x-auto px-1 pb-1 [scrollbar-width:none]">
                  <TabsList aria-label="Organization sections">
                    <TabsTrigger value="members">Members</TabsTrigger>
                    <TabsTrigger value="invitations">Invitations</TabsTrigger>
                    <TabsTrigger value="roles">Roles</TabsTrigger>
                    <TabsTrigger value="settings">Settings</TabsTrigger>
                    <TabsTrigger value="branding">Branding</TabsTrigger>
                    <TabsTrigger value="metadata">Metadata</TabsTrigger>
                    <TabsTrigger value="domains">Domains</TabsTrigger>
                    <TabsTrigger value="sso">SSO</TabsTrigger>
                  </TabsList>
                </div>

                {loadingDetail ? <ListSkeleton rows={3} label="Loading organization" /> : (
                  <>
                    <TabsContent value="members">
                      {isArchived
                        ? <Notice tone="info">Members cannot change while the organization is archived. Restore it to add, remove or change them.</Notice>
                        : scopes
                        ? <OrgMembersTab orgId={selectedOrg.id} orgName={selectedOrg.name} scopes={scopes} myUserId={auth.user?.id} isOwner />
                        : <ErrorMessage error="Couldn't load this organization's roles. Reload the page to try again." />}
                    </TabsContent>

                    <TabsContent value="invitations">
                      {isArchived
                        ? <Notice tone="info">Invitations cannot be sent or accepted while the organization is archived. Restore it first.</Notice>
                        : scopes
                        ? <OrgInvitationsTab orgId={selectedOrg.id} scopes={scopes} />
                        : <ErrorMessage error="Couldn't load this organization's roles. Reload the page to try again." />}
                    </TabsContent>

                    <TabsContent value="roles">
                      {isArchived
                        ? <Notice tone="info">Roles cannot change while the organization is archived. Restore it first.</Notice>
                        : scopes
                        ? (
                          <RolesEditor
                            orgId={selectedOrg.id}
                            scopes={scopes}
                            canEdit
                            isOwner
                            isPlatformAdmin
                            onChanged={async () => { setScopes(await accountOrgs.scopes(selectedOrg.id)) }}
                          />
                        )
                        : <ErrorMessage error="Couldn't load this organization's roles. Reload the page to try again." />}
                    </TabsContent>

                    <TabsContent value="settings" className="flex flex-col gap-7">
                      <SoftSection title="Second factor">
                        <Tray>
                          <Card className="px-4 py-1.5">
                            <ToggleRow
                              label="Require MFA"
                              hint={orgDetail ? 'Members must use a second factor to switch into this organization.' : 'Loading the current setting…'}
                              checked={!!orgDetail?.is_mfa_required}
                              disabled={mfaSaving || !orgDetail}
                              onChange={(v) => { setMfaError(null); setMfaPending(v) }}
                            />
                            {mfaError && <p className="m-0 pb-2 text-label text-[var(--lx-danger-fg)]" role="alert">{mfaError}</p>}
                          </Card>
                        </Tray>
                      </SoftSection>
                      <SoftSection title="Sign-in" footnote="Only an owner of the organization or a platform admin can change these.">
                        <Tray>
                          <Card className="px-4 py-1.5">
                            <ToggleRow
                              label="Require single sign-on"
                              hint={orgSettings ? 'Takes effect once SSO is set up and a domain is verified. Every owner needs a passkey, or a password with an authenticator app, as a way back in.' : 'Loading the current setting…'}
                              checked={!!orgSettings?.enforce_sso}
                              disabled={!orgSettings || isArchived}
                              onChange={(v) => { setPolicyError(null); setPolicyPending({ field: 'enforce_sso', value: v }) }}
                            />
                            <ToggleRow
                              label="Allow passwords and passkeys"
                              hint="The fallback while the identity provider is down."
                              checked={!!orgSettings?.allow_password_login}
                              disabled={!orgSettings || isArchived}
                              onChange={(v) => { setPolicyError(null); setPolicyPending({ field: 'allow_password_login', value: v }) }}
                            />
                            <ToggleRow
                              label="Create accounts on first sign-in"
                              hint="A person the identity provider signs in gets a member seat."
                              checked={!!orgSettings?.auto_provision_users}
                              disabled={!orgSettings || isArchived}
                              onChange={(v) => { setPolicyError(null); setPolicyPending({ field: 'auto_provision_users', value: v }) }}
                            />
                          </Card>
                        </Tray>
                      </SoftSection>
                      <OrgProfileTab
                        orgId={selectedOrg.id}
                        canArchive
                        needsStepUp={orgDetail?.owner?.user_id !== auth.user?.id}
                        archived={isArchived}
                        onRenamed={(name, newSlug) => { setSelectedOrg({ ...selectedOrg, name, slug: newSlug }); fetchOrgs() }}
                        onArchived={() => { closeDetail(); fetchOrgs() }}
                      />
                    </TabsContent>

                    <TabsContent value="branding">
                      <OrgBrandingPanel
                        key={selectedOrg.id}
                        load={() => getAdminOrgBranding(selectedOrg.id)}
                        save={(settings, proof) => saveAdminOrgBranding(selectedOrg.id, settings, proof)}
                        reset={(proof) => resetAdminOrgBranding(selectedOrg.id, proof)}
                        stepUp="console_branding_change"
                        errorText={adminErrorText}
                      />
                    </TabsContent>

                    <TabsContent value="metadata"><OrgMetadata orgId={selectedOrg.id} /></TabsContent>

                    <TabsContent value="domains"><OrgDomains org={selectedOrg} /></TabsContent>

                    <TabsContent value="sso" className="flex flex-col gap-4">
                      {ssoConfig?.enabled && (
                        <Notice
                          tone="positive"
                          action={<Button variant="outline" onClick={() => { setSsoError(null); setRemovingSso(true) }}>Remove SSO</Button>}
                        >
                          SSO is on ({ssoConfig.type?.toUpperCase()})
                        </Notice>
                      )}
                      {ssoDraft && <SsoDraftBar org={selectedOrg} draft={ssoDraft} needsProof={ssoNeedsProof} onChanged={refreshSso} />}
                      {/* The forms edit the draft when there is one, else the live settings. */}
                      <SamlSettings org={selectedOrg} config={ssoDraft?.config ?? ssoConfig} draftVersion={ssoDraft?.version} needsProof={ssoNeedsProof} spKeyActor={ssoConfig?.sp_key?.change_as} onChanged={refreshSso} />
                      <OidcSettings org={selectedOrg} config={ssoDraft?.config ?? ssoConfig} draftVersion={ssoDraft?.version} needsProof={ssoNeedsProof} onChanged={refreshSso} />
                      <SetupLinkCard orgId={selectedOrg.id} orgName={selectedOrg.name} canManage />
                      <DirectorySyncCard orgId={selectedOrg.id} orgName={selectedOrg.name} canManage />
                    </TabsContent>
                  </>
                )}
              </Tabs>
            </div>
          )}
        </SheetContent>
      </Sheet>

      <ConfirmDialog
        isOpen={mfaPending !== null}
        title={mfaPending ? `Require MFA in ${selectedOrg?.name ?? 'this organization'}?` : `Stop requiring MFA in ${selectedOrg?.name ?? 'this organization'}?`}
        confirmLabel={mfaPending ? 'Require MFA' : 'Stop requiring'}
        danger={mfaPending === false}
        stepUp="console_org_mfa_change"
        pending={mfaSaving}
        onConfirm={(proof) => { if (mfaPending !== null) void toggleMfa(mfaPending, proof) }}
        onCancel={() => setMfaPending(null)}
      >
        <p>{mfaPending
          ? 'Members switch into this organization only after signing in with a second factor.'
          : 'Members can switch into this organization after any sign-in, without a second factor.'}</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={policyPending !== null}
        title={policyPending ? policyChangeText(policyPending.field, policyPending.value).title : ''}
        confirmLabel={policyPending ? policyChangeText(policyPending.field, policyPending.value).confirm : 'Confirm'}
        danger={policyPending?.field === 'enforce_sso' && policyPending.value}
        stepUp="sso_policy_change"
        stepUpOrganizationId={selectedOrg?.id}
        pending={policySaving}
        error={policyError}
        onConfirm={(proof) => { void changePolicy(proof) }}
        onCancel={() => { setPolicyPending(null); setPolicyError(null) }}
      >
        <p>{policyPending ? policyChangeText(policyPending.field, policyPending.value).body : ''}</p>
        {policyDryRun.map((line) => <p key={line}>{line}</p>)}
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={removingSso}
        title={`Remove SSO from ${selectedOrg?.name ?? 'this organization'}?`}
        confirmLabel="Remove SSO"
        stepUp={ssoNeedsProof ? 'console_org_sso_change' : undefined}
        pending={ssoBusy}
        error={ssoError}
        onConfirm={removeSso}
        onCancel={() => setRemovingSso(false)}
      >
        <p>Sign-in through the organization's identity provider stops. Members sign in with their usual methods instead. The domains stay.</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={restoring}
        title={`Restore ${selectedOrg?.name ?? 'organization'}?`}
        confirmLabel="Restore organization"
        stepUp="console_org_restore"
        danger={false}
        pending={restorePending}
        error={restoreError}
        onConfirm={restore}
        onCancel={() => setRestoring(false)}
      >
        <p>Its members get access again with the roles they had, and sign-in through its domain and single sign-on applies again.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
