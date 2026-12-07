// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
//
// Auth model:
//   - access_token / refresh_token live in httpOnly cookies (set by the API).
//     They are never exposed to JavaScript, so an XSS can no longer steal them.
//   - csrf_token is a non-httpOnly cookie. We read it here and echo it back as
//     the X-CSRF-Token header on every state-changing request (double-submit
//     pattern). The API's CSRFMiddleware validates the match.
//   - All requests use credentials: 'include' so the browser attaches the
//     cookies. URLs are relative; in dev Next.js rewrites them to the API,
//     in prod Caddy proxies /api/* on the same domain.

const API_BASE = ''

// An alias, not an empty interface: `interface X extends Y {}` is exactly Y,
// and the extra name only obscures that.
type FetchOptions = RequestInit

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

// Endpoints that legitimately return 401 as part of their normal flow
// — login on bad password, refresh on a stale refresh-token, etc. We
// MUST NOT treat these as "session expired" or we'll boot the user out
// of /login when they typo their password.
const AUTH_PUBLIC_PATHS = new Set([
  '/api/v1/auth/login',
  '/api/v1/auth/register',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
])

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null
  const match = document.cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'))
  return match ? decodeURIComponent(match[1]) : null
}

/**
 * Fired by the api client when a request to a protected endpoint comes
 * back 401 AND a one-shot refresh-token attempt also failed. Any layer
 * that cares (auth-store, providers, error overlays) can listen and
 * decide what to do — typically: clear local state and redirect to
 * /login?session=expired. Using a window event keeps the api-client
 * agnostic of the auth-store and the router.
 */
export const SESSION_EXPIRED_EVENT = 'nis2:session-expired'

/** Mirrors BoardDecisionCreate / BoardDecisionOut in app/routers/board_decisions.py. */
export type BoardDecisionCreate = {
  decided_on: string
  body: string
  kind: string
  title: string
  text: string
  minutes_ref?: string
  governance_items: string[]
  acn_measures: string[]
  supersedes_id?: string
}

export type BoardDecision = Omit<BoardDecisionCreate, 'minutes_ref' | 'supersedes_id'> & {
  id: string
  minutes_ref: string | null
  recorded_by: string | null
  supersedes_id: string | null
  superseded_by: string | null
  created_at: string
}

export type BoardDecisionList = {
  items: BoardDecision[]
  total: number
  kinds: Record<string, string>
  acn_approval_measures: Record<string, string>
}

export type BoardDecisionCoverage = {
  measures: { measure: string; label: string; last_approved_on: string | null; decision_id: string | null }[]
  approved: number
  total: number
  reference: string
}

class ApiClient {
  private baseUrl: string
  // In-flight single-flight refresh promise. Without it, when the page
  // mounts and 5 hooks fire simultaneously they all see 401 and all kick
  // off /auth/refresh. The first refresh rotates the token; the next
  // four hit a now-revoked refresh token and 401 → cascade logout.
  private refreshing: Promise<boolean> | null = null

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl
  }

  private async tryRefresh(): Promise<boolean> {
    if (this.refreshing) return this.refreshing
    this.refreshing = (async () => {
      try {
        const res = await fetch(`${this.baseUrl}/api/v1/auth/refresh?slim=true`, {
          method: 'POST',
          credentials: 'include',
          // Server reads the refresh token from the httpOnly cookie;
          // body is empty by design, so no Content-Type needed.
        })
        return res.ok
      } catch {
        return false
      } finally {
        // Clear immediately on resolution so the *next* 401 (e.g. 30 min
        // later when the new access token also expires) gets a fresh
        // attempt instead of returning the cached old result.
        this.refreshing = null
      }
    })()
    return this.refreshing
  }

  private async request<T>(path: string, options: FetchOptions = {}, _retry = false): Promise<T> {
    const method = (options.method || 'GET').toUpperCase()
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...((options.headers as Record<string, string>) || {}),
    }
    if (!SAFE_METHODS.has(method)) {
      const csrf = readCookie('csrf_token')
      if (csrf) headers['X-CSRF-Token'] = csrf
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      ...options,
      headers,
      credentials: 'include',
    })

    // 401 on a protected path = access token expired (or wrong cookie
    // on this browser). Try ONE silent refresh, then replay the
    // request. If refresh also 401s, surface a session-expired event
    // and let the auth-store boot the user.
    //
    // We deliberately exclude the public auth paths from this dance —
    // their 401 is the user's password being wrong, not a session
    // problem.
    if (res.status === 401 && !_retry && !AUTH_PUBLIC_PATHS.has(path.split('?')[0])) {
      const refreshed = await this.tryRefresh()
      if (refreshed) {
        return this.request<T>(path, options, true)
      }
      // Refresh failed → genuinely expired. Tell anyone who's listening.
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent(SESSION_EXPIRED_EVENT))
      }
      throw new Error('Session expired')
    }

    if (res.status === 204) {
      return undefined as T
    }

    if (!res.ok) {
      const error = await res.json().catch(() => ({ detail: res.statusText }))
      const detail = error.detail
      const message = typeof detail === 'string'
        ? detail
        : Array.isArray(detail)
          ? detail.map((d: any) => d.msg || d.message || JSON.stringify(d)).join(', ')
          : `API Error: ${res.status}`
      throw new Error(message)
    }
    return res.json()
  }

  // -------------------------------------------------------------------- Auth
  async register(data: { email: string; password: string; full_name: string; org_name: string }) {
    return this.request<any>('/api/v1/auth/register?slim=true', {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  /**
   * `totpCode` is optional and only sent on the second attempt.
   *
   * When the account has MFA enabled and no code is supplied, the API returns
   * `{mfa_required: true, partial: true}` with NO session cookie — a 200 that
   * is not a login. The caller must inspect the response shape; the previous
   * version did not, stored the (absent) user and redirected to /dashboard,
   * which 401'd straight back to /login. Anyone who enrolled MFA through the
   * API was locked out of the web UI with no way back, because
   * /auth/totp/disable itself requires a session.
   *
   * There is no separate "complete MFA" endpoint by design: the same /login
   * call is repeated with the code (or a recovery code) attached.
   */
  async login(email: string, password: string, totpCode?: string) {
    return this.request<any>('/api/v1/auth/login?slim=true', {
      method: 'POST',
      body: JSON.stringify(
        totpCode ? { email, password, totp_code: totpCode } : { email, password }
      ),
    })
  }

  /** Begin TOTP enrolment: returns the shared secret + otpauth:// URI. */
  async totpSetup() {
    return this.request<{ secret: string; provisioning_uri: string }>(
      '/api/v1/auth/totp/setup',
      { method: 'POST' }
    )
  }

  /** Confirm enrolment with a code from the authenticator. Returns recovery codes ONCE. */
  async totpVerify(code: string) {
    return this.request<{ mfa_enabled: boolean; recovery_codes?: string[] }>(
      '/api/v1/auth/totp/verify',
      { method: 'POST', body: JSON.stringify({ code }) }
    )
  }

  /** Turn MFA off. Re-authenticates with the account password, not a TOTP code. */
  async totpDisable(currentPassword: string) {
    return this.request<{ mfa_enabled: boolean }>('/api/v1/auth/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword }),
    })
  }

  // -------------------------------------------- Asset ownership proof
  //
  // Scans are refused for targets whose ownership was never established. The
  // platform previously had no such check: any authenticated user could add any
  // domain or a /16 and have it port-scanned.
  async startAssetVerification(id: string) {
    return this.request<{ method: string; record_name: string; record_value: string; instructions: string }>(
      `/api/v1/assets/${id}/verification/start`, { method: 'POST' }
    )
  }

  async checkAssetVerification(id: string) {
    return this.request<{ status: string; detail?: string; observed?: string[] }>(
      `/api/v1/assets/${id}/verification/check`, { method: 'POST' }
    )
  }

  /** IP and CIDR targets only — a domain has DNS proof and must use it. */
  async attestAssetAuthority(id: string, statement: string) {
    return this.request<{ status: string; detail?: string }>(
      `/api/v1/assets/${id}/attest`,
      { method: 'POST', body: JSON.stringify({ statement }) }
    )
  }

  // ------------------------------------------------------------- Vendors
  // Art. 21(2)(d) supply chain. The dashboard rendered the inventory and the scores
  // while offering no way to enter a vendor, so the module read data the
  // product gave you no means to create.
  async createVendor(data: Record<string, unknown>) {
    return this.request<any>('/api/v1/vendors', { method: 'POST', body: JSON.stringify(data) })
  }

  async updateVendor(id: string, data: Record<string, unknown>) {
    return this.request<any>(`/api/v1/vendors/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  async deleteVendor(id: string) {
    return this.request<void>(`/api/v1/vendors/${id}`, { method: 'DELETE' })
  }

  // ----------------------------------------------------------------- BIA
  async createBiaProcess(data: Record<string, unknown>) {
    return this.request<any>('/api/v1/bia', { method: 'POST', body: JSON.stringify(data) })
  }

  async updateBiaProcess(id: string, data: Record<string, unknown>) {
    return this.request<any>(`/api/v1/bia/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  async deleteBiaProcess(id: string) {
    return this.request<void>(`/api/v1/bia/${id}`, { method: 'DELETE' })
  }

  // ----------------------------------------------------------- Incidents
  //
  // These target /incident-monitor, NOT /incidents. The two are different
  // tables: `incidents` carries the Art. 23 deadlines and is what the countdown,
  // the Celery alerting task and the report dossier all read, while
  // `incident_reports` behind /api/v1/incidents is the CSIRT submission
  // artefact. Nothing ever created an `incidents` row, so an incident declared
  // through the documented endpoint was invisible to the 24 h clock. Declaring
  // from the UI must produce the record the clock actually watches.
  async createIncident(data: Record<string, unknown>) {
    return this.request<any>('/api/v1/incident-monitor', {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  async updateIncident(id: string, data: Record<string, unknown>) {
    return this.request<any>(`/api/v1/incident-monitor/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    })
  }

  async deleteIncident(id: string) {
    return this.request<void>(`/api/v1/incident-monitor/${id}`, { method: 'DELETE' })
  }

  /** The CSIRT submission artefact (table `incident_reports`) — a different
   *  record from the lifecycle incident above. */
  async listIncidentReports(params?: Record<string, string>) {
    const qs = params ? `?${new URLSearchParams(params)}` : ''
    return this.request<any>(`/api/v1/incidents${qs}`)
  }

  async getIncidentTaxonomy() {
    return this.request<any>('/api/v1/incidents/taxonomy')
  }

  // ---------------------------------------------- Notification channels
  //
  // These back the Art. 23 deadline alerts. The settings screen used to hold
  // channels in React state and discard them on navigation, and no endpoint
  // existed behind it — so the deadline monitor always found zero channels.
  async listNotificationChannels() {
    return this.request<any[]>('/api/v1/notification-channels')
  }

  async createNotificationChannel(data: {
    channel_type: 'email' | 'webhook' | 'slack'
    name: string
    config: Record<string, string>
    events: string[]
    is_active?: boolean
  }) {
    return this.request<any>('/api/v1/notification-channels', {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  async updateNotificationChannel(id: string, data: Record<string, unknown>) {
    return this.request<any>(`/api/v1/notification-channels/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    })
  }

  async deleteNotificationChannel(id: string) {
    return this.request<void>(`/api/v1/notification-channels/${id}`, { method: 'DELETE' })
  }

  /** Send a sample alert. The real dispatch only runs on a 15-minute beat, so
   *  without this an operator cannot tell a working channel from a silent one
   *  until an actual incident deadline. */
  async testNotificationChannel(id: string) {
    return this.request<{ sent: number }>(`/api/v1/notification-channels/${id}/test`, {
      method: 'POST',
    })
  }

  async logout() {
    return this.request<void>('/api/v1/auth/logout', { method: 'POST' })
  }

  async getMe() {
    return this.request<any>('/api/v1/auth/me')
  }

  async updateMe(data: any) {
    return this.request<any>('/api/v1/auth/me', { method: 'PATCH', body: JSON.stringify(data) })
  }

  /**
   * Audit B04: dedicated endpoint for password rotation. Previously
   * `updateMe({current_password, new_password})` was called and the
   * fields were silently dropped by the UserUpdate Pydantic model.
   * The new POST /auth/change-password verifies the current password
   * with passlib, hashes the new one, stamps `password_changed_at`
   * (which invalidates every other session via JWT iat watermark),
   * and re-issues this session's cookies. Returns 204.
   */
  async changePassword(data: { current_password: string; new_password: string }) {
    return this.request<void>('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  /**
   * Audit B05: kicks off the reset-by-email flow. The API ALWAYS
   * returns 204 regardless of whether the email exists, so the FE
   * must show the same success state on every call (otherwise the
   * differing UI becomes an enumeration oracle).
   */
  async forgotPassword(email: string) {
    return this.request<void>('/api/v1/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    })
  }

  /**
   * Audit B05: completes the reset flow. Token comes from the URL
   * query string of the emailed link. On success the API returns 204
   * and stamps the JWT iat watermark — any prior session this user
   * had open is now invalid, so we route them through /login.
   */
  async resetPassword(token: string, newPassword: string) {
    return this.request<void>('/api/v1/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, new_password: newPassword }),
    })
  }

  /**
   * v2.4.16 audit B-DRA-02: switch the active organization.
   *
   * Posts the target org_id; the API mints fresh access/refresh/csrf
   * tokens with the new org_id claim and rotates the cookies via
   * Set-Cookie. Returns the same TokenResponse shape as /login so the
   * caller can update the auth-store with the new user + org_id.
   *
   * The caller is expected to clear the TanStack Query cache after a
   * successful switch — every screen's data is RLS-scoped, so stale
   * cache from the previous org would render the wrong tenant's
   * scans / findings / assets.
   */
  async switchOrg(organizationId: string) {
    return this.request<{
      access_token: string
      refresh_token: string
      csrf_token: string
      token_type: string
      user: any
      org_id: string | null
    }>('/api/v1/auth/switch-org?slim=true', {
      method: 'POST',
      body: JSON.stringify({ organization_id: organizationId }),
    })
  }

  // ------------------------------------------------------------------- Scans
  async listScans(page = 1, limit = 20, status?: string) {
    const qs = new URLSearchParams({ page: String(page), limit: String(limit) })
    if (status) qs.set("status", status)
    return this.request<any>(`/api/v1/scans?${qs.toString()}`)
  }

  async createScan(data: any) {
    return this.request<any>('/api/v1/scans', { method: 'POST', body: JSON.stringify(data) })
  }

  async getScan(id: string) {
    return this.request<any>(`/api/v1/scans/${id}`)
  }

  async getScanResults(scanId: string) {
    return this.request<any>(`/api/v1/scans/${scanId}/results`)
  }

  async getScanFindings(scanId: string) {
    return this.request<any>(`/api/v1/scans/${scanId}/findings`)
  }

  async cancelScan(scanId: string) {
    return this.request<any>(`/api/v1/scans/${scanId}/cancel`, { method: 'POST' })
  }

  async compareScan(scanId: string, otherId: string) {
    return this.request<any>(`/api/v1/scans/${scanId}/compare/${otherId}`)
  }

  // ---------------------------------------------------------------- Findings
  async listFindings(params: Record<string, string> = {}) {
    const qs = new URLSearchParams(params).toString()
    return this.request<any>(`/api/v1/findings?${qs}`)
  }

  async updateFinding(id: string, data: any) {
    return this.request<any>(`/api/v1/findings/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  async getFindingStats() {
    return this.request<any>('/api/v1/findings/stats')
  }

  async bulkUpdateFindings(findingIds: string[], status: string, resolutionNote?: string) {
    return this.request<any>('/api/v1/findings/bulk-update', {
      method: 'POST',
      body: JSON.stringify({ finding_ids: findingIds, status, resolution_note: resolutionNote })
    })
  }

  // -------------------------------------------------- Incident monitor (Art.23)
  async listIncidentMonitor(onlyOpen = false) {
    const qs = onlyOpen ? '?only_open=true' : ''
    return this.request<any>(`/api/v1/incident-monitor${qs}`)
  }

  async getIncidentMonitor(id: string) {
    return this.request<any>(`/api/v1/incident-monitor/${id}`)
  }

  /** Record that an Art. 23 obligation was submitted to CSIRT Italia.
   *
   *  Submission happens on csirt.gov.it — there is no API to submit to — so the
   *  platform cannot observe it. Until this existed, the three `*_sent_at`
   *  columns were read by the deadline task, by the API and by the countdown
   *  below, and written by nothing: an operator who filed the Early Warning on
   *  time kept receiving breach alerts for it, daily, with no way to say it was
   *  done short of closing or deleting the incident. */
  async recordIncidentSubmission(
    id: string,
    obligation: 'early_warning' | 'notification' | 'final_report',
    csirtReferenceId?: string,
  ) {
    return this.request<any>(`/api/v1/incident-monitor/${id}/submissions`, {
      method: 'POST',
      body: JSON.stringify({ obligation, csirt_reference_id: csirtReferenceId || null }),
    })
  }

  // ------------------------------------------------------ Certificate analysis

  /** Deep certificate analysis for one host: chain, key strength, CT logs,
   *  OCSP, SANs and an expiry risk band. The endpoint has always existed and
   *  no screen ever called it, so the only certificate signal the product
   *  surfaced was the scanner's expiry check. */
  async checkCertificate(domain: string, port = 443) {
    return this.request<any>('/api/v1/certificates/check', {
      method: 'POST',
      body: JSON.stringify({ domain, port }),
    })
  }

  // ------------------------------------------------------- ACN (Italy) / CSIRT

  /** The regulatory countdown: D.Lgs 138/2024 and the ACN determine, with days
   *  remaining and an urgency band per item. */
  async getComplianceDeadlines() {
    return this.request<any>('/api/v1/deadlines')
  }

  /** The "Red Button". Declares the incident — starting the Art. 23 clocks the
   *  monitor watches — and returns the Early Warning payload for manual
   *  submission to csirt.gov.it. It used to return the payload and persist
   *  nothing, so the operator held a document and no clock was running. */
  async csirtEmergency(data: {
    what_happened: string
    affected_services: string
    is_ongoing: boolean
    estimated_users_affected?: number | null
    detected_at?: string | null
  }) {
    return this.request<any>('/api/v1/csirt/emergency', {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  /** Vendor inventory in the shape of the ACN list of relevant NIS suppliers (Determinazione 314287/2026, art. 18). */
  async exportAcnArt18() {
    return this.request<any>('/api/v1/acn-export/art18')
  }

  /** BIA export in the ACN shape. */
  async exportAcnBia() {
    return this.request<any>('/api/v1/acn-export/bia')
  }

  // -------------------------------------------------------------- Governance
  async listGovernance(params: Record<string, string> = {}) {
    const qs = new URLSearchParams(params).toString()
    return this.request<any>(`/api/v1/governance${qs ? `?${qs}` : ''}`)
  }

  async getGovernanceScore() {
    return this.request<any>('/api/v1/governance/score')
  }

  async getRiskSummary() {
    return this.request<any>('/api/v1/governance/risk-summary')
  }

  async seedGovernance() {
    return this.request<any>('/api/v1/governance/seed', { method: 'POST' })
  }

  /** Add the template items this organization lacks and refresh the template
   * text of the ones it has; status, owner and evidence are left alone. */
  async syncGovernanceTemplate() {
    return this.request<{ created: string[]; updated: string[] }>('/api/v1/governance/sync-template', { method: 'POST' })
  }

  async syncRisk() {
    return this.request<any>('/api/v1/governance/sync-risk', { method: 'POST' })
  }

  async updateGovernanceItem(id: string, data: any) {
    return this.request<any>(`/api/v1/governance/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  // ------------------------------------- Board decisions (D.Lgs 138/2024, art. 23)
  // Append-only: there is no update and no delete. A correction is a new
  // decision whose supersedes_id names the one it replaces.
  async listBoardDecisions() {
    return this.request<BoardDecisionList>('/api/v1/board-decisions')
  }

  async getBoardDecisionCoverage() {
    return this.request<BoardDecisionCoverage>('/api/v1/board-decisions/coverage')
  }

  async recordBoardDecision(data: BoardDecisionCreate) {
    return this.request<BoardDecision>('/api/v1/board-decisions', { method: 'POST', body: JSON.stringify(data) })
  }

  // ------------------------------------------------- Vendors (Art. 21(2)(d) supply chain)
  async listVendors() {
    return this.request<any>('/api/v1/vendors')
  }

  async getVendorStats() {
    return this.request<any>('/api/v1/vendors/stats')
  }

  // ----------------------------------------------------------------- BIA
  async listBia() {
    return this.request<any>('/api/v1/bia')
  }

  async getBiaMatrix() {
    return this.request<any>('/api/v1/bia/matrix')
  }

  // ------------------------------------------------------------------ Assets
  async listAssets(page = 1, pageSize?: number) {
    const size = pageSize ? `&page_size=${pageSize}` : ""
    return this.request<any>(`/api/v1/assets?page=${page}${size}`)
  }

  async createAsset(data: any) {
    return this.request<any>('/api/v1/assets', { method: 'POST', body: JSON.stringify(data) })
  }

  async updateAsset(id: string, data: any) {
    return this.request<any>(`/api/v1/assets/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  async deleteAsset(id: string) {
    return this.request<any>(`/api/v1/assets/${id}`, { method: 'DELETE' })
  }

  // ----------------------------------------------------------- Organizations
  async getOrg(id: string) {
    return this.request<any>(`/api/v1/organizations/${id}`)
  }

  async listOrgs() {
    return this.request<any>('/api/v1/organizations')
  }

  /**
   * v2.4.18: self-serve organization creation. The current user
   * becomes admin + accepted member of the new org automatically.
   * Slug is derived server-side from `name`. The caller's UI is
   * expected to follow up with `switchOrg(newOrgId)` if the user
   * wants to move into the freshly-created tenant.
   */
  async createOrg(data: { name: string }) {
    return this.request<{
      id: string
      name: string
      slug: string
      plan: string
      created_at: string
      updated_at: string
    }>('/api/v1/organizations', {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  async updateOrg(orgId: string, data: any) {
    return this.request<any>(`/api/v1/organizations/${orgId}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  async listMembers(orgId: string) {
    return this.request<any>(`/api/v1/organizations/${orgId}/members`)
  }

  async inviteMember(orgId: string, data: { email: string; role: string }) {
    return this.request<any>(`/api/v1/organizations/${orgId}/members`, {
      method: 'POST',
      body: JSON.stringify(data),
    })
  }

  async updateMemberRole(orgId: string, memberId: string, role: string) {
    return this.request<any>(`/api/v1/organizations/${orgId}/members/${memberId}`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    })
  }

  async removeMember(orgId: string, memberId: string) {
    return this.request<any>(`/api/v1/organizations/${orgId}/members/${memberId}`, {
      method: 'DELETE',
    })
  }

  // ---------------------------------------------------------------- API Keys
  async listApiKeys() {
    return this.request<any>('/api/v1/api-keys')
  }

  async createApiKey(data: { name: string }) {
    return this.request<any>('/api/v1/api-keys', { method: 'POST', body: JSON.stringify(data) })
  }

  async revokeApiKey(id: string) {
    return this.request<any>(`/api/v1/api-keys/${id}`, { method: 'DELETE' })
  }

  // -------------------------------------------------------------- Audit Log
  async listAuditLogs(params: {
    page?: number
    page_size?: number
    action?: string
    resource_type?: string
    user_id?: string
  } = {}) {
    const qs = new URLSearchParams()
    if (params.page) qs.set('page', String(params.page))
    if (params.page_size) qs.set('page_size', String(params.page_size))
    if (params.action) qs.set('action', params.action)
    if (params.resource_type) qs.set('resource_type', params.resource_type)
    if (params.user_id) qs.set('user_id', params.user_id)
    const tail = qs.toString() ? `?${qs.toString()}` : ''
    return this.request<any>(`/api/v1/audit-logs${tail}`)
  }

  // ----------------------------------------------------------------- Reports
  async generateReport(scanId: string, format: string) {
    // The FastAPI endpoint takes scan_id and format as *query parameters*,
    // not body — it has no Pydantic body model. Posting JSON returned 422.
    const qs = new URLSearchParams({ scan_id: scanId, format })
    return this.request<{
      task_id: string
      status: string
      format: string
      scan_id: string
    }>(`/api/v1/reports/generate?${qs.toString()}`, { method: 'POST' })
  }

  async getReportStatus(taskId: string) {
    return this.request<any>(`/api/v1/reports/status/${taskId}`)
  }

  getReportDownloadUrl(taskId: string) {
    return `${this.baseUrl}/api/v1/reports/download/${taskId}`
  }

  // --------------------------------------------------------------- Schedules
  async listSchedules() {
    return this.request<any>('/api/v1/schedules')
  }

  async createSchedule(data: any) {
    return this.request<any>('/api/v1/schedules', { method: 'POST', body: JSON.stringify(data) })
  }

  async updateSchedule(id: string, data: any) {
    return this.request<any>(`/api/v1/schedules/${id}`, { method: 'PATCH', body: JSON.stringify(data) })
  }

  async deleteSchedule(id: string) {
    return this.request<any>(`/api/v1/schedules/${id}`, { method: 'DELETE' })
  }

  async triggerSchedule(id: string) {
    return this.request<any>(`/api/v1/schedules/${id}/run`, { method: 'POST' })
  }
}

export const api = new ApiClient(API_BASE)
