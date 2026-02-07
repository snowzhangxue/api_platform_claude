import { FormEvent, useEffect, useMemo, useState } from "react";
import { APIToken, TokenPermission, TokenStats, User, Vendor, apiRequest } from "./lib/api";

type AuthMode = "login" | "register";

const EMPTY_STATS: TokenStats = {
  tokenId: 0,
  totalRequests: 0,
  successRequests: 0,
  errorRequests: 0,
  averageLatencyMs: 0,
  requestsLastMinute: 0,
  requestsLastSecond: 0,
  rateLimitPerMinute: 0,
  burstLimit: 0,
  remainingThisMinute: 0,
  remainingBurst: 0,
  statusBreakdown: []
};

export default function App() {
  const [authMode, setAuthMode] = useState<AuthMode>("login");
  const [sessionToken, setSessionToken] = useState<string>(() => localStorage.getItem("session_token") ?? "");
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [vendors, setVendors] = useState<Vendor[]>([]);
  const [selectedVendorId, setSelectedVendorId] = useState<number | null>(null);
  const [vendorUsers, setVendorUsers] = useState<User[]>([]);
  const [vendorTokens, setVendorTokens] = useState<APIToken[]>([]);
  const [selectedTokenId, setSelectedTokenId] = useState<number | null>(null);
  const [selectedTokenStats, setSelectedTokenStats] = useState<TokenStats>(EMPTY_STATS);
  const [rawTokenReveal, setRawTokenReveal] = useState<string>("");
  const [flashError, setFlashError] = useState<string>("");
  const [flashSuccess, setFlashSuccess] = useState<string>("");

  const [registerClientName, setRegisterClientName] = useState("");
  const [registerAdminName, setRegisterAdminName] = useState("");
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");

  const [newVendorName, setNewVendorName] = useState("");
  const [newVendorExternalKey, setNewVendorExternalKey] = useState("");

  const [newVendorUserName, setNewVendorUserName] = useState("");
  const [newVendorUserEmail, setNewVendorUserEmail] = useState("");
  const [newVendorUserPassword, setNewVendorUserPassword] = useState("");
  const [newVendorUserRole, setNewVendorUserRole] = useState<"vendor_admin" | "vendor_viewer">("vendor_admin");

  const [newTokenName, setNewTokenName] = useState("");
  const [newTokenRate, setNewTokenRate] = useState(120);
  const [newTokenBurst, setNewTokenBurst] = useState(20);
  const [newTokenPermissions, setNewTokenPermissions] = useState("GET /orders\nPOST /orders\nGET /inventory");

  const [editablePermissions, setEditablePermissions] = useState("");
  const [editableRate, setEditableRate] = useState(0);
  const [editableBurst, setEditableBurst] = useState(0);

  const [usageEndpoint, setUsageEndpoint] = useState("/orders");
  const [usageMethod, setUsageMethod] = useState("GET");
  const [usageStatusCode, setUsageStatusCode] = useState(200);
  const [usageLatency, setUsageLatency] = useState(34);
  const [usageErrorMessage, setUsageErrorMessage] = useState("");

  const selectedVendor = useMemo(
    () => vendors.find((vendor) => vendor.id === selectedVendorId) ?? null,
    [vendors, selectedVendorId]
  );

  const selectedToken = useMemo(
    () => vendorTokens.find((token) => token.id === selectedTokenId) ?? null,
    [vendorTokens, selectedTokenId]
  );

  useEffect(() => {
    if (!sessionToken) {
      resetDashboardState();
      return;
    }

    void bootstrap();
  }, [sessionToken]);

  useEffect(() => {
    if (!selectedToken) {
      setEditablePermissions("");
      setEditableRate(0);
      setEditableBurst(0);
      setSelectedTokenStats(EMPTY_STATS);
      return;
    }

    setEditablePermissions(serializePermissions(selectedToken.permissions));
    setEditableRate(selectedToken.rateLimitPerMinute);
    setEditableBurst(selectedToken.burstLimit);
    void refreshTokenStats(selectedToken.id);
  }, [selectedToken]);

  async function bootstrap() {
    try {
      const me = await apiRequest<User>("/api/me", sessionToken);
      setCurrentUser(me);
      await refreshVendors(me);
    } catch (error) {
      setFlashError((error as Error).message);
      logout();
    }
  }

  async function refreshVendors(user = currentUser) {
    if (!user) {
      return;
    }

    const vendorList = await apiRequest<Vendor[]>("/api/vendors", sessionToken);
    setVendors(vendorList);

    const preferredVendorId =
      selectedVendorId && vendorList.some((v) => v.id === selectedVendorId)
        ? selectedVendorId
        : vendorList[0]?.id ?? null;

    setSelectedVendorId(preferredVendorId);
    if (preferredVendorId) {
      await loadVendorWorkspace(preferredVendorId);
    } else {
      setVendorUsers([]);
      setVendorTokens([]);
      setSelectedTokenId(null);
    }
  }

  async function loadVendorWorkspace(vendorId: number) {
    const [users, tokens] = await Promise.all([
      apiRequest<User[]>(`/api/vendors/${vendorId}/users`, sessionToken),
      apiRequest<APIToken[]>(`/api/vendors/${vendorId}/tokens`, sessionToken)
    ]);

    setVendorUsers(users);
    setVendorTokens(tokens);
    const preferredTokenId = selectedTokenId && tokens.some((t) => t.id === selectedTokenId) ? selectedTokenId : tokens[0]?.id ?? null;
    setSelectedTokenId(preferredTokenId);
  }

  async function refreshTokenStats(tokenId: number) {
    const from = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const to = new Date().toISOString();
    const stats = await apiRequest<TokenStats>(
      `/api/tokens/${tokenId}/stats?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
      sessionToken
    );
    setSelectedTokenStats(stats);
  }

  async function handleAuthSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFlashError("");
    setFlashSuccess("");

    try {
      const path = authMode === "register" ? "/api/auth/register-client" : "/api/auth/login";
      const payload =
        authMode === "register"
          ? {
              clientName: registerClientName,
              adminName: registerAdminName,
              email: loginEmail,
              password: loginPassword
            }
          : {
              email: loginEmail,
              password: loginPassword
            };

      const response = await apiRequest<{ token: string; user: User }>(path, undefined, "POST", payload);
      localStorage.setItem("session_token", response.token);
      setSessionToken(response.token);
      setCurrentUser(response.user);
      setFlashSuccess("Session established.");
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  async function createVendor(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!newVendorName.trim()) {
      return;
    }

    try {
      setFlashError("");
      const created = await apiRequest<Vendor>("/api/vendors", sessionToken, "POST", {
        name: newVendorName,
        externalKey: newVendorExternalKey || newVendorName.toLowerCase().replace(/\s+/g, "-")
      });
      setVendors((prev) => [created, ...prev]);
      setSelectedVendorId(created.id);
      setNewVendorName("");
      setNewVendorExternalKey("");
      await loadVendorWorkspace(created.id);
      setFlashSuccess(`Vendor ${created.name} created.`);
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  async function createVendorUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedVendorId) {
      return;
    }

    try {
      setFlashError("");
      await apiRequest<User>(`/api/vendors/${selectedVendorId}/users`, sessionToken, "POST", {
        role: newVendorUserRole,
        name: newVendorUserName,
        email: newVendorUserEmail,
        password: newVendorUserPassword
      });
      setNewVendorUserName("");
      setNewVendorUserEmail("");
      setNewVendorUserPassword("");
      await loadVendorWorkspace(selectedVendorId);
      setFlashSuccess("Vendor user created.");
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  async function createToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedVendorId) {
      return;
    }

    try {
      setFlashError("");
      const created = await apiRequest<{ token: APIToken; rawToken: string }>(
        `/api/vendors/${selectedVendorId}/tokens`,
        sessionToken,
        "POST",
        {
          name: newTokenName,
          rateLimitPerMinute: newTokenRate,
          burstLimit: newTokenBurst,
          permissions: parsePermissions(newTokenPermissions)
        }
      );

      setRawTokenReveal(created.rawToken);
      setNewTokenName("");
      await loadVendorWorkspace(selectedVendorId);
      setSelectedTokenId(created.token.id);
      setFlashSuccess("Token created. Copy the raw token now.");
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  async function updateSelectedTokenPermissions() {
    if (!selectedTokenId) {
      return;
    }

    try {
      setFlashError("");
      await apiRequest<{ ok: boolean }>(`/api/tokens/${selectedTokenId}/permissions`, sessionToken, "PUT", {
        permissions: parsePermissions(editablePermissions)
      });
      if (selectedVendorId) {
        await loadVendorWorkspace(selectedVendorId);
      }
      setFlashSuccess("Permissions updated.");
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  async function updateSelectedTokenRateLimit() {
    if (!selectedTokenId) {
      return;
    }

    try {
      setFlashError("");
      await apiRequest<{ ok: boolean }>(`/api/tokens/${selectedTokenId}/rate-limit`, sessionToken, "PUT", {
        rateLimitPerMinute: editableRate,
        burstLimit: editableBurst
      });
      if (selectedVendorId) {
        await loadVendorWorkspace(selectedVendorId);
      }
      await refreshTokenStats(selectedTokenId);
      setFlashSuccess("Rate limits updated.");
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  async function addUsageEvent(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedTokenId) {
      return;
    }

    try {
      setFlashError("");
      await apiRequest<{ ok: boolean }>(`/api/tokens/${selectedTokenId}/usage`, sessionToken, "POST", {
        endpoint: usageEndpoint,
        method: usageMethod,
        statusCode: usageStatusCode,
        latencyMs: usageLatency,
        errorMessage: usageErrorMessage
      });
      await refreshTokenStats(selectedTokenId);
      setFlashSuccess("Usage event recorded.");
    } catch (error) {
      setFlashError((error as Error).message);
    }
  }

  function logout() {
    localStorage.removeItem("session_token");
    setSessionToken("");
    resetDashboardState();
  }

  function resetDashboardState() {
    setCurrentUser(null);
    setVendors([]);
    setSelectedVendorId(null);
    setVendorUsers([]);
    setVendorTokens([]);
    setSelectedTokenId(null);
    setSelectedTokenStats(EMPTY_STATS);
    setRawTokenReveal("");
  }

  if (!sessionToken || !currentUser) {
    return (
      <main className="auth-shell">
        <section className="auth-marketing">
          <p className="badge">Vendor API Command Center</p>
          <h1>Multi-tenant token governance for enterprise vendor ecosystems.</h1>
          <p>
            Create vendor workspaces, onboard vendor users, issue endpoint-scoped API tokens, and monitor usage/error/rate-limit data from a single control plane.
          </p>
          <div className="grid-lines" />
        </section>

        <section className="auth-panel">
          <h2>{authMode === "register" ? "Create Client Workspace" : "Sign In"}</h2>
          <form onSubmit={handleAuthSubmit}>
            {authMode === "register" && (
              <>
                <label>
                  Client Name
                  <input value={registerClientName} onChange={(event) => setRegisterClientName(event.target.value)} required />
                </label>
                <label>
                  Admin Name
                  <input value={registerAdminName} onChange={(event) => setRegisterAdminName(event.target.value)} required />
                </label>
              </>
            )}
            <label>
              Work Email
              <input type="email" value={loginEmail} onChange={(event) => setLoginEmail(event.target.value)} required />
            </label>
            <label>
              Password
              <input type="password" value={loginPassword} onChange={(event) => setLoginPassword(event.target.value)} minLength={8} required />
            </label>
            <button type="submit" className="primary-btn">
              {authMode === "register" ? "Launch Workspace" : "Login"}
            </button>
          </form>

          <button type="button" className="ghost-btn" onClick={() => setAuthMode(authMode === "register" ? "login" : "register") }>
            {authMode === "register" ? "Already have access? Login" : "Need a new client workspace? Register"}
          </button>

          {flashError ? <p className="error-text">{flashError}</p> : null}
          {flashSuccess ? <p className="success-text">{flashSuccess}</p> : null}
        </section>
      </main>
    );
  }

  return (
    <main className="dashboard-shell">
      <header className="dashboard-header">
        <div>
          <p className="badge">Enterprise SaaS Control</p>
          <h1>Vendor API Management</h1>
        </div>
        <div className="header-actions">
          <div className="user-chip">
            <strong>{currentUser.name}</strong>
            <span>{currentUser.role.replace("_", " ")}</span>
          </div>
          <button type="button" className="ghost-btn" onClick={logout}>
            Logout
          </button>
        </div>
      </header>

      <section className="dashboard-grid">
        <aside className="sidebar-card modules-sidebar">
          <section className="module-card">
            <h3>Vendors</h3>
            <ul className="vendor-list">
              {vendors.map((vendor) => (
                <li key={vendor.id}>
                  <button
                    type="button"
                    className={vendor.id === selectedVendorId ? "vendor-item active" : "vendor-item"}
                    onClick={() => {
                      setSelectedVendorId(vendor.id);
                      void loadVendorWorkspace(vendor.id);
                    }}
                  >
                    <span>{vendor.name}</span>
                    <small>{vendor.externalKey}</small>
                  </button>
                </li>
              ))}
            </ul>

            {currentUser.role === "client_admin" ? (
              <form onSubmit={createVendor} className="stack-form compact">
                <h4>New Vendor</h4>
                <input placeholder="Vendor name" value={newVendorName} onChange={(event) => setNewVendorName(event.target.value)} required />
                <input
                  placeholder="External key"
                  value={newVendorExternalKey}
                  onChange={(event) => setNewVendorExternalKey(event.target.value)}
                />
                <button type="submit" className="primary-btn">
                  Create Vendor
                </button>
              </form>
            ) : null}

            {currentUser.role === "client_admin" && selectedVendor ? (
              <form onSubmit={createVendorUser} className="stack-form compact">
                <h4>Add Vendor User</h4>
                <input placeholder="Name" value={newVendorUserName} onChange={(event) => setNewVendorUserName(event.target.value)} required />
                <input
                  type="email"
                  placeholder="Email"
                  value={newVendorUserEmail}
                  onChange={(event) => setNewVendorUserEmail(event.target.value)}
                  required
                />
                <input
                  type="password"
                  placeholder="Temporary password"
                  value={newVendorUserPassword}
                  minLength={8}
                  onChange={(event) => setNewVendorUserPassword(event.target.value)}
                  required
                />
                <select value={newVendorUserRole} onChange={(event) => setNewVendorUserRole(event.target.value as "vendor_admin" | "vendor_viewer") }>
                  <option value="vendor_admin">vendor_admin</option>
                  <option value="vendor_viewer">vendor_viewer</option>
                </select>
                <button type="submit" className="primary-btn">
                  Add User
                </button>
              </form>
            ) : null}
          </section>

          <section className="module-card">
            <h3>API Tokens</h3>
            <ul className="token-list">
              {vendorTokens.map((token) => (
                <li key={token.id}>
                  <button
                    type="button"
                    className={token.id === selectedTokenId ? "token-item active" : "token-item"}
                    onClick={() => setSelectedTokenId(token.id)}
                  >
                    <span>{token.name}</span>
                    <small>
                      {token.tokenPrefix}****{token.tokenLast4} | {token.rateLimitPerMinute}/min
                    </small>
                  </button>
                </li>
              ))}
            </ul>

            {currentUser.role !== "vendor_viewer" && selectedVendor ? (
              <form onSubmit={createToken} className="stack-form compact">
                <h4>Create Token</h4>
                <input placeholder="Token name" value={newTokenName} onChange={(event) => setNewTokenName(event.target.value)} required />
                <div className="split-input">
                  <input
                    type="number"
                    min={1}
                    value={newTokenRate}
                    onChange={(event) => setNewTokenRate(Number(event.target.value))}
                  />
                  <input
                    type="number"
                    min={1}
                    value={newTokenBurst}
                    onChange={(event) => setNewTokenBurst(Number(event.target.value))}
                  />
                </div>
                <textarea
                  rows={4}
                  value={newTokenPermissions}
                  onChange={(event) => setNewTokenPermissions(event.target.value)}
                  placeholder="METHOD /endpoint (one per line)"
                />
                <button type="submit" className="primary-btn">
                  Issue Token
                </button>
              </form>
            ) : null}

            {rawTokenReveal ? (
              <div className="token-reveal">
                <p>Raw token (only visible once)</p>
                <code>{rawTokenReveal}</code>
              </div>
            ) : null}
          </section>

          <section className="module-card">
            <h3>Permissions</h3>
            {selectedToken ? (
              currentUser.role !== "vendor_viewer" ? (
                <>
                  <textarea rows={6} value={editablePermissions} onChange={(event) => setEditablePermissions(event.target.value)} />
                  <button type="button" className="secondary-btn" onClick={() => void updateSelectedTokenPermissions()}>
                    Save Permissions
                  </button>
                  <div className="split-input">
                    <input type="number" min={1} value={editableRate} onChange={(event) => setEditableRate(Number(event.target.value))} />
                    <input type="number" min={1} value={editableBurst} onChange={(event) => setEditableBurst(Number(event.target.value))} />
                  </div>
                  <button type="button" className="secondary-btn" onClick={() => void updateSelectedTokenRateLimit()}>
                    Save Limits
                  </button>
                </>
              ) : (
                <p className="module-muted">Your role is read-only for permission and limit changes.</p>
              )
            ) : (
              <p className="module-muted">Select a token to manage endpoint permissions and rate limits.</p>
            )}
          </section>

          <section className="module-card">
            <h3>Usage</h3>
            {selectedToken ? (
              currentUser.role !== "vendor_viewer" ? (
                <form onSubmit={addUsageEvent} className="stack-form compact">
                  <input value={usageEndpoint} onChange={(event) => setUsageEndpoint(event.target.value)} placeholder="/endpoint" required />
                  <div className="split-input">
                    <input value={usageMethod} onChange={(event) => setUsageMethod(event.target.value.toUpperCase())} placeholder="GET" required />
                    <input
                      type="number"
                      min={100}
                      max={599}
                      value={usageStatusCode}
                      onChange={(event) => setUsageStatusCode(Number(event.target.value))}
                    />
                  </div>
                  <input
                    type="number"
                    min={0}
                    value={usageLatency}
                    onChange={(event) => setUsageLatency(Number(event.target.value))}
                    placeholder="Latency (ms)"
                  />
                  <input
                    value={usageErrorMessage}
                    onChange={(event) => setUsageErrorMessage(event.target.value)}
                    placeholder="Error message (optional)"
                  />
                  <button type="submit" className="secondary-btn">
                    Record Event
                  </button>
                </form>
              ) : (
                <p className="module-muted">Your role is read-only for usage simulation.</p>
              )
            ) : (
              <p className="module-muted">Select a token to record usage and error events.</p>
            )}
          </section>
        </aside>

        <section className="content-area">
          <div className="metrics-grid">
            <article className="metric-card">
              <p>Vendors</p>
              <h2>{vendors.length}</h2>
            </article>
            <article className="metric-card">
              <p>Tokens</p>
              <h2>{vendorTokens.length}</h2>
            </article>
            <article className="metric-card">
              <p>Requests (24h)</p>
              <h2>{selectedTokenStats.totalRequests}</h2>
            </article>
            <article className="metric-card">
              <p>Error Rate</p>
              <h2>
                {selectedTokenStats.totalRequests
                  ? `${Math.round((selectedTokenStats.errorRequests / selectedTokenStats.totalRequests) * 100)}%`
                  : "0%"}
              </h2>
            </article>
          </div>

          <div className="workspace-grid">
            <article className="panel-card">
              <h3>{selectedVendor ? `${selectedVendor.name} Team` : "Vendor Team"}</h3>
              <table>
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Email</th>
                    <th>Role</th>
                  </tr>
                </thead>
                <tbody>
                  {vendorUsers.map((user) => (
                    <tr key={user.id}>
                      <td>{user.name}</td>
                      <td>{user.email}</td>
                      <td>{user.role}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </article>

            <article className="panel-card">
              <h3>Token Telemetry</h3>
              {selectedToken ? (
                <>
                  <div className="mini-metrics">
                    <div>
                      <p>Selected Token</p>
                      <strong>{selectedToken.name}</strong>
                    </div>
                    <div>
                      <p>Remaining This Minute</p>
                      <strong>{selectedTokenStats.remainingThisMinute}</strong>
                    </div>
                    <div>
                      <p>Remaining Burst (1s)</p>
                      <strong>{selectedTokenStats.remainingBurst}</strong>
                    </div>
                    <div>
                      <p>Avg Latency</p>
                      <strong>{Math.round(selectedTokenStats.averageLatencyMs)} ms</strong>
                    </div>
                  </div>

                  <h4>Status Breakdown</h4>
                  <div className="status-grid">
                    {selectedTokenStats.statusBreakdown.map((item) => (
                      <div key={`${item.statusCode}`} className="status-chip">
                        <span>{item.statusCode}</span>
                        <strong>{item.count}</strong>
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <p>Select a token to view rate-limit and status telemetry.</p>
              )}
            </article>
          </div>

          {flashError ? <p className="error-text">{flashError}</p> : null}
          {flashSuccess ? <p className="success-text">{flashSuccess}</p> : null}
        </section>
      </section>
    </main>
  );
}

function parsePermissions(value: string): TokenPermission[] {
  const lines = value
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    return [{ endpoint: "*", method: "*", canAccess: true }];
  }

  return lines.map((line) => {
    const [methodPart, ...endpointParts] = line.split(/\s+/);
    const endpoint = endpointParts.join(" ") || "*";

    return {
      method: (methodPart || "*").toUpperCase(),
      endpoint,
      canAccess: true
    };
  });
}

function serializePermissions(permissions: TokenPermission[]): string {
  return permissions.map((permission) => `${permission.method} ${permission.endpoint}`).join("\n");
}
