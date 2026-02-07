export type User = {
  id: number;
  clientId: number;
  vendorId?: number;
  role: "client_admin" | "vendor_admin" | "vendor_viewer";
  name: string;
  email: string;
  status: string;
};

export type Vendor = {
  id: number;
  clientId: number;
  name: string;
  externalKey: string;
  status: string;
  createdAt: string;
};

export type TokenPermission = {
  endpoint: string;
  method: string;
  canAccess: boolean;
};

export type APIToken = {
  id: number;
  vendorId: number;
  name: string;
  tokenPrefix: string;
  tokenLast4: string;
  status: string;
  rateLimitPerMinute: number;
  burstLimit: number;
  createdAt: string;
  lastUsedAt?: string;
  expiresAt?: string;
  permissions: TokenPermission[];
};

export type TokenStats = {
  tokenId: number;
  totalRequests: number;
  successRequests: number;
  errorRequests: number;
  averageLatencyMs: number;
  requestsLastMinute: number;
  requestsLastSecond: number;
  rateLimitPerMinute: number;
  burstLimit: number;
  remainingThisMinute: number;
  remainingBurst: number;
  statusBreakdown: Array<{ statusCode: number; count: number }>;
};

const API_BASE = import.meta.env.VITE_API_BASE ?? (import.meta.env.DEV ? "http://localhost:8080" : "");

export async function apiRequest<T>(path: string, token?: string, method = "GET", body?: unknown): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json"
  };

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error((data as { error?: string }).error ?? "Request failed");
  }

  return data as T;
}
