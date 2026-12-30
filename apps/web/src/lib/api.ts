import type { components } from "@contracts";

export type Schemas = components["schemas"];
export type Incident = Schemas["IncidentRow"];
export type Detail = Schemas["IncidentDetail"];
export type Analysis = Schemas["AnalysisOut"];
export type Evidence = Schemas["EvidenceOut"];
export type Me = Schemas["Me"];

export class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string) {
    super(message);
  }
}

let csrf = "";
export const setCsrf = (t: string) => { csrf = t; };

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method: init.method ?? "GET",
      credentials: "same-origin",
      headers: {
        ...(init.body !== undefined && { "Content-Type": "application/json" }),
        ...(init.method && init.method !== "GET" && { "X-CSRF-Token": csrf }),
      },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
  } catch {
    throw new ApiError(0, "NETWORK");
  }
  if (res.status === 401 && !path.startsWith("/auth/")) window.dispatchEvent(new Event("session-expired"));
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new ApiError(res.status, typeof data.detail === "string" ? data.detail : `HTTP ${res.status}`, data.code);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}

export const query = (params: Record<string, string | number | boolean | string[] | undefined | null>) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (Array.isArray(v)) v.forEach((x) => q.append(k, x));
    else if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
};
