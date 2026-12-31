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
let owner = "";
export const setSession = (m: Me | null) => { csrf = m?.csrf_token ?? ""; owner = m ? `${m.id}/${m.role}` : ""; };

/** Çerez başka bir sekmede değişmiş olabilir. Kişi aynıysa yeni belirteç sessizce alınır; değilse sayfa o hesaba geçer. */
export async function syncSession(byAction = false): Promise<boolean> {
  const was = owner;
  if (!was) return false;
  const m = await api<Me>("/auth/me").catch((e: unknown) => {
    if (e instanceof ApiError && e.status === 401) window.dispatchEvent(new Event("session-expired"));
    return null;
  });
  if (!m || owner !== was) return false;
  if (`${m.id}/${m.role}` === was) { csrf = m.csrf_token; return true; }
  window.dispatchEvent(new CustomEvent("session-changed", { detail: { me: m, byAction } }));
  return false;
}

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}, retry = true): Promise<T> {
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
    if (data.code === "CSRF" && retry) {
      const was = owner;
      if (await syncSession(true)) return api<T>(path, init, false);
      if (owner !== was) return new Promise<T>(() => {}); // ekran yeni hesapla baştan kuruldu, uyarıyı oturum gösterdi
    }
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
