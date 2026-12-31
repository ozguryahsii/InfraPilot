import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AiPanel } from "../components/AiPanel";
import { WithCites } from "../components/evidence";
import { ReviewPanel } from "../components/ReviewPanel";
import { ToastProvider } from "../components/ui";
import type { Detail, Evidence } from "../lib/api";
import { bytes, dateTime, dayRange, duration } from "../lib/format";
import { I18nProvider } from "../lib/i18n";
import { messages } from "../lib/messages";
import { SessionProvider } from "../lib/session";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const me = (permissions: string[]) => ({ id: "u", name: "Demo Analist", role: "analyst", organization: "Demo", is_demo: true, permissions, csrf_token: "tok" });

function mount(ui: ReactNode, permissions: string[], fetcher: (url: string, init?: RequestInit) => Response = () => json({})) {
  const f = vi.fn(async (url: string, init?: RequestInit) => (url.endsWith("/auth/me") ? json(me(permissions)) : fetcher(url, init)));
  vi.stubGlobal("fetch", f);
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><I18nProvider initial="tr"><ToastProvider><SessionProvider><MemoryRouter>{ui}</MemoryRouter></SessionProvider></ToastProvider></I18nProvider></QueryClientProvider>);
  return f;
}
const inc = (x: object = {}) => ({ id: "i1", case_no: "VK-00001", workflow_status: "open", verdict_stale: false, evidence_version: 1, reviews: [], ai_status: "completed", latest_analysis: null, analyses: [], ...x }) as unknown as Detail;
const evidence = [{ id: "e1", ref: "E-001", kind: "fields", label: "fields", source_ref: "body", data: {}, row_hash: "x", evidence_version: 1 }] as unknown as Evidence[];
const analysis = (x: object) => ({ id: "a", sequence: 1, status: "completed", is_mock: true, provider: "mock", model: "m", prompt_version: "p", mask_policy_version: 1, evidence_version: 1, created_at: "2026-12-30T06:00:00Z", input_fingerprint: "f".repeat(64), problems: [], retrieved_cases: [], omitted: {}, result: null, ...x });

describe("metinler", () => {
  it("koddaki her sabit anahtar iki dilde de tanımlı", () => {
    const src = import.meta.glob("../{pages,components}/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
    const used = Object.values(src).flatMap((s) => [...s.matchAll(/\bt\("([\w.]+)"/g)].map((m) => m[1]));
    expect(used.length).toBeGreaterThan(100);
    expect([...new Set(used)].filter((k) => !messages[k])).toEqual([]);
    expect(Object.entries(messages).filter(([, v]) => !v[0] || !v[1]).map(([k]) => k)).toEqual([]);
  });
});

describe("biçimlendirme", () => {
  it("UTC zamanı İstanbul saatine çevirir", () => {
    expect(dateTime("2026-12-30T21:30:00Z", "tr")).toContain("31.12.2026");
    expect(dateTime("2026-12-30T21:30:00Z", "tr")).toContain("00:30");
  });
  it("günler, süre ve boyut", () => {
    expect(dayRange(new Date("2026-12-28T22:00:00Z"), new Date("2026-12-30T10:00:00Z"))).toEqual(["2026-12-29", "2026-12-30"]);
    expect(duration(3 * 3600 + 120, "tr")).toBe("3 sa 2 dk");
    expect(bytes(1_500_000, "tr")).toBe("1,5 MB");
  });
});

describe("kanıt atfı", () => {
  it("E-003 düğme olur ve satırı açar", async () => {
    const open = vi.fn();
    mount(<WithCites text="Yükleme görüldü (E-003, E-004)." onOpen={open} />, []);
    await userEvent.click(screen.getByRole("button", { name: /E-004/ }));
    expect(open).toHaveBeenCalledWith("E-004");
  });
});

describe("analist kararı", () => {
  it("gerekçe ve kanıt olmadan kaydedilemez, sonra doğru gövdeyi gönderir", async () => {
    const f = mount(<ReviewPanel inc={inc()} evidence={evidence} onEvidence={() => {}} />, ["review:write"]);
    const save = await screen.findByRole("button", { name: messages["review.save"][0] });
    expect(save).toBeDisabled();
    expect(screen.getByRole("button", { name: messages["review.complete"][0] })).toBeDisabled();
    await userEvent.click(screen.getByRole("radio", { name: /Yanlış alarm/ }));
    await userEvent.type(screen.getByLabelText(new RegExp(messages["review.rationale"][0])), "Planlı bakım doğrulandı");
    expect(save).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox", { name: /E-001/ }));
    await userEvent.click(save);
    await waitFor(() => expect(f.mock.calls.some(([u]) => u.endsWith("/reviews"))).toBe(true));
    const [, init] = f.mock.calls.find(([u]) => u.endsWith("/reviews"))!;
    expect(JSON.parse(String(init!.body))).toMatchObject({ verdict: "false_positive", evidence_refs: ["E-001"] });
    expect(new Headers(init!.headers).get("X-CSRF-Token")).toBe("tok");
  });
  it("izleyiciye form göstermez", async () => {
    mount(<ReviewPanel inc={inc()} evidence={evidence} onEvidence={() => {}} />, []);
    expect(await screen.findByText(messages["review.readOnly"][0])).toBeInTheDocument();
    expect(screen.queryByRole("radio")).toBeNull();
  });
  it("sunucu hatasında yazılan gerekçe kaybolmaz", async () => {
    mount(<ReviewPanel inc={inc()} evidence={evidence} onEvidence={() => {}} />, ["review:write"], () => json({ detail: "Hata" }, 500));
    await userEvent.click(await screen.findByRole("radio", { name: /Yanlış alarm/ }));
    const box = screen.getByLabelText(new RegExp(messages["review.rationale"][0]));
    await userEvent.type(box, "Planlı bakım doğrulandı");
    await userEvent.click(screen.getByRole("checkbox", { name: /E-001/ }));
    await userEvent.click(screen.getByRole("button", { name: messages["review.save"][0] }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(box).toHaveValue("Planlı bakım doğrulandı");
  });
});

describe("AI paneli", () => {
  it("mock yanıtı gerçek AI gibi göstermez", async () => {
    const result = { summary_tr: "Özet", ai_assessment: "suspicious", confidence: "low", evidence_ids: ["E-001"], observations: [], hypotheses: [], unknowns: [], recommended_checks: [], similar_case_ids: [], draft_reply_tr: "Taslak" };
    mount(<AiPanel inc={inc({ latest_analysis: analysis({ result }) })} onEvidence={() => {}} />, []);
    expect(await screen.findByText(messages["aiPanel.mock"][0])).toBeInTheDocument();
  });
  it("uzun listede ilk beşi gösterir, kalanı saklandığını söyleyip açar", async () => {
    const checks = Array.from({ length: 8 }, (_, i) => `Kontrol ${i + 1}`);
    const result = { summary_tr: "Özet", ai_assessment: "suspicious", confidence: "low", evidence_ids: ["E-001"], observations: [], hypotheses: [], unknowns: [], recommended_checks: checks, similar_case_ids: [], draft_reply_tr: "Taslak" };
    mount(<AiPanel inc={inc({ latest_analysis: analysis({ result }) })} onEvidence={() => {}} />, []);
    expect(await screen.findByText("Kontrol 5")).toBeInTheDocument();
    expect(screen.queryByText("Kontrol 6")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "3 madde daha göster" }));
    expect(screen.getByText("Kontrol 8")).toBeInTheDocument();
  });
  it("engellenen gönderimi sonuç gibi değil, nedeniyle gösterir", async () => {
    mount(<AiPanel inc={inc({ ai_status: "blocked", latest_analysis: analysis({ status: "blocked", problems: ["residual:email"] }) })} onEvidence={() => {}} />, []);
    expect(await screen.findByText(messages["aiPanel.blocked"][0])).toBeInTheDocument();
    expect(screen.getByText(messages["residual.email"][0])).toBeInTheDocument();
    expect(screen.queryByText(messages["aiPanel.what"][0])).toBeNull();
  });
});
