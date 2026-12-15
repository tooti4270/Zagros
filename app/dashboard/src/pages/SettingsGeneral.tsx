// Settings → General — panel info, Panel Network and Advanced Mode.
// (Moved verbatim when Settings gained tabs: this is the tab the
// operator already knows.)
// (: admins and user templates are no longer second-class Settings
// widgets — both moved to first-class sidebar pages under "Management".)
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, BookOpen, Globe, ImagePlus, Lock, Palette, Save, Play, Send, Settings as SettingsIcon, ShieldCheck, TerminalSquare, Undo2 } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input, Select, Skeleton, Switch } from "../components/ui";
import { api, ApiError, adminQueryErrorKey } from "../lib/api";
import { useDigits, formatDuration } from "../lib/format";
import { useT } from "../lib/i18n";
import { applyUiState, useUI } from "../stores/ui";
import { TOUR_EVENT } from "../lib/tourEvent";
import { Link } from "react-router-dom";
import type { CertificateInfo, PanelInfo, PanelNetworkSettings } from "../lib/types";
import { DatabaseCard, SectionDomainsCard } from "./OverPanelCards";

interface NetworkApplyAccepted { accepted: boolean; public_url: string; operation_id: string; status: string }
interface NetworkApplyStatus { status: string; message?: string; rolled_back?: boolean; public_url?: string }

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Cross-origin readiness probe. Image loading reveals no API data, sends no
 * credentials, and still requires DNS + a browser-trusted TLS certificate. */
function probeNewOrigin(base: string, operationId: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const image = new Image();
    const timer = window.setTimeout(() => {
      image.src = "";
      reject(new Error("new origin health probe timed out"));
    }, 4000);
    image.onload = () => { window.clearTimeout(timer); resolve(); };
    image.onerror = () => { window.clearTimeout(timer); reject(new Error("not ready")); };
    image.referrerPolicy = "no-referrer";
    image.src = `${base.replace(/\/$/, "")}/api/zagros/network-transition/${operationId}.svg?t=${Date.now()}`;
  });
}

export default function SettingsGeneral() {
  const t = useT();
  const digits = useDigits();
  const { advancedMode, setAdvancedMode, theme, locale } = useUI();

  const info = useQuery({ queryKey: ["zagros", "panel-info"], queryFn: () => api.get<PanelInfo>("/zagros/panel/info"), retry: false });
  const networkQ = useQuery({ queryKey: ["zagros", "panel-network"], queryFn: () => api.get<PanelNetworkSettings>("/zagros/settings/panel-network") });
  const certsQ = useQuery({ queryKey: ["zagros", "certificates"], queryFn: () => api.get<{ certificates: CertificateInfo[] }>("/zagros/certificates") });

  const [network, setNetwork] = useState<PanelNetworkSettings | null>(null);
  const [networkTest, setNetworkTest] = useState<Record<string, unknown> | null>(null);
  const [networkTransition, setNetworkTransition] = useState("");

  useEffect(() => { if (networkQ.data) setNetwork(networkQ.data); }, [networkQ.data]);

  const testNetwork = useMutation({
    mutationFn: () => api.post<Record<string, unknown>>("/zagros/settings/panel-network/test", network),
    onSuccess: (data) => { setNetworkTest(data); toast.ok("panel network configuration is valid"); },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });
  const saveNetwork = useMutation({
    mutationFn: () => api.put("/zagros/settings/panel-network", network),
    onSuccess: () => toast.ok(t("common.saved")),
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });
  const applyNetwork = useMutation({
    mutationFn: () => api.post<NetworkApplyAccepted>("/zagros/settings/panel-network/apply", network),
    onSuccess: async (data) => {
      setNetworkTransition(`Applying host settings; waiting for ${data.public_url}…`);
      const deadline = Date.now() + 210_000;
      while (Date.now() < deadline) {
        // While the old origin is alive it can surface an explicit rollback.
        try {
          const status = await api.get<NetworkApplyStatus>(
            `/zagros/settings/panel-network/apply-status?operation_id=${encodeURIComponent(data.operation_id)}`,
          );
          if (status.status === "failed") {
            const message = status.message || "host apply failed";
            setNetworkTransition(status.rolled_back ? `${message} (rolled back)` : message);
            toast.error(message);
            return;
          }
        } catch { /* expected while the old listener is being recreated */ }

        try {
          await probeNewOrigin(data.public_url, data.operation_id);
          setNetworkTransition("New URL is healthy and its TLS connection was accepted by the browser. Redirecting…");
          const destination = `${data.public_url.replace(/\/$/, "")}${window.location.pathname}${window.location.search}${window.location.hash}`;
          window.location.assign(destination);
          return;
        } catch { /* not healthy yet */ }
        await sleep(1000);
      }
      setNetworkTransition("Timed out waiting for the new URL. The browser was not redirected; check apply status and rollback health.");
      toast.error("new panel URL did not become browser-reachable");
    },
    onError: (e) => {
      setNetworkTransition("");
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    },
  });

  return (
    <div className="space-y-4 animate-fade-up">
      <h1 className="flex items-center gap-2 text-lg font-bold tracking-tight">
        <SettingsIcon size={18} className="text-brand" />{t("nav.settings")}
      </h1>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title={t("panel")} subtitle={t("identity & runtime (read-only, .env is the source of truth)")} />
          {info.isLoading ? <Skeleton className="h-40" /> : info.isError ? (
            <p className="py-4 text-xs text-content-3">{t(adminQueryErrorKey(info.error))}</p>
          ) : (
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-[12.5px]">
              <Meta k={t("version")} v={<Badge tone="brand"><span dir="ltr">{info.data!.version}</span></Badge>} />
              <Meta k={t("app")} v={info.data!.app_name} />
              <Meta k={t("domain")} v={<span dir="ltr">{info.data!.domain || "—"}</span>} />
              <Meta k={t("tls mode")} v={info.data!.tls_mode} />
              <Meta k={t("database")} v={<span dir="ltr">{info.data!.database_driver}</span>} />
              <Meta k={t("uptime")} v={formatDuration(info.data!.uptime_seconds, digits)} />
              <Meta k={t("panel url")} v={<span className="break-all" dir="ltr">{info.data!.panel_base_url || "—"}</span>} />
              <Meta k={t("auth mode")} v={info.data!.client_auth_mode} />
            </dl>
          )}
        </Card>

        <WhiteLabelCard />

        <DomainSSLCard />

        <div className="lg:col-span-2"><SectionDomainsCard /></div>

        <DatabaseCard />

        <Card className="lg:col-span-2">
          <CardHeader title={t("Panel Network")} subtitle={t("validated host binding and managed TLS certificate")} />
          {networkQ.isError ? (
            <p className="py-4 text-xs text-content-3">{t(adminQueryErrorKey(networkQ.error))}</p>
          ) : !network ? <Skeleton className="h-56" /> : (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Field label={t("panel domain")}><Input value={network.domain ?? ""} onChange={(e) => setNetwork({ ...network, domain: e.target.value || null })} dir="ltr" placeholder="panel.example.com" /></Field>
              <Field label={t("public port")}><Input type="number" min={1} max={65535} value={network.port} onChange={(e) => setNetwork({ ...network, port: Number(e.target.value) || 8000 })} dir="ltr" /></Field>
              <Field label={t("protocol")}><Select value={network.scheme} onChange={(e) => setNetwork({ ...network, scheme: e.target.value as "http" | "https" })}><option value="http">HTTP</option><option value="https">HTTPS</option></Select></Field>
              <Field label={t("bind address")}><Input value={network.bind_address} onChange={(e) => setNetwork({ ...network, bind_address: e.target.value })} dir="ltr" /></Field>
              <Field label={t("trusted proxies")} hint={t("comma-separated CIDRs")}><Input value={network.trusted_proxies.join(", ")} onChange={(e) => setNetwork({ ...network, trusted_proxies: e.target.value.split(",").map((v) => v.trim()).filter(Boolean) })} dir="ltr" placeholder="10.0.0.0/8" /></Field>
              <Field label={t("TLS certificate")} hint={t("required for HTTPS")}><Select value={network.tls_certificate_id ?? ""} onChange={(e) => setNetwork({ ...network, tls_certificate_id: e.target.value || null })}><option value="">{t("None (HTTP only)")}</option>{(certsQ.data?.certificates ?? []).filter((c) => c.has_key && !c.expired).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</Select></Field>
              <label className="flex items-center gap-2.5 text-sm text-content-2"><Switch checked={network.hsts} onChange={(v) => setNetwork({ ...network, hsts: v })} label={t("HSTS")} />{t("HSTS")}</label>
              <label className="flex items-center gap-2.5 text-sm text-content-2"><Switch checked={network.redirect_http_to_https} onChange={(v) => setNetwork({ ...network, redirect_http_to_https: v })} label={t("redirect HTTP to HTTPS")} />{t("Redirect HTTP → HTTPS")}</label>
              <div className="flex flex-wrap items-end gap-2 sm:col-span-2 lg:col-span-3">
                <Button variant="secondary" onClick={() => testNetwork.mutate()} loading={testNetwork.isPending}>{t("test configuration")}</Button>
                <Button variant="secondary" onClick={() => saveNetwork.mutate()} loading={saveNetwork.isPending}><Save size={14} />{t("common.save")}</Button>
                <Button onClick={() => applyNetwork.mutate()} loading={applyNetwork.isPending}>{t("common.apply")}</Button>
              </div>
              {networkTransition && <p role="status" className="rounded-xl border border-brand/30 bg-brand-soft px-3 py-2 text-xs text-content-2 sm:col-span-2 lg:col-span-3">{networkTransition}</p>}
              {networkTest && <pre className="max-h-48 overflow-auto rounded-xl bg-surface p-3 text-[11px] text-content-2 sm:col-span-2 lg:col-span-3" dir="ltr">{JSON.stringify(networkTest, null, 2)}</pre>}
            </div>
          )}
        </Card>

        <UsageCoefficientsCard />

        <AlertBotCard />

        <Card>
          <CardHeader title={<span className="inline-flex items-center gap-2"><BookOpen size={16} className="text-brand" />{t("help.title")}</span>} />
          <p className="text-[12.5px] leading-6 text-content-2">{t("help.which")}</p>
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <Button variant="secondary" onClick={() => window.dispatchEvent(new Event(TOUR_EVENT))}>
              <Play size={14} />{t("help.restartTour")}
            </Button>
            <Link to="/help" className="rounded-xl border border-border px-3 py-1.5 text-xs font-medium text-content-2 hover:bg-surface-2">
              {t("nav.help")}
            </Link>
          </div>
        </Card>


        <Card>
          <CardHeader title={<span className="inline-flex items-center gap-2"><TerminalSquare size={16} className="text-brand" /> Advanced Mode</span>} />
          <p className="text-[12.5px] leading-6 text-content-2">{t("Advanced Mode unlocks the in-panel")}<b>{t("Config Studio")}</b>{t("raw document editor (schema validation + diff preview) and shows the")}<b>{t("nav.advanced")}</b>{t("entry in the sidebar. Everything outside it stays graphical — regular operators never touch JSON.")}</p>
          <div className="mt-4 flex items-center gap-2.5">
            <Switch checked={advancedMode} onChange={(v) => { setAdvancedMode(v); applyUiState(theme, locale); }} label={t("advanced mode")} />
            <span className="text-sm">{advancedMode ? "enabled" : "disabled"}</span>
            {advancedMode && <Badge tone="warn" dot>{t("JSON exposed in Advanced page only")}</Badge>}
          </div>
        </Card>

      </div>
    </div>
  );
}

function Meta({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] uppercase tracking-wide text-content-3">{k}</dt>
      <dd className="mt-0.5 truncate text-content">{v}</dd>
    </div>
  );
}


// --------------------------------------------------------------------------- //
// f-usagecoeff-1: master coefficient + quota/billing split + per-inbound map.
// Defaults (1.0 everywhere) reproduce legacy behaviour exactly; every save is
// audited server-side because coefficients change money.
// --------------------------------------------------------------------------- //

interface UsageCoeffs {
  master: number;
  quota_multiplier: number;
  billing_multiplier: number;
  inbounds: Record<string, number>;
}

function UsageCoefficientsCard() {
  const t = useT();
  const qc = useQueryClient();
  const [form, setForm] = useState<UsageCoeffs | null>(null);
  const coeffsQ = useQuery({
    queryKey: ["zagros", "usage-coefficients"],
    queryFn: () => api.get<UsageCoeffs>("/zagros/settings/usage-coefficients"),
  });
  useEffect(() => {
    if (coeffsQ.data && form === null) setForm(coeffsQ.data);
  }, [coeffsQ.data, form]);
  const catalogQ = useQuery({
    queryKey: ["zagros", "access-catalog"],
    queryFn: () => api.get<{ groups: Array<{ core_id: string; name: string; inbounds: Array<{ tag: string }> }> }>("/zagros/access-catalog"),
  });
  const tagOrigin = new Map<string, string>();
  for (const g of catalogQ.data?.groups ?? [])
    for (const i of g.inbounds ?? []) tagOrigin.set(i.tag, g.name);
  const save = useMutation({
    mutationFn: () => api.put("/zagros/settings/usage-coefficients", form),
    onSuccess: () => {
      toast.ok(t("common.saved"));
      qc.invalidateQueries({ queryKey: ["zagros", "usage-coefficients"] });
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });
  const setTagFactor = (tag: string, raw: string) => {
    if (!form) return;
    const next = { ...form.inbounds };
    const v = parseFloat(raw);
    if (raw.trim() === "" || isNaN(v) || v <= 0) delete next[tag];
    else next[tag] = v;
    setForm({ ...form, inbounds: next });
  };
  const extraTags = form
    ? Object.keys(form.inbounds).filter((tg) => !tagOrigin.has(tg))
    : [];
  return (
    <Card>
      <CardHeader title={t("settings.usageCoeffs")}
        subtitle={t("settings.usageCoeffsHint")} />
      {form && (
        <>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label={t("settings.masterCoeff")}
              hint={t("settings.masterCoeffHint")}>
              <Input type="number" min="0" step="0.1" value={String(form.master)}
                onChange={(e) => setForm({ ...form, master: parseFloat(e.target.value) || 1 })} />
            </Field>
            <Field label={t("settings.quotaMult")}
              hint={t("settings.quotaMultHint")}>
              <Input type="number" min="0" step="0.1" value={String(form.quota_multiplier)}
                onChange={(e) => setForm({ ...form, quota_multiplier: parseFloat(e.target.value) || 1 })} />
            </Field>
            <Field label={t("settings.billingMult")}
              hint={t("settings.billingMultHint")}>
              <Input type="number" min="0" step="0.1" value={String(form.billing_multiplier)}
                onChange={(e) => setForm({ ...form, billing_multiplier: parseFloat(e.target.value) || 1 })} />
            </Field>
          </div>
          <p className="mt-4 mb-2 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("settings.inboundCoeffs")}</p>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {[...tagOrigin.keys()].map((tg) => (
              <div key={tg} className="flex items-center justify-between gap-2 rounded-lg border border-line/60 px-2.5 py-1.5">
                <span className="min-w-0 truncate text-[11.5px]" title={tg}>
                  {tg}
                  <span className="ms-1 text-[10px] text-content-3">{tagOrigin.get(tg)}</span>
                </span>
                <Input type="number" min="0" step="0.1" className="w-20 text-end"
                  value={form.inbounds[tg] != null ? String(form.inbounds[tg]) : ""}
                  placeholder="1.0"
                  onChange={(e) => setTagFactor(tg, e.target.value)} />
              </div>
            ))}
            {extraTags.map((tg) => (
              <div key={tg} className="flex items-center justify-between gap-2 rounded-lg border border-dashed border-line/60 px-2.5 py-1.5">
                <span className="min-w-0 truncate text-[11.5px] text-content-3" title={tg}>{tg}</span>
                <Input type="number" min="0" step="0.1" className="w-20 text-end"
                  value={String(form.inbounds[tg])}
                  onChange={(e) => setTagFactor(tg, e.target.value)} />
              </div>
            ))}
          </div>
          <div className="mt-4 flex justify-end">
            <Button onClick={() => save.mutate()} loading={save.isPending}><Save size={14} />{t("common.save")}</Button>
          </div>
        </>
      )}
    </Card>
  );
}

// --------------------------------------------------------------------------- //
// f-branding-1 UI: the White Label editor. The backend (GET/PUT
// /zagros/settings/branding) and the runtime rendering (lib/branding.ts →
// sidebar, login, favicon, accent tokens) shipped in v1.1.2 — but no screen
// ever EDITED the settings, so the feature was invisible. This card closes
// that gap: every field, per-locale overrides, image upload as data URI
// (validated server-side), accent picker, live preview, and an explicit
// "back to stock Zagros" reset. A null field = inherit the default.
// --------------------------------------------------------------------------- //

interface BrandingForm {
  panel_name: string;
  panel_tagline: string;
  name_en: string; name_fa: string;
  tagline_en: string; tagline_fa: string;
  logo_url: string; favicon_url: string;
  accent_color: string;
  show_powered_by: boolean;
}

interface ServerBranding {
  panel_name?: string | null; panel_tagline?: string | null;
  name_en?: string | null; name_fa?: string | null;
  tagline_en?: string | null; tagline_fa?: string | null;
  logo_url?: string | null; favicon_url?: string | null;
  accent_color?: string | null; show_powered_by?: boolean | null;
}

const EMPTY_BRANDING: BrandingForm = {
  panel_name: "", panel_tagline: "",
  name_en: "", name_fa: "", tagline_en: "", tagline_fa: "",
  logo_url: "", favicon_url: "", accent_color: "", show_powered_by: false,
};

const _fromServer = (b: ServerBranding): BrandingForm => ({
  panel_name: b.panel_name ?? "", panel_tagline: b.panel_tagline ?? "",
  name_en: b.name_en ?? "", name_fa: b.name_fa ?? "",
  tagline_en: b.tagline_en ?? "", tagline_fa: b.tagline_fa ?? "",
  logo_url: b.logo_url ?? "", favicon_url: b.favicon_url ?? "",
  accent_color: b.accent_color ?? "", show_powered_by: !!b.show_powered_by,
});

const _toServer = (f: BrandingForm): Record<string, unknown> => ({
  panel_name: f.panel_name.trim() || null,
  panel_tagline: f.panel_tagline.trim() || null,
  name_en: f.name_en.trim() || null, name_fa: f.name_fa.trim() || null,
  tagline_en: f.tagline_en.trim() || null, tagline_fa: f.tagline_fa.trim() || null,
  logo_url: f.logo_url.trim() || null, favicon_url: f.favicon_url.trim() || null,
  accent_color: f.accent_color.trim() || null,
  show_powered_by: f.show_powered_by,
});

function WhiteLabelCard() {
  const t = useT();
  const { locale } = useUI();
  const qc = useQueryClient();
  const [form, setForm] = useState<BrandingForm | null>(null);
  const brandingQ = useQuery({
    queryKey: ["zagros", "settings-branding"],
    queryFn: () => api.get<ServerBranding>("/zagros/settings/branding"),
  });
  useEffect(() => { if (brandingQ.data && form === null) setForm(_fromServer(brandingQ.data)); },
            [brandingQ.data, form]);

  const save = useMutation({
    mutationFn: () => api.put<ServerBranding>("/zagros/settings/branding", _toServer(form!)),
    onSuccess: (saved) => {
      setForm(_fromServer(saved));
      // useBranding holds ["zagros","branding"] — invalidate BOTH keys so the
      // sidebar, login and tab update the moment the save lands.
      qc.invalidateQueries({ queryKey: ["zagros", "branding"] });
      qc.invalidateQueries({ queryKey: ["zagros", "settings-branding"] });
      toast.ok(t("common.saved"));
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  const _readImage = (field: "logo_url" | "favicon_url", file: File | undefined) => {
    if (!file || !form) return;
    if (!/^image\/(png|jpeg|webp|svg\+xml)$/.test(file.type)) {
      toast.error(t("settings.branding.badImage"));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const uri = String(reader.result || "");
      // the server accepts ≤ 400_000 chars; keep a headroom for the other fields
      if (uri.length > 380_000) { toast.error(t("settings.branding.tooLarge")); return; }
      setForm({ ...form, [field]: uri });
    };
    reader.onerror = () => toast.error(t("settings.branding.badImage"));
    reader.readAsDataURL(file);
  };

  if (brandingQ.isLoading || !form) return <Card className="lg:col-span-2"><Skeleton className="h-48" /></Card>;
  const accent = /^#[0-9a-fA-F]{6}$/.test(form.accent_color) ? form.accent_color : undefined;
  const previewName = (locale === "fa" ? (form.name_fa || form.name_en) : (form.name_en || form.name_fa))
                      || form.panel_name || "Zagros";
  const previewTagline = (locale === "fa" ? (form.tagline_fa || form.tagline_en)
                          : (form.tagline_en || form.tagline_fa)) || form.panel_tagline || "";
  const logoSrc = form.logo_url || "./statics/zagros.svg";

  return (
    <Card className="lg:col-span-2">
      <CardHeader title={<span className="inline-flex items-center gap-2"><Palette size={16} className="text-brand" />{t("settings.branding.title")}</span>}
        subtitle={t("settings.branding.subtitle")} />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <Field label={t("settings.branding.panelName")} hint={t("settings.branding.panelNameHint")}>
          <Input value={form.panel_name} onChange={(e) => setForm({ ...form, panel_name: e.target.value })} />
        </Field>
        <Field label={t("settings.branding.nameEn")}>
          <Input value={form.name_en} dir="ltr" onChange={(e) => setForm({ ...form, name_en: e.target.value })} />
        </Field>
        <Field label={t("settings.branding.nameFa")}>
          <Input value={form.name_fa} onChange={(e) => setForm({ ...form, name_fa: e.target.value })} />
        </Field>

        <Field label={t("settings.branding.tagline")} hint={t("settings.branding.taglineHint")}>
          <Input value={form.panel_tagline} onChange={(e) => setForm({ ...form, panel_tagline: e.target.value })} />
        </Field>
        <Field label={t("settings.branding.taglineEn")}>
          <Input value={form.tagline_en} dir="ltr" onChange={(e) => setForm({ ...form, tagline_en: e.target.value })} />
        </Field>
        <Field label={t("settings.branding.taglineFa")}>
          <Input value={form.tagline_fa} onChange={(e) => setForm({ ...form, tagline_fa: e.target.value })} />
        </Field>

        {([["logo_url", t("settings.branding.logo"), t("settings.branding.logoHint")],
           ["favicon_url", t("settings.branding.favicon"), t("settings.branding.faviconHint")]] as const).map(
          ([field, label, hint]) => (
            <Field key={field} label={label} hint={hint}>
              <div className="flex items-center gap-2">
                <Input value={form[field].startsWith("data:") ? "(uploaded image)" : form[field]}
                  disabled={form[field].startsWith("data:")}
                  placeholder="https://…"
                  dir="ltr"
                  onChange={(e) => setForm({ ...form, [field]: e.target.value })} />
                <label className="shrink-0">
                  <input type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" className="hidden"
                    onChange={(e) => { _readImage(field, e.target.files?.[0]); e.currentTarget.value = ""; }} />
                  <span className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-border px-2.5 py-2 text-[12px] text-content-2 transition-colors hover:bg-surface-2 hover:text-content">
                    <ImagePlus size={14} />{t("settings.branding.upload")}
                  </span>
                </label>
                {form[field] && (
                  <Button variant="ghost" size="icon" type="button" aria-label={t("settings.branding.clear")}
                    onClick={() => setForm({ ...form, [field]: "" })}>✕</Button>
                )}
              </div>
            </Field>
          ))}

        <Field label={t("settings.branding.accent")} hint={t("settings.branding.accentHint")}>
          <div className="flex items-center gap-2">
            <input type="color" aria-label={t("settings.branding.accent")} value={accent ?? "#4f46e5"}
              onChange={(e) => setForm({ ...form, accent_color: e.target.value })}
              className="h-9 w-12 cursor-pointer rounded-lg border border-border bg-transparent p-0.5" />
            <Input value={form.accent_color} dir="ltr" placeholder="#4f46e5"
              onChange={(e) => setForm({ ...form, accent_color: e.target.value })} />
            {form.accent_color && (
              <Button variant="ghost" size="icon" type="button" aria-label={t("settings.branding.clear")}
                onClick={() => setForm({ ...form, accent_color: "" })}>✕</Button>
            )}
          </div>
        </Field>

        <label className="flex items-center gap-2.5 self-end text-sm text-content-2">
          <Switch checked={form.show_powered_by}
            onChange={(v) => setForm({ ...form, show_powered_by: v })}
            label={t("settings.branding.poweredBy")} />
          {t("settings.branding.poweredBy")}
        </label>

        <div className="flex flex-wrap items-end gap-2 sm:col-span-2 lg:col-span-3">
          <Button onClick={() => save.mutate()} loading={save.isPending}><Save size={14} />{t("common.save")}</Button>
          <Button variant="ghost" onClick={() => { setForm(EMPTY_BRANDING); }}
            disabled={save.isPending}>{t("settings.branding.resetFields")}</Button>
          <Button variant="ghost" onClick={() => { setForm(_fromServer(brandingQ.data ?? {})); }}
            disabled={save.isPending}>{t("common.cancel")}</Button>
        </div>

        {/* live preview — exactly what the sidebar renders */}
        <div className="rounded-xl border border-border bg-surface-2 p-3 sm:col-span-2 lg:col-span-3">
          <p className="mb-2 text-[11px] uppercase tracking-wide text-content-3">{t("settings.branding.preview")}</p>
          <div className="flex items-center gap-3 rounded-lg bg-surface px-3 py-2.5">
            <img src={logoSrc} alt="" className="h-7 w-7 shrink-0 object-contain"
              onError={(e) => { (e.currentTarget as HTMLImageElement).style.opacity = "0.25"; }} />
            <div className="min-w-0">
              <p className="truncate text-[13.5px] font-bold">{previewName}</p>
              {previewTagline && <p className="truncate text-[11px] text-content-3">{previewTagline}</p>}
            </div>
            <span className="ms-auto flex items-center gap-1.5 text-[11px] text-content-3">
              <span className="inline-block h-3 w-3 rounded-full border border-line"
                style={{ background: accent ?? "var(--brand)" }} />
              accent
            </span>
          </div>
          <p className="mt-2 text-[11px] text-content-3">{t("settings.branding.previewHint")}</p>
        </div>
      </div>
    </Card>
  );
}


// --------------------------------------------------------------------------- //
// Operator alert bot (Telegram) — notifications only, NOT sales. The token
// is entered here by the operator, stored encrypted server-side and never
// returned; the form only ever shows "saved". /status in the bot answers
// with cores/nodes/disk/CPU/RAM health.
// --------------------------------------------------------------------------- //

interface AlertBotSettings {
  enabled: boolean;
  chat_id: string;
  disk_threshold_pct: number;
  cooldown_minutes: number;
  notify_core: boolean;
  notify_node: boolean;
  notify_disk: boolean;
  notify_panel: boolean;
  token_set: boolean;
  configured: boolean;
  bot_username: string;
  last_check_at: number | null;
  last_error: string;
  active_alerts: Array<{ key: string; title: string; since: number | null }>;
}

function AlertBotCard() {
  const t = useT();
  const qc = useQueryClient();
  const [form, setForm] = useState<AlertBotSettings | null>(null);
  const [token, setToken] = useState("");
  const q = useQuery({
    queryKey: ["zagros", "alert-bot"],
    queryFn: () => api.get<AlertBotSettings>("/zagros/settings/alert-bot"),
  });
  useEffect(() => { if (q.data) setForm(q.data); }, [q.data]);

  const save = useMutation({
    mutationFn: () => api.put<AlertBotSettings>("/zagros/settings/alert-bot", {
      enabled: form!.enabled,
      chat_id: form!.chat_id.trim(),
      token: token.trim(),
      clear_token: false,
      disk_threshold_pct: form!.disk_threshold_pct,
      cooldown_minutes: form!.cooldown_minutes,
      notify_core: form!.notify_core,
      notify_node: form!.notify_node,
      notify_disk: form!.notify_disk,
      notify_panel: form!.notify_panel,
    }),
    onSuccess: (data) => {
      setToken("");
      setForm(data);
      qc.invalidateQueries({ queryKey: ["zagros", "alert-bot"] });
      toast.ok(t("common.saved"));
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });
  const test = useMutation({
    mutationFn: () => api.post<{ ok: boolean; bot_username: string }>(
      "/zagros/settings/alert-bot/test",
      { token: token.trim(), chat_id: form!.chat_id.trim() }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["zagros", "alert-bot"] });
      toast.ok(t("alertBot.testOk"));
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  return (
    <Card className="lg:col-span-2">
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><BellRing size={16} className="text-brand" />{t("alertBot.title")}</span>}
        subtitle={t("alertBot.subtitle")}
      />
      {q.isError ? (
        <p className="py-4 text-xs text-content-3">{t(adminQueryErrorKey(q.error))}</p>
      ) : !form ? <Skeleton className="h-56" /> : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <Switch checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} label={t("alertBot.enabled")} />
            <span className="text-sm">{t("alertBot.enabled")}</span>
            <Badge tone={form.configured ? "ok" : "warn"} dot>
              {form.configured ? t("alertBot.statusConfigured") : t("alertBot.statusNotConfigured")}
            </Badge>
            {form.bot_username && (
              <span className="text-xs text-content-3">{t("alertBot.bot")}: <span dir="ltr">@{form.bot_username}</span></span>
            )}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("alertBot.token")} hint={t("alertBot.tokenHint")}>
              <Input type="password" value={token} onChange={(e) => setToken(e.target.value)}
                dir="ltr" autoComplete="off"
                placeholder={form.token_set ? t("alertBot.tokenSaved") : "123456789:AA…"} />
            </Field>
            <Field label={t("alertBot.chatId")} hint={t("alertBot.chatIdHint")}>
              <Input value={form.chat_id} onChange={(e) => setForm({ ...form, chat_id: e.target.value })}
                dir="ltr" inputMode="numeric" placeholder="123456789" />
            </Field>
            <Field label={t("alertBot.diskThreshold")}>
              <Input type="number" min={50} max={99} value={form.disk_threshold_pct}
                onChange={(e) => setForm({ ...form, disk_threshold_pct: Number(e.target.value) || 90 })} dir="ltr" />
            </Field>
            <Field label={t("alertBot.cooldown")}>
              <Input type="number" min={1} max={1440} value={form.cooldown_minutes}
                onChange={(e) => setForm({ ...form, cooldown_minutes: Number(e.target.value) || 30 })} dir="ltr" />
            </Field>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2">
            {([
              ["notify_core", "alertBot.notifyCore"],
              ["notify_node", "alertBot.notifyNode"],
              ["notify_disk", "alertBot.notifyDisk"],
              ["notify_panel", "alertBot.notifyPanel"],
            ] as const).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2.5 text-sm text-content-2">
                <Switch checked={form[key]} onChange={(v) => setForm({ ...form, [key]: v })} label={t(label)} />
                {t(label)}
              </label>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={() => save.mutate()} loading={save.isPending}><Save size={14} />{t("common.save")}</Button>
            <Button variant="secondary" onClick={() => test.mutate()} loading={test.isPending}>
              <Send size={14} />{t("alertBot.test")}
            </Button>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[12.5px] sm:grid-cols-3">
            <Meta k={t("alertBot.lastCheck")} v={form.last_check_at
              ? <span dir="ltr">{new Date(form.last_check_at * 1000).toLocaleString()}</span> : "—"} />
            <Meta k={t("alertBot.activeAlerts")} v={form.active_alerts.length
              ? form.active_alerts.map((a) => a.title).join("، ") : t("alertBot.none")} />
          </dl>
          {form.last_error && (
            <p role="alert" className="rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-content-2" dir="ltr">{form.last_error}</p>
          )}
          <p className="text-[12.5px] leading-6 text-content-2">{t("alertBot.help")}</p>
        </div>
      )}
    </Card>
  );
}

// --------------------------------------------------------------------------- //
// One-click domain + SSL: DNS check -> Let's Encrypt HTTP-01 -> host-agent
// HTTPS apply (panel + subscription), auto-renew, safe revert to HTTP.
// Server verdicts arrive as plain Persian (message_fa/guidance_fa).
// --------------------------------------------------------------------------- //

interface DomainSSLStatus {
  enabled: boolean;
  domain: string | null;
  https_port: number;
  public_url: string | null;
  certificate: { domain: string; days_left: number | null; expired: boolean; staging: boolean } | null;
  host_agent_ready: boolean;
  port80: { free: boolean; message_fa: string };
  server_ips: string[];
  subscription: { listener_mode: string; base_url: string | null; follows_panel: boolean };
  message_fa: string;
}

interface DomainSSLResult {
  ok: boolean;
  staging?: boolean;
  applied?: boolean;
  operation_id?: string;
  public_url?: string;
  message_fa: string;
  guidance_fa?: string;
  https_port_conflict?: string | null;
  https_port_message_fa?: string;
  port80?: { free: boolean; message_fa: string };
}

function domainSslError(e: unknown): { message: string; guidance: string } {
  if (e instanceof ApiError) {
    const detail = (e.payload as { detail?: { message_fa?: string; guidance_fa?: string; detail?: string } })?.detail;
    return {
      message: detail?.message_fa || e.message,
      guidance: [detail?.guidance_fa, detail?.detail].filter(Boolean).join("\n"),
    };
  }
  return { message: String(e), guidance: "" };
}

function DomainSSLCard() {
  const t = useT();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["zagros", "domain-ssl"],
    queryFn: () => api.get<DomainSSLStatus>("/zagros/settings/domain-ssl"),
  });
  const [domain, setDomain] = useState("");
  const [email, setEmail] = useState("");
  const [httpsPort, setHttpsPort] = useState(443);
  const [staging, setStaging] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; message: string; guidance: string } | null>(null);
  const [transition, setTransition] = useState("");

  useEffect(() => {
    if (q.data) {
      if (q.data.domain) setDomain((d) => d || q.data!.domain || "");
      setHttpsPort((p) => (p === 443 ? q.data!.https_port || 443 : p));
    }
  }, [q.data]);

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["zagros", "domain-ssl"] });
    qc.invalidateQueries({ queryKey: ["zagros", "panel-network"] });
    qc.invalidateQueries({ queryKey: ["zagros", "certificates"] });
  };

  const waitForNewOrigin = async (publicUrl: string, operationId?: string) => {
    if (!publicUrl || !operationId) { refresh(); return; }
    setTransition(t("domainSsl.waiting"));
    const deadline = Date.now() + 210_000;
    while (Date.now() < deadline) {
      try {
        const status = await api.get<NetworkApplyStatus>(
          `/zagros/settings/panel-network/apply-status?operation_id=${encodeURIComponent(operationId)}`);
        if (status.status === "failed") {
          setTransition("");
          setNotice({ ok: false, message: status.message || "apply failed", guidance: "" });
          refresh();
          return;
        }
      } catch { /* expected while the listener is recreated */ }
      try {
        await probeNewOrigin(publicUrl, operationId);
        window.location.assign(
          `${publicUrl.replace(/\/$/, "")}${window.location.pathname}${window.location.search}${window.location.hash}`);
        return;
      } catch { /* not healthy yet */ }
      await sleep(1000);
    }
    setTransition("");
    refresh();
  };

  const onError = (e: unknown) => {
    const err = domainSslError(e);
    setNotice({ ok: false, message: err.message, guidance: err.guidance });
    toast.error(err.message);
  };

  const checkDns = useMutation({
    mutationFn: () => api.post<DomainSSLResult & { ok: boolean }>(
      "/zagros/settings/domain-ssl/check-dns",
      { domain: domain.trim(), https_port: httpsPort }),
    onSuccess: (data) => {
      const extra = [data.https_port_conflict ? data.https_port_message_fa : "",
                     data.port80 && !data.port80.free ? data.port80.message_fa : ""]
        .filter(Boolean).join("\n");
      setNotice({ ok: data.ok && !data.https_port_conflict,
                  message: data.message_fa, guidance: [data.guidance_fa, extra].filter(Boolean).join("\n") });
    },
    onError,
  });

  const enable = useMutation({
    mutationFn: () => api.post<DomainSSLResult>("/zagros/settings/domain-ssl/enable", {
      domain: domain.trim(), email: email.trim() || null,
      https_port: httpsPort, staging,
    }),
    onSuccess: async (data) => {
      setNotice({ ok: true, message: data.message_fa, guidance: data.guidance_fa || "" });
      toast.ok(data.message_fa);
      refresh();
      if (data.applied && data.public_url) {
        await waitForNewOrigin(data.public_url, data.operation_id);
      }
    },
    onError,
  });

  const revert = useMutation({
    mutationFn: () => api.post<DomainSSLResult>("/zagros/settings/domain-ssl/revert", {}),
    onSuccess: async (data) => {
      setNotice({ ok: true, message: data.message_fa, guidance: "" });
      refresh();
      if (data.public_url) await waitForNewOrigin(data.public_url, data.operation_id);
    },
    onError,
  });

  const renew = useMutation({
    mutationFn: () => api.post<DomainSSLResult>("/zagros/settings/domain-ssl/renew",
      { domain: domain.trim() || null }),
    onSuccess: (data) => {
      setNotice({ ok: true, message: data.message_fa, guidance: "" });
      refresh();
    },
    onError,
  });

  const busy = checkDns.isPending || enable.isPending || revert.isPending || renew.isPending;
  const status = q.data;
  const serverIp = status?.server_ips?.[0] || "—";

  return (
    <Card className="lg:col-span-2">
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><ShieldCheck size={16} className="text-brand" />{t("domainSsl.title")}</span>}
        subtitle={t("domainSsl.subtitle")}
      />
      {q.isError ? (
        <p className="py-4 text-xs text-content-3">{t(adminQueryErrorKey(q.error))}</p>
      ) : !status ? <Skeleton className="h-56" /> : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <Badge tone={status.enabled ? "ok" : "warn"} dot>
              {status.enabled ? t("domainSsl.enabled") : t("domainSsl.disabled")}
            </Badge>
            {status.public_url && (
              <span className="text-xs text-content-2" dir="ltr">{status.public_url}</span>
            )}
            {status.certificate && status.certificate.days_left != null && (
              <span className="text-xs text-content-3">
                {t("domainSsl.certDays", { days: status.certificate.days_left })}
              </span>
            )}
            <span className="ms-auto text-xs text-content-3">
              {t("domainSsl.serverIp")}: <span dir="ltr">{serverIp}</span>
            </span>
          </div>

          <ol className="space-y-1.5 rounded-xl border border-line/60 bg-surface-2 p-3 text-[12.5px] leading-6 text-content-2">
            <li>{t("domainSsl.step1", { ip: serverIp })}</li>
            <li>{t("domainSsl.step2", { port: httpsPort })}</li>
            <li>{t("domainSsl.step3")}</li>
          </ol>

          <div className="grid gap-4 sm:grid-cols-3">
            <Field label={t("domainSsl.domain")} hint={t("domainSsl.domainHint")}>
              <Input value={domain} onChange={(e) => setDomain(e.target.value)}
                dir="ltr" placeholder="panel.example.com" autoComplete="off" />
            </Field>
            <Field label={t("domainSsl.email")} hint={t("domainSsl.emailHint")}>
              <Input value={email} onChange={(e) => setEmail(e.target.value)}
                dir="ltr" type="email" placeholder="you@example.com" autoComplete="off" />
            </Field>
            <Field label={t("domainSsl.httpsPort")} hint={t("domainSsl.httpsPortHint")}>
              <Input type="number" min={1} max={65535} value={httpsPort}
                onChange={(e) => setHttpsPort(Number(e.target.value) || 443)} dir="ltr" />
            </Field>
          </div>

          <label className="flex items-center gap-2.5 text-sm text-content-2">
            <Switch checked={staging} onChange={setStaging} label={t("domainSsl.staging")} />
            <span>{t("domainSsl.staging")}</span>
            <span className="text-[11.5px] text-content-3">{t("domainSsl.stagingHint")}</span>
          </label>

          <div className="flex flex-wrap items-center gap-2">
            <Button variant="secondary" onClick={() => checkDns.mutate()}
              loading={checkDns.isPending} disabled={busy || !domain.trim()}>
              <Globe size={14} />{t("domainSsl.checkDns")}
            </Button>
            <Button onClick={() => enable.mutate()} loading={enable.isPending}
              disabled={busy || !domain.trim()}>
              <Lock size={14} />{t("domainSsl.enable")}
            </Button>
            {status.certificate && (
              <Button variant="secondary" onClick={() => renew.mutate()}
                loading={renew.isPending} disabled={busy}>
                {t("domainSsl.renew")}
              </Button>
            )}
            {status.enabled && (
              <Button variant="ghost" disabled={busy} loading={revert.isPending}
                onClick={() => { if (window.confirm(t("domainSsl.confirmRevert"))) revert.mutate(); }}>
                <Undo2 size={14} />{t("domainSsl.revert")}
              </Button>
            )}
          </div>

          {transition && (
            <p role="status" className="rounded-xl border border-brand/30 bg-brand-soft px-3 py-2 text-xs text-content-2">{transition}</p>
          )}
          {notice && (
            <div role={notice.ok ? "status" : "alert"}
              className={`rounded-xl border px-3 py-2 text-[12.5px] leading-6 text-content-2 ${notice.ok ? "border-ok/30 bg-ok-soft" : "border-danger/30 bg-danger-soft"}`}>
              <p>{notice.message}</p>
              {notice.guidance && <p className="mt-1 whitespace-pre-line text-content-3">{notice.guidance}</p>}
            </div>
          )}
          {!notice && status.message_fa && (
            <p className="text-[12.5px] leading-6 text-content-2">{status.message_fa}</p>
          )}
        </div>
      )}
    </Card>
  );
}
