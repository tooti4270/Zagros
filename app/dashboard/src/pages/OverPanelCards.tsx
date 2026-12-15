// Over-Panel gap programme cards — tidy placement:
//  SubDesignCard      → Subscriptions tab (live editor + reseller branding)
//  SectionDomainsCard → Settings → General (panel/sub/sales/bot domains)
//  DatabaseCard       → Settings → General (optional PostgreSQL)
//  ServerToolsCard    → Cores tab (watchdog/geo/BBR/speedtest)
//  AutoBanCard        → Settings → Security (ban list + unban + extras)
//  AntiSpoofCard      → Settings → Security (DEFAULT OFF)
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Gauge, Globe, MonitorSmartphone, Palette, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input, Select, Skeleton, Switch, Textarea } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useUI } from "../stores/ui";

function useL() {
  const locale = useUI((s) => s.locale);
  return (fa: string, en: string) => (locale === "fa" ? fa : en);
}
const err = (e: unknown) => toast.error(e instanceof ApiError ? e.message : "خطا / Error");

// ---------------------------------------------------------------- design
interface SubDesign {
  enabled: boolean; brand: string | null; accent_color: string | null;
  background: string; banner_text: string | null; banner_url: string | null;
  logo_url: string | null; footer_text: string | null;
  support_url: string | null; support_label: string | null;
  show_qr: boolean; show_configs: boolean; rounded: number;
}
const emptyDesign: SubDesign = {
  enabled: false, brand: null, accent_color: "#2f7df6", background: "navy",
  banner_text: null, banner_url: null, logo_url: null, footer_text: null,
  support_url: null, support_label: null, show_qr: true, show_configs: true,
  rounded: 14,
};

export function SubDesignCard() {
  const L = useL();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["zagros", "sub-design"],
    queryFn: () => api.get<{ design: SubDesign; reseller_branding: Record<string, SubDesign> }>("/zagros/subscription-design"),
  });
  const adminsQ = useQuery({
    queryKey: ["zagros", "services-admins"],
    queryFn: () => api.get<{ admins: { id: number; username: string }[] }>("/zagros/services/admins"),
  });
  const [form, setForm] = useState<SubDesign>(emptyDesign);
  const [device, setDevice] = useState<"mobile" | "desktop">("mobile");
  const [previewHtml, setPreviewHtml] = useState("");
  const [resellerId, setResellerId] = useState("");
  useEffect(() => { if (q.data) setForm({ ...emptyDesign, ...q.data.design }); }, [q.data]);

  const preview = useMutation({
    mutationFn: () => api.post<string>("/zagros/subscription-design/preview", form),
    onSuccess: (html) => setPreviewHtml(html),
    onError: err,
  });
  useEffect(() => {
    const t = setTimeout(() => preview.mutate(), 500);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [JSON.stringify(form)]);

  const save = useMutation({
    mutationFn: () => api.put("/zagros/subscription-design", form),
    onSuccess: () => { toast.ok(L("ذخیره شد", "Saved")); qc.invalidateQueries({ queryKey: ["zagros", "sub-design"] }); },
    onError: err,
  });
  const saveReseller = useMutation({
    mutationFn: (clear: boolean) => api.put(`/zagros/subscription-design/reseller/${resellerId}`,
      clear ? { clear: true } : form),
    onSuccess: () => { toast.ok(L("برندینگ نماینده ذخیره شد", "Reseller branding saved")); qc.invalidateQueries({ queryKey: ["zagros", "sub-design"] }); },
    onError: err,
  });
  const set = (patch: Partial<SubDesign>) => setForm((f) => ({ ...f, ...patch }));
  const branded = q.data ? Object.keys(q.data.reseller_branding) : [];

  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><Palette size={16} className="text-brand" />{L("ویرایشگر زندهٔ صفحهٔ اشتراک", "Live subscription-page editor")}</span>}
        subtitle={L("بدون نیاز به HTML — تغییرها همان لحظه در پیش‌نمایش دیده می‌شوند و بعد از ذخیره روی صفحهٔ مشتری اعمال می‌شوند.",
          "No HTML needed — changes preview live and apply to the customer page on save.")}
        actions={<Switch checked={form.enabled} onChange={(v) => set({ enabled: v })} label="enabled" />}
      />
      {q.isLoading ? <Skeleton className="h-64" /> : (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <Field label={L("نام برند", "Brand name")}>
                <Input value={form.brand ?? ""} onChange={(e) => set({ brand: e.target.value || null })} placeholder="Zagros" />
              </Field>
              <Field label={L("رنگ اصلی", "Accent colour")}>
                <div className="flex items-center gap-2">
                  <input type="color" value={form.accent_color ?? "#2f7df6"}
                    onChange={(e) => set({ accent_color: e.target.value })}
                    className="h-9 w-12 cursor-pointer rounded-lg border border-border bg-surface-1" />
                  <Input dir="ltr" value={form.accent_color ?? ""} onChange={(e) => set({ accent_color: e.target.value || null })} />
                </div>
              </Field>
              <Field label={L("پس‌زمینه", "Background")}>
                <Select value={form.background} onChange={(e) => set({ background: e.target.value })}>
                  <option value="navy">{L("سرمه‌ای تیره", "Dark navy")}</option>
                  <option value="dark">{L("تیره", "Dark")}</option>
                  <option value="light">{L("روشن", "Light")}</option>
                </Select>
              </Field>
              <Field label={L("گردی کارت‌ها", "Card radius")}>
                <Input type="number" min={0} max={32} value={form.rounded}
                  onChange={(e) => set({ rounded: Number(e.target.value) })} />
              </Field>
            </div>
            <Field label={L("متن بنر", "Banner text")}>
              <Input value={form.banner_text ?? ""} onChange={(e) => set({ banner_text: e.target.value || null })}
                placeholder={L("مثلاً: جشنوارهٔ تمدید — ۲۰٪ تخفیف", "e.g. Renewal festival — 20% off")} />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label={L("لینک بنر", "Banner link")}>
                <Input dir="ltr" value={form.banner_url ?? ""} onChange={(e) => set({ banner_url: e.target.value || null })} placeholder="https://…" />
              </Field>
              <Field label={L("لوگو (لینک عکس)", "Logo (image URL)")}>
                <Input dir="ltr" value={form.logo_url ?? ""} onChange={(e) => set({ logo_url: e.target.value || null })} placeholder="https://…" />
              </Field>
              <Field label={L("لینک پشتیبانی", "Support link")}>
                <Input dir="ltr" value={form.support_url ?? ""} onChange={(e) => set({ support_url: e.target.value || null })} placeholder="https://t.me/…" />
              </Field>
              <Field label={L("متن فوتر", "Footer text")}>
                <Input value={form.footer_text ?? ""} onChange={(e) => set({ footer_text: e.target.value || null })} />
              </Field>
            </div>
            <div className="flex flex-wrap gap-5 text-sm">
              <label className="inline-flex items-center gap-2">
                <Switch checked={form.show_qr} onChange={(v) => set({ show_qr: v })} />{L("نمایش QR", "Show QR")}
              </label>
              <label className="inline-flex items-center gap-2">
                <Switch checked={form.show_configs} onChange={(v) => set({ show_configs: v })} />{L("نمایش کانفیگ‌ها", "Show configs")}
              </label>
            </div>
            <div className="flex flex-wrap items-end gap-2 border-t border-border pt-3">
              <Button onClick={() => save.mutate()} loading={save.isPending}>{L("ذخیرهٔ طراحی", "Save design")}</Button>
            </div>
            <div className="rounded-xl border border-border p-3">
              <p className="mb-2 text-sm font-medium">{L("برندینگ صفحهٔ اشتراک هر نماینده", "Per-reseller subscription branding")}</p>
              <p className="mb-3 text-xs text-content-3">
                {L("همین طراحی فعلی را برای مشتری‌های یک نماینده ذخیره کنید؛ مشتری‌های او برند خودش را می‌بینند.",
                  "Save the current design for one reseller's customers; they see their own brand.")}
                {branded.length > 0 && <> · {L("نماینده‌های دارای برند", "Branded resellers")}: {branded.join(", ")}</>}
              </p>
              <div className="flex flex-wrap items-end gap-2">
                <Field label={L("نماینده", "Reseller")}>
                  <Select value={resellerId} onChange={(e) => setResellerId(e.target.value)} className="w-48">
                    <option value="">—</option>
                    {(adminsQ.data?.admins ?? []).map((a) => (
                      <option key={a.id} value={a.id}>{a.username}</option>
                    ))}
                  </Select>
                </Field>
                <Button variant="secondary" disabled={!resellerId} loading={saveReseller.isPending}
                  onClick={() => saveReseller.mutate(false)}>{L("ذخیره برای این نماینده", "Save for reseller")}</Button>
                <Button variant="ghost" disabled={!resellerId} onClick={() => saveReseller.mutate(true)}>
                  {L("حذف برند نماینده", "Clear")}
                </Button>
              </div>
            </div>
          </div>
          <div>
            <div className="mb-2 flex items-center gap-2">
              <MonitorSmartphone size={15} className="text-brand" />
              <Button size="sm" variant={device === "mobile" ? "secondary" : "ghost"} onClick={() => setDevice("mobile")}>{L("موبایل", "Mobile")}</Button>
              <Button size="sm" variant={device === "desktop" ? "secondary" : "ghost"} onClick={() => setDevice("desktop")}>{L("دسکتاپ", "Desktop")}</Button>
              {preview.isPending && <span className="text-xs text-content-3">…</span>}
            </div>
            <div className="flex justify-center rounded-xl border border-border bg-surface-2 p-3">
              <iframe title="sub design preview" sandbox=""
                srcDoc={previewHtml}
                className="h-[560px] rounded-lg border border-border bg-white transition-all"
                style={{ width: device === "mobile" ? 375 : "100%", maxWidth: "100%" }} />
            </div>
          </div>
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- domains
interface SectionRow { domain: string | null; port: number | null; scheme: string; note: string | null; url: string | null; wildcard: boolean }
const SECTION_LABELS: Record<string, [string, string]> = {
  panel: ["پنل مدیریت", "Admin panel"],
  subscription: ["اشتراک مشتری", "Customer subscription"],
  sales: ["پنل فروش", "Sales panel"],
  bot: ["ربات فروش", "Sales bot"],
};

export function SectionDomainsCard() {
  const L = useL();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["zagros", "section-domains"],
    queryFn: () => api.get<{ sections: Record<string, SectionRow> }>("/zagros/section-domains"),
  });
  const [form, setForm] = useState<Record<string, SectionRow>>({});
  const [checks, setChecks] = useState<Record<string, string>>({});
  const [ip, setIp] = useState("");
  useEffect(() => { if (q.data) setForm(q.data.sections); }, [q.data]);
  const save = useMutation({
    mutationFn: () => api.put("/zagros/section-domains",
      Object.fromEntries(Object.entries(form).map(([k, v]) => [k,
        { domain: v.domain || null, port: v.port || null, scheme: v.scheme, note: v.note || null }]))),
    onSuccess: () => { toast.ok(L("ذخیره شد", "Saved")); qc.invalidateQueries({ queryKey: ["zagros", "section-domains"] }); },
    onError: err,
  });
  const check = useMutation({
    mutationFn: (domain: string) => api.post<{ message_fa: string }>("/zagros/section-domains/check", { domain }),
    onSuccess: (d, domain) => setChecks((c) => ({ ...c, [domain]: d.message_fa })),
    onError: err,
  });
  const ipCert = useMutation({
    mutationFn: (staging: boolean) => api.post<{ message_fa: string }>("/zagros/certificates/ip", { ip, staging }),
    onSuccess: (d) => toast.ok(d.message_fa),
    onError: err,
  });
  const setRow = (name: string, patch: Partial<SectionRow>) =>
    setForm((f) => ({ ...f, [name]: { ...f[name], ...patch } }));

  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><Globe size={16} className="text-brand" />{L("دامنهٔ جدا برای هر بخش", "Separate domain per section")}</span>}
        subtitle={L("برای هر بخش یک دامنهٔ جدا بگذارید (مثلاً panel / sub / shop). دامنهٔ ستاره‌دار (*.example.com) با DNS-01 از صفحهٔ «گواهی‌ها» صادر می‌شود.",
          "One domain per section (panel / sub / shop…). Wildcards (*.example.com) are issued via DNS-01 on the Certificates page.")}
      />
      {q.isLoading ? <Skeleton className="h-48" /> : (
        <div className="space-y-3">
          {Object.keys(SECTION_LABELS).map((name) => {
            const row = form[name] ?? { domain: null, port: null, scheme: "https", note: null, url: null, wildcard: false };
            return (
              <div key={name} className="grid items-end gap-2 sm:grid-cols-[130px_1fr_110px_auto]">
                <span className="pb-2 text-sm font-medium">{L(...SECTION_LABELS[name])}</span>
                <Field label={L("دامنه", "Domain")}>
                  <Input dir="ltr" value={row.domain ?? ""} placeholder={`${name}.example.com`}
                    onChange={(e) => setRow(name, { domain: e.target.value || null })} />
                </Field>
                <Field label={L("پورت", "Port")}>
                  <Input dir="ltr" type="number" value={row.port ?? ""} placeholder="443"
                    onChange={(e) => setRow(name, { port: e.target.value ? Number(e.target.value) : null })} />
                </Field>
                <Button variant="secondary" disabled={!row.domain} loading={check.isPending}
                  onClick={() => row.domain && check.mutate(row.domain)}>{L("بررسی DNS", "Check DNS")}</Button>
                {row.url && <span className="text-xs text-content-3 sm:col-span-4" dir="ltr">{row.url}</span>}
                {row.domain && checks[row.domain] && (
                  <span className="text-xs leading-5 text-content-2 sm:col-span-4">{checks[row.domain]}</span>
                )}
              </div>
            );
          })}
          <div className="flex flex-wrap items-end gap-2 border-t border-border pt-3">
            <Button onClick={() => save.mutate()} loading={save.isPending}>{L("ذخیرهٔ دامنه‌ها", "Save domains")}</Button>
            <Field label={L("گواهی IP (اعتبار ~۶ روز)", "IP certificate (~6 days)")}>
              <Input dir="ltr" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="203.0.113.10" className="w-44" />
            </Field>
            <Button variant="secondary" disabled={!ip} loading={ipCert.isPending}
              onClick={() => ipCert.mutate(false)}>{L("صدور گواهی IP", "Issue IP cert")}</Button>
            <Button variant="ghost" disabled={!ip} onClick={() => ipCert.mutate(true)}>
              {L("تست (staging)", "Test (staging)")}
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- database
export function DatabaseCard() {
  const L = useL();
  const q = useQuery({
    queryKey: ["zagros", "database"],
    queryFn: () => api.get<{ dialect: string; url_masked: string; is_sqlite: boolean }>("/zagros/database"),
  });
  const [target, setTarget] = useState("");
  const [result, setResult] = useState<string>("");
  const migrate = useMutation({
    mutationFn: () => api.post<{ verified: boolean; total_rows: number; table_count: number; next_fa: string }>(
      "/zagros/database/migrate", { target_url: target, confirm: true }),
    onSuccess: (d) => setResult(`${d.verified ? "✓" : "⚠"} ${d.table_count} جدول، ${d.total_rows} ردیف — ${d.next_fa}`),
    onError: err,
  });
  return (
    <Card>
      <CardHeader title={L("دیتابیس — PostgreSQL اختیاری", "Database — optional PostgreSQL")}
        subtitle={L("پیش‌فرض SQLite است و برای بیشتر پنل‌ها کافی است. برای مقیاس بزرگ می‌توانید داده‌ها را به PostgreSQL منتقل کنید؛ فایل SQLite دست‌نخورده می‌ماند و راه برگشت است.",
          "SQLite is the default and enough for most panels. For large scale, copy data to PostgreSQL; the SQLite file stays intact as rollback.")} />
      {q.isLoading ? <Skeleton className="h-24" /> : (
        <div className="space-y-3">
          <p className="text-sm">
            {L("دیتابیس فعلی", "Current database")}:{" "}
            <Badge tone={q.data?.is_sqlite ? "info" : "ok"}>{q.data?.dialect}</Badge>{" "}
            <span dir="ltr" className="text-xs text-content-3">{q.data?.url_masked}</span>
          </p>
          <Field label={L("آدرس PostgreSQL مقصد (فقط یک بار استفاده می‌شود، ذخیره نمی‌شود)",
            "Target PostgreSQL URL (used once, never stored)")}
            hint="postgresql+psycopg://user:pass@host:5432/dbname">
            <Input dir="ltr" type="password" value={target} onChange={(e) => setTarget(e.target.value)} />
          </Field>
          <Button variant="secondary" disabled={!target} loading={migrate.isPending}
            onClick={() => { if (window.confirm(L("مهاجرت داده به PostgreSQL شروع شود؟ مقصد باید خالی باشد.",
              "Start migration to PostgreSQL? The target must be empty."))) migrate.mutate(); }}>
            {L("شروع مهاجرت و راستی‌آزمایی", "Migrate + verify")}
          </Button>
          {result && <p className="rounded-xl border border-ok/30 bg-ok-soft px-3 py-2 text-[12.5px] leading-6">{result}</p>}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- server tools
interface ServerTools {
  watchdog: { enabled: boolean; interval_seconds: number; cores: string[]; max_restarts_per_hour: number; history: { core: string; action: string; at: string }[]; last_check_at: string | null };
  geo: { enabled: boolean; interval_hours: number; sources: string[]; available_sources: string[]; last_run_at: string | null };
  bbr: { congestion_control: string | null; default_qdisc: string | null; bbr_active: boolean; available: string[] };
}

export function ServerToolsCard() {
  const L = useL();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["zagros", "server-tools"],
    queryFn: () => api.get<ServerTools>("/zagros/server-tools"),
  });
  const [speed, setSpeed] = useState<{ download_mbps: number; upload_mbps: number; ping_ms: number | null } | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["zagros", "server-tools"] });
  const watchdog = useMutation({
    mutationFn: (patch: object) => api.put("/zagros/server-tools/watchdog", patch),
    onSuccess: refresh, onError: err,
  });
  const runWatchdog = useMutation({
    mutationFn: () => api.post<{ restarted: unknown[]; checked: unknown[] }>("/zagros/server-tools/watchdog/run", {}),
    onSuccess: (d) => { toast.ok(`${L("بررسی شد", "Checked")}: ${d.checked.length} · ${L("ری‌استارت", "restarted")}: ${d.restarted.length}`); refresh(); },
    onError: err,
  });
  const geo = useMutation({
    mutationFn: (patch: object) => api.put("/zagros/server-tools/geo", patch),
    onSuccess: refresh, onError: err,
  });
  const geoUpdate = useMutation({
    mutationFn: () => api.post<{ files: Record<string, { ok: boolean }> }>("/zagros/server-tools/geo/update", {}),
    onSuccess: (d) => {
      const ok = Object.values(d.files).filter((f) => f.ok).length;
      toast.ok(`Geo: ${ok}/${Object.keys(d.files).length}`); refresh();
    },
    onError: err,
  });
  const bbr = useMutation({
    mutationFn: (enabled: boolean) =>
      api.post<{ applied_now?: boolean; message_fa?: string }>("/zagros/server-tools/bbr", { enabled }),
    onSuccess: (d) => {
      if (d.message_fa) toast.ok(d.message_fa);
      else toast.ok(L("اعمال شد", "Applied"));
      refresh();
    },
    onError: err,
  });
  const speedtest = useMutation({
    mutationFn: () => api.post<typeof speed>("/zagros/server-tools/speedtest", {}),
    onSuccess: (d) => setSpeed(d),
    onError: err,
  });
  const d = q.data;
  const toggleSource = (name: string, on: boolean) => {
    if (!d) return;
    const sources = on ? [...d.geo.sources, name] : d.geo.sources.filter((s) => s !== name);
    geo.mutate({ sources });
  };

  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><Gauge size={16} className="text-brand" />{L("ابزار سرور", "Server tools")}</span>}
        subtitle={L("واچ‌داگ ترمیم WireGuard/AmneziaWG، آپدیت زمان‌بندی Geo، BBR و اسپیدتست.",
          "WireGuard/AmneziaWG self-heal watchdog, scheduled Geo updates, BBR and speedtest.")}
      />
      {q.isLoading || !d ? <Skeleton className="h-48" /> : (
        <div className="grid gap-5 md:grid-cols-2">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium">{L("واچ‌داگ دایرکت (WG/AWG)", "Direct watchdog (WG/AWG)")}</span>
              <Switch checked={d.watchdog.enabled} onChange={(v) => watchdog.mutate({ enabled: v })} />
            </div>
            <p className="text-xs leading-5 text-content-3">
              {L("اگر هستهٔ فعال WireGuard یا AmneziaWG خاموش شود، خودکار ری‌استارت می‌شود (با سقف ساعتی ضد حلقه).",
                "If an enabled WireGuard/AmneziaWG core goes down it is restarted automatically (hourly cap).")}
              {d.watchdog.last_check_at && <> · {L("آخرین بررسی", "last check")}: {new Date(d.watchdog.last_check_at).toLocaleString()}</>}
            </p>
            <div className="grid grid-cols-2 gap-3">
              <Field label={L("فاصلهٔ بررسی (ثانیه)", "Check interval (s)")}>
                <Input type="number" min={30} max={3600} defaultValue={d.watchdog.interval_seconds}
                  onBlur={(e) => watchdog.mutate({ interval_seconds: Number(e.target.value) })} />
              </Field>
              <Field label={L("سقف ری‌استارت در ساعت", "Max restarts/hour")}>
                <Input type="number" min={1} max={60} defaultValue={d.watchdog.max_restarts_per_hour}
                  onBlur={(e) => watchdog.mutate({ max_restarts_per_hour: Number(e.target.value) })} />
              </Field>
            </div>
            <Button size="sm" variant="secondary" loading={runWatchdog.isPending}
              onClick={() => runWatchdog.mutate()}>{L("بررسی همین حالا", "Check now")}</Button>
            {d.watchdog.history.length > 0 && (
              <ul className="space-y-1 text-xs text-content-3">
                {d.watchdog.history.slice(-4).reverse().map((h, i) => (
                  <li key={i} dir="ltr">{h.at.slice(0, 19)} · {h.core} · {h.action}</li>
                ))}
              </ul>
            )}
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium">{L("آپدیت خودکار Geo", "Scheduled Geo update")}</span>
              <Switch checked={d.geo.enabled} onChange={(v) => geo.mutate({ enabled: v })} />
            </div>
            <div className="flex flex-wrap gap-2">
              {d.geo.available_sources.map((name) => (
                <button key={name} type="button"
                  onClick={() => toggleSource(name, !d.geo.sources.includes(name))}
                  className={`rounded-full border px-2.5 py-1 text-[11px] ${d.geo.sources.includes(name)
                    ? "border-brand bg-brand-soft text-brand" : "border-border text-content-3"}`}
                  dir="ltr">{name}</button>
              ))}
            </div>
            <div className="flex items-end gap-2">
              <Field label={L("هر چند ساعت", "Every (hours)")}>
                <Input type="number" min={1} max={720} defaultValue={d.geo.interval_hours} className="w-28"
                  onBlur={(e) => geo.mutate({ interval_hours: Number(e.target.value) })} />
              </Field>
              <Button size="sm" variant="secondary" loading={geoUpdate.isPending}
                onClick={() => geoUpdate.mutate()}>{L("آپدیت Geo همین حالا", "Update Geo now")}</Button>
            </div>
            <div className="flex items-center justify-between border-t border-border pt-3">
              <span className="text-sm font-medium">
                BBR <span className="text-xs text-content-3" dir="ltr">
                  ({d.bbr.congestion_control ?? "?"} / {d.bbr.default_qdisc ?? "?"})</span>
              </span>
              <Switch checked={d.bbr.bbr_active} onChange={(v) => bbr.mutate(v)} />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Button size="sm" variant="secondary" loading={speedtest.isPending}
                onClick={() => speedtest.mutate()}>{L("اسپیدتست سرور", "Server speedtest")}</Button>
              {speed && (
                <span className="text-sm" dir="ltr">
                  ↓ {speed.download_mbps} Mbps · ↑ {speed.upload_mbps} Mbps
                  {speed.ping_ms != null && <> · {speed.ping_ms} ms</>}
                </span>
              )}
            </div>
          </div>
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- auto-ban
interface BanRow { id: number; user_id: number; username?: string; ip: string; banned_at: string; expires_at: string; reason: string; active: boolean }

export function AutoBanCard() {
  const L = useL();
  const qc = useQueryClient();
  const bansQ = useQuery({
    queryKey: ["zagros", "ip-bans"],
    queryFn: () => api.get<{ bans: BanRow[] }>("/zagros/security/ip-bans?active_only=false"),
    refetchInterval: 30_000,
  });
  const secQ = useQuery({
    queryKey: ["zagros", "security"],
    queryFn: () => api.get<{ ip_limit: Record<string, unknown> }>("/zagros/security"),
  });
  const [whitelist, setWhitelist] = useState("");
  useEffect(() => {
    const wl = secQ.data?.ip_limit?.whitelist as string[] | undefined;
    if (wl) setWhitelist(wl.join("\n"));
  }, [secQ.data]);
  const unban = useMutation({
    mutationFn: (id: number) => api.delete(`/zagros/security/ip-bans/${id}`),
    onSuccess: () => { toast.ok(L("بن برداشته شد", "Unbanned")); qc.invalidateQueries({ queryKey: ["zagros", "ip-bans"] }); },
    onError: err,
  });
  const saveExtras = useMutation({
    mutationFn: (patch: Record<string, unknown>) => {
      const cur = secQ.data?.ip_limit ?? {};
      return api.put("/zagros/security/ip-limit", {
        ban_duration_minutes: cur.ban_duration_minutes ?? 15,
        review_interval_seconds: cur.review_interval_seconds ?? 30,
        ...patch,
      });
    },
    onSuccess: () => { toast.ok(L("ذخیره شد", "Saved")); qc.invalidateQueries({ queryKey: ["zagros", "security"] }); },
    onError: err,
  });
  const ip = secQ.data?.ip_limit ?? {};
  const bans = bansQ.data?.bans ?? [];
  const active = bans.filter((b) => b.active);

  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><ShieldAlert size={16} className="text-brand" />{L("بن خودکار آی‌پی اضافه", "Auto-ban excess IPs")}</span>}
        subtitle={L("کنار سقف دستگاه: آی‌پی اضافهٔ هر کاربر روی پورت‌های VPN موقتاً بن می‌شود (پنل و اشتراک همیشه در دسترس‌اند). تکرار تخلف، مدت بن را بیشتر می‌کند.",
          "Beside the device cap: a user's excess IPs are temporarily banned on VPN ports only. Repeat offences escalate the ban.")}
        actions={<Switch checked={ip.enabled !== false}
          onChange={(v) => saveExtras.mutate({ enabled: v })} label="autoban" />}
      />
      <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="flex items-center justify-between gap-2 text-sm">
            {L("تشدید برای تکرار تخلف", "Repeat-offence escalation")}
            <Switch checked={ip.escalation_enabled !== false}
              onChange={(v) => saveExtras.mutate({ escalation_enabled: v })} />
          </label>
          <Field label={L("ضریب تشدید", "Escalation multiplier")}>
            <Input type="number" min={1} max={10} defaultValue={Number(ip.escalation_multiplier ?? 2)}
              onBlur={(e) => saveExtras.mutate({ escalation_multiplier: Number(e.target.value) })} />
          </Field>
          <Field label={L("سقف مدت بن (دقیقه)", "Max ban (minutes)")}>
            <Input type="number" min={15} defaultValue={Number(ip.escalation_max_minutes ?? 1440)}
              onBlur={(e) => saveExtras.mutate({ escalation_max_minutes: Number(e.target.value) })} />
          </Field>
        </div>
        <Field label={L("لیست سفید (هر خط یک IP یا CIDR — هرگز بن نمی‌شوند)", "Whitelist (one IP/CIDR per line — never banned)")}>
          <Textarea dir="ltr" rows={2} value={whitelist} onChange={(e) => setWhitelist(e.target.value)} />
        </Field>
        <Button size="sm" variant="secondary" loading={saveExtras.isPending}
          onClick={() => saveExtras.mutate({
            whitelist: whitelist.split("\n").map((s) => s.trim()).filter(Boolean),
          })}>{L("ذخیرهٔ لیست سفید", "Save whitelist")}</Button>
        <div>
          <p className="mb-2 text-sm font-medium">
            {L("بن‌های فعال", "Active bans")}: {active.length}
            <span className="ms-2 text-xs text-content-3">{L("تاریخچه", "history")}: {bans.length}</span>
          </p>
          {bansQ.isLoading ? <Skeleton className="h-20" /> : bans.length === 0 ? (
            <p className="text-sm text-content-3">{L("هنوز هیچ آی‌پی‌ای بن نشده است.", "No IP has been banned yet.")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="text-start text-xs text-content-3">
                  <th className="py-1 text-start">IP</th>
                  <th className="py-1 text-start">{L("کاربر", "User")}</th>
                  <th className="py-1 text-start">{L("شروع", "From")}</th>
                  <th className="py-1 text-start">{L("پایان", "Until")}</th>
                  <th className="py-1 text-start">{L("وضعیت", "State")}</th>
                  <th />
                </tr></thead>
                <tbody>
                  {bans.slice(0, 50).map((b) => (
                    <tr key={b.id} className="border-t border-border">
                      <td className="py-1.5 font-mono text-xs" dir="ltr">{b.ip}</td>
                      <td dir="ltr">{b.username ?? b.user_id}</td>
                      <td className="text-xs">{new Date(b.banned_at).toLocaleString()}</td>
                      <td className="text-xs">{new Date(b.expires_at).toLocaleString()}</td>
                      <td>{b.active
                        ? <Badge tone="danger">{L("بن فعال", "banned")}</Badge>
                        : <Badge>{L("تمام‌شده", "expired")}</Badge>}</td>
                      <td className="text-end">
                        {b.active && (
                          <Button size="sm" variant="ghost" loading={unban.isPending}
                            onClick={() => unban.mutate(b.id)}>
                            <Trash2 size={13} />{L("آن‌بن", "Unban")}
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- anti-spoof
export function AntiSpoofCard() {
  const L = useL();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["zagros", "antispoof"],
    queryFn: () => api.get<{
      enabled: boolean; applied: boolean; nft_available: boolean;
      local_addresses: { ipv4: string[]; ipv6: string[] };
      drop_counters: string[]; last_error: string | null;
    }>("/zagros/security/antispoof"),
  });
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api.put("/zagros/security/antispoof", { enabled }),
    onSuccess: () => { toast.ok(L("اعمال شد", "Applied")); qc.invalidateQueries({ queryKey: ["zagros", "antispoof"] }); },
    onError: err,
  });
  const d = q.data;
  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><ShieldCheck size={16} className="text-brand" />{L("کنترل ضداسپوف خروجی", "Anti-spoofing egress control")}</span>}
        subtitle={L("پیش‌فرض خاموش است. وقتی روشن شود، بسته‌های خروجی با آی‌پی مبدأ جعلی (غیر از آی‌پی‌های خود سرور) دور ریخته می‌شوند؛ ترافیک عادی مشتری‌ها دست نمی‌خورد.",
          "OFF by default. When on, outbound packets with a forged source IP (not this server's own) are dropped; normal customer traffic is untouched.")}
        actions={<Switch checked={Boolean(d?.enabled)} disabled={!d}
          onChange={(v) => toggle.mutate(v)} label="antispoof" />}
      />
      {q.isLoading || !d ? <Skeleton className="h-16" /> : (
        <div className="space-y-2 text-sm">
          <p>
            {L("وضعیت", "State")}:{" "}
            {d.enabled
              ? <Badge tone={d.applied ? "ok" : "warn"}>{d.applied ? L("فعال روی فایروال", "applied on firewall") : L("روشن ولی اعمال‌نشده", "on, not applied")}</Badge>
              : <Badge>{L("خاموش (پیش‌فرض)", "off (default)")}</Badge>}
            {!d.nft_available && <span className="ms-2 text-danger">nft {L("روی سرور نیست", "missing")}</span>}
          </p>
          <p className="text-xs text-content-3" dir="ltr">
            local: {[...d.local_addresses.ipv4, ...d.local_addresses.ipv6].join(", ") || "—"}
          </p>
          {d.drop_counters.map((c, i) => (
            <p key={i} className="font-mono text-[11px] text-content-3" dir="ltr">{c}</p>
          ))}
          {d.last_error && <p className="text-xs text-danger">{d.last_error}</p>}
        </div>
      )}
    </Card>
  );
}
