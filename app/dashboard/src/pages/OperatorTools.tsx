// Operator Tools — Rebecca remaining gaps: HAProxy SNI, external apps,
// outbound helpers + subscriptions, Access Insights, notification rules,
// per-admin subscription domain, node ops, rollback, sponsor, seasonal,
// API docs, advanced search, speed breakdown. Plain Persian first.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input, Select, Switch, Tabs, Textarea } from "../components/ui";
import { api, ApiError } from "../lib/api";

type Any = Record<string, any>;
const err = (e: unknown) => toast.error(e instanceof ApiError ? e.message : "خطا رخ داد");
const fmtBps = (v: unknown) => v == null ? "—" : `${(Number(v) / 1e6).toFixed(2)} Mbps`;

export default function OperatorTools() {
  const qc = useQueryClient();
  const [tab, setTab] = useState("helpers");
  const inv = (k: string) => void qc.invalidateQueries({ queryKey: ["tools", k] });

  // ---- outbound helpers
  const [warpName, setWarpName] = useState("warp");
  const [nordToken, setNordToken] = useState(""); const [nordCountry, setNordCountry] = useState("");
  const [nordServer, setNordServer] = useState("");
  const nordCountries = useQuery({ queryKey: ["tools", "nord-c"], queryFn: () => api.get<Any>("/zagros/outbound-helpers/nord/countries"), enabled: tab === "helpers" });
  const nordServers = useQuery({ queryKey: ["tools", "nord-s", nordCountry], queryFn: () => api.get<Any>(`/zagros/outbound-helpers/nord/servers?country_id=${nordCountry}`), enabled: tab === "helpers" && !!nordCountry });
  const [mullAccount, setMullAccount] = useState(""); const [mullRelay, setMullRelay] = useState("");
  const mullRelays = useQuery({ queryKey: ["tools", "mull"], queryFn: () => api.get<Any>("/zagros/outbound-helpers/mullvad/relays"), enabled: tab === "helpers" });
  const [windCfg, setWindCfg] = useState("");
  const helper = useMutation({
    mutationFn: (v: { path: string; body: Any }) => api.post<Any>(v.path, v.body),
    onSuccess: (d) => toast.ok(String(d.note_fa || "انجام شد")), onError: err,
  });

  // ---- outbound subscriptions
  const outsubs = useQuery({ queryKey: ["tools", "outsubs"], queryFn: () => api.get<Any>("/zagros/outbound-subscriptions"), enabled: tab === "outsubs" });
  const [subName, setSubName] = useState(""); const [subUrl, setSubUrl] = useState("");
  const subCreate = useMutation({
    mutationFn: () => api.post<Any>("/zagros/outbound-subscriptions", { name: subName, url: subUrl, refresh_hours: 12 }),
    onSuccess: (d) => { toast.ok(`${(d.created || []).length} خروجی ساخته شد`); inv("outsubs"); }, onError: err,
  });
  const subAction = useMutation({
    mutationFn: (v: { id: string; act: string }) => v.act === "del"
      ? api.delete(`/zagros/outbound-subscriptions/${v.id}`)
      : api.post(`/zagros/outbound-subscriptions/${v.id}/refresh`, {}),
    onSuccess: () => { toast.ok("انجام شد"); inv("outsubs"); }, onError: err,
  });

  // ---- haproxy
  const hap = useQuery({ queryKey: ["tools", "hap"], queryFn: () => api.get<Any>("/zagros/haproxy"), enabled: tab === "haproxy" });
  const [hapPort, setHapPort] = useState("8443"); const [hapRules, setHapRules] = useState("");
  const [hapDefault, setHapDefault] = useState("");
  const hapSave = useMutation({
    mutationFn: () => api.put<Any>("/zagros/haproxy", {
      listen_port: Number(hapPort), default_backend: hapDefault,
      rules: hapRules.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
        const [sni, dest] = l.split(/\s+/); const [host, port] = (dest || "").split(":");
        return { sni, backend_host: host, backend_port: Number(port) };
      }),
    }),
    onSuccess: () => { toast.ok("ذخیره شد"); inv("hap"); }, onError: err,
  });
  const hapAction = useMutation({
    mutationFn: (act: string) => api.post<Any>(`/zagros/haproxy/${act}`, {}),
    onSuccess: (d) => { toast.ok(String(d.output || (d.running ? "در حال اجراست" : "انجام شد"))); inv("hap"); }, onError: err,
  });

  // ---- external apps
  const extapps = useQuery({ queryKey: ["tools", "ext"], queryFn: () => api.get<Any>("/zagros/external-apps"), enabled: tab === "extapps" });
  const [extName, setExtName] = useState(""); const [extCmd, setExtCmd] = useState(""); const [extPort, setExtPort] = useState("");
  const extUpload = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("file", file); return api.post<Any>(`/zagros/external-apps/${extName}/upload`, fd); },
    onSuccess: (d) => { toast.ok(`${d.extracted_files} فایل استخراج شد`); inv("ext"); }, onError: err,
  });
  const extAction = useMutation({
    mutationFn: async (v: { name: string; act: string }) => {
      if (v.act === "save") return api.put(`/zagros/external-apps/${v.name}`, { command: extCmd, port: extPort ? Number(extPort) : null });
      if (v.act === "del") return api.delete(`/zagros/external-apps/${v.name}`);
      return api.post(`/zagros/external-apps/${v.name}/${v.act}`, {});
    },
    onSuccess: () => { toast.ok("انجام شد"); inv("ext"); }, onError: err,
  });

  // ---- insights / search / speeds
  const [insQ, setInsQ] = useState("");
  const insights = useQuery({ queryKey: ["tools", "ins", insQ], queryFn: () => api.get<Any>(`/zagros/access/insights?window_hours=168&q=${encodeURIComponent(insQ)}`), enabled: tab === "insights" });
  const [searchQ, setSearchQ] = useState(""); const [wholeWord, setWholeWord] = useState(false); const [matchCase, setMatchCase] = useState(false);
  const search = useQuery({
    queryKey: ["tools", "search", searchQ, wholeWord, matchCase],
    queryFn: () => api.get<Any>(`/zagros/search/advanced?q=${encodeURIComponent(searchQ)}&whole_word=${wholeWord}&match_case=${matchCase}`),
    enabled: tab === "search" && searchQ.length > 1,
  });
  const speeds = useQuery({ queryKey: ["tools", "speeds"], queryFn: () => api.get<Any>("/zagros/speeds/breakdown?window_minutes=5"), enabled: tab === "speeds", refetchInterval: 15000 });

  // ---- rules / domains / sponsor / seasonal / rollback / docs
  const rules = useQuery({ queryKey: ["tools", "rules"], queryFn: () => api.get<Any>("/zagros/notifications/rules"), enabled: tab === "rules" });
  const ruleSave = useMutation({
    mutationFn: (r: Any) => api.put(`/zagros/notifications/rules/${r.key}`, { enabled: r.enabled, threshold: Number(r.threshold), title: r.title, body: r.body }),
    onSuccess: () => { toast.ok("قانون ذخیره شد"); inv("rules"); }, onError: err,
  });
  const evalRules = useMutation({
    mutationFn: () => api.post<Any>("/zagros/notifications/rules/evaluate", {}),
    onSuccess: (d) => toast.ok(`${(d.fired || []).length} اعلان ساخته شد`), onError: err,
  });
  const domains = useQuery({ queryKey: ["tools", "domains"], queryFn: () => api.get<Any>("/zagros/subscription/admin-domains"), enabled: tab === "domains" });
  const [domAdmin, setDomAdmin] = useState(""); const [domBase, setDomBase] = useState("");
  const domSave = useMutation({
    mutationFn: () => api.put("/zagros/subscription/admin-domains", { admin: domAdmin, base_url: domBase }),
    onSuccess: () => { toast.ok("ذخیره شد؛ لینک کاربران این ادمین از این دامنه داده می‌شود"); inv("domains"); }, onError: err,
  });
  const sponsor = useQuery({ queryKey: ["tools", "sponsor"], queryFn: () => api.get<Any>("/zagros/sponsor"), enabled: tab === "sponsor" });
  const [spTitle, setSpTitle] = useState(""); const [spImg, setSpImg] = useState(""); const [spLink, setSpLink] = useState("");
  const [spStart, setSpStart] = useState(""); const [spEnd, setSpEnd] = useState("");
  const spCreate = useMutation({
    mutationFn: () => api.post("/zagros/sponsor", { title: spTitle, image_url: spImg, link_url: spLink, placement: "header", window_start: spStart, window_end: spEnd }),
    onSuccess: () => { toast.ok("بنر اضافه شد"); inv("sponsor"); }, onError: err,
  });
  const spDelete = useMutation({
    mutationFn: (id: string) => api.delete(`/zagros/sponsor/${id}`),
    onSuccess: () => inv("sponsor"), onError: err,
  });
  const seasonal = useQuery({ queryKey: ["tools", "seasonal"], queryFn: () => api.get<Any>("/zagros/ui/seasonal-overlay"), enabled: tab === "sponsor" });
  const seasonalSave = useMutation({
    mutationFn: (v: Any) => api.put("/zagros/ui/seasonal-overlay", v),
    onSuccess: () => { toast.ok("ذخیره شد"); inv("seasonal"); }, onError: err,
  });
  const snaps = useQuery({ queryKey: ["tools", "snaps"], queryFn: () => api.get<Any>("/zagros/rollback/snapshots"), enabled: tab === "rollback" });
  const rollback = useMutation({
    mutationFn: (id: string) => api.post<Any>(`/zagros/rollback/${id}`, {}),
    onSuccess: (d) => { toast.ok(String(d.note_fa || "برگشت")); inv("snaps"); }, onError: err,
  });
  const [docQ, setDocQ] = useState("");
  const docs = useQuery({ queryKey: ["tools", "docs", docQ], queryFn: () => api.get<Any>(`/zagros/api-docs/routes?q=${encodeURIComponent(docQ)}`), enabled: tab === "docs" });

  // ---- node ops
  const [nodeId, setNodeId] = useState(""); const [nodeDomain, setNodeDomain] = useState("");
  const nodeOp = useMutation({
    mutationFn: (act: string) => api.post<Any>(
      act === "cert" ? `/zagros/nodes/${nodeId}/certificate/issue`
        : act === "reboot" ? `/zagros/nodes/${nodeId}/reboot`
        : `/zagros/nodes/${nodeId}/usage/reset`,
      act === "cert" ? { domain: nodeDomain } : {}),
    onSuccess: (d) => toast.ok(String(d.note_fa || "انجام شد")), onError: err,
  });

  const tabs = [
    { id: "helpers", label: "کمک‌خروجی‌ها" }, { id: "outsubs", label: "اشتراک خروجی" },
    { id: "haproxy", label: "HAProxy" }, { id: "extapps", label: "اپ خارجی" },
    { id: "insights", label: "تحلیل دسترسی" }, { id: "search", label: "جستجوی پیشرفته" },
    { id: "speeds", label: "سرعت‌ها" }, { id: "rules", label: "قوانین اعلان" },
    { id: "domains", label: "دامنه هر ادمین" }, { id: "nodes", label: "عملیات نود" },
    { id: "rollback", label: "بازگردانی" }, { id: "sponsor", label: "اسپانسر و فصلی" },
    { id: "docs", label: "مستندات API" },
  ];

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">ابزارهای اپراتوری</h1>
      <Tabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === "helpers" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card><CardHeader title="WARP کلادفلر — ثبت خودکار" subtitle="بدون حساب؛ خروجی WireGuard ساخته می‌شود" />
            <div className="space-y-2 p-4">
              <Field label="نام خروجی"><Input value={warpName} onChange={(e) => setWarpName(e.target.value)} /></Field>
              <Button onClick={() => helper.mutate({ path: "/zagros/outbound-helpers/warp/register", body: { name: warpName } })}>ثبت و ساخت خروجی</Button>
            </div></Card>
          <Card><CardHeader title="NordVPN — NordLynx" subtitle="توکن دسترسی Nord لازم است" />
            <div className="space-y-2 p-4">
              <Field label="توکن"><Input type="password" value={nordToken} onChange={(e) => setNordToken(e.target.value)} /></Field>
              <Field label="کشور"><Select value={nordCountry} onChange={(e) => setNordCountry(e.target.value)}>
                <option value="">انتخاب…</option>
                {(nordCountries.data?.items || []).map((c: Any) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </Select></Field>
              <Field label="سرور (کم‌بارترین اول)"><Select value={nordServer} onChange={(e) => setNordServer(e.target.value)}>
                <option value="">انتخاب…</option>
                {(nordServers.data?.items || []).map((s: Any) => <option key={s.hostname} value={JSON.stringify(s)}>{s.hostname} — بار {s.load}٪</option>)}
              </Select></Field>
              <Button disabled={!nordToken || !nordServer} onClick={() => { const s = JSON.parse(nordServer); helper.mutate({ path: "/zagros/outbound-helpers/nord/create", body: { name: "nord", token: nordToken, hostname: s.hostname, public_key: s.public_key } }); }}>ساخت خروجی Nord</Button>
            </div></Card>
          <Card><CardHeader title="Mullvad — WireGuard" subtitle="شماره حساب Mullvad؛ کلید روی حساب ثبت می‌شود" />
            <div className="space-y-2 p-4">
              <Field label="شماره حساب"><Input value={mullAccount} onChange={(e) => setMullAccount(e.target.value)} /></Field>
              <Field label="رله"><Select value={mullRelay} onChange={(e) => setMullRelay(e.target.value)}>
                <option value="">انتخاب…</option>
                {(mullRelays.data?.items || []).slice(0, 100).map((r: Any) => <option key={r.hostname} value={JSON.stringify(r)}>{r.country} {r.city} — {r.hostname}</option>)}
              </Select></Field>
              <Button disabled={!mullAccount || !mullRelay} onClick={() => { const r = JSON.parse(mullRelay); helper.mutate({ path: "/zagros/outbound-helpers/mullvad/create", body: { name: "mullvad", account: mullAccount, hostname: r.hostname, public_key: r.public_key, ipv4: r.ipv4 } }); }}>ساخت خروجی Mullvad</Button>
            </div></Card>
          <Card><CardHeader title="Windscribe — WireGuard" subtitle="کانفیگ را از Config Generator حساب Windscribe بچسبانید" />
            <div className="space-y-2 p-4">
              <Textarea rows={6} value={windCfg} onChange={(e) => setWindCfg(e.target.value)} placeholder="[Interface]…" />
              <Button disabled={windCfg.length < 50} onClick={() => helper.mutate({ path: "/zagros/outbound-helpers/windscribe/create", body: { name: "windscribe", wireguard_config: windCfg } })}>ساخت خروجی Windscribe</Button>
            </div></Card>
          <Card><CardHeader title="Tor — SOCKS محلی" subtitle="پروسه Tor داخل پنل؛ خروجی SOCKS ساخته می‌شود" />
            <div className="flex gap-2 p-4">
              <Button onClick={() => helper.mutate({ path: "/zagros/outbound-helpers/tor/start", body: { name: "tor", socks_port: 19050 } })}>شروع Tor</Button>
              <Button variant="ghost" onClick={() => helper.mutate({ path: "/zagros/outbound-helpers/tor/stop", body: {} })}>توقف</Button>
            </div></Card>
          <Card><CardHeader title="Psiphon — SOCKS محلی" subtitle="باینری رسمی Psiphon در اولین اجرا دانلود می‌شود" />
            <div className="flex gap-2 p-4">
              <Button onClick={() => helper.mutate({ path: "/zagros/outbound-helpers/psiphon/start", body: { name: "psiphon", socks_port: 19051 } })}>شروع Psiphon</Button>
              <Button variant="ghost" onClick={() => helper.mutate({ path: "/zagros/outbound-helpers/psiphon/stop", body: {} })}>توقف</Button>
            </div></Card>
        </div>
      )}

      {tab === "outsubs" && (
        <Card><CardHeader title="اشتراک خروجی" subtitle="لینک اشتراک خارجی را می‌خواند و خروجی‌ها را می‌سازد/تازه می‌کند" />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap gap-2">
              <Input placeholder="نام" value={subName} onChange={(e) => setSubName(e.target.value)} className="w-40" />
              <Input placeholder="https://…/sub" value={subUrl} onChange={(e) => setSubUrl(e.target.value)} className="min-w-64 flex-1" dir="ltr" />
              <Button disabled={!subName || !subUrl} onClick={() => subCreate.mutate()}>افزودن و خواندن</Button>
            </div>
            {(outsubs.data?.items || []).map((s: Any) => (
              <div key={s.id} className="flex flex-wrap items-center gap-2 rounded-xl border border-border p-3 text-sm">
                <b>{s.name}</b><span className="text-content-3" dir="ltr">{s.url}</span>
                <Badge>{s.last_count ?? 0} خروجی</Badge>
                <span className="text-xs text-content-3">آخرین تازه‌سازی: {s.last_refresh || "—"}</span>
                <Button size="sm" variant="ghost" onClick={() => subAction.mutate({ id: s.id, act: "refresh" })}>تازه‌سازی</Button>
                <Button size="sm" variant="ghost" onClick={() => subAction.mutate({ id: s.id, act: "del" })}>حذف</Button>
              </div>))}
          </div></Card>
      )}

      {tab === "haproxy" && (
        <Card><CardHeader title="HAProxy — مسیریابی SNI" subtitle="یک پورت عمومی، چند بک‌اند TLS بر اساس SNI"
          actions={<Badge tone={hap.data?.running ? "ok" : "muted"}>{hap.data?.running ? "در حال اجرا" : "متوقف"}</Badge>} />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap gap-2">
              <Field label="پورت شنود"><Input value={hapPort} onChange={(e) => setHapPort(e.target.value)} className="w-28" /></Field>
              <Field label="بک‌اند پیش‌فرض (host:port، خالی = رد)"><Input value={hapDefault} onChange={(e) => setHapDefault(e.target.value)} dir="ltr" /></Field>
            </div>
            <Field label="قانون‌ها — هر خط: sni host:port" hint="مثال: a.example.com 127.0.0.1:443">
              <Textarea rows={5} value={hapRules} onChange={(e) => setHapRules(e.target.value)} dir="ltr"
                placeholder={(hap.data?.config?.rules || []).map((r: Any) => `${r.sni} ${r.backend_host}:${r.backend_port}`).join("\n")} />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => hapSave.mutate()}>ذخیره</Button>
              <Button variant="ghost" onClick={() => hapAction.mutate("validate")}>اعتبارسنجی</Button>
              <Button variant="ghost" onClick={() => hapAction.mutate("start")}>شروع</Button>
              <Button variant="ghost" onClick={() => hapAction.mutate("stop")}>توقف</Button>
            </div>
            <pre className="max-h-64 overflow-auto rounded-xl bg-surface-1 p-3 text-xs" dir="ltr">{hap.data?.preview}</pre>
          </div></Card>
      )}

      {tab === "extapps" && (
        <Card><CardHeader title="میزبانی اپ خارجی" subtitle="آرشیو (zip/tar) اپ خودتان را آپلود کنید؛ اجرا و پروکسی زیر پنل" />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap items-end gap-2">
              <Field label="نام اپ"><Input value={extName} onChange={(e) => setExtName(e.target.value)} /></Field>
              <Field label="آرشیو"><Input type="file" disabled={!extName}
                onChange={(e) => e.target.files?.[0] && extUpload.mutate(e.target.files[0])} /></Field>
              <Field label="دستور شروع"><Input value={extCmd} onChange={(e) => setExtCmd(e.target.value)} dir="ltr" placeholder="python3 bot.py" /></Field>
              <Field label="پورت اپ"><Input value={extPort} onChange={(e) => setExtPort(e.target.value)} className="w-24" /></Field>
            </div>
            {(extapps.data?.items || []).map((a: Any) => (
              <div key={a.name} className="space-y-1 rounded-xl border border-border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <b>{a.name}</b>
                  <Badge tone={a.running ? "ok" : "muted"}>{a.running ? `در حال اجرا (pid ${a.pid})` : "متوقف"}</Badge>
                  <span className="text-xs text-content-3" dir="ltr">{a.command || "بدون دستور"}</span>
                  <Button size="sm" variant="ghost" onClick={() => extAction.mutate({ name: a.name, act: "save" })}>ذخیره دستور/پورت</Button>
                  <Button size="sm" variant="ghost" onClick={() => extAction.mutate({ name: a.name, act: "start" })}>شروع</Button>
                  <Button size="sm" variant="ghost" onClick={() => extAction.mutate({ name: a.name, act: "stop" })}>توقف</Button>
                  <Button size="sm" variant="ghost" onClick={() => extAction.mutate({ name: a.name, act: "del" })}>حذف</Button>
                </div>
                <div className="text-xs text-content-3">{(a.files || []).length} فایل: {(a.files || []).slice(0, 8).map((f: Any) => f.path).join("، ")}</div>
              </div>))}
          </div></Card>
      )}

      {tab === "insights" && (
        <Card><CardHeader title="تحلیل دسترسی (Access Insights)" subtitle="چه کسی از کجا وصل شده — ۷ روز اخیر، همه نودها و هسته‌ها" />
          <div className="space-y-3 p-4">
            <Input placeholder="جستجو: کاربر / IP / هسته / نود" value={insQ} onChange={(e) => setInsQ(e.target.value)} />
            <div className="flex flex-wrap gap-2 text-sm">
              <Badge>{insights.data?.unique_users ?? 0} کاربر یکتا</Badge>
              <Badge>{insights.data?.unique_ips ?? 0} IP یکتا</Badge>
              <Badge tone={(insights.data?.shared_ips || []).length ? "warn" : "ok"}>{(insights.data?.shared_ips || []).length} IP مشترک بین چند کاربر</Badge>
            </div>
            <div className="grid gap-3 lg:grid-cols-2">
              <div><h3 className="mb-1 text-sm font-bold">IPهای پرکاربر</h3>
                {(insights.data?.by_ip || []).slice(0, 20).map((r: Any) => (
                  <div key={r.ip} className="flex justify-between border-b border-border py-1 text-sm">
                    <span dir="ltr">{r.ip}</span><span>{r.users.join("، ")}</span><span className="text-content-3">{r.cores.join("/")}</span>
                  </div>))}</div>
              <div><h3 className="mb-1 text-sm font-bold">کاربران پر-IP</h3>
                {(insights.data?.by_user || []).slice(0, 20).map((r: Any) => (
                  <div key={r.username} className="flex justify-between border-b border-border py-1 text-sm">
                    <span>{r.username}</span><span>{r.ips.length} IP</span><span className="text-content-3">{r.nodes.join("، ") || "master"}</span>
                  </div>))}</div>
            </div>
          </div></Card>
      )}

      {tab === "search" && (
        <Card><CardHeader title="جستجوی پیشرفته" subtitle="کاربران، ادمین‌ها، نودها، اینباندها، هاست‌ها و خروجی‌ها در یک جا" />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap items-center gap-3">
              <Input placeholder="جستجو…" value={searchQ} onChange={(e) => setSearchQ(e.target.value)} className="min-w-56 flex-1" />
              <label className="flex items-center gap-1 text-sm"><Switch checked={wholeWord} onChange={setWholeWord} /> کلمه کامل</label>
              <label className="flex items-center gap-1 text-sm"><Switch checked={matchCase} onChange={setMatchCase} /> حساس به بزرگی حروف</label>
            </div>
            {Object.entries(search.data?.results || {}).map(([kind, rows]: [string, any]) => (
              <div key={kind}><h3 className="text-sm font-bold">{kind} ({rows.length})</h3>
                {rows.slice(0, 20).map((r: Any, i: number) => (
                  <div key={i} className="border-b border-border py-1 text-sm" dir="auto">{JSON.stringify(r)}</div>))}
              </div>))}
          </div></Card>
      )}

      {tab === "speeds" && (
        <Card><CardHeader title="سرعت لحظه‌ای به تفکیک" subtitle={speeds.data?.note_fa} />
          <div className="grid gap-4 p-4 lg:grid-cols-3">
            <div><h3 className="mb-1 text-sm font-bold">هر ادمین (۵ دقیقه اخیر)</h3>
              {(speeds.data?.admins || []).map((a: Any) => (
                <div key={a.admin} className="flex justify-between border-b border-border py-1 text-sm">
                  <span>{a.admin}</span><span dir="ltr">↓ {fmtBps(a.downlink_bps)} ↑ {fmtBps(a.uplink_bps)}</span>
                </div>))}</div>
            <div><h3 className="mb-1 text-sm font-bold">هر هسته</h3>
              {(speeds.data?.cores || []).map((c: Any) => (
                <div key={c.core_id} className="flex justify-between border-b border-border py-1 text-sm">
                  <span>{c.core_id}</span><span dir="ltr">↓ {fmtBps(c.downlink_bps)} ↑ {fmtBps(c.uplink_bps)}</span>
                </div>))}</div>
            <div><h3 className="mb-1 text-sm font-bold">هر اینباند (اکسری)</h3>
              {(speeds.data?.inbounds || []).map((i: Any) => (
                <div key={i.tag} className="flex justify-between border-b border-border py-1 text-sm">
                  <span dir="ltr">{i.tag}</span><span dir="ltr">↓ {fmtBps(i.downlink_bps)} ↑ {fmtBps(i.uplink_bps)}</span>
                </div>))}
              {speeds.data?.inbound_note_fa && <p className="mt-1 text-xs text-content-3">{speeds.data.inbound_note_fa}</p>}
            </div>
          </div></Card>
      )}

      {tab === "rules" && (
        <Card><CardHeader title="قوانین خودکار اعلان" subtitle="ترافیک/انقضا/سقف کاربران ادمین و آفلاین شدن نود — خودکار اعلان می‌سازد"
          actions={<Button size="sm" onClick={() => evalRules.mutate()}>ارزیابی همین حالا</Button>} />
          <div className="space-y-3 p-4">
            {(rules.data?.items || []).map((r: Any) => <RuleRow key={r.key} rule={r} onSave={(v: Any) => ruleSave.mutate(v)} />)}
          </div></Card>
      )}

      {tab === "domains" && (
        <Card><CardHeader title="دامنه اشتراک هر ادمین" subtitle="لینک اشتراک کاربران هر ادمین روی دامنه اختصاصی خودش داده می‌شود" />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap gap-2">
              <Input placeholder="نام ادمین" value={domAdmin} onChange={(e) => setDomAdmin(e.target.value)} className="w-44" />
              <Input placeholder="https://sub.example.com" value={domBase} onChange={(e) => setDomBase(e.target.value)} dir="ltr" className="min-w-64 flex-1" />
              <Button disabled={!domAdmin} onClick={() => domSave.mutate()}>ذخیره (خالی = حذف)</Button>
            </div>
            {Object.entries(domains.data?.items || {}).map(([admin, base]: [string, any]) => (
              <div key={admin} className="flex justify-between border-b border-border py-1 text-sm">
                <span>{admin}</span><span dir="ltr">{String(base)}</span>
              </div>))}
          </div></Card>
      )}

      {tab === "nodes" && (
        <Card><CardHeader title="عملیات نود" subtitle="ریست مصرف نود، صدور گواهی برای دامنه نود، ریبوت هاست" />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap gap-2">
              <Field label="شناسه نود"><Input value={nodeId} onChange={(e) => setNodeId(e.target.value)} className="w-28" /></Field>
              <Field label="دامنه نود (برای گواهی)"><Input value={nodeDomain} onChange={(e) => setNodeDomain(e.target.value)} dir="ltr" /></Field>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button disabled={!nodeId} onClick={() => nodeOp.mutate("usage")}>ریست مصرف نود</Button>
              <Button disabled={!nodeId || !nodeDomain} variant="ghost" onClick={() => nodeOp.mutate("cert")}>صدور گواهی ACME</Button>
              <Button disabled={!nodeId} variant="ghost" onClick={() => nodeOp.mutate("reboot")}>ریبوت هاست نود</Button>
            </div>
            <p className="text-xs text-content-3">ریبوت هاست نیازمند پشتیبانی ایجنت نود است؛ اگر ایجنت نداشته باشد، همین‌جا صادقانه گفته می‌شود.</p>
          </div></Card>
      )}

      {tab === "rollback" && (
        <Card><CardHeader title="بازگردانی (Rollback)" subtitle="قبل از هر تغییر مهم، نسخه قبلی ذخیره می‌شود؛ برگرداندنش خودش هم قابل برگشت است" />
          <div className="space-y-2 p-4">
            {(snaps.data?.items || []).map((s: Any) => (
              <div key={s.id} className="flex flex-wrap items-center gap-2 rounded-xl border border-border p-3 text-sm">
                <b>{s.kind}</b><span>{s.label}</span>
                <span className="text-xs text-content-3">{s.at} — {s.actor}</span>
                <Badge tone={s.status === "available" ? "ok" : "muted"}>{s.status === "available" ? "قابل برگشت" : "برگردانده شده"}</Badge>
                {s.status === "available" && <Button size="sm" variant="ghost" onClick={() => rollback.mutate(s.id)}>برگردان</Button>}
              </div>))}
            {!(snaps.data?.items || []).length && <p className="text-sm text-content-3">هنوز نسخه‌ای ذخیره نشده؛ با اولین تغییر در ابزارها ساخته می‌شود.</p>}
          </div></Card>
      )}

      {tab === "sponsor" && (
        <div className="space-y-4">
          <Card><CardHeader title="اسپانسر / بنر تبلیغاتی" subtitle={`فقط شما اضافه می‌کنید؛ پنجره روزانه به وقت تهران (الان ${sponsor.data?.tehran_time || "—"})`} />
            <div className="space-y-3 p-4">
              <div className="flex flex-wrap gap-2">
                <Input placeholder="عنوان" value={spTitle} onChange={(e) => setSpTitle(e.target.value)} />
                <Input placeholder="آدرس عکس" value={spImg} onChange={(e) => setSpImg(e.target.value)} dir="ltr" />
                <Input placeholder="لینک مقصد" value={spLink} onChange={(e) => setSpLink(e.target.value)} dir="ltr" />
                <Input placeholder="شروع HH:MM" value={spStart} onChange={(e) => setSpStart(e.target.value)} className="w-28" />
                <Input placeholder="پایان HH:MM" value={spEnd} onChange={(e) => setSpEnd(e.target.value)} className="w-28" />
                <Button disabled={!spTitle} onClick={() => spCreate.mutate()}>افزودن بنر</Button>
              </div>
              {(sponsor.data?.items || []).map((s: Any) => (
                <div key={s.id} className="flex flex-wrap items-center gap-2 rounded-xl border border-border p-3 text-sm">
                  {s.image_url && <img src={s.image_url} alt="" className="h-8 rounded" />}
                  <b>{s.title}</b><span className="text-content-3">{s.window_start ? `${s.window_start} تا ${s.window_end} تهران` : "همیشه"}</span>
                  <Button size="sm" variant="ghost" onClick={() => spDelete.mutate(s.id)}>حذف</Button>
                </div>))}
            </div></Card>
          <Card><CardHeader title="اورلی فصلی" subtitle="برف/نوروز/یلدا روی داشبورد — پیش‌فرض خاموش، فقط با انتخاب شما" />
            <div className="flex flex-wrap items-center gap-3 p-4">
              <label className="flex items-center gap-1 text-sm">
                <Switch checked={!!seasonal.data?.enabled}
                  onChange={(v) => seasonalSave.mutate({ enabled: v, season: seasonal.data?.season || "auto", density: seasonal.data?.density || 40 })} />
                فعال
              </label>
              <Select value={seasonal.data?.season || "auto"}
                onChange={(e) => seasonalSave.mutate({ enabled: !!seasonal.data?.enabled, season: e.target.value, density: seasonal.data?.density || 40 })}>
                <option value="auto">خودکار بر اساس تاریخ</option>
                <option value="snow">برف</option><option value="nowruz">نوروز</option>
                <option value="yalda">یلدا</option><option value="rain">باران</option>
              </Select>
            </div></Card>
        </div>
      )}

      {tab === "docs" && (
        <Card><CardHeader title="مستندات API" subtitle={`${docs.data?.total ?? 0} مسیر زنده — OpenAPI: /openapi.json`} />
          <div className="space-y-3 p-4">
            <Input placeholder="جستجو در مسیرها…" value={docQ} onChange={(e) => setDocQ(e.target.value)} dir="ltr" />
            {Object.entries(docs.data?.groups || {}).map(([group, rows]: [string, any]) => (
              <div key={group}><h3 className="text-sm font-bold" dir="ltr">{group} ({rows.length})</h3>
                {rows.slice(0, 60).map((r: Any) => (
                  <div key={r.path + r.methods.join()} className="flex gap-2 border-b border-border py-1 text-xs" dir="ltr">
                    <span className="font-mono font-bold">{r.methods.join(",")}</span>
                    <span className="font-mono">{r.path}</span>
                    <span className="text-content-3">{r.summary}</span>
                  </div>))}
              </div>))}
          </div></Card>
      )}
    </div>
  );
}

function RuleRow({ rule, onSave }: { rule: Any; onSave: (r: Any) => void }) {
  const [enabled, setEnabled] = useState(!!rule.enabled);
  const [threshold, setThreshold] = useState(String(rule.threshold));
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border p-3 text-sm">
      <Switch checked={enabled} onChange={setEnabled} />
      <div className="min-w-56 flex-1"><b>{rule.title}</b>
        <div className="text-xs text-content-3">{rule.body}</div></div>
      {rule.unit !== "none" && (
        <Field label={rule.unit === "percent" ? "آستانه ٪" : "آستانه روز"}>
          <Input value={threshold} onChange={(e) => setThreshold(e.target.value)} className="w-24" />
        </Field>)}
      <Button size="sm" onClick={() => onSave({ ...rule, enabled, threshold })}>ذخیره</Button>
    </div>
  );
}
