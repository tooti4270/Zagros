// Activity — Rebecca parity: recent actions, admin notifications,
// entity notes/labels, maintenance, geo, route-test, outbound health,
// node bulk, errors. Plain Persian first (the operator's rule).
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, History, StickyNote, Wrench } from "lucide-react";
import { useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input, Select, Tabs, Textarea } from "../components/ui";
import { api, ApiError } from "../lib/api";

type Any = Record<string, unknown>;
const err = (e: unknown) => toast.error(e instanceof ApiError ? e.message : "خطا رخ داد");

export default function Activity() {
  const qc = useQueryClient();
  const [tab, setTab] = useState("actions");
  const [q, setQ] = useState("");
  const actions = useQuery({
    queryKey: ["activity", "actions", q],
    queryFn: () => api.get<Any>(`/zagros/activity/recent-actions?limit=100&q=${encodeURIComponent(q)}`),
    enabled: tab === "actions",
  });
  const notifs = useQuery({
    queryKey: ["activity", "notifs"],
    queryFn: () => api.get<Any>("/zagros/notifications"),
    enabled: tab === "notifs", refetchInterval: 30000,
  });
  const notes = useQuery({
    queryKey: ["activity", "notes"],
    queryFn: () => api.get<Any>("/zagros/entity-notes"),
    enabled: tab === "notes",
  });
  const maint = useQuery({
    queryKey: ["activity", "maint"],
    queryFn: () => api.get<Any>("/zagros/maintenance/info"),
    enabled: tab === "maint",
  });
  const geo = useQuery({
    queryKey: ["activity", "geo"],
    queryFn: () => api.get<Any>("/zagros/geo/status"),
    enabled: tab === "maint",
  });
  const errors = useQuery({
    queryKey: ["activity", "errors"],
    queryFn: () => api.get<Any>("/zagros/errors?limit=50"),
    enabled: tab === "maint",
  });

  const [title, setTitle] = useState(""); const [body, setBody] = useState("");
  const [recipients, setRecipients] = useState("");
  const send = useMutation({
    mutationFn: () => api.post("/zagros/notifications", {
      title, body, level: "info",
      recipients: recipients.split(",").map((s) => s.trim()).filter(Boolean),
    }),
    onSuccess: () => { toast.ok("اعلان فرستاده شد"); setTitle(""); setBody("");
      void qc.invalidateQueries({ queryKey: ["activity", "notifs"] }); },
    onError: err,
  });
  const readAll = useMutation({
    mutationFn: () => api.post("/zagros/notifications/read-all", {}),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["activity", "notifs"] }),
    onError: err,
  });

  const [etype, setEtype] = useState("user"); const [ekey, setEkey] = useState("");
  const [note, setNote] = useState(""); const [labels, setLabels] = useState("");
  const saveNote = useMutation({
    mutationFn: () => api.put("/zagros/entity-notes", {
      entity_type: etype, entity_key: ekey, note,
      labels: labels.split(",").map((s) => s.trim()).filter(Boolean),
    }),
    onSuccess: () => { toast.ok("یادداشت ذخیره شد");
      void qc.invalidateQueries({ queryKey: ["activity", "notes"] }); },
    onError: err,
  });

  const [domain, setDomain] = useState(""); const [routeResult, setRouteResult] = useState("");
  const routeTest = useMutation({
    mutationFn: () => api.post<Any>("/zagros/routing/route-test", { domain }),
    onSuccess: (d) => setRouteResult(String(d.verdict_fa ?? "")),
    onError: err,
  });
  const [health, setHealth] = useState("");
  const healthCheck = useMutation({
    mutationFn: () => api.get<Any>("/zagros/outbounds/health"),
    onSuccess: (d) => setHealth(`قابل دسترس: ${d.reachable} از ${d.total}`),
    onError: err,
  });
  const geoUpdate = useMutation({
    mutationFn: () => api.post<Any>("/zagros/geo/update", {}),
    onSuccess: (d) => { toast.ok(String(d.note_fa ?? "به‌روز شد"));
      void qc.invalidateQueries({ queryKey: ["activity", "geo"] }); },
    onError: err,
  });
  const softReload = useMutation({
    mutationFn: () => api.post<Any>("/zagros/maintenance/soft-reload", {}),
    onSuccess: (d) => toast.ok(String(d.note_fa ?? "انجام شد")),
    onError: err,
  });
  const browserNotif = async () => {
    if (!("Notification" in window)) { toast.error("مرورگر اعلان را پشتیبانی نمی‌کند"); return; }
    const perm = await Notification.requestPermission();
    toast.ok(perm === "granted" ? "اعلان مرورگر فعال شد" : "اجازه اعلان داده نشد");
  };

  const items = (d: Any | undefined) => (d?.items as Any[] | undefined) ?? [];

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold">فعالیت و اعلان‌ها</h1>
        <p className="text-sm text-content-3">اقدامات اخیر، اعلان بین ادمین‌ها، یادداشت و برچسب، و ابزار نگهداری — مثل ربکا.</p>
      </div>
      <Tabs active={tab} onChange={setTab} tabs={[
        { id: "actions", label: "اقدامات اخیر", icon: <History size={15} /> },
        { id: "notifs", label: "اعلان‌ها", icon: <Bell size={15} /> },
        { id: "notes", label: "یادداشت و برچسب", icon: <StickyNote size={15} /> },
        { id: "maint", label: "نگهداری و ابزار", icon: <Wrench size={15} /> },
      ]} />

      {tab === "actions" && (
        <Card>
          <CardHeader title="اقدامات اخیر" subtitle={`مجموع: ${actions.data?.total ?? "…"}`} />
          <div className="space-y-3 p-4">
            <Input placeholder="جستجو در اقدام / هدف / انجام‌دهنده…" value={q}
              onChange={(e) => setQ(e.target.value)} />
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="text-content-3">
                  <th className="p-2 text-start">زمان</th><th className="p-2 text-start">انجام‌دهنده</th>
                  <th className="p-2 text-start">اقدام</th><th className="p-2 text-start">هدف</th>
                </tr></thead>
                <tbody>
                  {items(actions.data).map((r) => (
                    <tr key={String(r.id)} className="border-t border-border">
                      <td className="p-2 tabular-nums">{String(r.at ?? "").replace("T", " ").slice(0, 19)}</td>
                      <td className="p-2">{String(r.actor ?? "")}</td>
                      <td className="p-2"><Badge>{String(r.action ?? "")}</Badge></td>
                      <td className="p-2">{String(r.target ?? "—")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-content-3">بازگردانی (rollback) برای تاریخچه کانفیگ هسته‌ها در «پیشرفته» هست؛ برای هر ردیف اینجا نیست تا چیزی الکی قول داده نشود.</p>
          </div>
        </Card>
      )}

      {tab === "notifs" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader title={`اعلان‌های من (خوانده‌نشده: ${notifs.data?.unread ?? 0})`}
              actions={<Button onClick={() => readAll.mutate()}>همه خوانده شد</Button>} />
            <div className="space-y-2 p-4">
              {items(notifs.data).map((n) => (
                <div key={String(n.id)} className="rounded-xl border border-border p-3">
                  <div className="flex items-center gap-2">
                    <Badge tone={n.level === "critical" ? "danger" : n.level === "warning" ? "warn" : "muted"}>{String(n.level)}</Badge>
                    <b>{String(n.title)}</b>
                  </div>
                  <p className="mt-1 text-sm text-content-2">{String(n.body ?? "")}</p>
                  <p className="mt-1 text-xs text-content-3">از {String(n.sender)} · {String(n.at ?? "").slice(0, 19).replace("T", " ")}</p>
                </div>
              ))}
              {items(notifs.data).length === 0 && <p className="text-sm text-content-3">اعلانی نیست.</p>}
              <Button onClick={browserNotif}>فعال‌کردن اعلان مرورگر</Button>
            </div>
          </Card>
          <Card>
            <CardHeader title="فرستادن اعلان به ادمین‌ها" subtitle="گیرنده خالی = همه ادمین‌ها" />
            <div className="space-y-3 p-4">
              <Field label="عنوان"><Input value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
              <Field label="متن"><Textarea value={body} onChange={(e) => setBody(e.target.value)} /></Field>
              <Field label="گیرنده‌ها (با ویرگول، خالی = همه)"><Input value={recipients} onChange={(e) => setRecipients(e.target.value)} /></Field>
              <Button disabled={!title.trim() || send.isPending} onClick={() => send.mutate()}>بفرست</Button>
            </div>
          </Card>
        </div>
      )}

      {tab === "notes" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader title="یادداشت / برچسب تازه" subtitle="برای کاربر، هاست، نود، ادمین، سرویس، اینباند یا هسته" />
            <div className="space-y-3 p-4">
              <Field label="نوع">
                <Select value={etype} onChange={(e) => setEtype(e.target.value)}>
                  {["user", "host", "node", "admin", "service", "inbound", "core"].map((t) =>
                    <option key={t} value={t}>{t}</option>)}
                </Select>
              </Field>
              <Field label="نام / کلید"><Input value={ekey} onChange={(e) => setEkey(e.target.value)} placeholder="مثلاً test-user" /></Field>
              <Field label="یادداشت"><Textarea value={note} onChange={(e) => setNote(e.target.value)} /></Field>
              <Field label="برچسب‌ها (با ویرگول)"><Input value={labels} onChange={(e) => setLabels(e.target.value)} placeholder="vip, gaming" /></Field>
              <Button disabled={!ekey.trim() || saveNote.isPending} onClick={() => saveNote.mutate()}>ذخیره</Button>
            </div>
          </Card>
          <Card>
            <CardHeader title="همه یادداشت‌ها" />
            <div className="space-y-2 p-4">
              {items(notes.data).map((n, i) => (
                <div key={i} className="rounded-xl border border-border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge>{String(n.entity_type)}: {String(n.entity_key)}</Badge>
                    {((n.labels as string[]) ?? []).map((l) => <Badge key={l} tone="brand">{l}</Badge>)}
                  </div>
                  <p className="mt-1 text-sm">{String(n.note ?? "")}</p>
                  <p className="text-xs text-content-3">{String(n.updated_by ?? "")} · {String(n.updated_at ?? "").slice(0, 19).replace("T", " ")}</p>
                </div>
              ))}
              {items(notes.data).length === 0 && <p className="text-sm text-content-3">هنوز یادداشتی نیست.</p>}
            </div>
          </Card>
        </div>
      )}

      {tab === "maint" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader title="نگهداری پنل" />
            <div className="space-y-2 p-4 text-sm">
              <p>نسخه: <b>{String(maint.data?.version ?? "…")}</b> · پایتون {String(maint.data?.python ?? "")}</p>
              <p>دیتابیس: {String(maint.data?.database_driver ?? "")}
                {maint.data?.database_bytes ? ` · ${Math.round(Number(maint.data.database_bytes) / 1024)} KB` : ""}</p>
              <p className="text-content-3">{String(maint.data?.update_note_fa ?? "")}</p>
              <div className="flex flex-wrap gap-2 pt-2">
                <Button onClick={() => softReload.mutate()}>تازه‌سازی نرم (بدون قطع اتصال)</Button>
                <Button onClick={() => healthCheck.mutate()}>سلامت خروجی‌ها</Button>
              </div>
              {health && <p>{health}</p>}
            </div>
          </Card>
          <Card>
            <CardHeader title="دیتابیس geo (geoip / geosite)" />
            <div className="space-y-2 p-4 text-sm">
              <pre className="overflow-x-auto rounded-xl bg-surface-2 p-3 text-xs" dir="ltr">
                {JSON.stringify(geo.data?.files ?? {}, null, 1)}
              </pre>
              <Button disabled={geoUpdate.isPending} onClick={() => geoUpdate.mutate()}>
                {geoUpdate.isPending ? "در حال دانلود…" : "به‌روزرسانی geo"}
              </Button>
            </div>
          </Card>
          <Card>
            <CardHeader title="تست مسیر (route test)" subtitle="این دامنه از کدام قانون و خروجی می‌رود؟" />
            <div className="space-y-3 p-4">
              <Input dir="ltr" placeholder="example.com" value={domain}
                onChange={(e) => setDomain(e.target.value)} />
              <Button disabled={!domain.trim()} onClick={() => routeTest.mutate()}>تست کن</Button>
              {routeResult && <p className="text-sm">{routeResult}</p>}
            </div>
          </Card>
          <Card>
            <CardHeader title={`خطاهای پنل (${errors.data?.total ?? 0})`} />
            <div className="space-y-2 p-4 text-sm">
              {items(errors.data).map((e, i) => (
                <p key={i} className="tabular-nums">
                  <Badge tone="danger">{String(e.status)}</Badge>{" "}
                  {String(e.method)} <span dir="ltr">{String(e.path)}</span>{" "}
                  <span className="text-content-3">{String(e.at ?? "").slice(0, 19).replace("T", " ")}</span>
                </p>
              ))}
              {items(errors.data).length === 0 && <p className="text-content-3">خطای ثبت‌شده‌ای نیست. 🎉</p>}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
