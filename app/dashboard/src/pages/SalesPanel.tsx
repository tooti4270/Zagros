// پنل فروش — owner-only install/manage tab (spec §1.5).
// Disabled by default: intro + enable. Enable asks port/domain/services
// FIRST, then either auto-installs on this server or returns the
// one-command installer for another server (pairing token + fingerprint).
// Selling itself happens inside the sales panel, not here.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, ExternalLink, Power, RefreshCw, ShoppingCart } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input } from "../components/ui";
import { api, ApiError } from "../lib/api";

interface SalesStatus {
  enabled: boolean; mode: string | null; port: number; domain: string;
  email: string; service_ids: number[]; tls: boolean;
  installed_at: number | null; running: boolean; version: string | null;
  paired: boolean; fingerprint: string | null; pairing_pending: boolean;
  data_present: boolean; default_port: number;
}
interface ServiceRow { id: number; name: string }
interface DeleteSummary {
  enabled: boolean; mode: string | null; data_present: boolean;
  customers: number | null; wallet_liability_toman: number | null;
  orders: number | null; operators: number | null;
}

export default function SalesPanel() {
  const qc = useQueryClient();
  const statusQ = useQuery({
    queryKey: ["zagros", "sales-panel", "status"],
    queryFn: () => api.get<SalesStatus>("/zagros/sales-panel/status"),
    refetchInterval: 10000,
  });
  const servicesQ = useQuery({
    queryKey: ["zagros", "services", "sales-picker"],
    queryFn: () => api.get<{ services: ServiceRow[] }>("/zagros/services?limit=null"),
  });
  const st = statusQ.data;
  const [mode, setMode] = useState<"same" | "other">("same");
  const [port, setPort] = useState(8643);
  const [domain, setDomain] = useState("");
  const [email, setEmail] = useState("");
  const [serviceIds, setServiceIds] = useState<number[]>([]);
  const [command, setCommand] = useState("");
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [backupDone, setBackupDone] = useState(false);
  const [confirmText, setConfirmText] = useState("");
  const summaryQ = useQuery({
    queryKey: ["zagros", "sales-panel", "delete-summary"],
    queryFn: () => api.get<DeleteSummary>("/zagros/sales-panel/delete-summary"),
    enabled: deleteOpen,
  });

  useEffect(() => {
    if (!st) return;
    setPort(st.port || st.default_port);
    setDomain(st.domain || window.location.hostname);
    setEmail(st.email || "");
    if (st.service_ids?.length) setServiceIds(st.service_ids);
    if (st.mode === "other") setMode("other");
  }, [st?.enabled]); // eslint-disable-line react-hooks/exhaustive-deps

  const refresh = () => void qc.invalidateQueries({ queryKey: ["zagros", "sales-panel"] });
  const onError = (e: unknown) =>
    toast.error(e instanceof ApiError ? e.message : "خطا رخ داد");

  const enable = useMutation({
    mutationFn: () => api.post<{ install_command?: string }>("/zagros/sales-panel/enable", {
      mode, port, domain: domain.trim(), email: email.trim(), service_ids: serviceIds,
    }),
    onSuccess: (data) => {
      if (data.install_command) {
        setCommand(data.install_command);
        toast.ok("دستور نصب ساخته شد؛ روی سرور دیگر اجراش کن (۳۰ دقیقه اعتبار دارد)");
      } else {
        toast.ok("پنل فروش روی همین سرور نصب و روشن شد ✓");
      }
      refresh();
    },
    onError,
  });
  const disable = useMutation({
    mutationFn: () => api.post("/zagros/sales-panel/disable", {}),
    onSuccess: () => { toast.ok("پنل فروش غیرفعال شد؛ داده‌ها نگه داشته شدند"); refresh(); },
    onError,
  });
  const restart = useMutation({
    mutationFn: () => api.post("/zagros/sales-panel/restart", {}),
    onSuccess: () => { toast.ok("پنل فروش ری‌استارت شد"); refresh(); },
    onError,
  });
  const deleteComplete = useMutation({
    mutationFn: () => api.post("/zagros/sales-panel/delete-complete", {
      confirm: confirmText.trim(), backup_downloaded: backupDone,
    }),
    onSuccess: () => {
      toast.ok("پنل فروش کامل حذف شد؛ مشتری‌های پنل اصلی دست نخورده ماندند");
      setDeleteOpen(false); setBackupDone(false); setConfirmText("");
      refresh();
    },
    onError,
  });
  const rotate = useMutation({
    mutationFn: () => api.post("/zagros/sales-panel/rotate-key", {}),
    onSuccess: () => { toast.ok("کلید اتصال عوض شد؛ کلید قبلی باطل است"); refresh(); },
    onError,
  });

  const salesUrl = st
    ? `${st.tls ? "https" : "http"}://${st.domain || window.location.hostname}:${st.port}/`
    : "#";
  const toggleService = (id: number) =>
    setServiceIds((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]);

  return (
    <div className="mx-auto max-w-3xl space-y-6 animate-fade-up">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight">
          <ShoppingCart size={22} className="text-brand" /> پنل فروش
          {st && (st.enabled
            ? <Badge tone={st.running || st.mode === "other" ? "ok" : "warn"} dot>
                {st.mode === "other" ? "سرور دیگر" : st.running ? "روشن" : "فعال، خاموش"}
              </Badge>
            : <Badge tone="muted">غیرفعال</Badge>)}
        </h1>
        <p className="mt-1 text-xs leading-6 text-content-3">
          فروشگاه جدا از پنل اصلی است: مشتری، سفارش، پلن و کیف پول داخل خودِ
          پنل فروش‌اند و پنل اصلی دست نمی‌خورد. این تب فقط نصب و مدیریت
          سرویس فروش است. پیش‌فرض غیرفعال است و فقط مالک آن را می‌بیند.
        </p>
      </div>

      {st?.enabled && (
        <Card className="p-4 space-y-3">
          <CardHeader title="وضعیت" subtitle={
            `محل نصب: ${st.mode === "other" ? "سرور دیگر" : "همین سرور"} · ` +
            `پورت ${st.port}${st.domain ? ` · ${st.domain}` : ""}` +
            `${st.version ? ` · نسخه ${st.version}` : ""}` +
            `${st.pairing_pending ? " · در انتظار جفت‌سازی سرور دیگر" : ""}`} />
          <div className="flex flex-wrap gap-2">
            <a href={salesUrl} target="_blank" rel="noreferrer">
              <Button><ExternalLink size={15} /> باز کردن پنل فروش</Button>
            </a>
            {st.mode === "same" && (
              <Button variant="ghost" onClick={() => restart.mutate()}>
                <RefreshCw size={15} /> ری‌استارت
              </Button>
            )}
            {st.mode === "same" && (
              <Button variant="ghost" onClick={() => rotate.mutate()}>چرخش کلید اتصال</Button>
            )}
            {st.data_present && (
              <a href={`${salesUrl}backup`} target="_blank" rel="noreferrer">
                <Button variant="ghost">بکاپ و بازیابی (رمزنگاری‌شده)</Button>
              </a>
            )}
            <Button variant="ghost" onClick={() => {
              if (window.confirm("پنل فروش غیرفعال شود؟ داده‌های فروش می‌مانند و با فعال‌سازی دوباره همان فروشگاه برمی‌گردد. مشتری‌های پنل اصلی دست نمی‌خورند."))
                disable.mutate();
            }}>
              <Power size={15} /> غیرفعال‌سازی
            </Button>
          </div>
          <p className="text-xs text-content-3" dir="ltr">
            fingerprint: {st.fingerprint}
          </p>
        </Card>
      )}

      {(st?.enabled || st?.data_present) && (
        <Card className="p-4 space-y-3">
          <CardHeader title="حذف کامل پنل فروش"
            subtitle="سرویس و داده فروش حذف می‌شود؛ هیچ مشتری یا سرویسی در پنل اصلی حذف نمی‌شود و مشتری‌ها را می‌توانی دستی مدیریت کنی." />
          {!deleteOpen ? (
            <Button variant="ghost" onClick={() => setDeleteOpen(true)}>
              حذف کامل…
            </Button>
          ) : (
            <div className="space-y-3">
              {summaryQ.data ? (
                <p className="text-xs leading-6 text-content-2">
                  خلاصه چیزی که حذف می‌شود:{" "}
                  {summaryQ.data.customers !== null
                    ? `${summaryQ.data.customers} مشتری، ${summaryQ.data.orders} سفارش، موجودی کیف پول‌ها ${(summaryQ.data.wallet_liability_toman ?? 0).toLocaleString("fa-IR")} تومان`
                    : "داده روی سرور دیگر است و از این‌جا دیده نمی‌شود"}
                  . اول بکاپ نهایی رمزنگاری‌شده را از صفحه بکاپ پنل فروش بگیر.
                </p>
              ) : (
                <p className="text-xs text-content-3">در حال خواندن خلاصه…</p>
              )}
              <div className="flex flex-wrap gap-2">
                <a href={`${salesUrl}backup`} target="_blank" rel="noreferrer">
                  <Button variant="ghost">باز کردن صفحه بکاپ پنل فروش</Button>
                </a>
              </div>
              <label className="flex items-center gap-2 text-xs text-content-2">
                <input type="checkbox" checked={backupDone}
                  onChange={(e) => setBackupDone(e.target.checked)} />
                بکاپ نهایی را دانلود کردم
              </label>
              <Field label="برای تأیید بنویس: حذف کامل">
                <Input value={confirmText}
                  onChange={(e) => setConfirmText(e.target.value)}
                  placeholder="حذف کامل" />
              </Field>
              <div className="flex flex-wrap gap-2">
                <Button
                  disabled={!backupDone || confirmText.trim() !== "حذف کامل" || deleteComplete.isPending}
                  onClick={() => deleteComplete.mutate()}>
                  {deleteComplete.isPending ? "در حال حذف…" : "حذف کامل پنل فروش"}
                </Button>
                <Button variant="ghost" onClick={() => setDeleteOpen(false)}>
                  انصراف
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      <Card className="p-4 space-y-4">
        <CardHeader
          title={st?.enabled ? "نصب دوباره / تغییر محل نصب" : "فعال‌سازی و نصب"}
          subtitle="اول پورت و دامنه و سرویس‌ها را انتخاب کن؛ بعد نصب خودکار انجام می‌شود." />
        <div className="grid gap-2 sm:grid-cols-2">
          {([["same", "روی همین سرور", "نصب یک‌کلیکه کنار پنل اصلی؛ سرویس و دیتابیس جدا"],
             ["other", "روی سرور دیگر", "یک دستور نصب می‌گیری و روی سرور دیگر می‌زنی؛ جفت‌سازی خودکار است"]] as const)
            .map(([value, title, hint]) => (
              <button key={value} type="button" onClick={() => setMode(value)}
                className={`rounded-xl border p-3 text-right transition-colors ${
                  mode === value ? "border-brand bg-brand-soft/40" : "border-border hover:border-border-strong"}`}>
                <div className="text-sm font-semibold">{title}</div>
                <div className="mt-1 text-xs leading-5 text-content-3">{hint}</div>
              </button>
            ))}
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="پورت پنل فروش">
            <Input type="number" dir="ltr" value={port}
              onChange={(e) => setPort(Number(e.target.value))} />
          </Field>
          <Field label="دامنه" hint={mode === "same"
            ? "اگر همان دامنه پنل اصلی باشد، گواهی HTTPS خودش استفاده می‌شود"
            : "باید به سرور مقصد اشاره کند تا گواهی گرفته شود"}>
            <Input dir="ltr" value={domain} onChange={(e) => setDomain(e.target.value)}
              placeholder="shop.example.com" />
          </Field>
          {mode === "other" && (
            <Field label="ایمیل گواهی (اختیاری)">
              <Input dir="ltr" value={email} onChange={(e) => setEmail(e.target.value)} />
            </Field>
          )}
        </div>
        <Field label="سرویس‌های پنل اصلی که فروش به آن‌ها دسترسی دارد"
          hint="پلن‌های فروش روی همین سرویس‌ها کاربر می‌سازند؛ بقیه پنل برای فروش بسته است">
          <div className="flex flex-wrap gap-2">
            {(servicesQ.data?.services ?? []).map((s) => (
              <button key={s.id} type="button" onClick={() => toggleService(s.id)}
                className={`rounded-full border px-3 py-1.5 text-xs transition-colors ${
                  serviceIds.includes(s.id)
                    ? "border-brand bg-brand-soft/50 text-content"
                    : "border-border text-content-2 hover:border-border-strong"}`}>
                {s.name} <span className="text-content-3">#{s.id}</span>
              </button>
            ))}
            {servicesQ.data && servicesQ.data.services.length === 0 && (
              <span className="text-xs text-content-3">هنوز سرویسی در پنل اصلی نیست؛ اول یک سرویس بساز.</span>
            )}
          </div>
        </Field>
        <Button disabled={enable.isPending || serviceIds.length === 0}
          onClick={() => enable.mutate()}>
          {enable.isPending ? "در حال نصب…" : mode === "same"
            ? "فعال‌سازی و نصب خودکار روی همین سرور"
            : "ساخت دستور نصب برای سرور دیگر"}
        </Button>
        {command && (
          <div className="space-y-2">
            <p className="text-xs leading-6 text-content-2">
              این دستور را روی سرور دیگر با sudo بزن. توکن یک‌بارمصرف است و
              ۳۰ دقیقه اعتبار دارد؛ کلید اتصال دستی کپی نمی‌شود و جفت‌سازی
              با اثر انگشت پنل اصلی بررسی می‌شود.
            </p>
            <div className="flex items-start gap-2">
              <code dir="ltr" className="flex-1 break-all rounded-lg bg-surface-2 p-3 text-[11px] leading-5">
                {command}
              </code>
              <Button variant="ghost" onClick={() => {
                void navigator.clipboard.writeText(command);
                toast.ok("کپی شد");
              }}><Copy size={15} /></Button>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
