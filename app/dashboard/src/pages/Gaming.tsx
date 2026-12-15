// گیمینگ — gaming tunnel studio: multi-server list with live ping/jitter
// tests, gaming core health, and the tuned defaults (MTU/DNS/padding).
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Gamepad2, Play, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input, Select, Skeleton, Switch } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useUI } from "../stores/ui";

interface GamingServer { name: string; host: string; port: number; protocol: string; note?: string | null }
interface TestResult extends GamingServer {
  reachable: boolean; avg_ms: number | null; jitter_ms: number | null;
  loss_percent: number; verdict_fa: string;
}
interface GamingData {
  servers: GamingServer[]; mtu: number; dns: string; padding: boolean;
  cores: { core: string; enabled?: boolean; state?: string; health?: string; error?: string }[];
  advice_fa: string;
}
const PROTOCOLS = ["amneziawg", "veilway", "wireguard", "openvpn", "hysteria2", "tuic"];

export default function Gaming() {
  const locale = useUI((s) => s.locale);
  const L = (fa: string, en: string) => (locale === "fa" ? fa : en);
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["zagros", "gaming"],
    queryFn: () => api.get<GamingData>("/zagros/gaming"),
  });
  const [servers, setServers] = useState<GamingServer[]>([]);
  const [mtu, setMtu] = useState(1320);
  const [dns, setDns] = useState("1.1.1.1");
  const [padding, setPadding] = useState(true);
  const [results, setResults] = useState<TestResult[]>([]);
  const [best, setBest] = useState<string | null>(null);
  useEffect(() => {
    if (q.data) {
      setServers(q.data.servers); setMtu(q.data.mtu);
      setDns(q.data.dns); setPadding(q.data.padding);
    }
  }, [q.data]);
  const err = (e: unknown) => toast.error(e instanceof ApiError ? e.message : "خطا / Error");
  const save = useMutation({
    mutationFn: () => api.put("/zagros/gaming", { servers, mtu, dns, padding }),
    onSuccess: () => { toast.ok(L("ذخیره شد", "Saved")); qc.invalidateQueries({ queryKey: ["zagros", "gaming"] }); },
    onError: err,
  });
  const test = useMutation({
    mutationFn: () => api.post<{ results: TestResult[]; best: string | null }>(
      "/zagros/gaming/test", { servers }),
    onSuccess: (d) => { setResults(d.results); setBest(d.best); },
    onError: err,
  });
  const setRow = (i: number, patch: Partial<GamingServer>) =>
    setServers((s) => s.map((row, j) => (j === i ? { ...row, ...patch } : row)));

  return (
    <div className="space-y-4 animate-fade-up">
      <h1 className="flex items-center gap-2 text-lg font-bold tracking-tight">
        <Gamepad2 size={18} className="text-brand" />{L("گیمینگ", "Gaming")}
      </h1>
      {q.isLoading || !q.data ? <Skeleton className="h-72" /> : (
        <>
          <Card>
            <CardHeader title={L("هسته‌های گیمینگ روی این سرور", "Gaming cores on this server")}
              subtitle={q.data.advice_fa} />
            <div className="flex flex-wrap gap-2">
              {q.data.cores.length === 0 && (
                <span className="text-sm text-content-3">
                  {L("هنوز هستهٔ گیمینگی نصب نیست — از تب «هسته‌ها» AmneziaWG یا Veilway را نصب کنید.",
                    "No gaming core installed yet — install AmneziaWG or Veilway from the Cores tab.")}
                </span>
              )}
              {q.data.cores.map((c) => (
                <Badge key={c.core} tone={c.state === "running" ? "ok" : c.enabled ? "warn" : "muted"} dot>
                  <span dir="ltr">{c.core}</span> · {c.error ?? c.state ?? "?"}
                </Badge>
              ))}
            </div>
            <div className="mt-4 grid gap-3 sm:grid-cols-3">
              <Field label="MTU" hint={L("۱۳۲۰ برای بیشتر مسیرهای ایران بهترین است", "1320 suits most Iran paths")}>
                <Input type="number" min={576} max={1500} value={mtu}
                  onChange={(e) => setMtu(Number(e.target.value))} />
              </Field>
              <Field label="DNS">
                <Input dir="ltr" value={dns} onChange={(e) => setDns(e.target.value)} />
              </Field>
              <label className="flex items-center justify-between gap-2 self-end pb-1 text-sm">
                {L("پدینگ گیمینگ", "Gaming padding")}
                <Switch checked={padding} onChange={setPadding} />
              </label>
            </div>
          </Card>

          <Card>
            <CardHeader title={L("سرورهای تانل گیمینگ", "Gaming tunnel servers")}
              subtitle={L("سرورها را اضافه کنید و با تست زنده، کم‌پینگ‌ترین و پایدارترین را پیدا کنید.",
                "Add servers and find the lowest, steadiest ping with a live test.")}
              actions={
                <Button size="sm" variant="secondary"
                  onClick={() => setServers((s) => [...s,
                    { name: "", host: "", port: 443, protocol: "amneziawg" }])}>
                  <Plus size={14} />{L("افزودن سرور", "Add server")}
                </Button>
              } />
            <div className="space-y-2">
              {servers.length === 0 && (
                <p className="text-sm text-content-3">
                  {L("هنوز سروری نیست. اولین سرور گیمینگ را اضافه کنید (مثلاً آمستردام یا سوئد).",
                    "No servers yet. Add your first gaming server (e.g. Amsterdam or Sweden).")}
                </p>
              )}
              {servers.map((row, i) => (
                <div key={i} className="grid items-end gap-2 sm:grid-cols-[1fr_1.4fr_100px_150px_auto]">
                  <Field label={L("نام", "Name")}>
                    <Input value={row.name} onChange={(e) => setRow(i, { name: e.target.value })}
                      placeholder={L("آمستردام گیمینگ", "Amsterdam gaming")} />
                  </Field>
                  <Field label={L("آی‌پی / دامنه", "IP / domain")}>
                    <Input dir="ltr" value={row.host} onChange={(e) => setRow(i, { host: e.target.value })} />
                  </Field>
                  <Field label={L("پورت", "Port")}>
                    <Input dir="ltr" type="number" value={row.port}
                      onChange={(e) => setRow(i, { port: Number(e.target.value) })} />
                  </Field>
                  <Field label={L("پروتکل", "Protocol")}>
                    <Select value={row.protocol} onChange={(e) => setRow(i, { protocol: e.target.value })}>
                      {PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
                    </Select>
                  </Field>
                  <Button size="sm" variant="ghost"
                    onClick={() => setServers((s) => s.filter((_, j) => j !== i))}>
                    <Trash2 size={14} />
                  </Button>
                </div>
              ))}
            </div>
            <div className="mt-4 flex flex-wrap gap-2 border-t border-border pt-3">
              <Button onClick={() => save.mutate()} loading={save.isPending}>{L("ذخیره", "Save")}</Button>
              <Button variant="secondary" disabled={servers.length === 0}
                loading={test.isPending} onClick={() => test.mutate()}>
                <Play size={14} />{L("تست زندهٔ پینگ", "Live ping test")}
              </Button>
              {best && <Badge tone="ok">{L("بهترین", "Best")}: {best}</Badge>}
            </div>
            {results.length > 0 && (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-sm">
                  <thead><tr className="text-xs text-content-3">
                    <th className="py-1 text-start">{L("سرور", "Server")}</th>
                    <th className="py-1 text-start">{L("پروتکل", "Protocol")}</th>
                    <th className="py-1 text-start">Ping</th>
                    <th className="py-1 text-start">Jitter</th>
                    <th className="py-1 text-start">{L("از دست رفتن", "Loss")}</th>
                    <th className="py-1 text-start">{L("حکم", "Verdict")}</th>
                  </tr></thead>
                  <tbody>
                    {results.map((r, i) => (
                      <tr key={i} className="border-t border-border">
                        <td className="py-1.5">{r.name} <span className="text-xs text-content-3" dir="ltr">{r.host}:{r.port}</span></td>
                        <td dir="ltr">{r.protocol}</td>
                        <td dir="ltr">{r.avg_ms != null ? `${r.avg_ms} ms` : "—"}</td>
                        <td dir="ltr">{r.jitter_ms != null ? `${r.jitter_ms} ms` : "—"}</td>
                        <td dir="ltr">{r.loss_percent}%</td>
                        <td>{r.verdict_fa}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <p className="mt-2 text-xs text-content-3">
                  {L("ملاک نهایی حس داخل بازی و ثبت ضربه است، نه فقط عدد پینگ؛ سرور برنده را با یک دست بازی هم امتحان کنید.",
                    "Final judge is in-game feel and hit registration, not the ping number alone.")}
                </p>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
}
