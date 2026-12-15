// Settings → Security (item 3): TOTP two-factor, API keys, sudo
// enforcement, and honest domain/SSL guidance. All state comes from
// /api/admin/security* — self-service for every admin; enforcement
// switches render only for sudo.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, KeyRound, ShieldCheck, Smartphone, Trash2 } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, CardHeader, Field, Input, Skeleton, Switch } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useT } from "../lib/i18n";

interface TotpStatus {
  enabled: boolean;
  required: boolean;
  global_required: boolean;
  enrollment_pending: boolean;
  recovery_codes_remaining: number;
}
interface OwnSecurity { username: string; is_sudo: boolean; totp: TotpStatus }
interface ApiKeyView {
  id: number; name: string; key_prefix: string; scopes: string[];
  expires_at: string | null; revoked: boolean; expired: boolean;
  last_used_at: string | null;
}

function errText(e: unknown): string {
  return e instanceof ApiError ? e.message : "error";
}

export function DomainSslCard() {
  const t = useT();
  const onHttp = typeof location !== "undefined" && location.protocol === "http:";
  return (
    <Card className="lg:col-span-2">
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><Globe size={16} className="text-brand" />{t("security.ssl.title")}</span>}
      />
      <p className={`rounded-xl px-3 py-2.5 text-[12.5px] leading-6 ${onHttp ? "bg-warn-soft text-warn" : "bg-brand-soft text-content-2"}`}>
        {onHttp ? t("security.ssl.httpNow") : t("security.ssl.httpsNow")}
      </p>
      <ol className="mt-3 space-y-1.5 text-[12.5px] leading-6 text-content-2">
        <li>{t("security.ssl.step1")}</li>
        <li>{t("security.ssl.step2")}</li>
        <li>{t("security.ssl.step3")}</li>
        <li>{t("security.ssl.step4")}</li>
      </ol>
    </Card>
  );
}

export function TotpCard() {
  const t = useT();
  const qc = useQueryClient();
  const own = useQuery({
    queryKey: ["admin", "security"],
    queryFn: () => api.get<OwnSecurity>("/admin/security"),
    retry: false,
  });
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [enroll, setEnroll] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);

  const invalidate = () => void qc.invalidateQueries({ queryKey: ["admin", "security"] });
  const startEnroll = useMutation({
    mutationFn: () => api.post<{ secret: string; otpauth_uri: string }>(
      "/admin/security/totp/enroll", { password }),
    onSuccess: (d) => { setEnroll(d); setRecovery(null); },
    onError: (e) => toast.error(errText(e)),
  });
  const confirm = useMutation({
    mutationFn: () => api.post<{ recovery_codes: string[] }>(
      "/admin/security/totp/confirm", { code: code.trim() }),
    onSuccess: (d) => {
      setRecovery(d.recovery_codes); setEnroll(null); setCode(""); setPassword("");
      toast.ok(t("security.totp.enabled")); invalidate();
    },
    onError: (e) => toast.error(errText(e)),
  });
  const disable = useMutation({
    mutationFn: () => api.post("/admin/security/totp/disable",
      { password, code: code.trim() }),
    onSuccess: () => { setCode(""); setPassword(""); setRecovery(null); invalidate(); },
    onError: (e) => toast.error(errText(e)),
  });
  const regenerate = useMutation({
    mutationFn: () => api.post<{ recovery_codes: string[] }>(
      "/admin/security/totp/recovery/regenerate", { password, code: code.trim() }),
    onSuccess: (d) => { setRecovery(d.recovery_codes); setCode(""); setPassword(""); invalidate(); },
    onError: (e) => toast.error(errText(e)),
  });

  const totp = own.data?.totp;
  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><Smartphone size={16} className="text-brand" />{t("security.totp.title")}</span>}
        subtitle={t("security.totp.subtitle")}
      />
      {own.isLoading || !totp ? <Skeleton className="h-32" /> : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={totp.enabled ? "brand" : "muted"}>
              {totp.enabled ? t("security.totp.enabled") : t("security.totp.disabled")}
            </Badge>
            {(totp.required || totp.global_required) && (
              <Badge tone="warn">{t("security.totp.requiredBySudo")}</Badge>
            )}
            {totp.enabled && (
              <span className="text-[11.5px] text-content-3">
                {t("security.totp.recoveryLeft", { count: totp.recovery_codes_remaining })}
              </span>
            )}
          </div>

          {recovery && (
            <div className="rounded-xl border border-warn/30 bg-warn-soft px-3 py-2.5">
              <p className="text-[12.5px] font-medium text-warn">{t("security.totp.recoveryTitle")}</p>
              <p className="mt-0.5 text-[11.5px] leading-5 text-content-2">{t("security.totp.recoveryHint")}</p>
              <div className="mt-2 grid grid-cols-2 gap-1 font-mono text-[12.5px]" dir="ltr">
                {recovery.map((c) => <span key={c}>{c}</span>)}
              </div>
            </div>
          )}

          {enroll ? (
            <div className="space-y-3">
              <p className="text-[12.5px] leading-6 text-content-2">{t("security.totp.scan")}</p>
              <div className="inline-block rounded-xl bg-white p-3">
                <QRCodeSVG value={enroll.otpauth_uri} size={168} />
              </div>
              <Field label={t("security.totp.secret")}>
                <Input value={enroll.secret} readOnly dir="ltr" className="font-mono" />
              </Field>
              <Field label={t("security.totp.code")}>
                <Input value={code} onChange={(e) => setCode(e.target.value)}
                  inputMode="numeric" autoComplete="one-time-code" dir="ltr" />
              </Field>
              <Button onClick={() => confirm.mutate()} loading={confirm.isPending} disabled={!code.trim()}>
                <ShieldCheck size={14} />{t("security.totp.confirm")}
              </Button>
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t("security.totp.password")} hint={t("security.totp.passwordHint")}>
                <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password" />
              </Field>
              {totp.enabled && (
                <Field label={t("security.totp.code")}>
                  <Input value={code} onChange={(e) => setCode(e.target.value)}
                    autoComplete="one-time-code" dir="ltr" />
                </Field>
              )}
              <div className="flex flex-wrap gap-2 sm:col-span-2">
                {!totp.enabled && (
                  <Button onClick={() => startEnroll.mutate()} loading={startEnroll.isPending} disabled={!password}>
                    <Smartphone size={14} />{t("security.totp.enroll")}
                  </Button>
                )}
                {totp.enabled && (
                  <>
                    <Button variant="secondary" onClick={() => regenerate.mutate()}
                      loading={regenerate.isPending} disabled={!password || !code.trim()}>
                      {t("security.totp.regenerate")}
                    </Button>
                    <Button variant="danger" onClick={() => disable.mutate()}
                      loading={disable.isPending} disabled={!password || !code.trim()}>
                      {t("security.totp.disable")}
                    </Button>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

export function ApiKeysCard() {
  const t = useT();
  const qc = useQueryClient();
  const own = useQuery({
    queryKey: ["admin", "security"],
    queryFn: () => api.get<OwnSecurity>("/admin/security"),
    retry: false,
  });
  const keys = useQuery({
    queryKey: ["admin", "security", "api-keys"],
    queryFn: () => api.get<{ api_keys: ApiKeyView[] }>("/admin/security/api-keys"),
    retry: false,
  });
  const [name, setName] = useState("");
  const [scope, setScope] = useState("read");
  const [days, setDays] = useState("");
  const [created, setCreated] = useState<string | null>(null);

  const invalidate = () => void qc.invalidateQueries({ queryKey: ["admin", "security", "api-keys"] });
  const create = useMutation({
    mutationFn: () => api.post<ApiKeyView & { api_key: string }>("/admin/security/api-keys", {
      name: name.trim(),
      scopes: [scope],
      ...(days.trim() ? { expires_in_days: Number(days) } : {}),
    }),
    onSuccess: (d) => { setCreated(d.api_key); setName(""); setDays(""); invalidate(); },
    onError: (e) => toast.error(errText(e)),
  });
  const revoke = useMutation({
    mutationFn: (id: number) => api.delete(`/admin/security/api-keys/${id}`),
    onSuccess: () => invalidate(),
    onError: (e) => toast.error(errText(e)),
  });

  const scopeLabel = (s: string) =>
    s === "sudo" ? t("security.apikeys.scope.sudo")
      : s === "write" ? t("security.apikeys.scope.write")
        : t("security.apikeys.scope.read");

  return (
    <Card>
      <CardHeader
        title={<span className="inline-flex items-center gap-2"><KeyRound size={16} className="text-brand" />{t("security.apikeys.title")}</span>}
        subtitle={t("security.apikeys.subtitle")}
      />
      <div className="space-y-3">
        {created && (
          <div className="rounded-xl border border-warn/30 bg-warn-soft px-3 py-2.5">
            <p className="text-[12.5px] font-medium text-warn">{t("security.apikeys.created")}</p>
            <Input value={created} readOnly dir="ltr" className="mt-2 font-mono text-[11.5px]"
              onFocus={(e) => e.target.select()} />
          </div>
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t("security.apikeys.name")}>
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t("security.apikeys.scopes")}>
            <select value={scope} onChange={(e) => setScope(e.target.value)}
              className="w-full rounded-xl border border-line bg-surface px-3 py-2 text-sm text-content">
              <option value="read">{t("security.apikeys.scope.read")}</option>
              <option value="write">{t("security.apikeys.scope.write")}</option>
              {own.data?.is_sudo && <option value="sudo">{t("security.apikeys.scope.sudo")}</option>}
            </select>
          </Field>
          <Field label={t("security.apikeys.expiry")}>
            <Input type="number" min={1} value={days} onChange={(e) => setDays(e.target.value)} dir="ltr" />
          </Field>
          <div className="flex items-end">
            <Button onClick={() => create.mutate()} loading={create.isPending}>
              <KeyRound size={14} />{t("security.apikeys.create")}
            </Button>
          </div>
        </div>
        <div className="divide-y divide-line/60">
          {(keys.data?.api_keys ?? []).map((k) => (
            <div key={k.id} className="flex flex-wrap items-center gap-2 py-2 text-[12.5px]">
              <span className="font-medium text-content">{k.name || "—"}</span>
              <span className="font-mono text-content-3" dir="ltr">{k.key_prefix}…</span>
              <Badge tone="muted">{scopeLabel(k.scopes[k.scopes.length - 1] ?? "read")}</Badge>
              {k.revoked && <Badge tone="danger">{t("security.apikeys.revoked")}</Badge>}
              {!k.revoked && k.expired && <Badge tone="warn">{t("security.apikeys.expired")}</Badge>}
              {k.expires_at && <span className="text-content-3" dir="ltr">→ {k.expires_at.slice(0, 10)}</span>}
              {k.last_used_at && (
                <span className="text-content-3">{t("security.apikeys.lastUsed")}: <span dir="ltr">{k.last_used_at.slice(0, 16).replace("T", " ")}</span></span>
              )}
              {!k.revoked && (
                <Button size="sm" variant="ghost" className="ms-auto"
                  onClick={() => revoke.mutate(k.id)} loading={revoke.isPending}>
                  <Trash2 size={13} />{t("security.apikeys.revoke")}
                </Button>
              )}
            </div>
          ))}
          {keys.data && keys.data.api_keys.length === 0 && (
            <p className="py-3 text-center text-[12px] text-content-3">{t("security.apikeys.none")}</p>
          )}
        </div>
      </div>
    </Card>
  );
}

export function EnforcementCard() {
  const t = useT();
  const qc = useQueryClient();
  const overview = useQuery({
    queryKey: ["admin", "security", "admins"],
    queryFn: () => api.get<{
      global_required: boolean;
      admins: Array<{ username: string } & TotpStatus>;
    }>("/admin/security/admins"),
    retry: false,
  });
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ["admin", "security", "admins"] });
    void qc.invalidateQueries({ queryKey: ["admin", "security"] });
  };
  const setGlobal = useMutation({
    mutationFn: (required: boolean) => api.put("/admin/security/global", { required }),
    onSuccess: invalidate,
    onError: (e) => toast.error(errText(e)),
  });
  const setRequired = useMutation({
    mutationFn: (v: { username: string; required: boolean }) =>
      api.put(`/admin/security/admins/${encodeURIComponent(v.username)}/totp-required`,
        { required: v.required }),
    onSuccess: invalidate,
    onError: (e) => toast.error(errText(e)),
  });
  const reset = useMutation({
    mutationFn: (username: string) =>
      api.post(`/admin/security/admins/${encodeURIComponent(username)}/totp/reset`),
    onSuccess: invalidate,
    onError: (e) => toast.error(errText(e)),
  });

  if (overview.isError) return null; // non-sudo: enforcement is not theirs to see
  return (
    <Card className="lg:col-span-2">
      <CardHeader title={t("security.enforce.title")} subtitle={t("security.enforce.subtitle")} />
      {overview.isLoading || !overview.data ? <Skeleton className="h-24" /> : (
        <div className="space-y-3">
          <div className="flex items-center gap-2.5">
            <Switch checked={overview.data.global_required}
              onChange={(v) => setGlobal.mutate(v)} label={t("security.enforce.global")} />
            <span className="text-sm text-content-2">{t("security.enforce.global")}</span>
          </div>
          <div className="divide-y divide-line/60">
            {overview.data.admins.map((a) => (
              <div key={a.username} className="flex flex-wrap items-center gap-2 py-2 text-[12.5px]">
                <span className="font-medium text-content" dir="ltr">{a.username}</span>
                <Badge tone={a.enabled ? "brand" : "muted"}>
                  {a.enabled ? t("security.totp.enabled") : t("security.totp.disabled")}
                </Badge>
                <span className="ms-auto flex items-center gap-2">
                  <Switch checked={a.required}
                    onChange={(v) => setRequired.mutate({ username: a.username, required: v })}
                    label={t("security.enforce.title")} />
                  {a.enabled && (
                    <Button size="sm" variant="ghost" onClick={() => reset.mutate(a.username)}
                      loading={reset.isPending}>
                      {t("security.enforce.reset")}
                    </Button>
                  )}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </Card>
  );
}
