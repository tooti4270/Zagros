// Login — legacy JWT (POST /api/admin/token), same contract as Marzban.
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import { Loader2, Mountain } from "lucide-react";
import { ApiError, auth, errorCode } from "../lib/api";
import { useT, useTDynamic } from "../lib/i18n";
import { brandLogo, brandName, brandTagline, useBranding } from "../lib/branding";
import { useUI } from "../stores/ui";
import { Button, Input } from "../components/ui";

export default function Login() {
  const t = useT();

  // f-branding-1: the operator's brand on the login screen (public endpoint)
  const branding = useBranding();
  const bLocale = useUI((st) => st.locale);
  const tDyn = useTDynamic();
  const navigate = useNavigate();
  const qc = useQueryClient();

  // Whatever was cached by a previous session (pollers, an earlier admin's
  // data) is gone the moment the sign-in page shows: no in-flight query may
  // fire with a stale token while the operator is typing credentials.
  useEffect(() => {
    void qc.cancelQueries();
    qc.clear();
  }, [qc]);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [needsTotp, setNeedsTotp] = useState(false);
  const onHttp = typeof location !== "undefined" && location.protocol === "http:";
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const result = await auth.login(username.trim(), password, needsTotp ? totpCode.trim() : undefined);
      qc.clear();
      navigate(result.totpEnrollmentRequired ? "/settings/security" : "/", { replace: true });
    } catch (err) {
      // 401 here is the server's verdict on the credentials ("Incorrect
      // username or password", "Admin account expired") — shown as such,
      // never as an expired session.
      const code = errorCode(err);
      if (code === "totp_required") {
        setNeedsTotp(true);
        setError(t("login.totpRequired"));
      } else if (code === "totp_invalid") {
        setNeedsTotp(true);
        setError(t("login.totpInvalid"));
      } else {
        setError(err instanceof ApiError
          ? (err.status === 0 ? t("network error — the panel is unreachable") : tDyn(err.message))
          : t("login.failed"));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-dvh place-items-center p-4">
      <motion.div
        initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }}
        transition={{ type: "spring", stiffness: 200, damping: 22 }}
        className="card w-full max-w-sm p-8"
      >
        <div className="mb-8 flex flex-col items-center gap-3 text-center">
          <img src={brandLogo(branding)} alt="" className="h-14 w-14 rounded-2xl object-contain shadow-pop" />
          <div>
            <h1 className="text-lg font-bold tracking-tight">{branding.panel_name || branding.name_fa || branding.name_en ? `${t("login.signInTo")} ${brandName(branding, bLocale)}` : t("login.title")}</h1>
            <p className="mt-1 text-xs text-content-3">{brandTagline(branding, bLocale) ?? t("login.subtitle")}</p>
          </div>
        </div>
        <form onSubmit={submit} className="space-y-4" autoComplete="off">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-content-2" htmlFor="u">{t("login.username")}</label>
            <Input id="u" value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-content-2" htmlFor="p">{t("login.password")}</label>
            <Input id="p" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </div>
          {needsTotp && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-content-2" htmlFor="totp">{t("login.totp")}</label>
              <Input id="totp" value={totpCode} onChange={(e) => setTotpCode(e.target.value)}
                inputMode="numeric" autoComplete="one-time-code" autoFocus dir="ltr" required />
              <p className="mt-1 text-[11px] text-content-3">{t("login.totpHint")}</p>
            </div>
          )}
          {error && (
            <p role="alert" className="rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">
              {error}
            </p>
          )}
          <Button type="submit" disabled={busy} className="w-full" size="md">
            {busy ? <Loader2 size={15} className="animate-spin" /> : <Mountain size={15} />}
            {t("login.submit")}
          </Button>
          {onHttp && (
            <p className="rounded-xl border border-warn/30 bg-warn-soft px-3 py-2 text-[11px] leading-5 text-warn">
              {t("login.httpWarning")}
            </p>
          )}
        </form>
      </motion.div>
    </div>
  );
}
