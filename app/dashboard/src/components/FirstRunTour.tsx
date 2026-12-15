// First-run guided tour — tab-by-tab walkthrough of the main sections
// (professional operator tone; fresh install = Xray only, other cores
// optional from the Cores tab). Next/Back/Skip, clickable progress,
// "don't show again" persisted per admin via /admin/ui-state, and
// restartable any time from Help or Settings (TOUR_EVENT).
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useT } from "../lib/i18n";
import { TOUR_EVENT } from "../lib/tourEvent";

interface UiState { tour_dismissed: boolean; tour_completed: boolean; checklist_dismissed: boolean }
interface Step { route: string; nav?: string; kicker: string; title: string; body: string; first?: string; checklist?: boolean }

const CHECKLIST: Array<[string, boolean]> = [
  ["Xray آماده است؛ سایر هسته‌ها اختیاری‌اند", true],
  ["تغییر رمز ادمین در تنظیمات", false],
  ["دامنه و SSL یک‌کلیکی برای دسترسی HTTPS", false],
  ["بررسی سرویس پیش‌فرض و تست سبز اینباند", false],
  ["ساخت اولین مشتری و ارسال لینک اشتراک", false],
];

const STEPS: Step[] = [
  { route: "/", kicker: "راهنمای راه‌اندازی", title: "مرور بخش‌های پنل", checklist: true,
    body: "این راهنما بخش‌های اصلی پنل را به‌ترتیب بررسی می‌کند: کارکرد هر بخش و اقدام اول آن. پنل بخش‌های دیگری هم دارد (اشتراک‌ها، گروه‌ها، عملیات گروهی، قالب‌ها، خروجی‌ها، مسیریابی، گواهی‌ها، دی‌ان‌اس، پایش و آمار) که در مرکز راهنما توضیح داده می‌شوند. موارد راه‌اندازی اولیه:" },
  { route: "/", nav: "/", kicker: "نمای کلی", title: "وضعیت کلی پنل",
    body: "وضعیت کاربران، ترافیک کل، کاربران آنلاین بر اساس کاربر یکتا، پهنای باند زنده، منابع سرور و وضعیت هسته‌ها و گره‌ها در این صفحه است. تاریخچهٔ مصرف در بخش «آمار» است.",
    first: "اقدام اول: وضعیت روزانه پنل از همین صفحه کنترل می‌شود." },
  { route: "/users", nav: "/users", kicker: "فهرست کاربران", title: "حساب‌های مشتری",
    body: "حجم، انقضا، سقف دستگاه و IP و سرعت، لینک اشتراک و QR هر مشتری؛ تمدید، تمدید خودکار، غیرفعال‌سازی، ریست مصرف و ابطال اشتراک نیز از همین بخش انجام می‌شود. مشتری فقط از طریق سرویس ساخته می‌شود.",
    first: "اقدام اول: اولین مشتری بر اساس «سرویس پیش‌فرض» ساخته می‌شود." },
  { route: "/inbounds", nav: "/inbounds", kicker: "اینباندها", title: "اینباندهای اتصال",
    body: "هر اینباند یک مسیر اتصال با پروتکل مشخص است و تب هر هسته فقط پروتکل‌های همان هسته را نشان می‌دهد. در نصب تازه اینباند پیش‌فرض Xray (Shadowsocks، پورت ۱۰۸۰) آماده است؛ سایر پروتکل‌ها پس از نصب هستهٔ مربوطه ساخته می‌شوند. پس از ساخت، دکمه «تست» خودآزمایی می‌گیرد: تیک سبز یعنی اینباند درست ساخته شده و کار می‌کند.",
    first: "توجه: پورت هر اینباند باید در فایروال سرور نیز باز شود." },
  { route: "/hosts", nav: "/hosts", kicker: "تنظیمات هاست", title: "نسخه‌های اتصال هر اینباند",
    body: "هاست تعیین می‌کند هر اینباند با چه مشخصاتی در اشتراک مشتری ظاهر شود. برای یک اینباند می‌توان چند هاست تعریف کرد؛ هر هاست یک کانفیگ جدا در اشتراک می‌سازد: آدرس اتصال (IP، دامنه یا CDN)، پورت، SNI و Host، مسیر، امنیت و ALPN، اثرانگشت TLS، Fragment و Noise. نام هاست نیز پویاست و حجم و روزهای باقی‌مانده را خودکار نشان می‌دهد و ترتیب هاست‌ها ترتیب کانفیگ‌ها در اشتراک است. هاست غیرفعال در اشتراک نمی‌آید.",
    first: "اقدام اول: هاست پیش‌فرض هر اینباند آماده است؛ هاست اضافه برای مسیر جایگزین یا CDN تعریف می‌شود." },
  { route: "/services", nav: "/services", kicker: "سرویس‌ها", title: "مجموعه اینباندهای مشتری",
    body: "سرویس مجموعه‌ای مرتب از هاست‌هاست که یکجا به مشتری واگذار می‌شود. مشتری اینباند تکی دریافت نمی‌کند و تغییر ترکیب سرویس بلافاصله برای همه مشتری‌های آن اعمال می‌شود.",
    first: "اقدام اول: سرویس پیش‌فرض با اینباند Xray آماده است؛ در صورت نیاز سرویس جدا تعریف کنید." },
  { route: "/nodes", nav: "/nodes", kicker: "گره‌ها", title: "سرورهای اضافه",
    body: "برای سرور اضافه اول نام و آدرس وارد می‌شود، بعد دستور یک‌خطی نصب روی آن اجرا و اتصال خودکار برقرار می‌شود؛ سپس اینباندها روی آن نیز قابل ساخت‌اند. سرور اصلی در فهرست گره‌ها نیست.",
    first: "اقدام اول: در شروع کار لازم نیست؛ پس از تهیه سرور دوم به این بخش مراجعه کنید." },
  { route: "/cores", nav: "/cores", kicker: "هسته‌ها", title: "فقط Xray در نصب تازه",
    body: "برای سبک ماندن نصب اولیه فقط Xray نصب است. سایر هسته‌ها — sing-box، AmneziaWG، Veilway، Hysteria2 مستقل و بقیه — اختیاری‌اند؛ توضیح کاربرد هر هسته در جدول مشخص است و نصب از همین صفحه انجام می‌شود. اینباند پیش‌فرض هر هستهٔ تازه‌نصب‌شده خودکار به سرویس پیش‌فرض وصل می‌شود.",
    first: "اقدام اول: نیازی به نصب هسته اضافه نیست؛ با Xray شروع کنید." },
  { route: "/admins", nav: "/admins", kicker: "مدیران", title: "دسترسی اپراتورها و نماینده‌ها",
    body: "برای همکار یا نماینده حساب جدا تعریف می‌شود. نماینده فقط کاربران خودش و سرویس‌های واگذارشده را می‌بیند، برای او ماتریس مجوز بخش‌ها و سقف حجم و تعداد کاربر تعیین می‌شود و ترکیب سرویس فقط توسط مدیر اصلی (sudo) تغییر می‌کند.",
    first: "اقدام اول: ورود دومرحله‌ای برای همه مدیرها اجباری شود." },
  { route: "/settings", nav: "/settings", kicker: "تنظیمات", title: "امنیت و پیکربندی پنل",
    body: "تنظیمات سه تب دارد: عمومی (دامنه و SSL یک‌کلیکی، بات هشدار تلگرام با وضعیت سلامت در خود بات، برند)، امنیت (رمز عبور، ورود دومرحله‌ای، کلید API، نشست‌ها) و پشتیبان‌گیری و بازگردانی (بکاپ خودکار زمان‌بندی‌شده با ارسال از بات هشدار).",
    first: "اقدام اول: رمز عبور تغییر کند و دامنه و SSL یک‌کلیکی فعال شود." },
  { route: "/help", nav: "/help", kicker: "پایان راهنما", title: "راه‌اندازی اولیه", checklist: true,
    body: "بخش‌های اصلی بررسی شد. مرکز راهنما برای هر ۲۲ بخش آموزش جدا و جست‌وجو دارد و این تور از همین بخش یا تنظیمات دوباره قابل اجراست. فهرست راه‌اندازی:" },
];

const faNum = (n: number) => String(n).replace(/\d/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);

export default function FirstRunTour() {
  const t = useT();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState(0);
  const [dontShow, setDontShow] = useState(false);
  const autoStarted = useRef(false);

  const state = useQuery({
    queryKey: ["admin-ui-state"],
    queryFn: () => api.get<UiState>("/admin/ui-state"),
    retry: false,
    staleTime: Infinity,
  });
  const save = useMutation({
    mutationFn: (body: Partial<UiState> & { tour_completed?: boolean }) =>
      api.put<UiState>("/admin/ui-state", body),
  });

  const start = useCallback(() => { setStep(0); setDontShow(false); setOpen(true); }, []);

  useEffect(() => {
    if (autoStarted.current || !state.data) return;
    autoStarted.current = true;
    if (!state.data.tour_dismissed && !state.data.tour_completed) start();
  }, [state.data, start]);

  useEffect(() => {
    const h = () => start();
    window.addEventListener(TOUR_EVENT, h);
    return () => window.removeEventListener(TOUR_EVENT, h);
  }, [start]);

  const go = useCallback((i: number) => {
    const next = Math.max(0, Math.min(STEPS.length - 1, i));
    setStep(next);
    navigate(STEPS[next].route);
  }, [navigate]);

  useEffect(() => { if (open) navigate(STEPS[step].route); }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  // Spotlight the sidebar entry of the current step (desktop).
  useEffect(() => {
    if (!open) return;
    const nav = STEPS[step].nav;
    const els = nav
      ? Array.from(document.querySelectorAll<HTMLElement>(`[data-tour-nav="${nav}"]`))
      : [];
    els.forEach((el) => el.classList.add("ring-1", "ring-brand"));
    return () => els.forEach((el) => el.classList.remove("ring-1", "ring-brand"));
  }, [open, step]);

  const finish = useCallback((completed: boolean) => {
    setOpen(false);
    if (dontShow || completed) {
      save.mutate({ tour_dismissed: dontShow, tour_completed: completed });
    }
  }, [dontShow]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!open) return;
    const h = (e: KeyboardEvent) => {
      if (e.key === "Escape") finish(false);
      if (e.key === "ArrowLeft") step === STEPS.length - 1 ? finish(true) : go(step + 1);
      if (e.key === "ArrowRight") go(step - 1);
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open, step, go, finish]);

  if (!open) return null;
  const s = STEPS[step];
  const last = step === STEPS.length - 1;

  return (
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label={s.title}>
      <div className="absolute inset-0 bg-black/55" onClick={() => finish(false)} />
      <div
        dir="rtl"
        className="absolute inset-x-3 bottom-3 mx-auto max-w-[520px] rounded-lg border border-border bg-surface-1 p-4 shadow-pop sm:inset-x-auto sm:bottom-6 sm:end-6 sm:mx-0 sm:w-[440px]"
      >
        <div className="flex items-start gap-2">
          <div className="min-w-0 flex-1">
            <p className="text-[11px] font-medium text-content-3">{s.kicker}</p>
            <h2 className="mt-0.5 text-[14.5px] font-bold text-content">{s.title}</h2>
          </div>
          <button type="button" aria-label={t("tour.skip")} onClick={() => finish(false)}
            className="grid h-7 w-7 shrink-0 place-items-center rounded-md text-content-3 hover:bg-surface-2 hover:text-content">
            <X size={15} />
          </button>
        </div>

        <p className="mt-2 text-[12.5px] leading-6 text-content-2">{s.body}</p>
        {s.checklist && (
          <ul className="mt-2 space-y-1 border-t border-border pt-2 text-[12px] leading-6 text-content-2">
            {CHECKLIST.map(([label, done], i) => (
              <li key={label} className="flex items-center gap-2">
                <span className="grid h-[18px] w-[18px] shrink-0 place-items-center rounded-full border border-border text-[10px] tabular-nums">
                  {faNum(i + 1)}
                </span>
                <span className="min-w-0 flex-1">{label}</span>
                <span className={done ? "text-ok" : "text-content-3"}>{done ? "انجام شده" : "در انتظار"}</span>
              </li>
            ))}
          </ul>
        )}
        {s.first && (
          <p className="mt-2 border-s-2 border-brand ps-2.5 text-[12px] leading-6 text-content-2">{s.first}</p>
        )}

        <div className="mt-3 flex items-center gap-1" aria-hidden="true">
          {STEPS.map((_, i) => (
            <button key={i} type="button" tabIndex={-1} onClick={() => go(i)}
              className={`h-1 flex-1 rounded-full ${i === step ? "bg-brand" : i < step ? "bg-brand/50" : "bg-surface-3"}`} />
          ))}
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-[11px] tabular-nums text-content-3">
            {t("tour.stepOf", { a: faNum(step + 1), b: faNum(STEPS.length) })}
          </span>
          <label className="ms-2 flex cursor-pointer items-center gap-1.5 text-[11.5px] text-content-3">
            <input type="checkbox" checked={dontShow} onChange={(e) => setDontShow(e.target.checked)}
              className="h-3.5 w-3.5 accent-[var(--brand)]" />
            {t("tour.dontShow")}
          </label>
          <div className="ms-auto flex items-center gap-1.5">
            <button type="button" onClick={() => finish(false)}
              className="rounded-md px-2.5 py-1.5 text-[12px] text-content-3 hover:bg-surface-2 hover:text-content">
              {t("tour.skip")}
            </button>
            {step > 0 && (
              <button type="button" onClick={() => go(step - 1)}
                className="rounded-md border border-border px-3 py-1.5 text-[12px] font-medium text-content-2 hover:bg-surface-2">
                {t("tour.back")}
              </button>
            )}
            <button type="button" onClick={() => (last ? finish(true) : go(step + 1))}
              className="rounded-md bg-brand px-3.5 py-1.5 text-[12px] font-medium text-brand-content">
              {last ? t("tour.finish") : t("tour.next")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
