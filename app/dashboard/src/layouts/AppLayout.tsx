// App shell — single sidebar (the ONE panel), topbar with omnibox entry,
// theme/locale toggles, mobile drawer, keyboard shortcuts.
import { clsx } from "clsx";
import {
  Award, BarChart3, Boxes, ChevronLeft, Cpu, Globe,
  HardDrive, Layers, LayoutDashboard, LayoutTemplate, LifeBuoy, LogOut, Menu, Monitor, Moon, Network,
  Radio, Route, Search, Tags, ListFilter, ServerCog, Settings, ShieldCheck, Sun, TerminalSquare,
  Users, Waypoints, Bell, History, Wrench, BookOpen, ShoppingCart, Gamepad2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { CommandPalette, useCommands } from "../components/CommandPalette";
import FirstRunTour from "../components/FirstRunTour";
import { SeasonalOverlay, SponsorBanner } from "../components/SponsorSeasonal";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { Toaster, toast } from "../components/feedback";
import { auth, getToken } from "../lib/api";
import { brandLogo, brandName, brandTagline, useBranding } from "../lib/branding";
import { useAdminPerms } from "../lib/perms";
import { useT } from "../lib/i18n";
import { applyUiState, useUI } from "../stores/ui";

const NAV = [
  { section: "nav.section.operate", items: [
    { to: "/", icon: LayoutDashboard, key: "nav.overview", end: true },
    { to: "/subscriptions", icon: Radio, key: "nav.subscriptions" },
    { to: "/nodes", icon: HardDrive, key: "nav.nodes" },
  ]},
  { section: "nav.section.usersGroups", sub: "nav.userManagement", items: [
    { to: "/users", icon: Users, key: "nav.usersList" },
    { to: "/groups", icon: Tags, key: "nav.groups" },
    { to: "/bulk-actions", icon: ListFilter, key: "nav.bulkActions" },
  ]},
  { section: "nav.section.management", items: [
    { to: "/applications", icon: Boxes, key: "nav.applications" },
    { to: "/admins", icon: ShieldCheck, key: "nav.admins" },
    { to: "/templates", icon: LayoutTemplate, key: "nav.templates" },
  ]},
  { section: "nav.section.network", items: [
    { to: "/cores", icon: Cpu, key: "nav.cores" },
    { to: "/inbounds", icon: Waypoints, key: "nav.inbounds" },
    { to: "/outbounds", icon: Network, key: "nav.outbounds" },
    { to: "/routing", icon: Route, key: "nav.routing" },
    { to: "/hosts", icon: ServerCog, key: "nav.hosts" },
    { to: "/services", icon: Layers, key: "nav.services" },
    { to: "/certificates", icon: ShieldCheck, key: "nav.certificates" },
    { to: "/dns", icon: Globe, key: "nav.dns" },
  ]},
  { section: null, items: [
    { to: "/monitoring", icon: Monitor, key: "nav.monitoring" },
    { to: "/statistics", icon: BarChart3, key: "nav.statistics" },
    { to: "/activity", icon: History, key: "nav.activity" },
    { to: "/operator-tools", icon: Wrench, key: "nav.operatorTools" },
  ]},
  { section: "nav.section.system", items: [
    { to: "/sales-panel", icon: ShoppingCart, key: "nav.salesPanel" },
    { to: "/gaming", icon: Gamepad2, key: "nav.gaming" },
    { to: "/support", icon: LifeBuoy, key: "nav.support" },
    { to: "/help", icon: BookOpen, key: "nav.help" },
    { to: "/settings", icon: Settings, key: "nav.settings" },
    { to: "/advanced", icon: TerminalSquare, key: "nav.advanced" },
  ]},
] as const;

// f-panel-5: route path -> permission section (mirrors the backend map)
const NAV_SECTION: Record<string, string> = {
  "/": "overview", "/subscriptions": "subscriptions", "/nodes": "nodes",
  "/users": "users", "/groups": "users", "/bulk-actions": "users", "/applications": "applications", "/admins": "admins",
  "/templates": "templates", "/cores": "cores", "/inbounds": "inbounds",
  "/outbounds": "outbounds", "/routing": "routing", "/hosts": "hosts",
  "/services": "services",
  "/certificates": "certificates", "/dns": "dns", "/monitoring": "monitoring",
  "/statistics": "statistics", "/activity": "monitoring", "/operator-tools": "monitoring", "/support": "support", "/settings": "settings",
  "/advanced": "advanced", "/help": "overview", "/sales-panel": "settings", "/gaming": "cores",
};

// Route -> help-center section for the «راهنمای این بخش» deep link.
const HELP_SECTION: Record<string, string> = {
  "/": "dashboard", "/subscriptions": "subscriptions", "/nodes": "nodes",
  "/users": "clients", "/groups": "groups", "/bulk-actions": "bulk",
  "/applications": "applications", "/admins": "admins",
  "/templates": "templates", "/cores": "cores", "/inbounds": "inbounds",
  "/outbounds": "outbounds", "/routing": "routing", "/hosts": "hosts",
  "/services": "services", "/certificates": "certificates", "/dns": "dns",
  "/monitoring": "monitoring", "/statistics": "statistics",
  "/activity": "monitoring", "/operator-tools": "monitoring",
  "/support": "support", "/settings": "settings", "/advanced": "advanced", "/gaming": "gaming",
  "/help": "start",
};

export default function AppLayout() {
  const t = useT();
  const navigate = useNavigate();
  const location = useLocation();
  const { theme, locale, sidebarCollapsed, setTheme, setLocale, toggleSidebar, advancedMode } = useUI();
  // f-branding-1: operator white-labeling (name/logo/tagline/accent/title)
  const branding = useBranding();
  useEffect(() => {
    document.title = `${brandName(branding, locale)} — ${t("app.tagline")}`;
  }, [branding.panel_name, branding.name_fa, branding.name_en, locale]);  // eslint-disable-line react-hooks/exhaustive-deps
  const perms = useAdminPerms();
  const visibleNav = useMemo(() => NAV
    .map((group) => ({
      ...group,
      items: group.items.filter((it) => {
        if (it.to === "/admins" || it.to === "/sales-panel") return perms.isSudo;
        const sec = NAV_SECTION[it.to as string];
        return sec ? perms.can(sec, "view") : true;
      }),
    }))
    .filter((g) => g.items.length > 0), [perms.isSudo, perms.loaded]);
  // A hidden section deep-linked directly bounces to the dashboard.
  useEffect(() => {
    if (!perms.loaded) return;
    const sec = NAV_SECTION[location.pathname] ?? "overview";
    if (sec === "admins" || location.pathname === "/sales-panel") { if (!perms.isSudo) navigate("/"); return; }
    if (!perms.can(sec, "view")) navigate("/");
  }, [perms.loaded, location.pathname]);
  const [palette, setPalette] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);

  const commands = useCommands(useMemo(() => [
    { id: "action-theme", title: `Toggle theme (${theme === "dark" ? "light" : "dark"})`, section: "Actions",
      run: () => { const next = theme === "dark" ? "light" : "dark"; setTheme(next); applyUiState(next, locale); } },
    { id: "action-locale", title: `Switch language (${locale === "fa" ? "English" : "فارسی"})`, section: "Actions",
      run: () => { const order = ["fa", "en", "ar", "ru", "tr"] as const; const next = order[(order.indexOf(locale) + 1) % order.length]; setLocale(next); applyUiState(theme, next); } },
  ], [theme, locale, setTheme, setLocale]));

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((v) => !v); }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  useEffect(() => { setMobileNav(false); }, [location.pathname]);

  // Auth guard — navigate() is a state update and must NEVER run during
  // render (React throws / can loop). Redirect goes in an effect; while the
  // redirect is pending we render nothing (never a partial shell).
  const token = getToken();
  useEffect(() => {
    if (!token) navigate("/login", { replace: true });
  }, [token, navigate]);
  if (!token) return null;

  const sidebar = (
    <div className="flex h-full flex-col">
      <div className={clsx("flex h-16 items-center gap-3 border-b border-border px-4", sidebarCollapsed && "justify-center px-2")}>
        <img src={brandLogo(branding)} alt={brandName(branding, locale)} className="h-9 w-9 shrink-0 rounded-xl object-contain" />
        {!sidebarCollapsed && (
          <div className="min-w-0">
            <p className="truncate text-[15px] font-bold tracking-tight">{brandName(branding, locale)}</p>
            <p className="truncate text-[11px] text-content-3">{brandTagline(branding, locale) ?? t("app.tagline")}</p>
          </div>
        )}
      </div>
      <nav aria-label={t("Primary")} className="flex-1 space-y-4 overflow-y-auto p-2.5">
        {visibleNav.map((group) => (
          <div key={group.section ?? group.items[0].to}>
            {!sidebarCollapsed && group.section && (
              <p className="px-2.5 pb-1.5 pt-1 text-[11px] font-semibold uppercase tracking-wider text-content-3">
                {t(group.section as Parameters<typeof t>[0])}
              </p>
            )}
            {!sidebarCollapsed && "sub" in group && group.sub && (
              <p className="px-2.5 pb-1 text-[11px] font-medium text-content-3">
                {t(group.sub as Parameters<typeof t>[0])}
              </p>
            )}
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                if (item.key === "nav.advanced" && !advancedMode) return null;
                const Icon = item.icon;
                return (
                  <li key={item.to}>
                    <NavLink
                      data-tour-nav={item.to}
                      to={item.to}
                      end={"end" in item && item.end}
                      title={t(item.key as Parameters<typeof t>[0])}
                      className={({ isActive }) => clsx(
                        "group flex items-center gap-2.5 rounded-xl px-2.5 py-2 text-[13px] font-medium transition-all",
                        sidebarCollapsed && "justify-center",
                        isActive
                          ? "bg-banjani-soft text-banjani shadow-[inset_2px_0_0_var(--banjani)]"
                          : "text-content-2 hover:bg-surface-2 hover:text-content",
                      )}
                    >
                      <Icon size={17} className="shrink-0" />
                      {!sidebarCollapsed && <span className="truncate">{t(item.key as Parameters<typeof t>[0])}</span>}
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className="border-t border-border p-2.5">
        <button
          onClick={toggleSidebar}
          className="hidden w-full items-center gap-2 rounded-xl px-2.5 py-2 text-xs text-content-3 hover:bg-surface-2 hover:text-content lg:flex"
        >
          <ChevronLeft size={15} className={clsx("transition-transform", sidebarCollapsed && "rotate-180 [dir=rtl]&:-rotate-180")} />
          {!sidebarCollapsed && t("shell.collapse")}
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex h-dvh overflow-hidden text-content">
      {/* desktop sidebar */}
      <aside className={clsx(
        "glass hidden shrink-0 border-e border-border transition-[width] lg:block",
        sidebarCollapsed ? "w-[68px]" : "w-60",
      )}>
        {sidebar}
      </aside>

      {/* mobile drawer */}
      {mobileNav && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/55" onClick={() => setMobileNav(false)} />
          <aside className="glass absolute inset-y-0 start-0 w-64 border-e border-border shadow-pop">
            {sidebar}
          </aside>
        </div>
      )}

      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        {/* topbar */}
        <header className="glass z-20 flex h-16 shrink-0 items-center gap-3 border-b border-border px-4">
          <button className="grid h-9 w-9 place-items-center rounded-lg text-content-2 hover:bg-surface-2 lg:hidden" onClick={() => setMobileNav(true)} aria-label={t("Menu")}>
            <Menu size={18} />
          </button>
          <button
            onClick={() => setPalette(true)}
            className="flex h-9 w-full max-w-sm items-center gap-2.5 rounded-xl border border-border bg-surface-1 px-3 text-content-3 transition-colors hover:border-border-strong hover:text-content-2"
          >
            <Search size={15} />
            <span className="min-w-0 flex-1 truncate whitespace-nowrap text-start text-[13px]">{t("shell.search")}</span>
            <span className="kbd hidden sm:inline">⌘K</span>
          </button>
          <div className="ms-auto flex items-center gap-1.5">
            <button onClick={() => navigate(`/help?section=${HELP_SECTION[location.pathname] ?? "start"}`)}
              className="flex h-9 items-center gap-1.5 rounded-xl px-2.5 text-[12px] text-content-2 hover:bg-surface-2"
              title={t("help.thisSection")} aria-label={t("help.thisSection")}>
              <BookOpen size={16} />
              <span className="hidden xl:inline">{t("help.thisSection")}</span>
            </button>
            <button onClick={() => navigate("/activity")}
              className="grid h-9 w-9 place-items-center rounded-xl text-content-2 hover:bg-surface-2"
              title={t("nav.activity")} aria-label={t("nav.activity")}>
              <Bell size={17} />
            </button>
            <select
              value={locale}
              onChange={(e) => { const next = e.target.value as typeof locale; setLocale(next); applyUiState(theme, next); }}
              className="h-9 rounded-xl border border-border bg-surface-1 px-2 text-xs font-bold text-content-2"
              title={t("shell.language")} aria-label={t("shell.language")}
            >
              <option value="fa">فارسی</option>
              <option value="en">English</option>
              <option value="ar">العربية</option>
              <option value="ru">Русский</option>
              <option value="tr">Türkçe</option>
            </select>
            <button
              onClick={() => { const next = theme === "dark" ? "light" : "dark"; setTheme(next); applyUiState(next, locale); }}
              className="grid h-9 w-9 place-items-center rounded-xl text-content-2 hover:bg-surface-2"
              title={t("shell.theme")} aria-label={t("shell.theme")}
            >
              {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
            </button>
            <span className="mx-1 h-5 w-px bg-border" />
            <button
              onClick={() => {
                auth.logout();
                toast.info(t("shell.signout"));
                navigate("/login", { replace: true });
              }}
              className="flex items-center gap-2 rounded-xl px-3 py-2 text-[13px] text-content-2 hover:bg-surface-2"
            >
              <LogOut size={15} />
              <span className="hidden sm:inline">{t("shell.signout")}</span>
            </button>
          </div>
        </header>

        {/* page body — page-level ErrorBoundary: if ONE page crashes, the
            shell/sidebar stay alive and other pages keep working.
            The key resets the boundary on every navigation. */}
        <SponsorBanner />
        <SeasonalOverlay />
        <main className="min-h-0 flex-1 touch-pan-y overflow-y-auto overscroll-y-contain [-webkit-overflow-scrolling:touch]">
          <div className="mx-auto w-full max-w-[1400px] p-4 pb-24 sm:p-6 lg:pb-6">
            <ErrorBoundary scope={`page:${location.pathname}`} key={location.pathname}>
              <Outlet />
            </ErrorBoundary>
          </div>
        </main>
      </div>

      {/* mobile bottom dock (Rebecca parity) */}
      <nav aria-label="dock" className="glass fixed inset-x-0 bottom-0 z-30 flex items-stretch justify-around border-t border-border lg:hidden">
        {[
          { to: "/", icon: LayoutDashboard, key: "nav.overview" },
          { to: "/users", icon: Users, key: "nav.usersList" },
          { to: "/services", icon: Layers, key: "nav.services" },
          { to: "/activity", icon: Bell, key: "nav.activity" },
          { to: "/settings", icon: Settings, key: "nav.settings" },
        ].map((it) => {
          const Icon = it.icon;
          return (
            <NavLink key={it.to} to={it.to} end={it.to === "/"}
              className={({ isActive }) => clsx(
                "flex flex-1 flex-col items-center gap-0.5 py-2 text-[10px] font-medium",
                isActive ? "text-banjani" : "text-content-3")}>
              <Icon size={19} />
              <span className="max-w-full truncate px-1">{t(it.key as Parameters<typeof t>[0])}</span>
            </NavLink>
          );
        })}
      </nav>
      <CommandPalette open={palette} onClose={() => setPalette(false)} commands={commands} />
      <FirstRunTour />
      <Toaster />
    </div>
  );
}
