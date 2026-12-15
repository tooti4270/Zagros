import { lazy, Suspense } from "react";
import { HashRouter, Navigate, Route, Routes } from "react-router-dom";
import AppLayout from "./layouts/AppLayout";
import LiveBackground from "./components/LiveBackground";
import Login from "./pages/Login";
import { Skeleton } from "./components/ui";

// Every page is lazy-loaded — the shell boots fast, pages stream in.
const Overview = lazy(() => import("./pages/Overview"));
const Users = lazy(() => import("./pages/Users"));
const Groups = lazy(() => import("./pages/Groups"));
const BulkActions = lazy(() => import("./pages/BulkActions"));
const Admins = lazy(() => import("./pages/Admins"));
const Templates = lazy(() => import("./pages/Templates"));
const Subscriptions = lazy(() => import("./pages/Subscriptions"));
const Applications = lazy(() => import("./pages/Applications"));
const Nodes = lazy(() => import("./pages/Nodes"));
const Cores = lazy(() => import("./pages/Cores"));
const Support = lazy(() => import("./pages/Support"));
const Routing = lazy(() => import("./pages/Routing"));
const Outbounds = lazy(() => import("./pages/Outbounds"));
const Inbounds = lazy(() => import("./pages/Inbounds"));
const Hosts = lazy(() => import("./pages/Hosts"));
const Services = lazy(() => import("./pages/Services"));
const Dns = lazy(() => import("./pages/Dns"));
const Certificates = lazy(() => import("./pages/Certificates"));
const Monitoring = lazy(() => import("./pages/Monitoring"));
const Statistics = lazy(() => import("./pages/Statistics"));
const Settings = lazy(() => import("./pages/Settings"));
const SettingsGeneral = lazy(() => import("./pages/SettingsGeneral"));
const SettingsSecurity = lazy(() => import("./pages/SettingsSecurity"));
const SettingsBackup = lazy(() => import("./pages/SettingsBackup"));
const Advanced = lazy(() => import("./pages/Advanced"));
const Activity = lazy(() => import("./pages/Activity"));
const OperatorTools = lazy(() => import("./pages/OperatorTools"));
const Help = lazy(() => import("./pages/Help"));
const SalesPanel = lazy(() => import("./pages/SalesPanel"));
const Gaming = lazy(() => import("./pages/Gaming"));

function PageFallback() {
  return (
    <div className="space-y-4 animate-fade-up">
      <Skeleton className="h-8 w-48" />
      <Skeleton className="h-64 w-full" />
    </div>
  );
}

// HashRouter: the panel is served as static files under DASHBOARD_PATH with
// a 404→index fallback; hash routing keeps deep links working on every
// deployment shape (no server rewrite contract required).
export default function App() {
  return (
    <HashRouter>
      <LiveBackground />
      <div className="relative z-10">
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<AppLayout />}>
          <Route index element={<Suspense fallback={<PageFallback />}><Overview /></Suspense>} />
          <Route path="users" element={<Suspense fallback={<PageFallback />}><Users /></Suspense>} />
          <Route path="groups" element={<Suspense fallback={<PageFallback />}><Groups /></Suspense>} />
          <Route path="bulk-actions" element={<Suspense fallback={<PageFallback />}><BulkActions /></Suspense>} />
          <Route path="admins" element={<Suspense fallback={<PageFallback />}><Admins /></Suspense>} />
          <Route path="templates" element={<Suspense fallback={<PageFallback />}><Templates /></Suspense>} />
          <Route path="subscriptions" element={<Suspense fallback={<PageFallback />}><Subscriptions /></Suspense>} />
          <Route path="applications" element={<Suspense fallback={<PageFallback />}><Applications /></Suspense>} />
          <Route path="nodes" element={<Suspense fallback={<PageFallback />}><Nodes /></Suspense>} />
          <Route path="cores" element={<Suspense fallback={<PageFallback />}><Cores /></Suspense>} />
          <Route path="routing" element={<Suspense fallback={<PageFallback />}><Routing /></Suspense>} />
          <Route path="outbounds" element={<Suspense fallback={<PageFallback />}><Outbounds /></Suspense>} />
          <Route path="inbounds" element={<Suspense fallback={<PageFallback />}><Inbounds /></Suspense>} />
          <Route path="hosts" element={<Suspense fallback={<PageFallback />}><Hosts /></Suspense>} />
          <Route path="services" element={<Suspense fallback={<PageFallback />}><Services /></Suspense>} />
          <Route path="dns" element={<Suspense fallback={<PageFallback />}><Dns /></Suspense>} />
          <Route path="certificates" element={<Suspense fallback={<PageFallback />}><Certificates /></Suspense>} />
          <Route path="monitoring" element={<Suspense fallback={<PageFallback />}><Monitoring /></Suspense>} />
          <Route path="statistics" element={<Suspense fallback={<PageFallback />}><Statistics /></Suspense>} />
          {/* Preserve old bookmarks without exposing independent Observe pages. */}
          <Route path="sessions" element={<Navigate to="/monitoring" replace />} />
          <Route path="devices" element={<Navigate to="/monitoring?tab=devices" replace />} />
          <Route path="logs" element={<Navigate to="/monitoring?tab=logs" replace />} />
          <Route path="support" element={<Suspense fallback={<PageFallback />}><Support /></Suspense>} />
          {/* Settings is a section with three linkable tabs */}
          <Route path="settings" element={<Suspense fallback={<PageFallback />}><Settings /></Suspense>}>
            <Route index element={<Suspense fallback={<PageFallback />}><SettingsGeneral /></Suspense>} />
            <Route path="security" element={<Suspense fallback={<PageFallback />}><SettingsSecurity /></Suspense>} />
            <Route path="backup" element={<Suspense fallback={<PageFallback />}><SettingsBackup /></Suspense>} />
          </Route>
          <Route path="activity" element={<Suspense fallback={<PageFallback />}><Activity /></Suspense>} />
          <Route path="operator-tools" element={<Suspense fallback={<PageFallback />}><OperatorTools /></Suspense>} />
          <Route path="advanced" element={<Suspense fallback={<PageFallback />}><Advanced /></Suspense>} />
          <Route path="help" element={<Suspense fallback={<PageFallback />}><Help /></Suspense>} />
          <Route path="sales-panel" element={<Suspense fallback={<PageFallback />}><SalesPanel /></Suspense>} />
          <Route path="gaming" element={<Suspense fallback={<PageFallback />}><Gaming /></Suspense>} />
          <Route path="*" element={<Suspense fallback={<PageFallback />}><Overview /></Suspense>} />
        </Route>
      </Routes>
      </div>
    </HashRouter>
  );
}
