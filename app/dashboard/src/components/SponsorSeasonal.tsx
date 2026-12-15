// Sponsor banner (operator-added, Tehran daily window) + seasonal overlay
// (opt-in only, default off — the operator ruled animated backgrounds distracting).
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";

type Any = Record<string, any>;

export function SponsorBanner() {
  const q = useQuery({
    queryKey: ["sponsor-active"],
    queryFn: () => api.get<Any>("/zagros/sponsor"),
    refetchInterval: 120000, retry: false,
  });
  const active = (q.data?.active || []).filter((i: Any) => i.placement === "header");
  const [idx, setIdx] = useState(0);
  useEffect(() => {
    if (active.length < 2) return;
    const t = setInterval(() => setIdx((i) => (i + 1) % active.length), 8000);
    return () => clearInterval(t);
  }, [active.length]);
  if (!active.length) return null;
  const item = active[idx % active.length];
  const inner = (
    <span className="flex items-center gap-3">
      {item.image_url ? <img src={item.image_url} alt="" className="h-8 rounded-md object-contain" /> : null}
      <span className="text-sm font-medium">{item.title}</span>
    </span>
  );
  return (
    <div className="glass flex items-center justify-center border-b border-border px-4 py-1.5">
      {item.link_url
        ? <a href={item.link_url} target="_blank" rel="noreferrer">{inner}</a>
        : inner}
    </div>
  );
}

function autoSeason(): string {
  const now = new Date();
  const m = now.getMonth() + 1, d = now.getDate();
  if (m === 12 && d >= 20 && d <= 22) return "yalda";
  if ((m === 3 && d >= 18) || (m === 4 && d <= 2)) return "nowruz";
  if (m === 12 || m === 1 || m === 2) return "snow";
  return "rain";
}

const GLYPHS: Record<string, string[]> = {
  snow: ["❄", "•", "✻"],
  nowruz: ["🌸", "•", "✿"],
  yalda: ["🍉", "•", "✦"],
  rain: ["•", "╲"],
};

export function SeasonalOverlay() {
  const q = useQuery({
    queryKey: ["seasonal-overlay"],
    queryFn: () => api.get<Any>("/zagros/ui/seasonal-overlay"),
    refetchInterval: 300000, retry: false,
  });
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const enabled = !!q.data?.enabled;
  const season = q.data?.season === "auto" || !q.data?.season
    ? autoSeason() : String(q.data.season);
  const density = Number(q.data?.density || 40);
  const glyphs = useMemo(() => GLYPHS[season] || GLYPHS.snow, [season]);

  useEffect(() => {
    if (!enabled || !canvasRef.current) return;
    const canvas = canvasRef.current;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    let raf = 0;
    const resize = () => { canvas.width = innerWidth; canvas.height = innerHeight; };
    resize();
    addEventListener("resize", resize);
    const parts = Array.from({ length: density }, () => ({
      x: Math.random() * innerWidth, y: Math.random() * innerHeight,
      s: 8 + Math.random() * 14, v: 0.3 + Math.random() * 0.9,
      drift: Math.random() * Math.PI * 2,
      g: glyphs[Math.floor(Math.random() * glyphs.length)],
    }));
    const tick = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.globalAlpha = 0.55;
      for (const p of parts) {
        ctx.font = `${p.s}px serif`;
        ctx.fillText(p.g, p.x, p.y);
        p.y += p.v; p.x += Math.sin(p.drift += 0.01) * 0.4;
        if (p.y > canvas.height + 20) { p.y = -20; p.x = Math.random() * canvas.width; }
      }
      raf = requestAnimationFrame(tick);
    };
    tick();
    return () => { cancelAnimationFrame(raf); removeEventListener("resize", resize); };
  }, [enabled, density, glyphs]);

  if (!enabled) return null;
  return <canvas ref={canvasRef} aria-hidden
    className="pointer-events-none fixed inset-0 z-40" />;
}
