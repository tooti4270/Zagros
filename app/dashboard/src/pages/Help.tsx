// Help center — complete per-section guide (start + all 22 menu
// sections), selectable by the tab the operator is stuck on, with
// full-text search. Content lives in lib/helpContent.ts and is audited
// against the panel code. Deep link: /help?section=hosts
import { BookOpen, Play, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Card } from "../components/ui";
import { HELP_SECTIONS } from "../lib/helpContent";
import { useT } from "../lib/i18n";
import { TOUR_EVENT } from "../lib/tourEvent";


const strip = (html: string) => html.replace(/<[^>]+>/g, " ");

export default function Help() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const activeId = params.get("section") || "start";
  const active = HELP_SECTIONS.find((s) => s.id === activeId) ?? HELP_SECTIONS[0];

  const visible = useMemo(() => {
    const needle = q.trim();
    if (needle.length < 2) return HELP_SECTIONS;
    return HELP_SECTIONS.filter(
      (s) => s.title.includes(needle) || s.subtitle.includes(needle)
        || strip(s.html).includes(needle));
  }, [q]);

  return (
    <div className="space-y-4 animate-fade-up">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="flex items-center gap-2 text-lg font-bold tracking-tight">
          <BookOpen size={18} className="text-brand" />{t("help.title")}
        </h1>
        <button
          type="button"
          onClick={() => window.dispatchEvent(new Event(TOUR_EVENT))}
          className="ms-auto inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-[12.5px] font-medium text-content-2 hover:bg-surface-2 hover:text-content"
        >
          <Play size={14} />{t("help.restartTour")}
        </button>
      </div>

      <div className="grid gap-4 lg:grid-cols-[240px_1fr]">
        <Card className="h-fit p-3 lg:sticky lg:top-4">
          <p className="px-1 pb-2 text-[12px] font-semibold text-content-2">{t("help.which")}</p>
          <label className="mb-2 flex items-center gap-2 rounded-lg border border-border bg-surface-1 px-2.5 py-1.5">
            <Search size={14} className="shrink-0 text-content-3" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={t("help.search")}
              className="w-full bg-transparent text-[12.5px] outline-none placeholder:text-content-3"
            />
          </label>
          <nav aria-label={t("help.title")} className="max-h-[60vh] space-y-0.5 overflow-y-auto lg:max-h-[calc(100vh-240px)]">
            {visible.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setParams({ section: s.id })}
                className={`flex w-full items-baseline gap-2 rounded-lg px-2.5 py-1.5 text-start text-[12.5px] transition-colors ${
                  s.id === active.id
                    ? "bg-banjani-soft font-medium text-banjani shadow-[inset_2px_0_0_var(--banjani)]"
                    : "text-content-2 hover:bg-surface-2 hover:text-content"
                }`}
              >
                <span className="min-w-0 flex-1 truncate">{s.title}</span>
                <span className="shrink-0 text-[10.5px] text-content-3">{s.subtitle}</span>
              </button>
            ))}
            {visible.length === 0 && (
              <p className="px-2 py-3 text-[12px] text-content-3">{t("help.noResults")}</p>
            )}
          </nav>
        </Card>

        <Card className="min-w-0 p-5">
          <h2 className="text-[15px] font-bold">{active.title}</h2>
          <p className="mt-0.5 text-[11.5px] text-content-3">{active.subtitle}</p>
          <div
            dir="rtl"
            className="help-body mt-3 text-[13px] leading-7 text-content-2
              [&_.lead]:text-content [&_h2]:mb-1.5 [&_h2]:mt-5 [&_h2]:text-[13.5px] [&_h2]:font-bold [&_h2]:text-content
              [&_p]:my-2 [&_ol]:my-2 [&_ol]:list-decimal [&_ol]:ps-5 [&_ul]:my-2 [&_ul]:list-disc [&_ul]:ps-5
              [&_li]:my-1 [&_b]:text-content [&_table]:my-3 [&_table]:w-full [&_table]:border-collapse [&_table]:text-[12px]
              [&_th]:border [&_th]:border-border [&_th]:bg-surface-2 [&_th]:px-2.5 [&_th]:py-1.5 [&_th]:text-start [&_th]:font-semibold [&_th]:text-content
              [&_td]:border [&_td]:border-border [&_td]:px-2.5 [&_td]:py-1.5 [&_td]:align-top
              [&_code]:rounded [&_code]:border [&_code]:border-border [&_code]:bg-surface-2 [&_code]:px-1 [&_code]:font-mono [&_code]:text-[11px]
              [&_.box]:my-3 [&_.box]:rounded-lg [&_.box]:border [&_.box]:border-warn/30 [&_.box]:bg-warn-soft [&_.box]:px-3 [&_.box]:py-2
              [&_.box.bad]:border-danger/30 [&_.box.bad]:bg-danger-soft
              [&_details]:my-2 [&_details]:rounded-lg [&_details]:border [&_details]:border-border [&_details]:px-3 [&_details]:py-2
              [&_summary]:cursor-pointer [&_summary]:font-medium [&_summary]:text-content"
            dangerouslySetInnerHTML={{ __html: active.html }}
          />
        </Card>
      </div>
    </div>
  );
}
