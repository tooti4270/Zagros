// Groups — Rebecca's labels page (spec §5.2 / seam §2.7): label groups
// (a user's single group) + the tag cloud (a user's many tags). CRUD
// rides /zagros/users/label-groups; deleting a group nulls its
// members' group_id and leaves tags untouched.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Tags, Trash2, Users } from "lucide-react";
import { useState } from "react";
import { toast } from "../components/feedback";
import { ConfirmDialog, Dialog } from "../components/overlays";
import { Badge, Button, Card, EmptyState, Field, Input } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { formatNumber, useDigits } from "../lib/format";
import { useT } from "../lib/i18n";
import { useAdminPerms } from "../lib/perms";
import type { LabelGroup } from "../lib/types";

export default function Groups() {
  const t = useT();
  const digits = useDigits();
  const qc = useQueryClient();
  const perms = useAdminPerms();
  const canEdit = perms.can("users", "edit");
  const [form, setForm] = useState<{ id: number | null; name: string } | null>(null);
  const [deleting, setDeleting] = useState<LabelGroup | null>(null);
  const [saving, setSaving] = useState(false);

  const groupsQ = useQuery({
    queryKey: ["zagros", "users", "label-groups"],
    queryFn: () => api.get<{ groups: LabelGroup[] }>("/zagros/users/label-groups"),
    staleTime: 10000,
  });
  const tagsQ = useQuery({
    queryKey: ["zagros", "users", "tags"],
    queryFn: () => api.get<{ tags: { name: string; user_count: number }[] }>("/zagros/users/tags"),
    staleTime: 10000,
  });
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["zagros", "users", "label-groups"] });
    qc.invalidateQueries({ queryKey: ["zagros", "users", "tags"] });
  };
  const err = (e: unknown) => toast.error(e instanceof ApiError ? e.message : String(e));

  const save = async () => {
    if (!form || !form.name.trim()) return;
    setSaving(true);
    try {
      if (form.id != null)
        await api.put(`/zagros/users/label-groups/${form.id}`, { name: form.name.trim() });
      else
        await api.post("/zagros/users/label-groups", { name: form.name.trim() });
      toast.ok(t("groups.saved"));
      setForm(null);
      invalidate();
    } catch (e) { err(e); } finally { setSaving(false); }
  };

  return (
    <div className="space-y-4 animate-fade-up">
      <div className="flex flex-wrap items-center gap-2">
        <div className="me-auto">
          <h1 className="text-xl font-bold tracking-tight">{t("groups.title")}</h1>
          <p className="text-xs text-content-3">{t("groups.subtitle")}</p>
        </div>
        {canEdit && (
          <Button onClick={() => setForm({ id: null, name: "" })}>
            <Plus size={15} /> {t("groups.create")}
          </Button>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {(groupsQ.data?.groups ?? []).map((g) => (
          <Card key={g.id} className="p-4">
            <div className="flex items-start gap-2">
              <div className="min-w-0 flex-1">
                <p className="truncate font-semibold">{g.name}</p>
                <p className="mt-1 flex items-center gap-1 text-xs text-content-3">
                  <Users size={12} />
                  {digits(formatNumber(g.user_count))} {t("users")}
                </p>
              </div>
              {canEdit && (
                <span className="flex gap-0.5">
                  <Button size="icon" variant="ghost" aria-label={t("edit")}
                    onClick={() => setForm({ id: g.id, name: g.name })}>
                    <Pencil size={13} />
                  </Button>
                  <Button size="icon" variant="ghost" className="text-danger"
                    aria-label={t("delete")} onClick={() => setDeleting(g)}>
                    <Trash2 size={13} />
                  </Button>
                </span>
              )}
            </div>
          </Card>
        ))}
        {(groupsQ.data?.groups ?? []).length === 0 && !groupsQ.isLoading && (
          <EmptyState title={t("groups.empty")} />
        )}
      </div>

      <Card className="p-4">
        <p className="mb-3 flex items-center gap-2 text-sm font-semibold">
          <Tags size={15} /> {t("groups.tagsTitle")}
        </p>
        <div className="flex flex-wrap gap-1.5">
          {(tagsQ.data?.tags ?? []).map((tag) => (
            <Badge key={tag.name}>
              {tag.name} · {digits(formatNumber(tag.user_count))}
            </Badge>
          ))}
          {(tagsQ.data?.tags ?? []).length === 0 && (
            <p className="text-sm text-content-3">{t("groups.noTags")}</p>
          )}
        </div>
      </Card>

      {form && (
        <Dialog open onClose={() => setForm(null)}
          title={form.id != null ? t("groups.edit") : t("groups.create")}
          footer={
            <div className="flex gap-2">
              <Button variant="ghost" className="flex-1" onClick={() => setForm(null)}>{t("cancel")}</Button>
              <Button className="flex-1" onClick={save} disabled={saving || !form.name.trim()}>{t("submit")}</Button>
            </div>
          }>
          <Field label={t("groups.name")} required>
            <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </Field>
        </Dialog>
      )}
      {deleting && (
        <ConfirmDialog open onClose={() => setDeleting(null)} danger
          title={t("groups.deleteTitle")}
          body={t("groups.deleteBody", { name: deleting.name })}
          confirmLabel={t("delete")}
          onConfirm={async () => {
            try {
              await api.del(`/zagros/users/label-groups/${deleting.id}`);
              toast.ok(t("groups.deleted"));
              invalidate();
            } catch (e) { err(e); }
            setDeleting(null);
          }} />
      )}
    </div>
  );
}
