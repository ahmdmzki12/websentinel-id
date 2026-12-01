import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "@/api/client";
import type { UserRole } from "@/api/types";
import { CrawlerSettingsPanel } from "@/components/CrawlerSettingsPanel";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  Input,
  Label,
  NoticeBanner,
  PageHeader,
  SegmentedControl,
  StatusDot,
} from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import { formatWib } from "@/lib/utils";

type AdminTab = "sources" | "allowlist" | "lexicon" | "users" | "system";

const ADMIN_TABS: { value: AdminTab; label: string }[] = [
  { value: "sources", label: "Crawler & sumber" },
  { value: "allowlist", label: "Allowlist" },
  { value: "lexicon", label: "Lexicon" },
  { value: "users", label: "Akun admin" },
  { value: "system", label: "Sistem & DLQ" },
];

export function AdminPage({ userRole }: { userRole: UserRole }) {
  const [tab, setTab] = useState<AdminTab>("sources");
  const [feedback, setFeedback] = useState<string | null>(null);
  const qc = useQueryClient();

  const [alPattern, setAlPattern] = useState("");
  const [alKind, setAlKind] = useState("suffix");
  const [alReason, setAlReason] = useState("");

  const [lexTerm, setLexTerm] = useState("");
  const [lexTier, setLexTier] = useState("1");
  const [lexCat, setLexCat] = useState("online_gambling");

  const [uEmail, setUEmail] = useState("");
  const [uName, setUName] = useState("");
  const [uPass, setUPass] = useState("");
  const [uRole] = useState("admin");

  const isAdmin = userRole === "admin";

  const allowlistQ = useQuery({
    queryKey: ["admin-allowlist"],
    queryFn: () => apiFetch<any[]>("/api/admin/allowlist"),
    enabled: isAdmin && tab === "allowlist",
  });

  const lexiconQ = useQuery({
    queryKey: ["admin-lexicon"],
    queryFn: () => apiFetch<any[]>("/api/admin/lexicon"),
    enabled: isAdmin && tab === "lexicon",
  });

  const usersQ = useQuery({
    queryKey: ["admin-users"],
    queryFn: () => apiFetch<any[]>("/api/admin/users"),
    enabled: isAdmin && tab === "users",
  });

  const queuesQ = useQuery({
    queryKey: ["admin-queues"],
    queryFn: () => apiFetch<any>("/api/admin/queues"),
    enabled: isAdmin && tab === "system",
  });

  const addAllowlist = useMutation({
    mutationFn: () =>
      apiFetch("/api/admin/allowlist", {
        method: "POST",
        body: JSON.stringify({
          pattern: alPattern.trim(),
          match_kind: alKind,
          reason: alReason.trim(),
        }),
      }),
    onSuccess: () => {
      setAlPattern("");
      setAlReason("");
      setFeedback("Entri allowlist ditambahkan.");
      qc.invalidateQueries({ queryKey: ["admin-allowlist"] });
    },
    onError: (e: Error) => setFeedback(e.message),
  });

  const deleteAllowlist = useMutation({
    mutationFn: (id: number) => apiFetch(`/api/admin/allowlist/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setFeedback("Entri allowlist dihapus.");
      qc.invalidateQueries({ queryKey: ["admin-allowlist"] });
    },
  });

  const addLexicon = useMutation({
    mutationFn: () =>
      apiFetch("/api/admin/lexicon", {
        method: "POST",
        body: JSON.stringify({
          term: lexTerm.trim(),
          match_kind: "phrase",
          tier: Number(lexTier),
          category: lexCat,
          applies_to: ["content"],
          is_active: true,
        }),
      }),
    onSuccess: () => {
      setLexTerm("");
      setFeedback("Term lexicon ditambahkan dan di-broadcast untuk reload otomatis.");
      qc.invalidateQueries({ queryKey: ["admin-lexicon"] });
    },
    onError: (e: Error) => setFeedback(e.message),
  });

  const toggleLexicon = useMutation({
    mutationFn: (l: { id: number; is_active: boolean }) =>
      apiFetch(`/api/admin/lexicon/${l.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: !l.is_active }),
      }),
    onSuccess: () => {
      setFeedback("Status term lexicon diperbarui.");
      qc.invalidateQueries({ queryKey: ["admin-lexicon"] });
    },
  });

  const suggestLexicon = useMutation({
    mutationFn: () =>
      apiFetch<{ suggested_count: number }>("/api/admin/lexicon/suggest", { method: "POST" }),
    onSuccess: (res) => {
      setFeedback(
        `Selesai memindai domain terkonfirmasi: ${res.suggested_count} saran term baru ditambahkan (nonaktif sampai disetujui).`,
      );
      qc.invalidateQueries({ queryKey: ["admin-lexicon"] });
    },
  });

  const createUser = useMutation({
    mutationFn: () =>
      apiFetch("/api/admin/users", {
        method: "POST",
        body: JSON.stringify({
          email: uEmail.trim(),
          display_name: uName.trim(),
          password: uPass,
          role: uRole,
        }),
      }),
    onSuccess: () => {
      setUEmail("");
      setUName("");
      setUPass("");
      setFeedback("Akun admin baru berhasil dibuat.");
      qc.invalidateQueries({ queryKey: ["admin-users"] });
    },
    onError: (e: Error) => setFeedback(e.message),
  });

  const requeueDlq = useMutation({
    mutationFn: (id: number) =>
      apiFetch(`/api/admin/dead-letters/${id}/requeue`, { method: "POST" }),
    onSuccess: () => {
      setFeedback("Job DLQ dikembalikan ke stream antrean.");
      qc.invalidateQueries({ queryKey: ["admin-queues"] });
    },
  });

  if (!isAdmin) {
    return (
      <DataStateBox
        state="error"
        title="Akses khusus administrator"
        message="Halaman Konsol admin hanya dapat diakses oleh akun dengan peran admin."
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="PENGATURAN & OBSERVABILITAS"
        title="Konsol admin"
        description="Kelola sumber otomatis, allowlist batas-label, kamus lexicon Aho-Corasick, akun administrator, serta antrean pipeline."
        actions={
          <SegmentedControl
            value={tab}
            onChange={(next) => {
              setTab(next);
              setFeedback(null);
            }}
            ariaLabel="Bagian konsol admin"
            options={ADMIN_TABS}
          />
        }
      />

      {feedback && (
        <NoticeBanner tone="info" onDismiss={() => setFeedback(null)}>
          {feedback}
        </NoticeBanner>
      )}

      {tab === "sources" && <CrawlerSettingsPanel onFeedback={(msg) => setFeedback(msg)} />}

      {tab === "allowlist" && (
        <div className="space-y-5">
          <section className="surface-panel p-4 space-y-3">
            <p className="eyebrow">TAMBAH ENTRI ALLOWLIST</p>
            <form
              className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
              onSubmit={(e) => {
                e.preventDefault();
                addAllowlist.mutate();
              }}
            >
              <div>
                <Label htmlFor="al-pat">Pola domain</Label>
                <Input
                  id="al-pat"
                  required
                  placeholder="go.id atau contoh.co.id"
                  value={alPattern}
                  onChange={(e) => setAlPattern(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="al-kind">Cocokkan</Label>
                <Select
                  id="al-kind"
                  value={alKind}
                  onValueChange={setAlKind}
                  options={[
                    { value: "suffix", label: "Suffix (batas label)" },
                    { value: "exact", label: "Exact" },
                  ]}
                  ariaLabel="Jenis pencocokan allowlist"
                />
              </div>
              <div>
                <Label htmlFor="al-reason">Alasan</Label>
                <Input
                  id="al-reason"
                  required
                  placeholder="Instansi resmi"
                  value={alReason}
                  onChange={(e) => setAlReason(e.target.value)}
                />
              </div>
              <Button type="submit" variant="default">
                Simpan allowlist
              </Button>
            </form>
          </section>

          <section className="surface-panel overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-line bg-panel-subtle text-ink-3">
                    <th className="py-2 pl-4 pr-3 font-medium">Pola</th>
                    <th className="py-2 px-3 font-medium">Jenis</th>
                    <th className="py-2 px-3 font-medium">Alasan</th>
                    <th className="py-2 pl-3 pr-4 font-medium text-right">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {(allowlistQ.data ?? []).map((a) => (
                    <tr key={a.id} className="h-9 hover:bg-panel-raised/60">
                      <td className="py-2 pl-4 pr-3 font-mono font-medium text-ink">{a.pattern}</td>
                      <td className="py-2 px-3 font-mono text-ink-2">{a.match_kind}</td>
                      <td className="py-2 px-3 text-ink-2">{a.reason}</td>
                      <td className="py-2 pl-3 pr-4 text-right">
                        <Button
                          variant="danger"
                          size="sm"
                          onClick={() => deleteAllowlist.mutate(a.id)}
                        >
                          Hapus
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {tab === "lexicon" && (
        <div className="space-y-5">
          <section className="surface-panel p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="eyebrow">TAMBAH TERM LEXICON (AUTO-RELOAD)</p>
              <Button variant="outline" size="sm" onClick={() => suggestLexicon.mutate()}>
                Cari saran dari domain terkonfirmasi
              </Button>
            </div>
            <form
              className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
              onSubmit={(e) => {
                e.preventDefault();
                addLexicon.mutate();
              }}
            >
              <div>
                <Label htmlFor="lx-term">Frasa / kata kunci</Label>
                <Input
                  id="lx-term"
                  required
                  placeholder="mis. frasa-indikator"
                  value={lexTerm}
                  onChange={(e) => setLexTerm(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="lx-tier">Tier</Label>
                <Select
                  id="lx-tier"
                  value={lexTier}
                  onValueChange={setLexTier}
                  options={[
                    { value: "1", label: "Tier 1 (kuat, +8)" },
                    { value: "2", label: "Tier 2 (menengah, +5)" },
                    { value: "3", label: "Tier 3 (ambigu, +1)" },
                  ]}
                  ariaLabel="Tier kata kunci"
                />
              </div>
              <div>
                <Label htmlFor="lx-cat">Kategori</Label>
                <Select
                  id="lx-cat"
                  value={lexCat}
                  onValueChange={setLexCat}
                  options={[
                    { value: "online_gambling", label: "Judi daring" },
                    { value: "phishing", label: "Phishing" },
                    { value: "online_scam", label: "Penipuan" },
                    { value: "illegal_lending", label: "Pinjol ilegal" },
                    { value: "illegal_investment", label: "Investasi ilegal" },
                  ]}
                  ariaLabel="Kategori kata kunci"
                />
              </div>
              <Button type="submit" variant="default">
                Tambah term
              </Button>
            </form>
          </section>

          <section className="surface-panel overflow-hidden">
            <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead className="sticky top-0 z-10">
                  <tr className="border-b border-line bg-panel-subtle text-ink-3">
                    <th className="py-2 pl-4 pr-3 font-medium">Term</th>
                    <th className="py-2 px-3 font-medium">Tier</th>
                    <th className="py-2 px-3 font-medium">Origin</th>
                    <th className="py-2 px-3 font-medium">Status</th>
                    <th className="py-2 pl-3 pr-4 font-medium text-right">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {(lexiconQ.data ?? []).map((l) => (
                    <tr key={l.id} className="h-9 hover:bg-panel-raised/60">
                      <td className="py-2 pl-4 pr-3 font-mono font-medium text-ink">{l.term}</td>
                      <td className="py-2 px-3 font-mono text-ink-2">
                        T{l.tier} ({l.match_kind})
                      </td>
                      <td className="py-2 px-3 text-ink-2">{l.origin}</td>
                      <td className="py-2 px-3">
                        <StatusDot
                          tone={l.is_active ? "clear" : "neutral"}
                          label={l.is_active ? "Aktif" : "Nonaktif"}
                        />
                      </td>
                      <td className="py-2 pl-3 pr-4 text-right">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => toggleLexicon.mutate({ id: l.id, is_active: l.is_active })}
                        >
                          {l.is_active ? "Nonaktifkan" : "Aktifkan"}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {tab === "users" && (
        <div className="space-y-5">
          <section className="surface-panel p-4 space-y-3">
            <p className="eyebrow">TAMBAH AKUN ADMIN</p>
            <form
              className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
              onSubmit={(e) => {
                e.preventDefault();
                createUser.mutate();
              }}
            >
              <div>
                <Label htmlFor="u-email">Email</Label>
                <Input
                  id="u-email"
                  type="email"
                  required
                  value={uEmail}
                  onChange={(e) => setUEmail(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="u-name">Nama tampilan</Label>
                <Input
                  id="u-name"
                  required
                  value={uName}
                  onChange={(e) => setUName(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="u-pass">Kata sandi</Label>
                <Input
                  id="u-pass"
                  type="password"
                  required
                  minLength={8}
                  value={uPass}
                  onChange={(e) => setUPass(e.target.value)}
                />
              </div>
              <Button type="submit" variant="default">
                Buat akun admin
              </Button>
            </form>
          </section>

          <section className="surface-panel overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-line bg-panel-subtle text-ink-3">
                    <th className="py-2 pl-4 pr-3 font-medium">Nama</th>
                    <th className="py-2 px-3 font-medium">Email</th>
                    <th className="py-2 px-3 font-medium">Peran</th>
                    <th className="py-2 pl-3 pr-4 font-medium text-right">Login terakhir</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {(usersQ.data ?? []).map((u) => (
                    <tr key={u.id} className="h-9 hover:bg-panel-raised/60">
                      <td className="py-2 pl-4 pr-3 font-medium text-ink">{u.display_name}</td>
                      <td className="py-2 px-3 font-mono text-ink-2">{u.email}</td>
                      <td className="py-2 px-3">
                        <StatusDot tone="info" label={u.role} className="capitalize" />
                      </td>
                      <td className="py-2 pl-3 pr-4 font-mono text-ink-3 text-right">
                        {formatWib(u.last_login_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {tab === "system" && queuesQ.data && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <section className="surface-panel p-4 space-y-3">
              <p className="eyebrow">PANJANG STREAM ANTREAN ({queuesQ.data.queues.backend})</p>
              <dl className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="surface-subtle p-3 flex items-center justify-between">
                  <dt className="text-ink-3">jobs:fetch</dt>
                  <dd className="font-semibold text-ink">{queuesQ.data.queues.fetch_len}</dd>
                </div>
                <div className="surface-subtle p-3 flex items-center justify-between">
                  <dt className="text-ink-3">jobs:analyze</dt>
                  <dd className="font-semibold text-ink">{queuesQ.data.queues.analyze_len}</dd>
                </div>
                <div className="surface-subtle p-3 flex items-center justify-between">
                  <dt className="text-ink-3">jobs:recheck</dt>
                  <dd className="font-semibold text-ink">{queuesQ.data.queues.recheck_len}</dd>
                </div>
                <div className="surface-subtle p-3 flex items-center justify-between">
                  <dt className="text-ink-3">jobs:retry</dt>
                  <dd className="font-semibold text-ink">{queuesQ.data.queues.retry_len}</dd>
                </div>
              </dl>
            </section>

            <section className="surface-panel p-4 space-y-2.5 text-xs">
              <p className="eyebrow">STATUS LLM &amp; ANGGARAN HARIAN</p>
              <div className="pt-1">
                <StatusDot
                  tone={queuesQ.data.llm_configured ? "clear" : "suspected"}
                  label={
                    queuesQ.data.llm_configured
                      ? "Kredensial LLM terkonfigurasi"
                      : "LLM belum diisi (fallback heuristik)"
                  }
                />
              </div>
              <p className="font-mono text-ink">Model: {queuesQ.data.llm_model}</p>
              <p className="font-mono text-ink-2">
                Terpakai hari ini: ${Number(queuesQ.data.llm_spent_today_usd).toFixed(4)} / $
                {Number(queuesQ.data.llm_daily_budget_usd).toFixed(2)}
              </p>
              <p className="font-mono text-ink-2">
                Replay mode: {queuesQ.data.replay_mode ? "Aktif (1)" : "Nonaktif (0)"}
              </p>
            </section>
          </div>

          <section className="surface-panel overflow-hidden">
            <div className="px-4 py-3 border-b border-line">
              <span className="eyebrow">
                DEAD LETTER QUEUE ({queuesQ.data.dead_letters.length})
              </span>
            </div>
            {queuesQ.data.dead_letters.length === 0 ? (
              <p className="p-4 text-[13px] text-ink-2">
                Tidak ada job gagal permanen di dead letter queue.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-line bg-panel-subtle text-ink-3">
                      <th className="py-2 pl-4 pr-3 font-medium">ID</th>
                      <th className="py-2 px-3 font-medium">Stream</th>
                      <th className="py-2 px-3 font-medium">Error</th>
                      <th className="py-2 px-3 font-medium">Attempts</th>
                      <th className="py-2 pl-3 pr-4 font-medium text-right">Aksi</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {queuesQ.data.dead_letters.map((dl: any) => (
                      <tr key={dl.id} className="h-9 hover:bg-panel-raised/60">
                        <td className="py-2 pl-4 pr-3 font-mono text-ink">#{dl.id}</td>
                        <td className="py-2 px-3 font-mono text-brand">{dl.stream}</td>
                        <td className="py-2 px-3 text-v-likely">{dl.error}</td>
                        <td className="py-2 px-3 font-mono text-ink-2">{dl.attempts}</td>
                        <td className="py-2 pl-3 pr-4 text-right">
                          {dl.requeued_at ? (
                            <span className="text-ink-3">Sudah di-requeue</span>
                          ) : (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => requeueDlq.mutate(dl.id)}
                            >
                              Requeue
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
