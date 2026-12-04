import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Check, FilePlus2, RefreshCw, X } from "lucide-react";
import { apiFetch } from "@/api/client";
import type {
  ChannelTemplate,
  DomainDetailResponse,
  HackathonDossierResponse,
  ReportRow,
  SnapshotRow,
  UserRole,
} from "@/api/types";
import { EvidenceCard } from "@/components/EvidenceCard";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  Input,
  Label,
  NoticeBanner,
  PageHeader,
  StatusDot,
} from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import { formatWib, livenessLabel, livenessTone, statusLabel, statusTone } from "@/lib/utils";

const DD_CATEGORY_OPTIONS = [
  { value: "", label: "Sesuai klasifikasi sistem" },
  { value: "online_gambling", label: "Diduga judi daring" },
  { value: "phishing", label: "Diduga phishing" },
  { value: "online_scam", label: "Diduga penipuan daring" },
  { value: "illegal_lending", label: "Diduga pinjol ilegal" },
  { value: "illegal_investment", label: "Diduga investasi ilegal" },
  { value: "benign", label: "Jinak / aman" },
];

export function DomainDetailPage({ userRole }: { userRole: UserRole }) {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const canOperate = userRole === "admin" || userRole === "reviewer";

  const [notice, setNotice] = useState<{ kind: "ok" | "err"; msg: string } | null>(null);
  const [notes, setNotes] = useState("");
  const [correctedCat, setCorrectedCat] = useState("");
  const [addAllowlist, setAddAllowlist] = useState(false);
  const [channel, setChannel] = useState("aduankonten_web");
  const [channelAutoSetForId, setChannelAutoSetForId] = useState<string | undefined>(undefined);
  const [targetDraftId, setTargetDraftId] = useState("");

  const detailQ = useQuery({
    queryKey: ["domain-detail", id],
    queryFn: () => apiFetch<DomainDetailResponse>(`/api/domains/${id}`),
    enabled: Boolean(id),
  });

  const snapsQ = useQuery({
    queryKey: ["domain-snapshots", id],
    queryFn: () => apiFetch<SnapshotRow[]>(`/api/domains/${id}/snapshots`),
    enabled: Boolean(id),
  });

  const channelsQ = useQuery({
    queryKey: ["report-channels"],
    queryFn: () => apiFetch<ChannelTemplate[]>("/api/reports/channels"),
    enabled: canOperate,
  });

  const reportsQ = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiFetch<ReportRow[]>("/api/reports"),
    enabled: canOperate,
  });

  const hackathonQ = useQuery({
    queryKey: ["hackathon-dossier", id],
    queryFn: () => apiFetch<HackathonDossierResponse>(`/api/domains/${id}/hackathon-dossier`),
    enabled: Boolean(id),
  });

  const [ticketChannel, setTicketChannel] = useState("Abuse hosting");
  const [ticketDest, setTicketDest] = useState("");
  const [ticketRef, setTicketRef] = useState("");

  const collectHackathonMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/domains/${id}/hackathon-collect`, { method: "POST" }),
    onSuccess: () => {
      setNotice({
        kind: "ok",
        msg: "Pengumpulan bukti Hackathon (favicon mmh3, subpages, DEEP_* read-only) selesai.",
      });
      qc.invalidateQueries({ queryKey: ["hackathon-dossier", id] });
      qc.invalidateQueries({ queryKey: ["domain-detail", id] });
    },
    onError: (e: Error) =>
      setNotice({ kind: "err", msg: `Gagal collect Hackathon: ${e.message}` }),
  });

  const addTicketMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/domains/${id}/hackathon-forensics`, {
        method: "PATCH",
        body: JSON.stringify({
          add_ticket: {
            channel: ticketChannel,
            destination: ticketDest || "Abuse Desk",
            ref_id: ticketRef.trim(),
            status: "Terkirim",
            item_code: ticketChannel.toLowerCase().includes("komdigi")
              ? "ACT_ADUAN"
              : "ACT_TICKET",
            sent_at: new Date().toISOString(),
            ack_note: null,
          },
        }),
      }),
    onSuccess: () => {
      setTicketRef("");
      setNotice({ kind: "ok", msg: "Nomor tiket tindakan tersimpan ke dossier." });
      qc.invalidateQueries({ queryKey: ["hackathon-dossier", id] });
    },
    onError: (e: Error) =>
      setNotice({ kind: "err", msg: `Gagal menyimpan tiket: ${e.message}` }),
  });

  const editableReports = (reportsQ.data ?? []).filter(
    (r) => r.status === "draft" || r.status === "ready",
  );

  useEffect(() => {
    if (!targetDraftId && editableReports.length > 0) {
      setTargetDraftId(String(editableReports[0].id));
    }
  }, [editableReports, targetDraftId]);

  useEffect(() => {
    if (detailQ.data && channelAutoSetForId !== id) {
      setChannelAutoSetForId(id);
      if (detailQ.data.domain.is_institutional) {
        setChannel("csirt_notice");
      } else {
        setChannel("aduankonten_web");
      }
    }
  }, [detailQ.data, id, channelAutoSetForId]);

  const invalidateAll = () => {
    qc.invalidateQueries({ queryKey: ["domain-detail", id] });
    qc.invalidateQueries({ queryKey: ["review-queue"] });
    qc.invalidateQueries({ queryKey: ["domains"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
    qc.invalidateQueries({ queryKey: ["reports"] });
  };

  const recheckMutation = useMutation({
    mutationFn: () => apiFetch(`/api/domains/${id}/recheck`, { method: "POST" }),
    onSuccess: () => {
      setNotice({
        kind: "ok",
        msg: "Permintaan pemeriksaan ulang (recheck) telah masuk antrean worker.",
      });
      qc.invalidateQueries({ queryKey: ["domain-detail", id] });
    },
    onError: (e: Error) =>
      setNotice({ kind: "err", msg: `Gagal mengantrekan recheck: ${e.message}` }),
  });

  const reviewMutation = useMutation({
    mutationFn: (decision: "confirm" | "reject" | "need_info") =>
      apiFetch(`/api/domains/${id}/reviews`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          corrected_category: correctedCat || null,
          notes: notes.trim() || null,
          add_to_allowlist: decision === "reject" ? addAllowlist : false,
        }),
      }),
    onSuccess: (_res, decision) => {
      const label =
        decision === "confirm"
          ? "Domain di-ACC (terverifikasi) dan siap dibuatkan paket laporan."
          : decision === "reject"
            ? "Domain ditandai sebagai ditolak / bukan pelanggaran."
            : "Domain dijadwalkan untuk fetch dan analisis ulang.";
      setNotice({ kind: "ok", msg: label });
      setNotes("");
      setCorrectedCat("");
      setAddAllowlist(false);
      invalidateAll();
    },
    onError: (e: Error) =>
      setNotice({ kind: "err", msg: `Gagal menyimpan keputusan: ${e.message}` }),
  });

  const createAndOpenReportMutation = useMutation({
    mutationFn: async (opts: { confirmFirst: boolean; existingReportId?: number }) => {
      const domainId = Number(id);
      if (opts.confirmFirst) {
        await apiFetch(`/api/domains/${id}/reviews`, {
          method: "POST",
          body: JSON.stringify({
            decision: "confirm",
            corrected_category: correctedCat || null,
            notes: notes.trim() || "Di-ACC untuk pelaporan",
            add_to_allowlist: false,
          }),
        });
      }
      if (opts.existingReportId) {
        return apiFetch<ReportRow>(`/api/reports/${opts.existingReportId}/items`, {
          method: "POST",
          body: JSON.stringify({ domain_id: domainId }),
        });
      }
      return apiFetch<ReportRow>("/api/reports", {
        method: "POST",
        body: JSON.stringify({
          domain_ids: [domainId],
          channel,
          title: null,
        }),
      });
    },
    onSuccess: (rep) => {
      invalidateAll();
      navigate(`/reports?selected=${rep.id}`);
    },
    onError: (e: Error) =>
      setNotice({ kind: "err", msg: `Gagal memproses paket laporan: ${e.message}` }),
  });

  if (detailQ.isLoading) {
    return (
      <DataStateBox
        state="loading"
        title="Memuat berkas domain..."
        message="Mengambil bukti snapshot, hasil analisis, entitas publik, dan riwayat liveness."
      />
    );
  }

  if (detailQ.isError || !detailQ.data) {
    return (
      <DataStateBox
        state="error"
        title="Berkas domain tidak ditemukan"
        message={detailQ.error instanceof Error ? detailQ.error.message : "Data tidak tersedia."}
        action={
          <Button variant="outline" asChild>
            <Link to="/domains">Kembali ke direktori domain</Link>
          </Button>
        }
      />
    );
  }

  const dom = detailQ.data.domain;
  const isConfirmedOrReported = dom.status === "confirmed" || dom.status === "reported";
  const hasAnalysis = Boolean(dom.latest_analysis_id);
  const isBlockingChannel =
    channel === "aduankonten_web" || channel === "aduankonten_wa" || channel === "stop_judol_wa";
  const showInstitutionalGuardrail = Boolean(dom.is_institutional && isBlockingChannel);
  const channelOptions =
    (channelsQ.data ?? []).length > 0
      ? (channelsQ.data ?? []).map((c) => ({ value: c.channel, label: c.display_name }))
      : [{ value: "aduankonten_web", label: "AduanKonten.id (Web Komdigi)" }];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow={`BERKAS FORENSIK · DOMAIN #${dom.id}`}
        title={dom.host_display}
        actions={
          <>
            <Button variant="outline" size="sm" asChild>
              <Link to="/domains">
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Direktori</span>
              </Link>
            </Button>
            {canOperate && (
              <Button
                variant="secondary"
                size="sm"
                disabled={recheckMutation.isPending}
                onClick={() => recheckMutation.mutate()}
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{recheckMutation.isPending ? "Mengantrekan..." : "Recheck liveness"}</span>
              </Button>
            )}
          </>
        }
      />

      {notice && (
        <NoticeBanner
          tone={notice.kind === "err" ? "likely" : "clear"}
          onDismiss={() => setNotice(null)}
        >
          {notice.msg}
        </NoticeBanner>
      )}

      {/* Dossier Layout: 8-col Evidence Stream + 4-col Sticky Action Rail */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className={canOperate ? "xl:col-span-8 space-y-5" : "xl:col-span-12 space-y-5"}>
          <EvidenceCard detail={detailQ.data} userRole={userRole} />

          {/* Snapshot & Liveness History */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <section className="surface-panel overflow-hidden">
              <div className="px-4 py-3 border-b border-line">
                <span className="eyebrow">RIWAYAT SNAPSHOT ({snapsQ.data?.length ?? 0})</span>
              </div>
              {snapsQ.data && snapsQ.data.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-line bg-panel-subtle text-ink-3">
                        <th className="py-2 pl-4 pr-2 font-medium">Waktu (WIB)</th>
                        <th className="py-2 px-2 font-medium">Profil</th>
                        <th className="py-2 px-2 font-medium">HTTP</th>
                        <th className="py-2 pl-2 pr-4 font-medium text-right">Hash</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line">
                      {snapsQ.data.map((s) => (
                        <tr key={s.id} className="h-9 hover:bg-panel-raised/60">
                          <td className="py-2 pl-4 pr-2 font-mono text-ink-2 whitespace-nowrap">
                            {formatWib(s.fetched_at)}
                          </td>
                          <td className="py-2 px-2 font-mono text-[11px] text-ink-2 whitespace-nowrap">
                            {s.profile === "mobile_google_ref" ? "mobile+gref" : s.profile}
                          </td>
                          <td className="py-2 px-2 font-mono text-ink">
                            {s.error_code || s.http_status || "-"}
                          </td>
                          <td className="py-2 pl-2 pr-4 font-mono text-ink-3 text-right">
                            {s.html_sha256_hex ? `${s.html_sha256_hex.slice(0, 10)}...` : "-"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="p-4 text-[13px] text-ink-2">Belum ada snapshot tersimpan.</p>
              )}
            </section>

            <section className="surface-panel overflow-hidden">
              <div className="px-4 py-3 border-b border-line">
                <span className="eyebrow">
                  PEMANTAUAN LIVENESS ({detailQ.data.liveness_checks.length})
                </span>
              </div>
              {detailQ.data.liveness_checks.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-line bg-panel-subtle text-ink-3">
                        <th className="py-2 pl-4 pr-2 font-medium">Waktu (WIB)</th>
                        <th className="py-2 px-2 font-medium">Hasil</th>
                        <th className="py-2 pl-2 pr-4 font-medium text-right">HTTP</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line">
                      {detailQ.data.liveness_checks.map((lc) => (
                        <tr key={lc.id} className="h-9 hover:bg-panel-raised/60">
                          <td className="py-2 pl-4 pr-2 font-mono text-ink-2 whitespace-nowrap">
                            {formatWib(lc.checked_at)}
                          </td>
                          <td className="py-2 px-2">
                            <StatusDot
                              tone={livenessTone(lc.result)}
                              label={livenessLabel(lc.result)}
                            />
                          </td>
                          <td className="py-2 pl-2 pr-4 font-mono text-ink-2 text-right">
                            {lc.http_status ?? "-"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="p-4 text-[13px] text-ink-2">
                  Belum ada pemeriksaan liveness pasca-konfirmasi.
                </p>
              )}
            </section>
          </div>
        </div>

        {/* Sticky Right Decision & Report Rail */}
        {canOperate && (
          <aside className="xl:col-span-4 xl:sticky xl:top-[72px] space-y-4">
            <section className="surface-panel p-4 space-y-4">
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-line">
                <span className="eyebrow">KEPUTUSAN &amp; PELAPORAN</span>
                <StatusDot tone={statusTone(dom.status)} label={statusLabel(dom.status)} />
              </div>

              {!hasAnalysis ? (
                <p className="text-[13px] text-ink-2 leading-relaxed">
                  Domain belum selesai dianalisis. Tunggu worker menyelesaikan fetch dan analisis
                  sebelum melakukan verifikasi atau pembuatan laporan.
                </p>
              ) : !isConfirmedOrReported ? (
                <div className="space-y-3.5">
                  <div>
                    <Label htmlFor="dd-cat">Koreksi kategori</Label>
                    <Select
                      id="dd-cat"
                      value={correctedCat}
                      onValueChange={setCorrectedCat}
                      options={DD_CATEGORY_OPTIONS}
                      ariaLabel="Koreksi kategori"
                    />
                  </div>
                  <div>
                    <Label htmlFor="dd-channel">Kanal tujuan</Label>
                    <Select
                      id="dd-channel"
                      value={channel}
                      onValueChange={setChannel}
                      options={channelOptions}
                      ariaLabel="Pilih kanal tujuan"
                    />
                  </div>
                  {showInstitutionalGuardrail && (
                    <NoticeBanner tone="suspected">
                      Domain institusi resmi ({dom.institution_kind ? `.${dom.institution_kind}` : "CSIRT"}) — disarankan
                      memilih kanal <strong>Notifikasi Insiden CSIRT / Pengelola IT</strong> agar
                      root domain tidak ikut terblokir.
                    </NoticeBanner>
                  )}
                  <div>
                    <Label htmlFor="dd-notes">Catatan verifikasi</Label>
                    <Input
                      id="dd-notes"
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                      placeholder="Contoh: Indikator berisiko terdeteksi pada path /rates/..."
                    />
                  </div>

                  <label className="flex items-center gap-2 text-xs text-ink-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={addAllowlist}
                      onChange={(e) => setAddAllowlist(e.target.checked)}
                      className="w-3.5 h-3.5 accent-brand"
                    />
                    Tambahkan ke allowlist jika ditolak
                  </label>

                  <div className="space-y-2 pt-1">
                    <Button
                      type="button"
                      variant="default"
                      className="w-full"
                      disabled={reviewMutation.isPending || createAndOpenReportMutation.isPending}
                      onClick={() => reviewMutation.mutate("confirm")}
                    >
                      <Check className="w-3.5 h-3.5" />
                      <span>{reviewMutation.isPending ? "Memproses..." : "ACC / Konfirmasi"}</span>
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      className="w-full"
                      disabled={reviewMutation.isPending || createAndOpenReportMutation.isPending}
                      onClick={() => createAndOpenReportMutation.mutate({ confirmFirst: true })}
                    >
                      <FilePlus2 className="w-3.5 h-3.5" />
                      <span>
                        {createAndOpenReportMutation.isPending
                          ? "Membuat laporan..."
                          : "ACC & buat draft laporan"}
                      </span>
                    </Button>
                    <div className="grid grid-cols-2 gap-2">
                      <Button
                        type="button"
                        variant="danger"
                        disabled={reviewMutation.isPending || createAndOpenReportMutation.isPending}
                        onClick={() => reviewMutation.mutate("reject")}
                      >
                        <X className="w-3.5 h-3.5" />
                        <span>Tolak (FP)</span>
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        disabled={reviewMutation.isPending || createAndOpenReportMutation.isPending}
                        onClick={() => reviewMutation.mutate("need_info")}
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        <span>Fetch ulang</span>
                      </Button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  <p className="text-[13px] text-ink-2 leading-relaxed">
                    Domain terverifikasi (<strong className="text-ink">{statusLabel(dom.status)}</strong>
                    ). Kemas ke paket laporan baru atau tambahkan ke draft yang ada.
                  </p>

                  <div className="space-y-2.5 pt-2 border-t border-line">
                    <Label htmlFor="dd-new-rep-ch">Buat paket laporan baru</Label>
                    <Select
                      id="dd-new-rep-ch"
                      value={channel}
                      onValueChange={setChannel}
                      options={channelOptions}
                      ariaLabel="Kanal laporan baru"
                    />
                    {showInstitutionalGuardrail && (
                      <NoticeBanner tone="suspected">
                        Domain institusi resmi — pilih kanal{" "}
                        <strong>Notifikasi Insiden CSIRT / Pengelola IT</strong> untuk pembersihan
                        subpath, bukan pemblokiran root domain.
                      </NoticeBanner>
                    )}
                    <Button
                      type="button"
                      variant="default"
                      className="w-full"
                      disabled={createAndOpenReportMutation.isPending}
                      onClick={() => createAndOpenReportMutation.mutate({ confirmFirst: false })}
                    >
                      <FilePlus2 className="w-3.5 h-3.5" />
                      <span>Buat &amp; buka laporan</span>
                    </Button>
                  </div>

                  {editableReports.length > 0 && (
                    <div className="space-y-2.5 pt-3 border-t border-line">
                      <Label htmlFor="dd-add-draft">Tambahkan ke draft yang ada</Label>
                      <Select
                        id="dd-add-draft"
                        value={targetDraftId}
                        onValueChange={setTargetDraftId}
                        options={editableReports.map((r) => ({
                          value: String(r.id),
                          label: `${r.report_no} (${r.item_count} situs)`,
                        }))}
                        ariaLabel="Pilih draft laporan"
                      />
                      <Button
                        type="button"
                        variant="secondary"
                        className="w-full"
                        disabled={!targetDraftId || createAndOpenReportMutation.isPending}
                        onClick={() =>
                          createAndOpenReportMutation.mutate({
                            confirmFirst: false,
                            existingReportId: Number(targetDraftId),
                          })
                        }
                      >
                        Tambahkan &amp; buka
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </section>

            <section className="rounded-[6px] border border-line bg-panel p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-ink">Hackathon 303 Dossier</h3>
                {hackathonQ.data && (
                  <span className="font-mono text-xs px-2 py-0.5 rounded bg-panel-raised border border-line text-ink">
                    {hackathonQ.data.score.capped_total}/20 pts (raw {hackathonQ.data.score.raw_total})
                  </span>
                )}
              </div>

              <Button
                type="button"
                variant="secondary"
                className="w-full"
                disabled={collectHackathonMutation.isPending}
                onClick={() => collectHackathonMutation.mutate()}
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>
                  {collectHackathonMutation.isPending
                    ? "Mengumpulkan DEEP_* & Subpages..."
                    : "Collect Favicon, Subpages & DEEP_*"}
                </span>
              </Button>

              {hackathonQ.data && (
                <div className="space-y-2.5 text-xs">
                  <div className="flex items-center justify-between text-ink-2">
                    <span>ID: <code className="text-ink">{hackathonQ.data.submission_id}</code></span>
                    <span>
                      AUTO: {hackathonQ.data.score.auto_items} · SEMI: {hackathonQ.data.score.semi_items} · JURI: {hackathonQ.data.score.juri_items}
                    </span>
                  </div>

                  <div className="max-h-40 overflow-y-auto space-y-1 border border-line rounded p-2 bg-panel-subtle">
                    {hackathonQ.data.checklist.items.map((it) => (
                      <div key={it.code} className="flex items-start gap-1.5">
                        <span className={it.passed ? "text-emerald-600 font-bold" : "text-amber-600 font-bold"}>
                          {it.passed ? "✓" : "!"}
                        </span>
                        <span className="text-ink-2 leading-tight">{it.label}</span>
                      </div>
                    ))}
                  </div>

                  <div className="space-y-1.5 pt-2 border-t border-line">
                    <Label htmlFor="hk-ticket-ref">Catat Tiket Abuse / Aduan</Label>
                    <Input
                      id="hk-ticket-ch"
                      value={ticketChannel}
                      onChange={(e) => setTicketChannel(e.target.value)}
                      placeholder="Abuse hosting / Komdigi"
                    />
                    <Input
                      id="hk-ticket-dest"
                      value={ticketDest}
                      onChange={(e) => setTicketDest(e.target.value)}
                      placeholder="Tujuan (mis. IDCloudHost / AduanKonten)"
                    />
                    <div className="flex gap-1.5">
                      <Input
                        id="hk-ticket-ref"
                        value={ticketRef}
                        onChange={(e) => setTicketRef(e.target.value)}
                        placeholder="Ref ID (mis. HS-2291-XYZ)"
                      />
                      <Button
                        type="button"
                        variant="outline"
                        disabled={!ticketRef.trim() || addTicketMutation.isPending}
                        onClick={() => addTicketMutation.mutate()}
                      >
                        Simpan
                      </Button>
                    </div>
                  </div>

                  <div className="space-y-1.5 pt-2 border-t border-line">
                    <div className="grid grid-cols-2 gap-2">
                      <a
                        href={`/api/domains/${id}/hackathon-export?format=claims&save=true`}
                        title="Format ringkas sesuai Handbook Hackathon 303 Lampiran B"
                        className="inline-flex items-center justify-center rounded-[5px] border border-line bg-panel-raised px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-panel-subtle"
                      >
                        claims.json (Hackathon)
                      </a>
                      <a
                        href={`/api/domains/${id}/hackathon-export?format=websentinel&save=false`}
                        title="Data forensik lengkap WebSentinel ID"
                        className="inline-flex items-center justify-center rounded-[5px] border border-line bg-panel-raised px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-panel-subtle"
                      >
                        websentinel.json
                      </a>
                    </div>
                    <a
                      href={`/api/domains/${id}/hackathon-export?format=pdf&save=true`}
                      className="w-full inline-flex items-center justify-center rounded-[5px] bg-ink text-panel px-2.5 py-1.5 text-xs font-medium hover:opacity-90"
                    >
                      Unduh dossier.pdf (Hackathon 303)
                    </a>
                  </div>
                </div>
              )}
            </section>
          </aside>
        )}
      </div>
    </div>
  );
}
