import React, { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import { FilePlus2 } from "lucide-react";
import { apiFetch } from "@/api/client";
import type { ClusterDetailResponse, ClusterSummaryRow, UserRole } from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  NoticeBanner,
  PageHeader,
  ScoreMeter,
  StatusDot,
} from "@/components/ui/primitives";
import { useTheme } from "@/lib/theme";
import { categoryLabel, cn, statusLabel, statusTone } from "@/lib/utils";

function ClusterGraph({ detail }: { detail: ClusterDetailResponse }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const { theme } = useTheme();

  useEffect(() => {
    if (!containerRef.current) return;
    const isLight = theme === "light";
    const elements: cytoscape.ElementDefinition[] = [];

    for (const d of detail.domains) {
      elements.push({
        data: {
          id: `d-${d.id}`,
          label: d.host_display,
          nodeType: "domain",
        },
      });
    }
    for (const e of detail.entities) {
      elements.push({
        data: {
          id: `e-${e.id}`,
          label: `${e.provider || e.kind}: ${e.value}`,
          nodeType: e.strength === 2 ? "payment" : "contact",
        },
      });
    }
    for (const edge of detail.edges) {
      elements.push({
        data: {
          id: `edge-${edge.domain_id}-${edge.entity_id}`,
          source: `d-${edge.domain_id}`,
          target: `e-${edge.entity_id}`,
        },
      });
    }

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node[nodeType="domain"]',
          style: {
            shape: "round-rectangle",
            "background-color": isLight ? "#FFFFFF" : "#191B1F",
            "border-width": 1.25,
            "border-color": isLight ? "#3B5BDB" : "#7C9CFF",
            color: isLight ? "#141518" : "#ECEDEF",
            label: "data(label)",
            "font-size": 10,
            "font-family": "Geist Mono Variable, monospace",
            "text-valign": "center",
            "text-halign": "center",
            width: "label",
            height: 26,
            padding: "8px",
          },
        },
        {
          selector: 'node[nodeType="payment"]',
          style: {
            shape: "ellipse",
            "background-color": isLight ? "#C92A2A" : "#F06A6A",
            "border-width": 2,
            "border-color": isLight ? "#F6F6F4" : "#0C0D0F",
            color: isLight ? "#141518" : "#ECEDEF",
            label: "data(label)",
            "font-size": 10,
            "font-family": "Geist Mono Variable, monospace",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "text-background-color": isLight ? "#FFFFFF" : "#131417",
            "text-background-opacity": 0.94,
            "text-background-padding": "3px",
            width: 26,
            height: 26,
          },
        },
        {
          selector: 'node[nodeType="contact"]',
          style: {
            shape: "diamond",
            "background-color": isLight ? "#18794E" : "#4EC48E",
            "border-width": 2,
            "border-color": isLight ? "#F6F6F4" : "#0C0D0F",
            color: isLight ? "#141518" : "#ECEDEF",
            label: "data(label)",
            "font-size": 10,
            "font-family": "Geist Mono Variable, monospace",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "text-background-color": isLight ? "#FFFFFF" : "#131417",
            "text-background-opacity": 0.94,
            "text-background-padding": "3px",
            width: 22,
            height: 22,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.25,
            "line-color": isLight ? "#9DA2AD" : "#484C56",
            "line-opacity": 0.8,
            "curve-style": "bezier",
          },
        },
      ],
      layout: {
        name: "cose",
        animate: false,
        padding: 28,
      },
    });

    return () => cy.destroy();
  }, [detail, theme]);

  return (
    <div
      ref={containerRef}
      aria-label={`Graf relasi klaster ${detail.summary.id}`}
      className="h-[400px] w-full bg-canvas"
    />
  );
}

export function ClustersPage({ userRole }: { userRole: UserRole }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const initial = Number(searchParams.get("selected")) || null;
  const [selectedId, setSelectedId] = useState<number | null>(initial);
  const [msg, setMsg] = useState<string | null>(null);
  const navigate = useNavigate();
  const canReview = userRole === "admin" || userRole === "reviewer";

  const clustersQ = useQuery({
    queryKey: ["clusters"],
    queryFn: () => apiFetch<ClusterSummaryRow[]>("/api/clusters?limit=50"),
  });

  const clusters = clustersQ.data ?? [];

  useEffect(() => {
    if (clusters.length > 0 && !selectedId) {
      setSelectedId(clusters[0].id);
    }
  }, [clusters, selectedId]);

  const detailQ = useQuery({
    queryKey: ["cluster-detail", selectedId],
    queryFn: () => apiFetch<ClusterDetailResponse>(`/api/clusters/${selectedId}`),
    enabled: selectedId !== null,
  });

  const createClusterReport = useMutation({
    mutationFn: () => {
      const confirmedIds = (detailQ.data?.domains ?? [])
        .filter((d) => d.status === "confirmed" || d.status === "reported")
        .map((d) => d.id);
      if (confirmedIds.length === 0) {
        throw new Error(
          "Belum ada domain berstatus terkonfirmasi di klaster ini. Konfirmasi terlebih dahulu di Antrean tinjauan.",
        );
      }
      return apiFetch<{ id: number }>("/api/reports", {
        method: "POST",
        body: JSON.stringify({
          domain_ids: confirmedIds,
          channel: "aduankonten_web",
          title: `Laporan Jaringan Klaster #${selectedId} (${confirmedIds.length} domain)`,
        }),
      });
    },
    onSuccess: (rep) => {
      navigate(`/reports?selected=${rep.id}`);
    },
    onError: (e: Error) => setMsg(e.message),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={`JEJARING INFRASTRUKTUR · ${clusters.length} KLASTER`}
        title="Klasterisasi jaringan & jejak dana"
        description="Domain berkategori sama yang berbagi minimal 1 rekening/e-wallet publik atau 2 kontak/analytics digabung otomatis menjadi satu klaster."
      />

      {msg && (
        <NoticeBanner tone="likely" onDismiss={() => setMsg(null)}>
          {msg}
        </NoticeBanner>
      )}

      {clustersQ.isLoading ? (
        <DataStateBox
          state="loading"
          title="Memuat klaster jaringan..."
          message="Menghitung tautan domain dan identifier pembayaran bersama."
        />
      ) : clusters.length === 0 ? (
        <DataStateBox
          state="empty"
          title="Belum terbentuk klaster jaringan"
          message="Klaster terbentuk otomatis saat dua atau lebih domain diduga ilegal menampilkan rekening bank, e-wallet, atau kontak publik yang sama."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left Cluster Selector Rail */}
          <aside className="xl:col-span-4 xl:sticky xl:top-[72px] surface-panel overflow-hidden">
            <div className="px-3.5 py-2.5 border-b border-line bg-panel-subtle flex items-center justify-between text-[11.5px] font-mono text-ink-3">
              <span>{clusters.length} KLASTER</span>
              <span>DOMAIN</span>
            </div>
            <ul className="divide-y divide-line max-h-[calc(100dvh-210px)] overflow-y-auto">
              {clusters.map((c) => {
                const active = c.id === selectedId;
                return (
                  <li key={c.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedId(c.id);
                        setSearchParams({ selected: String(c.id) });
                        setMsg(null);
                      }}
                      className={cn(
                        "relative w-full text-left px-3.5 py-3 transition-colors cursor-pointer",
                        active ? "bg-panel-raised" : "hover:bg-panel-raised/50",
                      )}
                    >
                      {active && (
                        <span
                          className="absolute left-0 top-0 bottom-0 w-[2px] bg-brand"
                          aria-hidden="true"
                        />
                      )}
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[13px] font-semibold text-ink">
                          Klaster #{c.id}
                        </span>
                        <span className="font-mono text-xs font-medium text-ink tabular-nums">
                          {c.domain_count} domain
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2 mt-1 text-xs text-ink-2">
                        <span className="truncate">{categoryLabel(c.primary_category)}</span>
                        <span className="font-mono text-[11px] text-ink-3 shrink-0">
                          {c.shared_entity_count} entitas · maks {c.max_risk_score ?? 0}
                        </span>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </aside>

          {/* Right Graph + Member Table */}
          <div className="xl:col-span-8 space-y-5">
            {detailQ.isLoading ? (
              <DataStateBox
                state="loading"
                title="Memuat detail klaster..."
                message="Menyiapkan graf relasi domain dan identifier pembayaran."
              />
            ) : detailQ.data ? (
              <>
                <section className="surface-panel overflow-hidden">
                  <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <p className="eyebrow">
                        GRAF RELASI · KLASTER #{detailQ.data.summary.id}
                      </p>
                      <div className="flex flex-wrap items-center gap-3.5 mt-1 text-xs text-ink-2">
                        <StatusDot tone="info" label={`Domain (${detailQ.data.domains.length})`} />
                        <StatusDot tone="likely" label="Rekening / e-wallet" />
                        <StatusDot tone="clear" label="Kontak / analytics" />
                      </div>
                    </div>
                    {canReview && (
                      <Button
                        variant="default"
                        size="sm"
                        disabled={createClusterReport.isPending}
                        onClick={() => createClusterReport.mutate()}
                      >
                        <FilePlus2 className="w-3.5 h-3.5" />
                        <span>Buat laporan klaster</span>
                      </Button>
                    )}
                  </div>
                  <ClusterGraph detail={detailQ.data} />
                </section>

                <section className="surface-panel overflow-hidden">
                  <div className="px-4 py-3 border-b border-line">
                    <span className="eyebrow">
                      DOMAIN ANGGOTA ({detailQ.data.domains.length})
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-line bg-panel-subtle text-ink-3">
                          <th className="py-2 pl-4 pr-3 font-medium">Domain</th>
                          <th className="py-2 px-3 font-medium">Skor</th>
                          <th className="py-2 px-3 font-medium">Status</th>
                          <th className="py-2 pl-3 pr-4 font-medium">Kategori</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-line">
                        {detailQ.data.domains.map((d) => (
                          <tr key={d.id} className="h-9 hover:bg-panel-raised/60">
                            <td className="py-2 pl-4 pr-3 font-mono font-medium">
                              <Link
                                to={`/domains/${d.id}`}
                                className="text-ink hover:text-brand transition-colors"
                              >
                                {d.host_display}
                              </Link>
                            </td>
                            <td className="py-2 px-3 whitespace-nowrap">
                              <ScoreMeter score={d.risk_score} />
                            </td>
                            <td className="py-2 px-3 whitespace-nowrap">
                              <StatusDot tone={statusTone(d.status)} label={statusLabel(d.status)} />
                            </td>
                            <td className="py-2 pl-3 pr-4 text-ink-2">
                              {categoryLabel(d.category)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
