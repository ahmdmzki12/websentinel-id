import React, { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import {
  Check,
  Copy,
  ExternalLink,
  FilePlus2,
  Maximize2,
  Network,
  RotateCcw,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { apiFetch } from "@/api/client";
import type {
  ClusterDetailResponse,
  ClusterSummaryRow,
  DomainRow,
  EntityRow,
  UserRole,
} from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  NoticeBanner,
  PageHeader,
  ScoreMeter,
  SegmentedControl,
  StatusDot,
  VerdictTag,
} from "@/components/ui/primitives";
import { useTheme } from "@/lib/theme";
import { categoryLabel, cn, statusLabel, statusTone } from "@/lib/utils";

type GraphLayoutMode = "structured" | "radial" | "cose";

function entityKindLabel(kind: string): string {
  switch (kind) {
    case "ewallet":
      return "E-Wallet";
    case "bank_account":
      return "Rekening Bank";
    case "crypto_address":
      return "Dompet Kripto";
    case "qris":
      return "QRIS";
    case "whatsapp":
      return "WhatsApp";
    case "telegram":
      return "Telegram";
    case "phone":
      return "Telepon";
    case "analytics_id":
      return "Analytics";
    case "email":
      return "Email";
    case "ip":
      return "IP Address";
    case "nameserver":
      return "Nameserver";
    default:
      return kind;
  }
}

function shortenValue(val: string, max = 26): string {
  if (val.length <= max) return val;
  return `${val.slice(0, max - 11)}...${val.slice(-8)}`;
}

function shortenHost(host: string, max = 28): string {
  if (host.length <= max) return host;
  return `${host.slice(0, max - 3)}...`;
}

function readCssToken(name: string, fallback: string): string {
  if (typeof window === "undefined") return fallback;
  const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return val || fallback;
}

type SelectedGraphNode =
  | { kind: "domain"; domain: DomainRow; linkedEntityCount: number }
  | { kind: "entity"; entity: EntityRow; linkedDomainHosts: string[] };

function buildBipartitePositions(
  domains: DomainRow[],
  entities: EntityRow[],
  edges: { domain_id: number; entity_id: number }[],
): Record<string, { x: number; y: number }> {
  const positions: Record<string, { x: number; y: number }> = {};

  const domainIdxById = new Map<number, number>();
  const sortedDomainsInitial = [...domains].sort(
    (a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0) || a.id - b.id,
  );
  sortedDomainsInitial.forEach((d, i) => domainIdxById.set(d.id, i));

  // Group entities by strength (payments/wallets first -> contacts -> infra) and minimize crossings
  const entitiesById = new Map(entities.map((e) => [e.id, e]));
  const domainsByEntity = new Map<number, number[]>();
  const entitiesByDomain = new Map<number, number[]>();
  for (const ed of edges) {
    if (!entitiesById.has(ed.entity_id)) continue;
    const dList = domainsByEntity.get(ed.entity_id) ?? [];
    dList.push(ed.domain_id);
    domainsByEntity.set(ed.entity_id, dList);

    const eList = entitiesByDomain.get(ed.domain_id) ?? [];
    eList.push(ed.entity_id);
    entitiesByDomain.set(ed.domain_id, eList);
  }

  const sortedEntities = [...entities].sort((a, b) => {
    if (b.strength !== a.strength) return b.strength - a.strength;
    const ca = domainsByEntity.get(a.id)?.length ?? 0;
    const cb = domainsByEntity.get(b.id)?.length ?? 0;
    if (cb !== ca) return cb - ca;
    const avgA =
      ca > 0
        ? (domainsByEntity.get(a.id) ?? []).reduce((s, did) => s + (domainIdxById.get(did) ?? 0), 0) / ca
        : 0;
    const avgB =
      cb > 0
        ? (domainsByEntity.get(b.id) ?? []).reduce((s, did) => s + (domainIdxById.get(did) ?? 0), 0) / cb
        : 0;
    return avgA - avgB;
  });

  const entityIdxById = new Map<number, number>();
  sortedEntities.forEach((e, i) => entityIdxById.set(e.id, i));

  // Re-order domains by barycenter of their connected entities so edges flow cleanly
  const sortedDomains = [...sortedDomainsInitial].sort((a, b) => {
    const ea = entitiesByDomain.get(a.id) ?? [];
    const eb = entitiesByDomain.get(b.id) ?? [];
    const avgA =
      ea.length > 0
        ? ea.reduce((s, eid) => s + (entityIdxById.get(eid) ?? 0), 0) / ea.length
        : 999;
    const avgB =
      eb.length > 0
        ? eb.reduce((s, eid) => s + (entityIdxById.get(eid) ?? 0), 0) / eb.length
        : 999;
    if (Math.abs(avgA - avgB) > 0.05) return avgA - avgB;
    return (b.risk_score ?? 0) - (a.risk_score ?? 0);
  });

  const entityGap = 76;
  const domainGap = 68;
  const xSpan = Math.max(240, Math.min(340, 220 + Math.max(sortedDomains.length, sortedEntities.length) * 10));

  const entTotalH = Math.max(0, (sortedEntities.length - 1) * entityGap);
  sortedEntities.forEach((e, i) => {
    positions[`e-${e.id}`] = {
      x: -xSpan,
      y: -entTotalH / 2 + i * entityGap,
    };
  });

  const domTotalH = Math.max(0, (sortedDomains.length - 1) * domainGap);
  sortedDomains.forEach((d, i) => {
    positions[`d-${d.id}`] = {
      x: xSpan,
      y: -domTotalH / 2 + i * domainGap,
    };
  });

  return positions;
}

function buildRadialPositions(
  domains: DomainRow[],
  entities: EntityRow[],
  edges: { domain_id: number; entity_id: number }[],
): Record<string, { x: number; y: number }> {
  const positions: Record<string, { x: number; y: number }> = {};
  const edgeCountByEntity = new Map<number, number>();
  for (const ed of edges) {
    edgeCountByEntity.set(ed.entity_id, (edgeCountByEntity.get(ed.entity_id) ?? 0) + 1);
  }

  // Put top hub entities (strength >= 1 and shared across >=2 domains) in the center
  const hubs = entities
    .filter((e) => (edgeCountByEntity.get(e.id) ?? 0) >= 2 && e.strength >= 1)
    .sort((a, b) => b.strength - a.strength || (edgeCountByEntity.get(b.id) ?? 0) - (edgeCountByEntity.get(a.id) ?? 0));
  const hubIds = new Set(hubs.map((h) => h.id));
  const outerEntities = entities.filter((e) => !hubIds.has(e.id));

  if (hubs.length === 1) {
    positions[`e-${hubs[0].id}`] = { x: 0, y: 0 };
  } else if (hubs.length > 1) {
    const hubRadius = Math.max(85, hubs.length * 36);
    hubs.forEach((h, i) => {
      const angle = (2 * Math.PI * i) / hubs.length - Math.PI / 2;
      positions[`e-${h.id}`] = {
        x: Math.cos(angle) * hubRadius,
        y: Math.sin(angle) * hubRadius,
      };
    });
  }

  const outerNodes: { id: string }[] = [
    ...domains.map((d) => ({ id: `d-${d.id}` })),
    ...outerEntities.map((e) => ({ id: `e-${e.id}` })),
  ];
  const outerRadius = Math.max(230, (outerNodes.length * 145) / (2 * Math.PI));
  outerNodes.forEach((node, i) => {
    const angle = (2 * Math.PI * i) / Math.max(1, outerNodes.length) - Math.PI / 2;
    positions[node.id] = {
      x: Math.cos(angle) * outerRadius,
      y: Math.sin(angle) * outerRadius,
    };
  });

  return positions;
}

function ClusterGraph({ detail }: { detail: ClusterDetailResponse }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const { theme } = useTheme();

  const [layoutMode, setLayoutMode] = useState<GraphLayoutMode>("structured");
  const [sharedOnly, setSharedOnly] = useState(true);
  const [showInfra, setShowInfra] = useState(false);
  const [selectedNode, setSelectedNode] = useState<SelectedGraphNode | null>(null);
  const [copiedVal, setCopiedVal] = useState(false);

  // Reset node selection when switching clusters
  useEffect(() => {
    setSelectedNode(null);
    setCopiedVal(false);
  }, [detail.summary.id]);

  // Compute cluster-local degree for each entity so we know which ones actually bridge domains
  const clusterDegreeByEntity = useMemo(() => {
    const map = new Map<number, Set<number>>();
    for (const edge of detail.edges) {
      const set = map.get(edge.entity_id) ?? new Set<number>();
      set.add(edge.domain_id);
      map.set(edge.entity_id, set);
    }
    return map;
  }, [detail.edges]);

  const infraCount = useMemo(
    () => detail.entities.filter((e) => e.strength === 0).length,
    [detail.entities],
  );
  const hasNonInfra = useMemo(
    () => detail.entities.some((e) => e.strength >= 1),
    [detail.entities],
  );
  const hasSharedEntities = useMemo(
    () =>
      detail.entities.some((e) => (clusterDegreeByEntity.get(e.id)?.size ?? 0) >= 2),
    [detail.entities, clusterDegreeByEntity],
  );

  const visibleEntities = useMemo(() => {
    let list = detail.entities;
    if (!showInfra && hasNonInfra) {
      list = list.filter((e) => e.strength >= 1);
    }
    if (sharedOnly && hasSharedEntities) {
      const onlyShared = list.filter((e) => (clusterDegreeByEntity.get(e.id)?.size ?? 0) >= 2);
      if (onlyShared.length > 0) {
        list = onlyShared;
      }
    }
    return list;
  }, [detail.entities, showInfra, hasNonInfra, sharedOnly, hasSharedEntities, clusterDegreeByEntity]);

  const visibleEntityIds = useMemo(
    () => new Set(visibleEntities.map((e) => e.id)),
    [visibleEntities],
  );

  const visibleEdges = useMemo(
    () => detail.edges.filter((edge) => visibleEntityIds.has(edge.entity_id)),
    [detail.edges, visibleEntityIds],
  );

  useEffect(() => {
    if (!containerRef.current) return;

    const palette = {
      ink: readCssToken("--ink", theme === "light" ? "#141518" : "#ECEDEF"),
      ink2: readCssToken("--ink-2", theme === "light" ? "#4B4F58" : "#A1A5AD"),
      panel: readCssToken("--panel", theme === "light" ? "#FFFFFF" : "#131417"),
      panelRaised: readCssToken("--panel-raised", theme === "light" ? "#EFEFEC" : "#191B1F"),
      lineStrong: readCssToken("--line-strong", theme === "light" ? "#C8CAC4" : "#34373D"),
      brand: readCssToken("--brand", theme === "light" ? "#3B5BDB" : "#7C9CFF"),
      likely: readCssToken("--v-likely", theme === "light" ? "#C92A2A" : "#F06A6A"),
      suspected: readCssToken("--v-suspected", theme === "light" ? "#B45309" : "#E5A94C"),
      clear: readCssToken("--v-clear", theme === "light" ? "#18794E" : "#4EC48E"),
      info: readCssToken("--v-info", theme === "light" ? "#3B5BDB" : "#7C9CFF"),
    };

    const elements: cytoscape.ElementDefinition[] = [];
    const domainMap = new Map(detail.domains.map((d) => [d.id, d]));
    const entityMap = new Map(visibleEntities.map((e) => [e.id, e]));

    for (const d of detail.domains) {
      const riskBorder =
        d.status === "confirmed" || d.status === "resolved"
          ? palette.clear
          : (d.risk_score ?? 0) >= 85
            ? palette.likely
            : (d.risk_score ?? 0) >= 60
              ? palette.suspected
              : palette.brand;
      const scoreText = d.risk_score !== null && d.risk_score !== undefined ? `${d.risk_score}/100` : "-";
      elements.push({
        data: {
          id: `d-${d.id}`,
          rawId: d.id,
          label: `${shortenHost(d.host_display)}\nSkor ${scoreText} · ${statusLabel(d.status)}`,
          nodeType: "domain",
          borderColor: riskBorder,
        },
      });
    }

    for (const e of visibleEntities) {
      const deg = clusterDegreeByEntity.get(e.id)?.size ?? e.domain_count;
      const kindLbl = entityKindLabel(e.kind).toUpperCase();
      const header = e.provider ? `${kindLbl} · ${e.provider}` : kindLbl;
      const nodeType = e.strength === 2 ? "payment" : e.strength === 1 ? "contact" : "infra";
      elements.push({
        data: {
          id: `e-${e.id}`,
          rawId: e.id,
          label: `${header}\n${shortenValue(e.value)} (${deg} situs)`,
          nodeType,
        },
      });
    }

    for (const edge of visibleEdges) {
      const ent = entityMap.get(edge.entity_id);
      const edgeType = ent?.strength === 2 ? "payment" : ent?.strength === 1 ? "contact" : "infra";
      elements.push({
        data: {
          id: `edge-${edge.domain_id}-${edge.entity_id}`,
          source: `d-${edge.domain_id}`,
          target: `e-${edge.entity_id}`,
          edgeType,
        },
      });
    }

    const presetPositions =
      layoutMode === "structured"
        ? buildBipartitePositions(detail.domains, visibleEntities, visibleEdges)
        : layoutMode === "radial"
          ? buildRadialPositions(detail.domains, visibleEntities, visibleEdges)
          : undefined;

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      minZoom: 0.35,
      maxZoom: 2.2,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: 'node[nodeType="domain"]',
          style: {
            shape: "round-rectangle",
            "background-color": palette.panel,
            "border-width": 1.75,
            "border-color": "data(borderColor)",
            color: palette.ink,
            label: "data(label)",
            "font-size": 10.5,
            "font-family": "Geist Mono Variable, ui-monospace, monospace",
            "text-valign": "center",
            "text-halign": "center",
            "text-wrap": "wrap",
            "text-max-width": "220px",
            "line-height": 1.35,
            width: 242,
            height: 48,
            padding: "8px",
          },
        },
        {
          selector: 'node[nodeType="payment"]',
          style: {
            shape: "round-rectangle",
            "background-color": theme === "light" ? "#FFF5F5" : "#251619",
            "border-width": 2,
            "border-color": palette.likely,
            color: palette.ink,
            label: "data(label)",
            "font-size": 10.5,
            "font-weight": 600,
            "font-family": "Geist Mono Variable, ui-monospace, monospace",
            "text-valign": "center",
            "text-halign": "center",
            "text-wrap": "wrap",
            "text-max-width": "230px",
            "line-height": 1.35,
            width: 254,
            height: 52,
            padding: "8px",
          },
        },
        {
          selector: 'node[nodeType="contact"]',
          style: {
            shape: "round-rectangle",
            "background-color": theme === "light" ? "#F2FBF7" : "#13221C",
            "border-width": 1.5,
            "border-color": palette.clear,
            color: palette.ink,
            label: "data(label)",
            "font-size": 10,
            "font-family": "Geist Mono Variable, ui-monospace, monospace",
            "text-valign": "center",
            "text-halign": "center",
            "text-wrap": "wrap",
            "text-max-width": "230px",
            "line-height": 1.35,
            width: 254,
            height: 48,
            padding: "8px",
          },
        },
        {
          selector: 'node[nodeType="infra"]',
          style: {
            shape: "round-rectangle",
            "background-color": palette.panelRaised,
            "border-width": 1,
            "border-style": "dashed",
            "border-color": palette.lineStrong,
            color: palette.ink2,
            label: "data(label)",
            "font-size": 9.5,
            "font-family": "Geist Mono Variable, ui-monospace, monospace",
            "text-valign": "center",
            "text-halign": "center",
            "text-wrap": "wrap",
            "text-max-width": "210px",
            "line-height": 1.3,
            width: 230,
            height: 44,
            padding: "6px",
          },
        },
        {
          selector: 'edge[edgeType="payment"]',
          style: {
            width: 2.2,
            "line-color": palette.likely,
            "line-opacity": 0.68,
            "curve-style": layoutMode === "structured" ? "unbundled-bezier" : "bezier",
            "control-point-distances": layoutMode === "structured" ? [0] : undefined,
            "control-point-weights": layoutMode === "structured" ? [0.5] : undefined,
          },
        },
        {
          selector: 'edge[edgeType="contact"]',
          style: {
            width: 1.4,
            "line-color": palette.clear,
            "line-opacity": 0.52,
            "curve-style": "bezier",
          },
        },
        {
          selector: 'edge[edgeType="infra"]',
          style: {
            width: 1,
            "line-style": "dashed",
            "line-color": palette.lineStrong,
            "line-opacity": 0.45,
            "curve-style": "bezier",
          },
        },
        {
          selector: ".dimmed",
          style: {
            opacity: 0.16,
          },
        },
        {
          selector: "edge.highlighted",
          style: {
            "line-opacity": 1,
            width: 2.8,
            "z-index": 20,
          },
        },
        {
          selector: "node.highlighted",
          style: {
            opacity: 1,
            "z-index": 20,
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 3,
          },
        },
      ],
      layout:
        layoutMode === "cose"
          ? {
              name: "cose",
              animate: false,
              padding: 36,
              nodeRepulsion: () => 22000,
              idealEdgeLength: () => 160,
              edgeElasticity: () => 80,
              gravity: 0.3,
            }
          : {
              name: "preset",
              positions: presetPositions,
              padding: 34,
            },
    });

    const applyHighlight = (target: cytoscape.NodeSingular | null) => {
      cy.elements().removeClass("dimmed highlighted");
      if (!target) return;
      const neighborhood = target.closedNeighborhood();
      cy.elements().not(neighborhood).addClass("dimmed");
      neighborhood.addClass("highlighted");
    };

    cy.on("mouseover", "node", (evt) => {
      if (cy.$("node:selected").length === 0) {
        applyHighlight(evt.target);
      }
      if (containerRef.current) containerRef.current.style.cursor = "pointer";
    });

    cy.on("mouseout", "node", () => {
      if (cy.$("node:selected").length === 0) {
        applyHighlight(null);
      }
      if (containerRef.current) containerRef.current.style.cursor = "grab";
    });

    cy.on("tap", "node", (evt) => {
      const node = evt.target as cytoscape.NodeSingular;
      applyHighlight(node);
      const idStr = node.id();
      const rawId = Number(node.data("rawId"));
      if (idStr.startsWith("d-")) {
        const dom = domainMap.get(rawId);
        if (dom) {
          const linkedEntityCount = visibleEdges.filter((ed) => ed.domain_id === dom.id).length;
          setSelectedNode({ kind: "domain", domain: dom, linkedEntityCount });
          setCopiedVal(false);
        }
      } else if (idStr.startsWith("e-")) {
        const ent = entityMap.get(rawId);
        if (ent) {
          const domHosts = visibleEdges
            .filter((ed) => ed.entity_id === ent.id)
            .map((ed) => domainMap.get(ed.domain_id)?.host_display)
            .filter((h): h is string => Boolean(h));
          setSelectedNode({ kind: "entity", entity: ent, linkedDomainHosts: domHosts });
          setCopiedVal(false);
        }
      }
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        applyHighlight(null);
        setSelectedNode(null);
      }
    });

    cy.fit(undefined, 32);
    cyRef.current = cy;

    return () => {
      cyRef.current = null;
      cy.destroy();
    };
  }, [detail, visibleEntities, visibleEdges, layoutMode, theme, clusterDegreeByEntity]);

  const handleZoom = (factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    const nextZoom = Math.max(0.35, Math.min(2.2, cy.zoom() * factor));
    cy.zoom({
      level: nextZoom,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };

  const handleFit = () => {
    cyRef.current?.fit(undefined, 32);
  };

  const handleReset = () => {
    setSelectedNode(null);
    cyRef.current?.elements().removeClass("dimmed highlighted");
    cyRef.current?.$(":selected").unselect();
    cyRef.current?.fit(undefined, 32);
  };

  return (
    <div>
      {/* Toolbar */}
      <div className="px-4 py-2.5 border-b border-line bg-panel-subtle flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <SegmentedControl
            size="sm"
            value={layoutMode}
            onChange={setLayoutMode}
            ariaLabel="Mode tata letak diagram klaster"
            options={[
              { value: "structured", label: "Terstruktur" },
              { value: "radial", label: "Radial" },
              { value: "cose", label: "Jejaring" },
            ]}
          />

          {hasSharedEntities && (
            <button
              type="button"
              onClick={() => setSharedOnly((v) => !v)}
              className={cn(
                "h-7 px-2.5 rounded-[6px] border text-[11.5px] font-medium transition-colors cursor-pointer",
                sharedOnly
                  ? "border-brand-border bg-brand-soft text-brand"
                  : "border-line bg-panel text-ink-2 hover:text-ink",
              )}
              title="Tampilkan hanya entitas yang menghubungkan minimal 2 domain dalam klaster"
            >
              {sharedOnly ? "Hanya penghubung" : "Semua entitas"}
            </button>
          )}

          {infraCount > 0 && hasNonInfra && (
            <button
              type="button"
              onClick={() => setShowInfra((v) => !v)}
              className={cn(
                "h-7 px-2.5 rounded-[6px] border text-[11.5px] font-medium font-mono transition-colors cursor-pointer",
                showInfra
                  ? "border-line-strong bg-panel-raised text-ink"
                  : "border-line bg-panel text-ink-3 hover:text-ink",
              )}
            >
              IP/NS ({infraCount})
            </button>
          )}
        </div>

        <div className="flex items-center gap-1">
          <Button variant="outline" size="sm" onClick={() => handleZoom(1.2)} title="Perbesar">
            <ZoomIn className="w-3.5 h-3.5" />
          </Button>
          <Button variant="outline" size="sm" onClick={() => handleZoom(0.83)} title="Perkecil">
            <ZoomOut className="w-3.5 h-3.5" />
          </Button>
          <Button variant="outline" size="sm" onClick={handleFit} title="Paskan ke layar">
            <Maximize2 className="w-3.5 h-3.5" />
          </Button>
          <Button variant="outline" size="sm" onClick={handleReset} title="Reset pilihan">
            <RotateCcw className="w-3.5 h-3.5" />
          </Button>
        </div>
      </div>

      {/* Interactive Graph Canvas with Subtle Architectural Dot Grid */}
      <div
        className="relative w-full h-[500px] bg-canvas"
        style={{
          backgroundImage: "radial-gradient(circle, var(--line) 1px, transparent 1px)",
          backgroundSize: "20px 20px",
        }}
      >
        <div
          ref={containerRef}
          aria-label={`Graf relasi klaster ${detail.summary.id}`}
          className="h-full w-full cursor-grab active:cursor-grabbing"
        />
        <div className="pointer-events-none absolute bottom-2.5 left-3 px-2.5 py-1 rounded-[4px] border border-line bg-panel/90 text-[11px] font-mono text-ink-3">
          Klik node untuk inspeksi · Scroll untuk zoom · Seret kanvas untuk geser
        </div>
      </div>

      {/* Node Inspector Strip */}
      {selectedNode && (
        <div className="px-4 py-3 border-t border-line bg-panel-subtle flex flex-wrap items-center justify-between gap-3">
          {selectedNode.kind === "domain" ? (
            <>
              <div className="flex flex-wrap items-center gap-3 min-w-0">
                <VerdictTag variant="info">DOMAIN</VerdictTag>
                <span className="font-mono text-xs font-semibold text-ink truncate">
                  {selectedNode.domain.host_display}
                </span>
                <ScoreMeter score={selectedNode.domain.risk_score} showDenominator />
                <StatusDot
                  tone={statusTone(selectedNode.domain.status)}
                  label={statusLabel(selectedNode.domain.status)}
                />
                <span className="text-xs text-ink-3 font-mono">
                  {selectedNode.linkedEntityCount} entitas tampil
                </span>
              </div>
              <Link
                to={`/domains/${selectedNode.domain.id}`}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-brand hover:underline shrink-0"
              >
                <span>Buka detail kasus</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </Link>
            </>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                <VerdictTag
                  variant={selectedNode.entity.strength === 2 ? "likely" : selectedNode.entity.strength === 1 ? "verified" : "neutral"}
                >
                  {entityKindLabel(selectedNode.entity.kind)}
                  {selectedNode.entity.provider ? ` · ${selectedNode.entity.provider}` : ""}
                </VerdictTag>
                <span className="font-mono text-xs font-semibold text-ink break-all">
                  {selectedNode.entity.value}
                </span>
                <span className="text-xs text-ink-3 font-mono">
                  menghubungkan {selectedNode.linkedDomainHosts.length} domain di klaster ini
                </span>
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  navigator.clipboard?.writeText(selectedNode.entity.value);
                  setCopiedVal(true);
                  setTimeout(() => setCopiedVal(false), 1800);
                }}
              >
                {copiedVal ? <Check className="w-3.5 h-3.5 text-v-clear" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedVal ? "Tersalin" : "Salin nilai"}</span>
              </Button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export function ClustersPage({ userRole }: { userRole: UserRole }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const initial = Number(searchParams.get("selected")) || null;
  const [selectedId, setSelectedId] = useState<number | null>(initial);
  const [msg, setMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);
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

  const sharedEntitiesSorted = useMemo(() => {
    const data = detailQ.data;
    if (!data) return [];
    const deg = new Map<number, number>();
    for (const edge of data.edges) {
      deg.set(edge.entity_id, (deg.get(edge.entity_id) ?? 0) + 1);
    }
    return [...data.entities]
      .map((ent) => ({ ent, clusterDomains: deg.get(ent.id) ?? 0 }))
      .sort(
        (a, b) =>
          b.ent.strength - a.ent.strength ||
          b.clusterDomains - a.clusterDomains ||
          b.ent.domain_count - a.ent.domain_count,
      );
  }, [detailQ.data]);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={`JEJARING INFRASTRUKTUR · ${clusters.length} KLASTER`}
        title="Klasterisasi jaringan & jejak dana"
        description="Domain berkategori sama yang berbagi minimal 1 rekening, e-wallet, dompet kripto, atau 2 kontak/analytics digabung otomatis menjadi satu klaster."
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
          message="Klaster terbentuk otomatis saat dua atau lebih domain diduga ilegal menampilkan rekening bank, e-wallet, dompet kripto, atau kontak publik yang sama."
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

          {/* Right Graph + Entities + Member Table */}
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
                      <p className="eyebrow flex items-center gap-1.5">
                        <Network className="w-3.5 h-3.5 text-brand" />
                        <span>GRAF RELASI · KLASTER #{detailQ.data.summary.id}</span>
                      </p>
                      <div className="flex flex-wrap items-center gap-3.5 mt-1 text-xs text-ink-2">
                        <StatusDot tone="info" label={`Domain (${detailQ.data.domains.length})`} />
                        <StatusDot tone="likely" label="Rekening / e-wallet / kripto" />
                        <StatusDot tone="clear" label="Kontak / analytics" />
                        <StatusDot tone="neutral" label="Infra (IP / NS)" />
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

                {/* Shared Entities & Wallet Trail Table */}
                <section className="surface-panel overflow-hidden">
                  <div className="px-4 py-3 border-b border-line flex items-center justify-between">
                    <span className="eyebrow">
                      ENTITAS &amp; JEJAK PEMBAYARAN ({sharedEntitiesSorted.length})
                    </span>
                    <span className="text-[11px] font-mono text-ink-3">
                      Diurutkan berdasarkan kekuatan klaster
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-line bg-panel-subtle text-ink-3">
                          <th className="py-2 pl-4 pr-3 font-medium">Jenis</th>
                          <th className="py-2 px-3 font-medium">Penyedia</th>
                          <th className="py-2 px-3 font-medium">Identifier</th>
                          <th className="py-2 px-3 font-medium">Peran</th>
                          <th className="py-2 px-3 font-medium text-right">Di klaster</th>
                          <th className="py-2 pl-3 pr-4 font-medium text-right">Salin</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-line">
                        {sharedEntitiesSorted.map(({ ent, clusterDomains }) => (
                          <tr key={ent.id} className="h-9 hover:bg-panel-raised/60">
                            <td className="py-2 pl-4 pr-3 whitespace-nowrap">
                              <VerdictTag
                                variant={
                                  ent.strength === 2
                                    ? "likely"
                                    : ent.strength === 1
                                      ? "verified"
                                      : "neutral"
                                }
                              >
                                {entityKindLabel(ent.kind)}
                              </VerdictTag>
                            </td>
                            <td className="py-2 px-3 text-ink font-medium whitespace-nowrap">
                              {ent.provider || "-"}
                            </td>
                            <td className="py-2 px-3 font-mono font-medium text-brand break-all">
                              {ent.value}
                            </td>
                            <td className="py-2 px-3 text-ink-2 whitespace-nowrap">
                              {ent.strength === 2
                                ? "Kuat (klaster)"
                                : ent.strength === 1
                                  ? "Menengah"
                                  : "Lemah"}
                            </td>
                            <td className="py-2 px-3 font-mono tabular-nums text-right text-ink">
                              {clusterDomains} situs
                            </td>
                            <td className="py-2 pl-3 pr-4 text-right">
                              <button
                                type="button"
                                onClick={() => {
                                  navigator.clipboard?.writeText(ent.value);
                                  setCopiedId(ent.id);
                                  setTimeout(() => setCopiedId(null), 1600);
                                }}
                                className="inline-flex items-center justify-center w-6 h-6 rounded-[4px] border border-line hover:bg-panel-raised text-ink-2 hover:text-ink cursor-pointer"
                                title="Salin identifier"
                              >
                                {copiedId === ent.id ? (
                                  <Check className="w-3 h-3 text-v-clear" />
                                ) : (
                                  <Copy className="w-3 h-3" />
                                )}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>

                {/* Member Domains Table */}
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
