import React, { useEffect, useMemo, useRef, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowRight,
  Bell,
  ChevronRight,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Search,
  Sun,
  X,
} from "lucide-react";
import { apiFetch } from "@/api/client";
import type { DashboardOverview, SessionUser } from "@/api/types";
import { BrandIcon, NavIcon, type NavIconName } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import {
  Input,
  Kbd,
  Label,
  NoticeBanner,
  StatusDot,
  Textarea,
} from "@/components/ui/primitives";
import { useTheme } from "@/lib/theme";
import { cn, formatNumberId } from "@/lib/utils";

interface AppShellProps {
  user: SessionUser;
  onLogout: () => void;
  children: React.ReactNode;
}

interface NavItem {
  to: string;
  label: string;
  icon: NavIconName;
  adminOnly?: boolean;
  badgeKey?: "pending_review";
}

const NAV_SECTIONS: NavItem[][] = [
  [
    { to: "/", label: "Meja investigasi", icon: "desk" },
    { to: "/review-queue", label: "Antrean tinjauan", icon: "queue", badgeKey: "pending_review" },
    { to: "/domains", label: "Direktori domain", icon: "domains" },
    { to: "/crawler-logs", label: "Log crawler", icon: "logs" },
  ],
  [
    { to: "/clusters", label: "Klaster jaringan", icon: "clusters" },
    { to: "/reports", label: "Paket laporan", icon: "reports" },
  ],
  [{ to: "/admin", label: "Konsol admin", icon: "admin", adminOnly: true }],
];

function routeBreadcrumb(pathname: string): { parent?: string; title: string } {
  if (pathname === "/") return { title: "Meja investigasi" };
  if (pathname.startsWith("/review-queue")) return { title: "Antrean tinjauan" };
  if (pathname.startsWith("/domains/")) {
    const seg = pathname.split("/")[2] || "";
    return { parent: "Direktori domain", title: `Kasus #${seg}` };
  }
  if (pathname.startsWith("/domains")) return { title: "Direktori domain" };
  if (pathname.startsWith("/crawler-logs")) return { title: "Log crawler" };
  if (pathname.startsWith("/clusters")) return { title: "Klaster jaringan" };
  if (pathname.startsWith("/reports")) return { title: "Paket laporan" };
  if (pathname.startsWith("/admin")) return { title: "Konsol admin" };
  return { title: "WebSentinel ID" };
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "WS";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
}

export function AppShell({ user, onLogout, children }: AppShellProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [submitOpen, setSubmitOpen] = useState(false);
  const [submitUrl, setSubmitUrl] = useState("");
  const [submitNotes, setSubmitNotes] = useState("");
  const [submitFeedback, setSubmitFeedback] = useState<{ kind: "ok" | "err"; msg: string } | null>(
    null,
  );

  const menuTriggerRef = useRef<HTMLButtonElement>(null);
  const cmdInputRef = useRef<HTMLInputElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);
  const location = useLocation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { theme, toggleTheme } = useTheme();

  const overviewQ = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<DashboardOverview>("/api/stats/overview"),
    refetchInterval: 30_000,
  });

  const pendingCount = overviewQ.data?.pending_review ?? 0;
  const confirmedCount = overviewQ.data?.confirmed ?? 0;
  const dlqCount = overviewQ.data?.dlq_open_count ?? 0;
  const alertTotal = pendingCount + dlqCount;
  const canReview = user.role === "admin" || user.role === "reviewer";
  const crumb = routeBreadcrumb(location.pathname);

  useEffect(() => {
    setMobileOpen(false);
    setNotifOpen(false);
  }, [location.pathname, location.search]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdQuery("");
        setCmdOpen((o) => !o);
      } else if (e.key === "Escape") {
        if (cmdOpen) setCmdOpen(false);
        if (notifOpen) setNotifOpen(false);
        if (mobileOpen) {
          setMobileOpen(false);
          menuTriggerRef.current?.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [cmdOpen, mobileOpen, notifOpen]);

  useEffect(() => {
    if (cmdOpen) {
      setTimeout(() => cmdInputRef.current?.focus(), 20);
    }
  }, [cmdOpen]);

  useEffect(() => {
    if (!notifOpen) return;
    const onClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
    };
    document.addEventListener("mousedown", onClickOutside);
    return () => document.removeEventListener("mousedown", onClickOutside);
  }, [notifOpen]);

  const submitMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ domain_id: number; message: string }>("/api/submissions", {
        method: "POST",
        body: JSON.stringify({ url: submitUrl.trim(), notes: submitNotes.trim() || null }),
      }),
    onSuccess: (res) => {
      setSubmitFeedback({ kind: "ok", msg: res.message });
      setSubmitUrl("");
      setSubmitNotes("");
      qc.invalidateQueries({ queryKey: ["domains"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err: Error) => {
      setSubmitFeedback({ kind: "err", msg: err.message });
    },
  });

  const allNavItems = useMemo(
    () => NAV_SECTIONS.flat().filter((i) => !i.adminOnly || user.role === "admin"),
    [user.role],
  );

  const filteredCommands = useMemo(() => {
    const q = cmdQuery.trim().toLowerCase();
    if (!q) return allNavItems;
    return allNavItems.filter(
      (item) => item.label.toLowerCase().includes(q) || item.to.toLowerCase().includes(q),
    );
  }, [allNavItems, cmdQuery]);

  const runCommandSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = cmdQuery.trim();
    setCmdOpen(false);
    if (cleaned) {
      navigate(`/domains?q=${encodeURIComponent(cleaned)}`);
    } else if (filteredCommands[0]) {
      navigate(filteredCommands[0].to);
    }
  };

  const renderNavContent = (isCollapsed: boolean) => (
    <div className="flex-1 overflow-y-auto px-2.5 py-3">
      <nav aria-label="Navigasi utama" className="space-y-4">
        {NAV_SECTIONS.map((section, secIdx) => {
          const visible = section.filter((i) => !i.adminOnly || user.role === "admin");
          if (visible.length === 0) return null;
          return (
            <div key={secIdx} className={cn(secIdx > 0 && "pt-3 border-t border-line")}>
              <ul className="space-y-0.5">
                {visible.map((item) => {
                  const badgeVal =
                    item.badgeKey === "pending_review" && pendingCount > 0 ? pendingCount : 0;
                  return (
                    <li key={item.to}>
                      <NavLink
                        to={item.to}
                        end={item.to === "/"}
                        aria-label={isCollapsed ? item.label : undefined}
                        title={isCollapsed ? item.label : undefined}
                        className={({ isActive }) =>
                          cn(
                            "group relative flex items-center gap-2.5 rounded-[6px] px-2.5 h-8 text-[13px] transition-colors duration-150",
                            isCollapsed ? "justify-center px-0" : "",
                            isActive
                              ? "bg-panel-raised text-ink font-medium"
                              : "text-ink-2 font-normal hover:bg-panel-raised/70 hover:text-ink",
                          )
                        }
                      >
                        {({ isActive }) => (
                          <>
                            {isActive && (
                              <span
                                className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r-full bg-brand"
                                aria-hidden="true"
                              />
                            )}
                            <NavIcon
                              name={item.icon}
                              className={cn(
                                "w-4 h-4 shrink-0 transition-colors",
                                isActive ? "text-ink" : "text-ink-3 group-hover:text-ink-2",
                              )}
                            />
                            {!isCollapsed && <span className="truncate flex-1">{item.label}</span>}
                            {!isCollapsed && badgeVal > 0 && (
                              <span className="font-mono text-[11px] font-medium tabular-nums text-v-likely">
                                {badgeVal > 99 ? "99+" : badgeVal}
                              </span>
                            )}
                            {isCollapsed && badgeVal > 0 && (
                              <span
                                className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-v-likely"
                                aria-hidden="true"
                              />
                            )}
                          </>
                        )}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>
    </div>
  );

  return (
    <div className="min-h-dvh w-full flex bg-canvas text-ink">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:bg-primary-bg focus:text-primary-fg focus:px-3 focus:py-1.5 focus:rounded-[6px] focus:text-xs focus:font-medium"
      >
        Lompat ke konten utama
      </a>

      {/* Solid Hairline Desktop Sidebar (224px / 60px collapsed) */}
      <aside
        className={cn(
          "hidden lg:flex flex-col shrink-0 sticky top-0 h-dvh bg-panel border-r border-line transition-[width] duration-150",
          collapsed ? "w-[60px]" : "w-[224px]",
        )}
      >
        <div
          className={cn(
            "flex items-center h-13 border-b border-line",
            collapsed ? "justify-center px-2" : "justify-between px-3.5 gap-2",
          )}
        >
          <Link
            to="/"
            className="flex items-center gap-2.5 min-w-0"
            aria-label="WebSentinel ID Beranda"
          >
            <BrandIcon className="w-6 h-6 shrink-0" />
            {!collapsed && (
              <div className="flex items-baseline gap-1.5 min-w-0">
                <span className="truncate text-[14px] font-semibold tracking-[-0.015em] text-ink">
                  WebSentinel
                </span>
                <span className="font-mono text-[10px] font-medium text-ink-3 uppercase">ID</span>
              </div>
            )}
          </Link>
          {!collapsed && (
            <button
              type="button"
              onClick={() => setCollapsed(true)}
              aria-expanded={true}
              aria-label="Ciutkan navigasi"
              title="Ciutkan navigasi"
              className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] text-ink-3 hover:bg-panel-raised hover:text-ink cursor-pointer transition-colors"
            >
              <PanelLeftClose className="w-4 h-4" strokeWidth={1.6} />
            </button>
          )}
        </div>

        {collapsed && (
          <div className="flex justify-center pt-2.5">
            <button
              type="button"
              onClick={() => setCollapsed(false)}
              aria-expanded={false}
              aria-label="Perluas navigasi"
              title="Perluas navigasi"
              className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] text-ink-3 hover:bg-panel-raised hover:text-ink cursor-pointer transition-colors"
            >
              <PanelLeftOpen className="w-4 h-4" strokeWidth={1.6} />
            </button>
          </div>
        )}

        {renderNavContent(collapsed)}

        {/* Quiet Footer Action */}
        <div className="p-2.5 border-t border-line space-y-2">
          {canReview && (
            <Button
              variant="secondary"
              className={cn("w-full", collapsed ? "px-0" : "justify-start")}
              onClick={() => {
                setSubmitFeedback(null);
                setSubmitOpen(true);
              }}
              aria-label={collapsed ? "Ajukan URL manual" : undefined}
              title={collapsed ? "Ajukan URL manual" : undefined}
            >
              <Plus className="w-3.5 h-3.5 shrink-0" strokeWidth={1.8} />
              {!collapsed && <span>Ajukan URL</span>}
            </Button>
          )}
        </div>
      </aside>

      {/* Main Fluid Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Flat Sticky Topbar: Breadcrumb + Command Palette + Theme + Operator */}
        <header className="sticky top-0 z-30 h-13 bg-canvas border-b border-line px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-3 min-w-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              ref={menuTriggerRef}
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-expanded={mobileOpen}
              aria-controls="mobile-nav-drawer"
              aria-label="Buka menu navigasi"
              className="lg:hidden inline-flex items-center justify-center shrink-0 h-8 w-8 rounded-[6px] border border-line bg-panel text-ink hover:bg-panel-raised cursor-pointer"
            >
              <Menu className="w-4 h-4" strokeWidth={1.6} />
            </button>

            <Link
              to="/"
              className="lg:hidden flex items-center gap-2 shrink-0"
              aria-label="WebSentinel ID"
            >
              <BrandIcon className="w-6 h-6 shrink-0" />
            </Link>

            {/* Breadcrumb */}
            <nav aria-label="Breadcrumb" className="hidden sm:flex items-center gap-1.5 text-[13px] min-w-0">
              {crumb.parent ? (
                <>
                  <Link to="/domains" className="text-ink-3 hover:text-ink transition-colors truncate">
                    {crumb.parent}
                  </Link>
                  <ChevronRight className="w-3.5 h-3.5 text-ink-3 shrink-0" strokeWidth={1.6} />
                  <span className="font-medium text-ink truncate font-mono text-xs">
                    {crumb.title}
                  </span>
                </>
              ) : (
                <span className="font-medium text-ink truncate">{crumb.title}</span>
              )}
            </nav>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {/* Command Palette Trigger */}
            <button
              type="button"
              onClick={() => {
                setCmdQuery("");
                setCmdOpen(true);
              }}
              aria-label="Buka pencarian dan perintah cepat"
              className="inline-flex items-center justify-between gap-3 h-8 w-40 sm:w-56 md:w-64 rounded-[6px] border border-line bg-panel px-2.5 text-xs text-ink-3 hover:border-line-strong hover:text-ink-2 transition-colors cursor-pointer"
            >
              <span className="inline-flex items-center gap-2 truncate">
                <Search className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                <span className="truncate">Cari domain atau halaman...</span>
              </span>
              <Kbd className="hidden sm:inline-flex">⌘K</Kbd>
            </button>

            {/* Theme Switcher (Light / Dark) */}
            <Button
              variant="ghost"
              size="icon"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Beralih ke tema terang" : "Beralih ke tema gelap"}
              title={theme === "dark" ? "Tema terang" : "Tema gelap"}
            >
              {theme === "dark" ? (
                <Sun className="w-4 h-4" strokeWidth={1.6} />
              ) : (
                <Moon className="w-4 h-4" strokeWidth={1.6} />
              )}
            </Button>

            {/* Operational Status Popover */}
            <div className="relative" ref={notifRef}>
              <Button
                variant="ghost"
                size="icon"
                onClick={() => setNotifOpen((o) => !o)}
                aria-expanded={notifOpen}
                aria-label="Status operasional"
                title="Status operasional"
                className="relative"
              >
                <Bell className="w-4 h-4" strokeWidth={1.6} />
                {alertTotal > 0 && (
                  <span
                    className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-v-likely"
                    aria-hidden="true"
                  />
                )}
              </Button>

              {notifOpen && (
                <div
                  role="dialog"
                  aria-label="Status operasional"
                  className="surface-popover absolute right-0 mt-1.5 w-[280px] sm:w-[300px] p-3 z-50 space-y-2.5"
                >
                  <div className="flex items-center justify-between px-1">
                    <span className="eyebrow">Ringkasan operasional</span>
                    <Link
                      to="/crawler-logs"
                      className="text-[11.5px] font-medium text-brand hover:underline"
                    >
                      Buka log
                    </Link>
                  </div>
                  <div className="divide-y divide-line border-t border-line text-xs">
                    <Link
                      to="/review-queue"
                      className="flex items-center justify-between py-2 px-1 hover:bg-panel-raised/60 rounded-[4px] transition-colors"
                    >
                      <StatusDot
                        tone={pendingCount > 0 ? "likely" : "clear"}
                        label="Menunggu tinjauan"
                      />
                      <span className="font-mono font-medium text-ink tabular-nums">
                        {formatNumberId(pendingCount)}
                      </span>
                    </Link>
                    <Link
                      to="/reports"
                      className="flex items-center justify-between py-2 px-1 hover:bg-panel-raised/60 rounded-[4px] transition-colors"
                    >
                      <StatusDot
                        tone={confirmedCount > 0 ? "info" : "neutral"}
                        label="Siap dilaporkan"
                      />
                      <span className="font-mono font-medium text-ink tabular-nums">
                        {formatNumberId(confirmedCount)}
                      </span>
                    </Link>
                    <Link
                      to="/admin"
                      className="flex items-center justify-between py-2 px-1 hover:bg-panel-raised/60 rounded-[4px] transition-colors"
                    >
                      <StatusDot
                        tone={dlqCount > 0 ? "suspected" : "clear"}
                        label="Dead letter queue"
                      />
                      <span className="font-mono font-medium text-ink tabular-nums">
                        {formatNumberId(dlqCount)}
                      </span>
                    </Link>
                  </div>
                </div>
              )}
            </div>

            {/* Compact Operator Identity */}
            <div className="hidden sm:flex items-center gap-2 pl-2 ml-1 border-l border-line">
              <div
                className="flex h-7 w-7 items-center justify-center rounded-full bg-panel-raised border border-line-strong font-mono text-[11px] font-medium text-ink"
                aria-hidden="true"
                title={`${user.display_name} (${user.role})`}
              >
                {getInitials(user.display_name)}
              </div>
              <Button
                variant="ghost"
                size="icon"
                onClick={() => {
                  onLogout();
                  navigate("/login");
                }}
                aria-label="Keluar dari akun"
                title={`Keluar (${user.display_name})`}
                className="hover:text-v-likely"
              >
                <LogOut className="w-3.5 h-3.5" strokeWidth={1.6} />
              </Button>
            </div>
          </div>
        </header>

        {/* Mobile Drawer */}
        {mobileOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <div
              className="fixed inset-0 backdrop-blur-[2px]"
              style={{ backgroundColor: "var(--overlay-bg)" }}
              aria-hidden="true"
              onClick={() => {
                setMobileOpen(false);
                menuTriggerRef.current?.focus();
              }}
            />
            <div
              id="mobile-nav-drawer"
              role="dialog"
              aria-modal="true"
              aria-label="Menu navigasi"
              className="relative z-10 w-[264px] max-w-[84vw] bg-panel border-r border-line flex flex-col h-full"
            >
              <div className="flex items-center justify-between px-4 h-13 border-b border-line">
                <div className="flex items-center gap-2 font-semibold text-sm text-ink">
                  <BrandIcon className="w-6 h-6" />
                  <span>WebSentinel ID</span>
                </div>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => {
                    setMobileOpen(false);
                    menuTriggerRef.current?.focus();
                  }}
                  aria-label="Tutup menu"
                >
                  <X className="w-4 h-4" />
                </Button>
              </div>

              {renderNavContent(false)}

              <div className="p-3 border-t border-line space-y-2.5">
                {canReview && (
                  <Button
                    variant="default"
                    className="w-full"
                    onClick={() => {
                      setMobileOpen(false);
                      setSubmitFeedback(null);
                      setSubmitOpen(true);
                    }}
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Ajukan URL</span>
                  </Button>
                )}
                <div className="flex items-center justify-between gap-2 pt-1">
                  <div className="min-w-0">
                    <p className="text-xs font-medium truncate text-ink">{user.display_name}</p>
                    <p className="text-[11px] text-ink-3 capitalize">{user.role}</p>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      onLogout();
                      navigate("/login");
                    }}
                  >
                    Keluar
                  </Button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Main Workspace Canvas */}
        <main
          id="main-content"
          className="flex-1 min-w-0 w-full max-w-[1440px] mx-auto px-4 py-6 sm:px-6 lg:px-8 page-enter"
        >
          {children}
        </main>
      </div>

      {/* Command Palette (⌘K / Ctrl+K) */}
      <Dialog open={cmdOpen} onOpenChange={setCmdOpen}>
        <DialogContent
          title="Perintah & pencarian cepat"
          description="Lompat ke halaman, cari domain di direktori, atau jalankan aksi cepat."
          className="max-w-md"
        >
          <form onSubmit={runCommandSearch} className="space-y-3">
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-ink-3 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                strokeWidth={1.6}
              />
              <Input
                ref={cmdInputRef}
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Ketik nama domain atau pilih tujuan..."
                className="pl-8"
              />
            </div>

            {cmdQuery.trim() && (
              <button
                type="submit"
                className="w-full flex items-center justify-between rounded-[6px] border border-brand-border bg-brand-soft px-3 py-2 text-xs text-ink hover:border-brand transition-colors cursor-pointer"
              >
                <span>
                  Cari <strong className="font-mono">{cmdQuery.trim()}</strong> di direktori domain
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-brand shrink-0" />
              </button>
            )}

            <div className="space-y-1">
              <p className="eyebrow px-1">Navigasi</p>
              <ul className="divide-y divide-line border border-line rounded-[6px] overflow-hidden">
                {filteredCommands.map((item) => (
                  <li key={item.to}>
                    <button
                      type="button"
                      onClick={() => {
                        setCmdOpen(false);
                        navigate(item.to);
                      }}
                      className="w-full flex items-center justify-between gap-2 px-3 py-2 text-[13px] text-ink-2 hover:bg-panel-raised hover:text-ink transition-colors cursor-pointer"
                    >
                      <span className="inline-flex items-center gap-2">
                        <NavIcon name={item.icon} className="w-3.5 h-3.5 text-ink-3" />
                        <span>{item.label}</span>
                      </span>
                      <span className="font-mono text-[11px] text-ink-3">{item.to}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="flex items-center justify-between gap-2 pt-1 border-t border-line">
              {canReview ? (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setCmdOpen(false);
                    setSubmitFeedback(null);
                    setSubmitOpen(true);
                  }}
                >
                  <Plus className="w-3.5 h-3.5" />
                  Ajukan URL baru
                </Button>
              ) : (
                <span />
              )}
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  toggleTheme();
                }}
              >
                {theme === "dark" ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
                {theme === "dark" ? "Tema terang" : "Tema gelap"}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* Manual URL Submission Dialog */}
      <Dialog open={submitOpen} onOpenChange={setSubmitOpen}>
        <DialogContent
          title="Ajukan URL kandidat"
          description="URL dinormalisasi, dicek terhadap allowlist, diambil secara pasif (HTTP GET), lalu dianalisis."
        >
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              submitMutation.mutate();
            }}
          >
            <div>
              <Label htmlFor="manual-url-input">URL situs publik</Label>
              <Input
                id="manual-url-input"
                type="url"
                required
                placeholder="https://target-site.example/path/"
                value={submitUrl}
                onChange={(e) => setSubmitUrl(e.target.value)}
              />
              <p className="text-[11.5px] text-ink-3 mt-1.5">
                Sertakan path lengkap bila konten berisiko disisipkan pada subfolder situs teretas.
              </p>
            </div>
            <div>
              <Label htmlFor="manual-url-notes">Catatan analis (opsional)</Label>
              <Textarea
                id="manual-url-notes"
                placeholder="Sumber temuan atau konteks awal..."
                value={submitNotes}
                onChange={(e) => setSubmitNotes(e.target.value)}
              />
            </div>
            {submitFeedback && (
              <NoticeBanner tone={submitFeedback.kind === "err" ? "likely" : "clear"}>
                {submitFeedback.msg}
              </NoticeBanner>
            )}
            <div className="flex justify-end gap-2 pt-1">
              <Button variant="outline" onClick={() => setSubmitOpen(false)}>
                Tutup
              </Button>
              <Button type="submit" variant="default" disabled={submitMutation.isPending}>
                {submitMutation.isPending ? "Mengirim..." : "Masukkan ke antrean"}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
