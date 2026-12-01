import React from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  Clock,
  FileText,
  Flag,
  Globe,
  Inbox,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  PanelLeft,
  Plus,
  Search,
  Settings,
  Sun,
  Terminal,
  X,
} from "lucide-react";

/**
 * WebSentinel ID Bespoke Brand Icon — Notched Forensic Dossier Monogram.
 * Uses CSS variables so it renders crisply on both dark and light themes.
 */
export function BrandIcon({ className = "w-7 h-7" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M12 6H44L58 20V52C58 55.3137 55.3137 58 52 58H12C8.68629 58 6 55.3137 6 52V12C6 8.68629 8.68629 6 12 6Z"
        fill="var(--brand-mark-bg)"
      />
      <path
        d="M12 7H43.5858L57 20.4142V52C57 54.7614 54.7614 57 52 57H12C9.23858 57 7 54.7614 7 52V12C7 9.23858 9.23858 7 12 7Z"
        stroke="var(--brand-mark-border)"
        strokeWidth="2"
      />
      <path
        d="M44 6L58 20H47C45.3431 20 44 18.6569 44 17V6Z"
        fill="var(--brand)"
      />
      <path
        d="M16.5 24L22.5 42L29.5 27.5L36.5 42L42.5 24"
        stroke="var(--brand-mark-ink)"
        strokeWidth="4.2"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />
      <rect x="16.5" y="48" width="16" height="2.8" rx="1.4" fill="var(--brand)" />
      <rect x="36.5" y="48" width="11" height="2.8" rx="1.4" fill="var(--brand-mark-muted)" />
    </svg>
  );
}

/** Backwards-compatible alias for BrandIcon. */
export const ShieldMonogram = BrandIcon;

export type NavIconName =
  | "desk"
  | "queue"
  | "domains"
  | "logs"
  | "clusters"
  | "reports"
  | "admin"
  | "submit"
  | "search"
  | "bell"
  | "collapse"
  | "logout"
  | "menu"
  | "close"
  | "activity"
  | "clock"
  | "check"
  | "flag"
  | "alert"
  | "sun"
  | "moon";

export function NavIcon({
  name,
  className = "w-4 h-4",
}: {
  name: NavIconName;
  className?: string;
}) {
  const props = { className, strokeWidth: 1.6, "aria-hidden": true as const };

  switch (name) {
    case "desk":
      return <LayoutDashboard {...props} />;
    case "queue":
      return <Inbox {...props} />;
    case "domains":
      return <Globe {...props} />;
    case "logs":
      return <Terminal {...props} />;
    case "clusters":
      return <Network {...props} />;
    case "reports":
      return <FileText {...props} />;
    case "admin":
      return <Settings {...props} />;
    case "submit":
      return <Plus {...props} />;
    case "search":
      return <Search {...props} />;
    case "bell":
      return <Bell {...props} />;
    case "collapse":
      return <PanelLeft {...props} />;
    case "logout":
      return <LogOut {...props} />;
    case "menu":
      return <Menu {...props} />;
    case "close":
      return <X {...props} />;
    case "activity":
      return <Activity {...props} />;
    case "clock":
      return <Clock {...props} />;
    case "check":
      return <Check {...props} />;
    case "flag":
      return <Flag {...props} />;
    case "alert":
      return <AlertTriangle {...props} />;
    case "sun":
      return <Sun {...props} />;
    case "moon":
      return <Moon {...props} />;
  }
}
