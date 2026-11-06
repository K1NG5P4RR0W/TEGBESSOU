import type { LucideIcon } from "lucide-react";
import { BookOpen, Bug, FileText, Folder, Gauge, Settings, Shield } from "lucide-react";

export interface NavEntry {
  to: string;
  icon: LucideIcon;
  label: string;
}

export const NAV_ENTRIES: NavEntry[] = [
  { to: "/engagements", icon: Folder, label: "Engagements" },
  { to: "/cockpit", icon: Gauge, label: "Cockpit" },
  { to: "/findings", icon: Bug, label: "Findings" },
  { to: "/reports", icon: FileText, label: "Rapports" },
  { to: "/knowledge", icon: BookOpen, label: "Knowledge" },
  { to: "/admin", icon: Shield, label: "Administration" },
  { to: "/settings", icon: Settings, label: "Paramètres" },
];
