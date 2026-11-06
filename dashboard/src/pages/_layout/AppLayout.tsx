import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { ChevronDown, CircleUser, LogOut, Moon, Sun } from "lucide-react";
import { useTheme } from "../../design-system/theme";
import { useAuth } from "../../auth/AuthProvider";
import { NAV_ENTRIES } from "../../lib/nav";
import { ROLE_LABELS } from "../../lib/rbac";
import styles from "./AppLayout.module.css";

function pageTitle(pathname: string): string {
  if (pathname.startsWith("/engagements/")) {
    return "Engagement";
  }
  if (pathname.startsWith("/engagements")) {
    return "Engagements";
  }
  if (pathname.startsWith("/cockpit")) {
    return "Cockpit";
  }
  if (pathname.startsWith("/findings")) {
    return "Findings";
  }
  if (pathname.startsWith("/reports")) {
    return "Rapports";
  }
  if (pathname.startsWith("/knowledge")) {
    return "Base de connaissances";
  }
  if (pathname.startsWith("/admin")) {
    return "Administration";
  }
  if (pathname.startsWith("/settings")) {
    return "Paramètres";
  }
  return "TEGBESSOU";
}

export function AppLayout(): JSX.Element {
  const { theme, toggle } = useTheme();
  const { user, logout } = useAuth();
  const location = useLocation();
  const [accountOpen, setAccountOpen] = useState(false);
  const accountRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setAccountOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!accountOpen) {
      return;
    }
    function handlePointer(event: MouseEvent): void {
      if (accountRef.current !== null && !accountRef.current.contains(event.target as Node)) {
        setAccountOpen(false);
      }
    }
    function handleKey(event: KeyboardEvent): void {
      if (event.key === "Escape") {
        setAccountOpen(false);
      }
    }
    document.addEventListener("mousedown", handlePointer);
    document.addEventListener("keydown", handleKey);
    return () => {
      document.removeEventListener("mousedown", handlePointer);
      document.removeEventListener("keydown", handleKey);
    };
  }, [accountOpen]);

  return (
    <div className={styles.app}>
      <aside className={styles.sidebar}>
        <div className={styles.brand}>
          <span className={styles.brandMark} aria-hidden="true">
            T
          </span>
          <span className={styles.brandName}>TEGBESSOU</span>
        </div>
        <nav className={styles.nav} aria-label="Navigation principale">
          {NAV_ENTRIES.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `${styles.navItem} ${isActive ? styles.navItemActive : ""}`
              }
              title={label}
              aria-label={label}
            >
              <Icon size={20} aria-hidden="true" />
              <span className={styles.navLabel}>{label}</span>
            </NavLink>
          ))}
        </nav>
        <p className={styles.sidebarNote}>Socle frontend · contrats réels uniquement</p>
      </aside>

      <div className={styles.main}>
        <header className={styles.topbar}>
          <span className={styles.crumb}>{pageTitle(location.pathname)}</span>
          <div className={styles.actions}>
            <button
              className={styles.iconBtn}
              type="button"
              onClick={toggle}
              aria-label={theme === "dark" ? "Activer le thème clair" : "Activer le thème sombre"}
              title={theme === "dark" ? "Thème clair" : "Thème sombre"}
            >
              {theme === "dark" ? <Sun size={20} /> : <Moon size={20} />}
            </button>

            <div className={styles.account} ref={accountRef}>
              <button
                className={styles.accountButton}
                type="button"
                aria-haspopup="menu"
                aria-expanded={accountOpen}
                onClick={() => setAccountOpen((open) => !open)}
              >
                <CircleUser size={20} aria-hidden="true" />
                <span className={styles.accountRole}>
                  {user !== null ? ROLE_LABELS[user.role] : "Compte"}
                </span>
                <ChevronDown size={14} aria-hidden="true" />
              </button>
              {accountOpen ? (
                <div className={styles.menu} role="menu">
                  <div className={styles.menuHeader}>
                    <span className={styles.menuName}>{user?.email ?? "Opérateur"}</span>
                    <span className={styles.menuMeta}>
                      {user !== null ? `${ROLE_LABELS[user.role]} · ${user.id}` : ""}
                    </span>
                  </div>
                  <button
                    className={styles.menuItem}
                    type="button"
                    role="menuitem"
                    onClick={logout}
                  >
                    <LogOut size={16} aria-hidden="true" />
                    Se déconnecter
                  </button>
                </div>
              ) : null}
            </div>
          </div>
        </header>
        <section className={styles.content}>
          <Outlet />
        </section>
      </div>
    </div>
  );
}
