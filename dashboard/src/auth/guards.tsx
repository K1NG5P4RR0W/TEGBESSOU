import { Navigate, Outlet, useLocation } from "react-router-dom";
import { Loader2 } from "lucide-react";
import { useAuth } from "./AuthProvider";
import styles from "./guards.module.css";

function FullPageLoader(): JSX.Element {
  return (
    <div className={styles.loader} role="status" aria-live="polite">
      <Loader2 size={22} className={styles.spinner} aria-hidden="true" />
      <span>Vérification de la session…</span>
    </div>
  );
}

export function ProtectedRoute(): JSX.Element {
  const { status } = useAuth();
  const location = useLocation();

  if (status === "checking") {
    return <FullPageLoader />;
  }
  if (status !== "authenticated") {
    return (
      <Navigate to="/login" replace state={{ from: `${location.pathname}${location.search}` }} />
    );
  }
  return <Outlet />;
}

export function PublicOnlyRoute(): JSX.Element {
  const { status } = useAuth();
  if (status === "authenticated") {
    return <Navigate to="/engagements" replace />;
  }
  return <Outlet />;
}
