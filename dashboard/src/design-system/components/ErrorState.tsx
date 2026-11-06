import { AlertTriangle, RotateCw } from "lucide-react";
import { Button } from "./Button";
import styles from "./States.module.css";

interface ErrorStateProps {
  title?: string;
  description?: string;
  onRetry?: () => void;
}

export function ErrorState({
  title = "Impossible de charger les données",
  description,
  onRetry,
}: ErrorStateProps): JSX.Element {
  return (
    <div className={styles.state} role="alert">
      <AlertTriangle size={28} className={styles.errorIcon} aria-hidden="true" />
      <p className={styles.title}>{title}</p>
      {description !== undefined ? <p className={styles.description}>{description}</p> : null}
      {onRetry !== undefined ? (
        <div className={styles.action}>
          <Button variant="secondary" size="sm" onClick={onRetry}>
            <RotateCw size={14} aria-hidden="true" />
            Réessayer
          </Button>
        </div>
      ) : null}
    </div>
  );
}
