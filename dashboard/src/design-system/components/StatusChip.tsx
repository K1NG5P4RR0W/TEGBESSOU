import type { EngagementStatus } from "../../api/types";
import { statusLabel } from "../../lib/format";
import styles from "./StatusChip.module.css";

export function StatusChip({ status }: { status: EngagementStatus }): JSX.Element {
  return (
    <span className={`${styles.chip} ${styles[status]}`}>
      <span className={styles.dot} aria-hidden="true" />
      {statusLabel(status)}
    </span>
  );
}
