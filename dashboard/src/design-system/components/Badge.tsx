import type { ReactNode } from "react";
import styles from "./Badge.module.css";

type BadgeVariant = "neutral" | "accent" | "warning" | "danger" | "success";

interface BadgeProps {
  children: ReactNode;
  variant?: BadgeVariant;
  title?: string;
}

export function Badge({ children, variant = "neutral", title }: BadgeProps): JSX.Element {
  return (
    <span className={`${styles.badge} ${styles[variant]}`} title={title}>
      {children}
    </span>
  );
}
