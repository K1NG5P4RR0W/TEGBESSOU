import { forwardRef, type SelectHTMLAttributes } from "react";
import styles from "./Control.module.css";

interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  invalid?: boolean;
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(
  { invalid = false, className, children, ...rest },
  ref,
) {
  const classes = [styles.control, styles.select, invalid ? styles.invalid : "", className]
    .filter(Boolean)
    .join(" ");
  return (
    <select {...rest} ref={ref} className={classes} aria-invalid={invalid || rest["aria-invalid"]}>
      {children}
    </select>
  );
});
