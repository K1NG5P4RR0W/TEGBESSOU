import { forwardRef, type InputHTMLAttributes } from "react";
import styles from "./Control.module.css";

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { invalid = false, className, ...rest },
  ref,
) {
  const classes = [styles.control, invalid ? styles.invalid : "", className]
    .filter(Boolean)
    .join(" ");
  return (
    <input {...rest} ref={ref} className={classes} aria-invalid={invalid || rest["aria-invalid"]} />
  );
});
