import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  AlertCircle,
  Crosshair,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  Moon,
  Network,
  ScrollText,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { ApiError } from "../../api/client";
import { useAuth } from "../../auth/AuthProvider";
import { Button } from "../../design-system/components/Button";
import { useTheme } from "../../design-system/theme";
import styles from "./Login.module.css";

interface FieldErrors {
  email?: string;
  password?: string;
  totp?: string;
}

interface Feedback {
  tone: "info" | "error";
  message: string;
}

interface LoginLocationState {
  from?: string;
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateEmail(value: string): string | undefined {
  const trimmed = value.trim();
  if (trimmed === "") {
    return "Saisissez votre adresse e-mail.";
  }
  if (!EMAIL_PATTERN.test(trimmed)) {
    return "Format d'adresse e-mail invalide.";
  }
  return undefined;
}

function validatePassword(value: string): string | undefined {
  if (value === "") {
    return "Saisissez votre mot de passe.";
  }
  return undefined;
}

export function Login(): JSX.Element {
  const { theme, toggle } = useTheme();
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const emailId = useId();
  const passwordId = useId();
  const totpId = useId();
  const emailErrorId = `${emailId}-error`;
  const passwordErrorId = `${passwordId}-error`;
  const totpErrorId = `${totpId}-error`;
  const feedbackId = useId();
  const recoveryId = useId();
  const titleId = useId();

  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showRecovery, setShowRecovery] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (mfaRequired) {
      totpRef.current?.focus();
    }
  }, [mfaRequired]);

  function handleEmailChange(value: string): void {
    setEmail(value);
    if (errors.email !== undefined) {
      setErrors((previous) => ({ ...previous, email: undefined }));
    }
    if (feedback !== null) {
      setFeedback(null);
    }
  }

  function handlePasswordChange(value: string): void {
    setPassword(value);
    if (errors.password !== undefined) {
      setErrors((previous) => ({ ...previous, password: undefined }));
    }
    if (feedback !== null) {
      setFeedback(null);
    }
  }

  function handleTotpChange(value: string): void {
    setTotp(value.replace(/\s/g, ""));
    if (errors.totp !== undefined) {
      setErrors((previous) => ({ ...previous, totp: undefined }));
    }
    if (feedback !== null) {
      setFeedback(null);
    }
  }

  function handleEmailBlur(): void {
    setErrors((previous) => ({ ...previous, email: validateEmail(email) }));
  }

  function handlePasswordBlur(): void {
    setErrors((previous) => ({ ...previous, password: validatePassword(password) }));
  }

  function targetPath(): string {
    const state = location.state as LoginLocationState | null;
    return state?.from !== undefined && state.from !== "" ? state.from : "/engagements";
  }

  function messageForError(error: unknown): string {
    if (error instanceof ApiError) {
      if (error.status === 401) {
        return "Identifiants invalides.";
      }
      if (error.status === 403) {
        return "Accès refusé : privilèges insuffisants.";
      }
      return error.detail;
    }
    return "La connexion a échoué. Vérifiez votre connexion à la gateway puis réessayez.";
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();

    const nextErrors: FieldErrors = {
      email: validateEmail(email),
      password: validatePassword(password),
    };
    if (mfaRequired && totp.trim() === "") {
      nextErrors.totp = "Saisissez le code de vérification à deux facteurs.";
    }
    setErrors(nextErrors);
    setFeedback(null);

    if (nextErrors.email !== undefined) {
      emailRef.current?.focus();
      return;
    }
    if (nextErrors.password !== undefined) {
      passwordRef.current?.focus();
      return;
    }
    if (nextErrors.totp !== undefined) {
      totpRef.current?.focus();
      return;
    }

    setIsSubmitting(true);
    try {
      await login({
        email: email.trim(),
        password,
        ...(mfaRequired ? { totp: totp.trim() } : {}),
      });
      navigate(targetPath(), { replace: true });
    } catch (error: unknown) {
      if (error instanceof ApiError && error.status === 401) {
        const detail = error.detail.toLowerCase();
        if (detail.includes("mfa") || detail.includes("totp")) {
          setMfaRequired(true);
          setFeedback({
            tone: "error",
            message: "Un code de vérification à deux facteurs est requis.",
          });
          return;
        }
      }
      setFeedback({ tone: "error", message: messageForError(error) });
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div className={styles.screen}>
      <section className={styles.brandPanel} aria-label="Présentation de TEGBESSOU">
        <div className={styles.brandHeader}>
          <div className={styles.brandMark} aria-hidden="true">
            <ShieldCheck size={24} />
          </div>
          <div>
            <span className={styles.brandName}>TEGBESSOU</span>
            <span className={styles.brandMeta}>CONSOLE D'OPÉRATEUR</span>
          </div>
        </div>

        <div className={styles.brandContent}>
          <div>
            <h2 className={styles.brandTitle}>Le pilotage reste humain.</h2>
            <p className={styles.brandLead}>
              Reconnaissance, scan et analyse assistés — chaque phase validée par l'opérateur,
              strictement dans un périmètre autorisé.
            </p>
          </div>

          <figure className={styles.mapCard}>
            <figcaption className={styles.mapCaption}>
              <Network size={16} aria-hidden="true" />
              <span>Carte de reconnaissance</span>
              <span className={styles.mapBadge}>SCOPE VALIDÉ</span>
            </figcaption>
            <svg
              className={styles.mapSvg}
              viewBox="0 0 560 360"
              aria-hidden="true"
              focusable="false"
            >
              <rect x="32" y="28" width="496" height="304" rx="8" className={styles.mapScope} />
              <text x="48" y="48" className={styles.mapScopeLabel}>
                PÉRIMÈTRE AUTORISÉ
              </text>

              <line x1="280" y1="110" x2="132" y2="172" className={styles.mapEdge} />
              <line x1="280" y1="110" x2="280" y2="172" className={styles.mapEdgeAccent} />
              <line x1="280" y1="110" x2="432" y2="172" className={styles.mapEdgeHigh} />
              <line x1="280" y1="206" x2="224" y2="268" className={styles.mapEdgeAccent} />
              <line x1="432" y1="206" x2="392" y2="268" className={styles.mapEdgeHigh} />

              <g>
                <rect x="232" y="76" width="96" height="34" rx="6" className={styles.mapNode} />
                <text x="280" y="98" textAnchor="middle" className={styles.mapNodeLabel}>
                  acme.com
                </text>
                <circle cx="320" cy="76" r="3" className={styles.mapDotAccent} />
              </g>

              <g>
                <rect x="76" y="172" width="112" height="34" rx="6" className={styles.mapNode} />
                <text x="132" y="194" textAnchor="middle" className={styles.mapNodeLabel}>
                  www.acme.com
                </text>
              </g>

              <g>
                <rect
                  x="224"
                  y="172"
                  width="112"
                  height="34"
                  rx="6"
                  className={`${styles.mapNode} ${styles.mapNodeAccent}`}
                />
                <text
                  x="280"
                  y="194"
                  textAnchor="middle"
                  className={`${styles.mapNodeLabel} ${styles.mapNodeLabelAccent}`}
                >
                  api.acme.com
                </text>
                <circle cx="328" cy="172" r="3" className={styles.mapDotAccent} />
              </g>

              <g>
                <rect
                  x="372"
                  y="172"
                  width="120"
                  height="34"
                  rx="6"
                  className={`${styles.mapNode} ${styles.mapNodeHigh}`}
                />
                <text x="432" y="194" textAnchor="middle" className={styles.mapNodeLabel}>
                  admin.acme.com
                </text>
                <circle cx="484" cy="172" r="3" className={styles.mapDotHigh} />
              </g>

              <g>
                <rect x="168" y="268" width="112" height="34" rx="6" className={styles.mapNode} />
                <text x="224" y="290" textAnchor="middle" className={styles.mapNodeLabel}>
                  :443 HTTPS
                </text>
                <circle cx="272" cy="268" r="3" className={styles.mapDotLow} />
              </g>

              <g>
                <rect
                  x="336"
                  y="268"
                  width="112"
                  height="34"
                  rx="6"
                  className={`${styles.mapNode} ${styles.mapNodeHigh}`}
                />
                <text x="392" y="290" textAnchor="middle" className={styles.mapNodeLabel}>
                  :22 SSH
                </text>
                <circle cx="440" cy="268" r="3" className={styles.mapDotHigh} />
              </g>
            </svg>
          </figure>

          <ul className={styles.principles}>
            <li className={styles.principle}>
              <ShieldCheck size={16} aria-hidden="true" />
              Autorisation obligatoire
            </li>
            <li className={styles.principle}>
              <Crosshair size={16} aria-hidden="true" />
              Cible dans le périmètre
            </li>
            <li className={styles.principle}>
              <ScrollText size={16} aria-hidden="true" />
              Journal d'audit inviolable
            </li>
          </ul>
        </div>

        <p className={styles.brandFooter}>Accès réservé aux opérateurs autorisés.</p>
      </section>

      <main className={styles.authPanel}>
        <div className={styles.authTopbar}>
          <span className={styles.instanceBadge}>
            <span className={styles.instanceDot} aria-hidden="true" />
            Instance locale
          </span>
          <button
            type="button"
            className={styles.themeButton}
            onClick={toggle}
            aria-label={theme === "dark" ? "Activer le thème clair" : "Activer le thème sombre"}
            title={theme === "dark" ? "Thème clair" : "Thème sombre"}
          >
            {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
          </button>
        </div>

        <div className={styles.authBody}>
          <form
            className={styles.form}
            onSubmit={handleSubmit}
            noValidate
            aria-labelledby={titleId}
            aria-busy={isSubmitting}
          >
            <div className={styles.formHeading}>
              <p className={styles.eyebrow}>Authentification</p>
              <h1 id={titleId} className={styles.title}>
                Connexion
              </h1>
              <p className={styles.subtitle}>Accédez à votre espace de travail TEGBESSOU.</p>
            </div>

            {feedback !== null ? (
              <div
                id={feedbackId}
                className={`${styles.feedback} ${
                  feedback.tone === "error" ? styles.feedbackError : ""
                }`}
                role={feedback.tone === "error" ? "alert" : "status"}
                aria-live="polite"
              >
                {feedback.tone === "error" ? (
                  <AlertCircle size={16} aria-hidden="true" />
                ) : (
                  <Info size={16} aria-hidden="true" />
                )}
                <span>{feedback.message}</span>
              </div>
            ) : null}

            <div className={styles.field}>
              <label className={styles.label} htmlFor={emailId}>
                Adresse e-mail
              </label>
              <div
                className={`${styles.fieldControl} ${
                  errors.email !== undefined ? styles.fieldControlError : ""
                }`}
              >
                <Mail className={styles.fieldIcon} size={18} aria-hidden="true" />
                <input
                  ref={emailRef}
                  id={emailId}
                  name="email"
                  className={styles.input}
                  type="email"
                  inputMode="email"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="operateur@exemple.com"
                  value={email}
                  required
                  aria-invalid={errors.email !== undefined}
                  aria-describedby={errors.email !== undefined ? emailErrorId : undefined}
                  onChange={(event) => handleEmailChange(event.target.value)}
                  onBlur={handleEmailBlur}
                  disabled={isSubmitting}
                />
              </div>
              {errors.email !== undefined ? (
                <p id={emailErrorId} className={styles.error} role="alert">
                  <AlertCircle size={14} aria-hidden="true" />
                  {errors.email}
                </p>
              ) : null}
            </div>

            <div className={styles.field}>
              <div className={styles.labelRow}>
                <label className={styles.label} htmlFor={passwordId}>
                  Mot de passe
                </label>
                <button
                  type="button"
                  className={styles.linkButton}
                  aria-expanded={showRecovery}
                  aria-controls={recoveryId}
                  onClick={() => setShowRecovery((value) => !value)}
                >
                  Mot de passe oublié ?
                </button>
              </div>
              <div
                className={`${styles.fieldControl} ${
                  errors.password !== undefined ? styles.fieldControlError : ""
                }`}
              >
                <Lock className={styles.fieldIcon} size={18} aria-hidden="true" />
                <input
                  ref={passwordRef}
                  id={passwordId}
                  name="password"
                  className={styles.input}
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="Votre mot de passe"
                  value={password}
                  required
                  aria-invalid={errors.password !== undefined}
                  aria-describedby={errors.password !== undefined ? passwordErrorId : undefined}
                  onChange={(event) => handlePasswordChange(event.target.value)}
                  onBlur={handlePasswordBlur}
                  disabled={isSubmitting}
                />
                <button
                  type="button"
                  className={styles.revealButton}
                  onClick={() => setShowPassword((value) => !value)}
                  aria-label={showPassword ? "Masquer le mot de passe" : "Afficher le mot de passe"}
                  aria-pressed={showPassword}
                  title={showPassword ? "Masquer" : "Afficher"}
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
              {errors.password !== undefined ? (
                <p id={passwordErrorId} className={styles.error} role="alert">
                  <AlertCircle size={14} aria-hidden="true" />
                  {errors.password}
                </p>
              ) : null}
              {showRecovery ? (
                <p id={recoveryId} className={styles.recovery}>
                  La réinitialisation est effectuée par un administrateur. Contactez-le pour obtenir
                  un nouveau mot de passe.
                </p>
              ) : null}
            </div>

            {mfaRequired ? (
              <div className={styles.field}>
                <label className={styles.label} htmlFor={totpId}>
                  Code de vérification (MFA)
                </label>
                <div
                  className={`${styles.fieldControl} ${
                    errors.totp !== undefined ? styles.fieldControlError : ""
                  }`}
                >
                  <KeyRound className={styles.fieldIcon} size={18} aria-hidden="true" />
                  <input
                    ref={totpRef}
                    id={totpId}
                    name="totp"
                    className={styles.input}
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="Code à 6 chiffres"
                    value={totp}
                    maxLength={8}
                    aria-invalid={errors.totp !== undefined}
                    aria-describedby={errors.totp !== undefined ? totpErrorId : undefined}
                    onChange={(event) => handleTotpChange(event.target.value)}
                    disabled={isSubmitting}
                  />
                </div>
                {errors.totp !== undefined ? (
                  <p id={totpErrorId} className={styles.error} role="alert">
                    <AlertCircle size={14} aria-hidden="true" />
                    {errors.totp}
                  </p>
                ) : null}
              </div>
            ) : null}

            <div className={styles.submitRow}>
              <Button type="submit" disabled={isSubmitting}>
                {isSubmitting ? (
                  <>
                    <Loader2 className={styles.spinner} size={18} aria-hidden="true" />
                    Connexion…
                  </>
                ) : (
                  "Se connecter"
                )}
              </Button>
            </div>

            <p className={styles.legal}>
              TEGBESSOU ne doit être utilisé que sur des systèmes pour lesquels vous disposez d'une
              autorisation explicite.
            </p>
          </form>
        </div>

        <div className={styles.authFooter}>
          <span className={styles.footerNote}>
            <Lock size={12} aria-hidden="true" />
            Aucune session persistée
          </span>
          <span>TEGBESSOU</span>
        </div>
      </main>
    </div>
  );
}
