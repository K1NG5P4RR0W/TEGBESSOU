import { useId, useState } from "react";
import { ApiError } from "../../api/client";
import type {
  Authorization,
  AuthorizationInput,
  AuthorizationSourceKind,
  Engagement,
  EngagementMode,
} from "../../api/types";
import { useAuth } from "../../auth/AuthProvider";
import { Button } from "../../design-system/components/Button";
import { Field } from "../../design-system/components/Field";
import { Input } from "../../design-system/components/Input";
import { Modal } from "../../design-system/components/Modal";
import { Select } from "../../design-system/components/Select";
import { useCreateEngagement, useUploadAuthorization } from "../../hooks/useEngagements";
import { MODE_LABELS, shortId } from "../../lib/format";
import styles from "./CreateEngagementWizard.module.css";

const MODES = Object.keys(MODE_LABELS) as EngagementMode[];
const STEPS = ["Identité", "Autorisation", "Scope", "Activation"] as const;

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const ALLOWED_MIME_TYPES: readonly string[] = [
  "application/pdf",
  "image/png",
  "image/jpeg",
];
const ALLOWED_EXTENSIONS: readonly string[] = [".pdf", ".png", ".jpg", ".jpeg"];
const FILE_ACCEPT =
  ".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg";

const SOURCE_OPTIONS: { kind: AuthorizationSourceKind; label: string }[] = [
  { kind: "sow", label: "SoW (PDF, PNG, JPG)" },
  { kind: "program_url", label: "Lien de programme" },
  { kind: "program_text", label: "Texte des règles" },
];

const SOURCE_LABELS: Record<AuthorizationSourceKind, string> = {
  sow: "SoW (PDF, PNG, JPG)",
  program_url: "Lien de programme",
  program_text: "Texte des règles",
};

interface CreateEngagementWizardProps {
  open: boolean;
  onClose: () => void;
}

interface CreateEngagementWizardContentProps {
  onClose: () => void;
}

interface FieldErrors {
  name?: string;
  mode?: string;
}

interface AuthErrors {
  file?: string;
  url?: string;
  text?: string;
}

function isValidHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function formatFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} Mo`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} Ko`;
  }
  return `${bytes} octets`;
}

function authorizationErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 400:
        return error.detail !== ""
          ? error.detail
          : "La source d'autorisation est invalide.";
      case 413:
        return "Le fichier dépasse la taille maximale de 10 Mo.";
      case 415:
        return "Format non autorisé (PDF, PNG ou JPG).";
      case 409:
        return "Une autorisation est déjà enregistrée pour cet engagement.";
      case 403:
        return "Votre rôle ne permet pas d'enregistrer une autorisation (lead requis).";
      default:
        return error.detail;
    }
  }
  return "L'enregistrement de l'autorisation a échoué. Vérifiez la connexion à la gateway.";
}

export function CreateEngagementWizard({
  open,
  onClose,
}: CreateEngagementWizardProps): JSX.Element | null {
  if (!open) {
    return null;
  }
  return <CreateEngagementWizardContent onClose={onClose} />;
}

function CreateEngagementWizardContent({
  onClose,
}: CreateEngagementWizardContentProps): JSX.Element {
  const { can } = useAuth();
  const canCreate = can("createEngagement");
  const nameId = useId();
  const modeId = useId();
  const clientId = useId();
  const formId = useId();
  const authFormId = useId();
  const authSourceName = useId();
  const fileId = useId();
  const urlId = useId();
  const textId = useId();
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<Engagement | null>(null);
  const [name, setName] = useState("");
  const [mode, setMode] = useState<EngagementMode>("pentest");
  const [client, setClient] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [closeConfirm, setCloseConfirm] = useState(false);
  const [authSource, setAuthSource] = useState<AuthorizationSourceKind>("sow");
  const [authFile, setAuthFile] = useState<File | null>(null);
  const [authUrl, setAuthUrl] = useState("");
  const [authText, setAuthText] = useState("");
  const [authErrors, setAuthErrors] = useState<AuthErrors>({});
  const [authSubmitError, setAuthSubmitError] = useState<string | null>(null);
  const [authorization, setAuthorization] = useState<Authorization | null>(null);
  const mutation = useCreateEngagement();
  const authMutation = useUploadAuthorization();

  function requestClose(): void {
    const formBlank = name.trim() === "" && client.trim() === "";
    const authBlank =
      authFile === null && authUrl.trim() === "" && authText.trim() === "";
    if (draft === null && formBlank && authBlank) {
      onClose();
      return;
    }
    setCloseConfirm(true);
  }

  async function handleSubmit(): Promise<void> {
    const nextErrors: FieldErrors = {};
    if (name.trim() === "") {
      nextErrors.name = "Le nom de l'engagement est requis.";
    }
    setErrors(nextErrors);
    setSubmitError(null);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    try {
      const created = await mutation.mutateAsync({
        name: name.trim(),
        mode,
        client: client.trim(),
      });
      setDraft(created);
      setStep(1);
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.status === 403) {
          setSubmitError("Votre rôle ne permet pas de créer un engagement (lead requis).");
        } else if (error.status === 422 && error.fieldErrors !== undefined) {
          setErrors({
            name: error.fieldErrors.name?.[0],
            mode: error.fieldErrors.mode?.[0],
          });
          setSubmitError("Certains champs sont invalides.");
        } else {
          setSubmitError(error.detail);
        }
      } else {
        setSubmitError("La création a échoué. Vérifiez la connexion à la gateway.");
      }
    }
  }

  function handleSourceChange(nextSource: AuthorizationSourceKind): void {
    setAuthSource(nextSource);
    setAuthFile(null);
    setAuthUrl("");
    setAuthText("");
    setAuthErrors({});
    setAuthSubmitError(null);
  }

  function clearAuthError(key: keyof AuthErrors): void {
    setAuthErrors((current) => ({
      file: key === "file" ? undefined : current.file,
      url: key === "url" ? undefined : current.url,
      text: key === "text" ? undefined : current.text,
    }));
  }

  function validateAuthorization(): {
    input: AuthorizationInput | null;
    errors: AuthErrors;
  } {
    const nextErrors: AuthErrors = {};
    let input: AuthorizationInput | null = null;

    if (authSource === "sow") {
      if (authFile === null) {
        nextErrors.file = "Le fichier est requis.";
      } else if (
        !ALLOWED_MIME_TYPES.includes(authFile.type) &&
        !ALLOWED_EXTENSIONS.some((extension) =>
          authFile.name.toLowerCase().endsWith(extension),
        )
      ) {
        nextErrors.file = "Format non autorisé (PDF, PNG ou JPG).";
      } else if (authFile.size > MAX_UPLOAD_BYTES) {
        nextErrors.file = "Le fichier dépasse la taille maximale de 10 Mo.";
      } else {
        input = { source_kind: "sow", file: authFile };
      }
    } else if (authSource === "program_url") {
      const value = authUrl.trim();
      if (value === "") {
        nextErrors.url = "Le lien du programme est requis.";
      } else if (!isValidHttpUrl(value)) {
        nextErrors.url = "Le lien doit être une URL http(s) valide.";
      } else {
        input = { source_kind: "program_url", program_url: value };
      }
    } else {
      const value = authText.trim();
      if (value === "") {
        nextErrors.text = "Le texte des règles est requis.";
      } else {
        input = { source_kind: "program_text", rules_text: value };
      }
    }

    return { input, errors: nextErrors };
  }

  async function handleAuthorizationSubmit(): Promise<void> {
    if (draft === null) {
      return;
    }
    const { input, errors: nextErrors } = validateAuthorization();
    setAuthErrors(nextErrors);
    setAuthSubmitError(null);
    if (input === null) {
      return;
    }

    try {
      const result = await authMutation.mutateAsync({
        engagementId: draft.id,
        input,
      });
      setAuthorization(result);
      setStep(2);
    } catch (error) {
      setAuthSubmitError(authorizationErrorMessage(error));
    }
  }

  function renderIdentity(): JSX.Element {
    if (draft !== null) {
      return (
        <section className={styles.recap} aria-label="Récapitulatif du brouillon">
          <p className={styles.recapTitle}>Brouillon créé</p>
          <dl className={styles.recapList}>
            <div>
              <dt>Nom</dt>
              <dd>{draft.name}</dd>
            </div>
            <div>
              <dt>Mode</dt>
              <dd>{MODE_LABELS[draft.mode]}</dd>
            </div>
            <div>
              <dt>Client</dt>
              <dd>{client.trim() !== "" ? client.trim() : "Non renseigné"}</dd>
            </div>
            <div>
              <dt>Identifiant</dt>
              <dd className={styles.recapId}>{shortId(draft.id)}</dd>
            </div>
          </dl>
        </section>
      );
    }

    return (
      <form
        id={formId}
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault();
          void handleSubmit();
        }}
        aria-busy={mutation.isPending}
      >
        {submitError !== null ? (
          <p className={styles.submitError} role="alert">
            {submitError}
          </p>
        ) : null}

        <Field label="Nom" htmlFor={nameId} required error={errors.name}>
          <Input
            id={nameId}
            value={name}
            onChange={(event) => setName(event.target.value)}
            invalid={errors.name !== undefined}
            aria-describedby={errors.name !== undefined ? `${nameId}-error` : undefined}
            autoComplete="off"
            maxLength={200}
          />
        </Field>

        <Field label="Mode" htmlFor={modeId} required error={errors.mode}>
          <Select
            id={modeId}
            value={mode}
            onChange={(event) => setMode(event.target.value as EngagementMode)}
            invalid={errors.mode !== undefined}
            aria-describedby={errors.mode !== undefined ? `${modeId}-error` : undefined}
          >
            {MODES.map((value) => (
              <option key={value} value={value}>
                {MODE_LABELS[value]}
              </option>
            ))}
          </Select>
        </Field>

        <Field label="Client (optionnel)" htmlFor={clientId}>
          <Input
            id={clientId}
            value={client}
            onChange={(event) => setClient(event.target.value)}
            autoComplete="off"
            maxLength={200}
          />
        </Field>
      </form>
    );
  }

  function renderAuthorization(): JSX.Element {
    if (authorization !== null) {
      return (
        <section className={styles.recap} aria-label="Autorisation enregistrée">
          <p className={styles.recapTitle}>Autorisation enregistrée</p>
          <dl className={styles.recapList}>
            <div>
              <dt>Source</dt>
              <dd>{SOURCE_LABELS[authorization.source_kind]}</dd>
            </div>
            <div>
              <dt>Empreinte</dt>
              <dd className={styles.recapHash}>{authorization.content_hash}</dd>
            </div>
            <div>
              <dt>Fichier</dt>
              <dd>{authorization.has_file ? "Oui" : "Non"}</dd>
            </div>
          </dl>
        </section>
      );
    }

    return (
      <form
        id={authFormId}
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault();
          void handleAuthorizationSubmit();
        }}
        aria-busy={authMutation.isPending}
      >
        {authSubmitError !== null ? (
          <p className={styles.submitError} role="alert">
            {authSubmitError}
          </p>
        ) : null}

        <fieldset className={styles.sourceGroup}>
          <legend className={styles.sourceLegend}>Source d'autorisation</legend>
          {SOURCE_OPTIONS.map((option) => (
            <label key={option.kind} className={styles.sourceOption}>
              <input
                type="radio"
                name={authSourceName}
                value={option.kind}
                checked={authSource === option.kind}
                onChange={() => handleSourceChange(option.kind)}
              />
              <span>{option.label}</span>
            </label>
          ))}
        </fieldset>

        {authSource === "sow" ? (
          <Field
            label="Document SoW"
            htmlFor={fileId}
            required
            hint="PDF, PNG ou JPG, 10 Mo maximum."
            error={authErrors.file}
          >
            <Input
              id={fileId}
              type="file"
              accept={FILE_ACCEPT}
              className={styles.fileInput}
              onChange={(event) => {
                setAuthFile(event.target.files?.[0] ?? null);
                clearAuthError("file");
              }}
              invalid={authErrors.file !== undefined}
              aria-describedby={
                authErrors.file !== undefined ? `${fileId}-error` : `${fileId}-hint`
              }
            />
            {authFile !== null ? (
              <p className={styles.fileMeta}>
                <span className={styles.fileName}>{authFile.name}</span>
                <span className={styles.fileSize}>{formatFileSize(authFile.size)}</span>
              </p>
            ) : null}
          </Field>
        ) : authSource === "program_url" ? (
          <Field
            label="Lien du programme"
            htmlFor={urlId}
            required
            error={authErrors.url}
          >
            <Input
              id={urlId}
              type="url"
              value={authUrl}
              onChange={(event) => {
                setAuthUrl(event.target.value);
                clearAuthError("url");
              }}
              placeholder="https://…"
              invalid={authErrors.url !== undefined}
              aria-describedby={
                authErrors.url !== undefined ? `${urlId}-error` : undefined
              }
            />
          </Field>
        ) : (
          <Field
            label="Texte des règles"
            htmlFor={textId}
            required
            error={authErrors.text}
          >
            <textarea
              id={textId}
              className={styles.textarea}
              rows={6}
              value={authText}
              onChange={(event) => {
                setAuthText(event.target.value);
                clearAuthError("text");
              }}
              aria-invalid={authErrors.text !== undefined}
              aria-describedby={
                authErrors.text !== undefined ? `${textId}-error` : undefined
              }
            />
          </Field>
        )}
      </form>
    );
  }

  function renderPanel(): JSX.Element {
    return (
      <section className={styles.panel} aria-label={STEPS[step]}>
        <h3 className={styles.panelTitle}>{STEPS[step]}</h3>
        <p className={styles.panelText}>Cette étape sera branchée dans une prochaine tâche.</p>
      </section>
    );
  }

  function renderFooter(): JSX.Element {
    if (!canCreate) {
      return (
        <Button variant="secondary" type="button" onClick={onClose}>
          Fermer
        </Button>
      );
    }

    const cancelButton = (
      <Button variant="secondary" type="button" onClick={requestClose}>
        Annuler
      </Button>
    );

    if (step === 0) {
      if (draft !== null) {
        return (
          <>
            {cancelButton}
            <Button type="button" onClick={() => setStep(1)}>
              Continuer
            </Button>
          </>
        );
      }
      return (
        <>
          {cancelButton}
          <Button type="submit" form={formId} disabled={mutation.isPending}>
            {mutation.isPending ? "Création…" : "Créer le brouillon"}
          </Button>
        </>
      );
    }

    if (step === 1) {
      return (
        <>
          {cancelButton}
          <Button variant="secondary" type="button" onClick={() => setStep(0)}>
            Précédent
          </Button>
          {authorization !== null ? (
            <Button type="button" onClick={() => setStep(2)}>
              Suivant
            </Button>
          ) : (
            <Button type="submit" form={authFormId} disabled={authMutation.isPending}>
              {authMutation.isPending ? "Enregistrement…" : "Enregistrer l'autorisation"}
            </Button>
          )}
        </>
      );
    }

    const isLastStep = step === STEPS.length - 1;
    return (
      <>
        {cancelButton}
        <Button variant="secondary" type="button" onClick={() => setStep(step - 1)}>
          Précédent
        </Button>
        {isLastStep ? (
          <Button type="button" disabled>
            Activation à venir
          </Button>
        ) : (
          <Button type="button" onClick={() => setStep(step + 1)}>
            Suivant
          </Button>
        )}
      </>
    );
  }

  return (
    <Modal open title="Nouvel engagement" onClose={requestClose} footer={renderFooter()}>
      {!canCreate ? (
        <div className={styles.permission}>
          <p className={styles.permissionTitle}>Rôle lead requis</p>
          <p className={styles.permissionText}>
            Votre rôle autorise la consultation, pas la création d'engagements.
          </p>
        </div>
      ) : (
        <>
          <ol className={styles.stepper} aria-label="Étapes de création de l'engagement">
            {STEPS.map((label, index) => {
              const status = index < step ? "done" : index === step ? "active" : "upcoming";
              return (
                <li
                  key={label}
                  className={styles.step}
                  data-status={status}
                  aria-current={index === step ? "step" : undefined}
                >
                  <span className={styles.stepIndex} aria-hidden="true">
                    {index + 1}
                  </span>
                  <span className={styles.stepLabel}>{label}</span>
                </li>
              );
            })}
          </ol>

          {step === 0 ? renderIdentity() : step === 1 ? renderAuthorization() : renderPanel()}

          {closeConfirm ? (
            <div
              className={styles.confirm}
              role="alertdialog"
              aria-label="Abandonner la configuration ?"
            >
              <p className={styles.confirmText}>Abandonner la configuration ?</p>
              <div className={styles.confirmActions}>
                <Button variant="secondary" type="button" onClick={() => setCloseConfirm(false)}>
                  Rester
                </Button>
                <Button variant="danger" type="button" onClick={onClose}>
                  Abandonner
                </Button>
              </div>
            </div>
          ) : null}
        </>
      )}
    </Modal>
  );
}
