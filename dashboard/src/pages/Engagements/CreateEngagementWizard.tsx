import { useId, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError } from "../../api/client";
import type {
  Authorization,
  AuthorizationInput,
  AuthorizationSourceKind,
  Engagement,
  EngagementMode,
  ScopeDisposition,
  ScopeEntry,
  ScopeKind,
} from "../../api/types";
import { useAuth } from "../../auth/AuthProvider";
import { Badge } from "../../design-system/components/Badge";
import { Button } from "../../design-system/components/Button";
import { Field } from "../../design-system/components/Field";
import { Input } from "../../design-system/components/Input";
import { Modal } from "../../design-system/components/Modal";
import { Select } from "../../design-system/components/Select";
import {
  useActivateEngagement,
  useAddScope,
  useCreateEngagement,
  useUploadAuthorization,
} from "../../hooks/useEngagements";
import { MODE_LABELS, STATUS_LABELS, shortId } from "../../lib/format";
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

const SCOPE_KIND_OPTIONS: { kind: ScopeKind; label: string }[] = [
  { kind: "domain", label: "Domaine" },
  { kind: "ip", label: "IP" },
  { kind: "cidr", label: "CIDR" },
  { kind: "contract", label: "Contrat" },
];

const SCOPE_DISPOSITION_OPTIONS: {
  disposition: ScopeDisposition;
  label: string;
}[] = [
  { disposition: "in_scope", label: "In scope" },
  { disposition: "out_of_scope", label: "Hors scope" },
  { disposition: "exclusion", label: "Exclusion" },
];

const SCOPE_KIND_LABELS: Record<ScopeKind, string> = {
  domain: "Domaine",
  ip: "IP",
  cidr: "CIDR",
  contract: "Contrat",
};

const SCOPE_DISPOSITION_LABELS: Record<ScopeDisposition, string> = {
  in_scope: "In scope",
  out_of_scope: "Hors scope",
  exclusion: "Exclusion",
};

const SCOPE_DISPOSITION_BADGE: Record<
  ScopeDisposition,
  "success" | "warning" | "danger"
> = {
  in_scope: "success",
  out_of_scope: "warning",
  exclusion: "danger",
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

interface ScopeFormErrors {
  value?: string;
}

interface PendingScopeEntry {
  kind: ScopeKind;
  value: string;
  disposition: ScopeDisposition;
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

function scopeErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 403:
        return "Votre rôle ne permet pas d'ajouter une entrée de scope (lead requis).";
      case 422:
      case 400:
        return error.detail !== ""
          ? error.detail
          : "L'entrée de scope est invalide.";
      case 404:
        return "Engagement introuvable.";
      default:
        return error.detail;
    }
  }
  return "L'ajout du scope a échoué. Vérifiez la connexion à la gateway.";
}

function activationErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 400:
        return error.detail !== ""
          ? error.detail
          : "L'engagement ne peut pas être activé : autorisation requise.";
      case 403:
        return "Votre rôle ne permet pas d'activer cet engagement (lead requis).";
      case 404:
        return "Engagement introuvable.";
      case 409:
        return error.detail !== ""
          ? error.detail
          : "L'engagement est déjà activé ou clos.";
      default:
        return error.detail;
    }
  }
  return "L'activation a échoué. Vérifiez la connexion à la gateway.";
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
  const navigate = useNavigate();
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
  const scopeFormId = useId();
  const scopeKindId = useId();
  const scopeValueId = useId();
  const scopeDispositionId = useId();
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
  const [scopeKind, setScopeKind] = useState<ScopeKind>("domain");
  const [scopeValue, setScopeValue] = useState("");
  const [scopeDisposition, setScopeDisposition] =
    useState<ScopeDisposition>("in_scope");
  const [scopeErrors, setScopeErrors] = useState<ScopeFormErrors>({});
  const [scopeSubmitError, setScopeSubmitError] = useState<string | null>(null);
  const [pendingScope, setPendingScope] = useState<PendingScopeEntry[]>([]);
  const [savedScope, setSavedScope] = useState<ScopeEntry[]>([]);
  const [editingScope, setEditingScope] = useState<PendingScopeEntry | null>(null);
  const [activationError, setActivationError] = useState<string | null>(null);
  const mutation = useCreateEngagement();
  const authMutation = useUploadAuthorization();
  const addMutation = useAddScope();
  const activateMutation = useActivateEngagement();

  const hasInScope =
    pendingScope.some((entry) => entry.disposition === "in_scope") ||
    savedScope.some((entry) => entry.disposition === "in_scope");

  function requestClose(): void {
    if (activateMutation.isPending) {
      return;
    }
    const formBlank = name.trim() === "" && client.trim() === "";
    const authBlank =
      authFile === null && authUrl.trim() === "" && authText.trim() === "";
    if (draft === null && formBlank && authBlank && pendingScope.length === 0) {
      onClose();
      return;
    }
    setCloseConfirm(true);
  }

  function goToActivation(): void {
    setActivationError(null);
    setStep(3);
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

  function handleScopeEntryAdd(): void {
    const value = scopeValue.trim();
    const nextErrors: ScopeFormErrors = {};
    const isEditingEntry = (entry: PendingScopeEntry): boolean =>
      editingScope !== null &&
      entry.kind === editingScope.kind &&
      entry.value === editingScope.value &&
      entry.disposition === editingScope.disposition;
    const duplicate =
      pendingScope.some(
        (entry) =>
          !isEditingEntry(entry) &&
          entry.kind === scopeKind &&
          entry.value === value &&
          entry.disposition === scopeDisposition,
      ) ||
      savedScope.some(
        (entry) =>
          entry.kind === scopeKind &&
          entry.value === value &&
          entry.disposition === scopeDisposition,
      );

    if (value === "") {
      nextErrors.value = "La valeur est requise.";
    } else if (/\s/.test(value)) {
      nextErrors.value = "La valeur ne doit pas contenir d'espaces.";
    } else if (scopeKind === "cidr" && !value.includes("/")) {
      nextErrors.value = "Une entrée CIDR doit contenir un « / ».";
    } else if (duplicate) {
      nextErrors.value = "Cette entrée existe déjà.";
    }

    setScopeErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    if (editingScope !== null) {
      setPendingScope((current) =>
        current.map((entry) =>
          isEditingEntry(entry)
            ? { kind: scopeKind, value, disposition: scopeDisposition }
            : entry,
        ),
      );
      setEditingScope(null);
    } else {
      setPendingScope((current) => [
        ...current,
        { kind: scopeKind, value, disposition: scopeDisposition },
      ]);
    }
    setScopeValue("");
    setScopeSubmitError(null);
  }

  function handleScopeEntryEdit(target: PendingScopeEntry): void {
    setEditingScope(target);
    setScopeKind(target.kind);
    setScopeValue(target.value);
    setScopeDisposition(target.disposition);
    setScopeErrors({});
    setScopeSubmitError(null);
  }

  function handleScopeEntryDelete(target: PendingScopeEntry): void {
    setPendingScope((current) =>
      current.filter(
        (entry) =>
          !(
            entry.kind === target.kind &&
            entry.value === target.value &&
            entry.disposition === target.disposition
          ),
      ),
    );
    if (
      editingScope !== null &&
      editingScope.kind === target.kind &&
      editingScope.value === target.value &&
      editingScope.disposition === target.disposition
    ) {
      setEditingScope(null);
    }
    setScopeSubmitError(null);
  }

  function cancelScopeEdit(): void {
    setEditingScope(null);
    setScopeValue("");
    setScopeErrors({});
    setScopeSubmitError(null);
  }

  async function handleScopeSubmit(): Promise<void> {
    if (draft === null) {
      return;
    }
    if (editingScope !== null) {
      setScopeSubmitError(
        "Terminez ou annulez la modification en cours avant de valider le scope.",
      );
      return;
    }
    setScopeSubmitError(null);
    if (pendingScope.length === 0) {
      goToActivation();
      return;
    }

    const queue = [...pendingScope];
    for (const entry of queue) {
      try {
        const saved = await addMutation.mutateAsync({
          engagementId: draft.id,
          input: {
            kind: entry.kind,
            value: entry.value,
            disposition: entry.disposition,
          },
        });
        setSavedScope((current) => [...current, saved]);
        setPendingScope((current) =>
          current.filter(
            (item) =>
              !(
                item.kind === entry.kind &&
                item.value === entry.value &&
                item.disposition === entry.disposition
              ),
          ),
        );
      } catch (error) {
        setScopeSubmitError(scopeErrorMessage(error));
        return;
      }
    }
    goToActivation();
  }

  async function handleActivate(): Promise<void> {
    if (draft === null || authorization === null) {
      return;
    }
    setActivationError(null);
    try {
      const activated = await activateMutation.mutateAsync(draft.id);
      onClose();
      navigate(`/engagements/${activated.id}`);
    } catch (error) {
      setActivationError(activationErrorMessage(error));
    }
  }

  function renderScope(): JSX.Element {
    const isSaving = addMutation.isPending;
    return (
      <section
        className={styles.scope}
        aria-label="Scope de l'engagement"
        aria-busy={isSaving}
      >
        {scopeSubmitError !== null ? (
          <p className={styles.submitError} role="alert">
            {scopeSubmitError}
          </p>
        ) : null}

        <form
          id={scopeFormId}
          className={styles.scopeForm}
          onSubmit={(event) => {
            event.preventDefault();
            handleScopeEntryAdd();
          }}
        >
          <div className={styles.scopeGrid}>
            <Field label="Type" htmlFor={scopeKindId} required>
              <Select
                id={scopeKindId}
                value={scopeKind}
                onChange={(event) =>
                  setScopeKind(event.target.value as ScopeKind)
                }
                disabled={isSaving}
              >
                {SCOPE_KIND_OPTIONS.map((option) => (
                  <option key={option.kind} value={option.kind}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </Field>

            <Field
              label="Valeur"
              htmlFor={scopeValueId}
              required
              error={scopeErrors.value}
            >
              <Input
                id={scopeValueId}
                value={scopeValue}
                onChange={(event) => {
                  setScopeValue(event.target.value);
                  setScopeErrors({});
                }}
                invalid={scopeErrors.value !== undefined}
                aria-describedby={
                  scopeErrors.value !== undefined
                    ? `${scopeValueId}-error`
                    : undefined
                }
                autoComplete="off"
                maxLength={500}
                disabled={isSaving}
              />
            </Field>

            <Field label="Disposition" htmlFor={scopeDispositionId} required>
              <Select
                id={scopeDispositionId}
                value={scopeDisposition}
                onChange={(event) =>
                  setScopeDisposition(
                    event.target.value as ScopeDisposition,
                  )
                }
                disabled={isSaving}
              >
                {SCOPE_DISPOSITION_OPTIONS.map((option) => (
                  <option key={option.disposition} value={option.disposition}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </Field>
          </div>

          <div className={styles.scopeFormActions}>
            {editingScope !== null ? (
              <Button
                type="button"
                variant="secondary"
                onClick={cancelScopeEdit}
                disabled={isSaving}
              >
                Annuler la modification
              </Button>
            ) : null}
            <Button type="submit" variant="secondary" disabled={isSaving}>
              {editingScope !== null ? "Mettre à jour" : "Ajouter à la liste"}
            </Button>
          </div>
        </form>

        <p
          className={
            hasInScope
              ? styles.scopeRequirementOk
              : styles.scopeRequirement
          }
          role="status"
        >
          {hasInScope
            ? "Au moins une entrée in_scope est présente."
            : "Ajoutez au moins une entrée in_scope pour continuer."}
        </p>

        {pendingScope.length === 0 && savedScope.length === 0 ? (
          <p className={styles.scopeEmpty}>
            Aucune entrée de scope pour le moment.
          </p>
        ) : (
          <div className={styles.scopeTableWrapper}>
            <table className={styles.scopeTable}>
              <caption className={styles.srOnly}>Entrées de scope</caption>
              <thead>
                <tr>
                  <th scope="col">Type</th>
                  <th scope="col">Valeur</th>
                  <th scope="col">Disposition</th>
                  <th scope="col">État</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {pendingScope.map((entry) => (
                  <tr
                    key={`pending-${entry.kind}-${entry.value}-${entry.disposition}`}
                    className={styles.scopeRowPending}
                  >
                    <td>
                      <Badge variant="neutral">
                        {SCOPE_KIND_LABELS[entry.kind]}
                      </Badge>
                    </td>
                    <td className={styles.scopeValue}>{entry.value}</td>
                    <td>
                      <Badge
                        variant={SCOPE_DISPOSITION_BADGE[entry.disposition]}
                      >
                        {SCOPE_DISPOSITION_LABELS[entry.disposition]}
                      </Badge>
                    </td>
                    <td>
                      <span className={styles.scopeStatePending}>
                        À envoyer
                      </span>
                    </td>
                    <td>
                      <div className={styles.scopeActions}>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          onClick={() => handleScopeEntryEdit(entry)}
                          disabled={isSaving}
                          aria-label={`Modifier l'entrée ${entry.value}`}
                        >
                          Modifier
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="danger"
                          onClick={() => handleScopeEntryDelete(entry)}
                          disabled={isSaving}
                          aria-label={`Supprimer l'entrée ${entry.value}`}
                        >
                          Supprimer
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
                {savedScope.map((entry) => (
                  <tr key={`saved-${entry.id}`} className={styles.scopeRowSaved}>
                    <td>
                      <Badge variant="neutral">
                        {SCOPE_KIND_LABELS[entry.kind]}
                      </Badge>
                    </td>
                    <td className={styles.scopeValue}>{entry.value}</td>
                    <td>
                      <Badge
                        variant={SCOPE_DISPOSITION_BADGE[entry.disposition]}
                      >
                        {SCOPE_DISPOSITION_LABELS[entry.disposition]}
                      </Badge>
                    </td>
                    <td>
                      <span className={styles.scopeStateSaved}>Enregistrée</span>
                    </td>
                    <td>
                      <span className={styles.scopeActionsEmpty}>—</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  function renderActivation(): JSX.Element {
    const isActivating = activateMutation.isPending;
    return (
      <section
        className={styles.activation}
        aria-label="Récapitulatif d'activation"
        aria-busy={isActivating}
      >
        {activationError !== null ? (
          <p className={styles.submitError} role="alert">
            {activationError}
          </p>
        ) : null}

        <div className={styles.recap}>
          <p className={styles.recapTitle}>Identité</p>
          <dl className={styles.recapList}>
            <div>
              <dt>Nom</dt>
              <dd>{draft !== null ? draft.name : "—"}</dd>
            </div>
            <div>
              <dt>Mode</dt>
              <dd>{draft !== null ? MODE_LABELS[draft.mode] : "—"}</dd>
            </div>
            <div>
              <dt>Statut</dt>
              <dd>{draft !== null ? STATUS_LABELS[draft.status] : "—"}</dd>
            </div>
            <div>
              <dt>Client</dt>
              <dd>{client.trim() !== "" ? client.trim() : "Non renseigné"}</dd>
            </div>
            <div>
              <dt>Identifiant</dt>
              <dd className={styles.recapId}>
                {draft !== null ? shortId(draft.id) : "—"}
              </dd>
            </div>
          </dl>
        </div>

        <div className={styles.recap}>
          <p className={styles.recapTitle}>Autorisation</p>
          {authorization !== null ? (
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
          ) : (
            <p className={styles.panelText}>Aucune autorisation enregistrée.</p>
          )}
        </div>

        <div className={styles.recap}>
          <p className={styles.recapTitle}>Scope ({savedScope.length})</p>
          {savedScope.length > 0 ? (
            <div className={styles.scopeTableWrapper}>
              <table className={styles.scopeTable}>
                <caption className={styles.srOnly}>
                  Entrées de scope enregistrées
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Type</th>
                    <th scope="col">Valeur</th>
                    <th scope="col">Disposition</th>
                  </tr>
                </thead>
                <tbody>
                  {savedScope.map((entry) => (
                    <tr key={entry.id}>
                      <td>{SCOPE_KIND_LABELS[entry.kind]}</td>
                      <td className={styles.scopeValue}>{entry.value}</td>
                      <td>
                        <Badge variant={SCOPE_DISPOSITION_BADGE[entry.disposition]}>
                          {SCOPE_DISPOSITION_LABELS[entry.disposition]}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className={styles.panelText}>Aucune entrée de scope enregistrée.</p>
          )}
        </div>

        <p className={styles.activationNote}>
          L'activation valide l'autorisation et provisionne l'espace de travail de
          l'engagement.
        </p>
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

    if (step === 2) {
      const isSaving = addMutation.isPending;
      return (
        <>
          <Button
            variant="secondary"
            type="button"
            onClick={requestClose}
            disabled={isSaving}
          >
            Annuler
          </Button>
          <Button
            variant="secondary"
            type="button"
            onClick={() => setStep(1)}
            disabled={isSaving}
          >
            Précédent
          </Button>
          {pendingScope.length === 0 ? (
            <Button
              type="button"
              onClick={goToActivation}
              disabled={!hasInScope || isSaving || editingScope !== null}
            >
              Suivant
            </Button>
          ) : (
            <Button
              type="button"
              onClick={() => void handleScopeSubmit()}
              disabled={!hasInScope || isSaving || editingScope !== null}
            >
              {isSaving ? "Enregistrement…" : "Valider le scope"}
            </Button>
          )}
        </>
      );
    }

    const isActivating = activateMutation.isPending;
    return (
      <>
        <Button
          variant="secondary"
          type="button"
          onClick={requestClose}
          disabled={isActivating}
        >
          Annuler
        </Button>
        <Button
          variant="secondary"
          type="button"
          onClick={() => {
            setActivationError(null);
            setStep(2);
          }}
          disabled={isActivating}
        >
          Précédent
        </Button>
        <Button
          type="button"
          onClick={() => void handleActivate()}
          disabled={isActivating || draft === null || authorization === null}
        >
          {isActivating ? "Activation…" : "Activer l'engagement"}
        </Button>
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

          {step === 0
            ? renderIdentity()
            : step === 1
              ? renderAuthorization()
              : step === 2
                ? renderScope()
                : renderActivation()}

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
