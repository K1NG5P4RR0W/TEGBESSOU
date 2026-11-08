import { useEffect, useId, useState } from "react";
import { ApiError } from "../../api/client";
import type { Engagement, EngagementMode } from "../../api/types";
import { useAuth } from "../../auth/AuthProvider";
import { Button } from "../../design-system/components/Button";
import { Field } from "../../design-system/components/Field";
import { Input } from "../../design-system/components/Input";
import { Modal } from "../../design-system/components/Modal";
import { Select } from "../../design-system/components/Select";
import { useCreateEngagement } from "../../hooks/useEngagements";
import { MODE_LABELS, shortId } from "../../lib/format";
import styles from "./CreateEngagementWizard.module.css";

const MODES = Object.keys(MODE_LABELS) as EngagementMode[];
const STEPS = ["Identité", "Autorisation", "Scope", "Activation"] as const;

interface CreateEngagementWizardProps {
  open: boolean;
  onClose: () => void;
}

interface FieldErrors {
  name?: string;
  mode?: string;
}

export function CreateEngagementWizard({
  open,
  onClose,
}: CreateEngagementWizardProps): JSX.Element {
  const { can } = useAuth();
  const canCreate = can("createEngagement");
  const nameId = useId();
  const modeId = useId();
  const clientId = useId();
  const formId = useId();
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<Engagement | null>(null);
  const [name, setName] = useState("");
  const [mode, setMode] = useState<EngagementMode>("pentest");
  const [client, setClient] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [closeConfirm, setCloseConfirm] = useState(false);
  const mutation = useCreateEngagement();

  useEffect(() => {
    if (open) {
      setStep(0);
      setDraft(null);
      setName("");
      setMode("pentest");
      setClient("");
      setErrors({});
      setSubmitError(null);
      setCloseConfirm(false);
      mutation.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  function requestClose(): void {
    const formBlank = name.trim() === "" && client.trim() === "";
    if (draft === null && formBlank) {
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
    <Modal open={open} title="Nouvel engagement" onClose={requestClose} footer={renderFooter()}>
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

          {step === 0 ? renderIdentity() : renderPanel()}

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
