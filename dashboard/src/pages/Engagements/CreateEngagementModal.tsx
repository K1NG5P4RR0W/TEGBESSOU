import { useEffect, useId, useState } from "react";
import { ApiError } from "../../api/client";
import type { Engagement, EngagementMode } from "../../api/types";
import { Button } from "../../design-system/components/Button";
import { Field } from "../../design-system/components/Field";
import { Input } from "../../design-system/components/Input";
import { Modal } from "../../design-system/components/Modal";
import { Select } from "../../design-system/components/Select";
import { useCreateEngagement } from "../../hooks/useEngagements";
import { MODE_LABELS } from "../../lib/format";
import styles from "./CreateEngagementModal.module.css";

const MODES = Object.keys(MODE_LABELS) as EngagementMode[];

interface CreateEngagementModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: (engagement: Engagement) => void;
}

interface FieldErrors {
  name?: string;
  mode?: string;
}

export function CreateEngagementModal({
  open,
  onClose,
  onCreated,
}: CreateEngagementModalProps): JSX.Element {
  const nameId = useId();
  const modeId = useId();
  const clientId = useId();
  const [name, setName] = useState("");
  const [mode, setMode] = useState<EngagementMode>("pentest");
  const [client, setClient] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const mutation = useCreateEngagement();

  useEffect(() => {
    if (open) {
      setName("");
      setMode("pentest");
      setClient("");
      setErrors({});
      setSubmitError(null);
      mutation.reset();
    }
    // Reset uniquement à l'ouverture : mutation est stable côté TanStack Query.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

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
      onCreated(created);
      onClose();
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

  return (
    <Modal
      open={open}
      title="Nouvel engagement"
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" type="button" onClick={onClose}>
            Annuler
          </Button>
          <Button type="button" onClick={() => void handleSubmit()} disabled={mutation.isPending}>
            {mutation.isPending ? "Création…" : "Créer le brouillon"}
          </Button>
        </>
      }
    >
      <form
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

        <Field
          label="Mode"
          htmlFor={modeId}
          required
          error={errors.mode}
          hint="Le mode conditionne les étapes de configuration à venir."
        >
          <Select
            id={modeId}
            value={mode}
            onChange={(event) => setMode(event.target.value as EngagementMode)}
            invalid={errors.mode !== undefined}
            aria-describedby={errors.mode !== undefined ? `${modeId}-error` : `${modeId}-hint`}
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

        <p className={styles.note}>
          Le brouillon est créé sans autorisation. L'upload d'autorisation, le scope et l'activation
          restent à réaliser depuis l'assistant de configuration (non exposé dans ce socle).
        </p>
      </form>
    </Modal>
  );
}
