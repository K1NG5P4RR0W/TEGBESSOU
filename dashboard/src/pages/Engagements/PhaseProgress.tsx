import styles from "./PhaseProgress.module.css";

export const PHASES = [
  { id: "recon", label: "Reconnaissance" },
  { id: "scan", label: "Scan" },
  { id: "exploit", label: "Exploitation" },
  { id: "analyse", label: "Analyse" },
  { id: "report", label: "Rapport" },
];

export function PhaseProgress({
  currentPhase,
}: {
  currentPhase: string | null;
}): JSX.Element {
  const normalized = currentPhase?.toLowerCase() ?? "";
  const currentIndex = PHASES.findIndex(
    (phase) => phase.id === normalized || (phase.id === "analyse" && normalized === "analysis"),
  );

  return (
    <ol className={styles.phases} aria-label="Phases de l'engagement">
      {PHASES.map((phase, index) => {
        const isCurrent = index === currentIndex;
        return (
          <li
            key={phase.id}
            className={`${styles.phaseStep} ${isCurrent ? styles.current : styles.upcoming}`}
            aria-current={isCurrent ? "step" : undefined}
          >
            <span className={styles.phaseDot} aria-hidden="true" />
            <span>{phase.label}</span>
          </li>
        );
      })}
    </ol>
  );
}
