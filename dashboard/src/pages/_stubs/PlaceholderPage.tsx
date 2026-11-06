import styles from "./PlaceholderPage.module.css";

interface PlaceholderPageProps {
  title: string;
  description?: string;
}

export function PlaceholderPage({ title, description }: PlaceholderPageProps): JSX.Element {
  return (
    <div className={styles.page}>
      <h2 className={styles.title}>{title}</h2>
      {description !== undefined ? <p className={styles.description}>{description}</p> : null}
      <p className={styles.note}>Cette section sera disponible dans une prochaine version.</p>
    </div>
  );
}
