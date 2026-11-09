import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { ApiError } from "../../api/client";
import type { Authorization, Engagement, ScopeEntry } from "../../api/types";
import {
  activateEngagement,
  addScope,
  createEngagement,
  uploadAuthorization,
} from "../../api/engagements";
import { CreateEngagementWizard } from "./CreateEngagementWizard";

vi.mock("../../auth/AuthProvider", () => ({
  useAuth: () => ({ can: () => true }),
}));

vi.mock("../../api/engagements", () => ({
  activateEngagement: vi.fn(),
  addScope: vi.fn(),
  createEngagement: vi.fn(),
  getAuthorization: vi.fn(),
  getEngagement: vi.fn(),
  listEngagements: vi.fn(),
  listScope: vi.fn(),
  uploadAuthorization: vi.fn(),
}));

const draft: Engagement = {
  id: "engagement-1",
  name: "Audit Alpha",
  mode: "bug_bounty",
  status: "draft",
  current_phase: null,
  has_authorization: false,
};

const authorization: Authorization = {
  source_kind: "program_url",
  content_hash: "hash-1",
  has_file: false,
};

const scopeEntry: ScopeEntry = {
  id: "scope-1",
  kind: "domain",
  value: "example.com",
  disposition: "in_scope",
};

type User = ReturnType<typeof userEvent.setup>;

function LocationProbe(): JSX.Element {
  const location = useLocation();
  return <div data-testid="location">{location.pathname}</div>;
}

function renderWizard() {
  const onClose = vi.fn();
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/engagements"]}>
        <Routes>
          <Route
            path="/engagements"
            element={
              <>
                <CreateEngagementWizard open onClose={onClose} />
                <LocationProbe />
              </>
            }
          />
          <Route path="/engagements/:engagementId" element={<LocationProbe />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { onClose };
}

async function fillIdentity(user: User): Promise<void> {
  await user.type(screen.getByLabelText(/^Nom/), "Audit Alpha");
  await user.selectOptions(screen.getByLabelText(/^Mode/), "bug_bounty");
  await user.click(screen.getByRole("button", { name: "Créer le brouillon" }));
  await screen.findByText("Source d'autorisation");
}

async function fillAuthorization(user: User): Promise<void> {
  await user.click(screen.getByRole("radio", { name: "Lien de programme" }));
  await user.type(screen.getByLabelText(/Lien du programme/), "https://example.com/rules");
  await user.click(screen.getByRole("button", { name: "Enregistrer l'autorisation" }));
  await screen.findByText("Aucune entrée de scope pour le moment.");
}

async function fillScope(user: User): Promise<void> {
  await user.type(screen.getByLabelText(/^Valeur/), "example.com");
  await user.click(screen.getByRole("button", { name: "Ajouter à la liste" }));
  await user.click(screen.getByRole("button", { name: "Valider le scope" }));
  await screen.findByRole("button", { name: "Activer l'engagement" });
}

beforeEach(() => {
  vi.mocked(createEngagement).mockReset();
  vi.mocked(uploadAuthorization).mockReset();
  vi.mocked(addScope).mockReset();
  vi.mocked(activateEngagement).mockReset();
  vi.mocked(createEngagement).mockResolvedValue(draft);
  vi.mocked(uploadAuthorization).mockResolvedValue(authorization);
  vi.mocked(addScope).mockResolvedValue(scopeEntry);
  vi.mocked(activateEngagement).mockResolvedValue({ ...draft, status: "active" });
});

describe("CreateEngagementWizard", () => {
  it("couvre identité, autorisation, scope et activation avec l'API mockée", async () => {
    const user = userEvent.setup();
    const { onClose } = renderWizard();

    await fillIdentity(user);
    expect(createEngagement).toHaveBeenCalledWith(
      {
        name: "Audit Alpha",
        mode: "bug_bounty",
        client: "",
      },
      expect.anything(),
    );

    await fillAuthorization(user);
    expect(uploadAuthorization).toHaveBeenCalledWith("engagement-1", {
      source_kind: "program_url",
      program_url: "https://example.com/rules",
    });

    await fillScope(user);
    expect(addScope).toHaveBeenCalledWith("engagement-1", {
      kind: "domain",
      value: "example.com",
      disposition: "in_scope",
    });
    expect(screen.getByText("Scope (1)")).toBeTruthy();
    expect(screen.getByText("example.com")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Activer l'engagement" }));

    await waitFor(() => {
      expect(screen.getByTestId("location").textContent).toBe("/engagements/engagement-1");
    });
    expect(activateEngagement).toHaveBeenCalledWith("engagement-1", expect.anything());
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("affiche l'erreur 403 de création", async () => {
    vi.mocked(createEngagement).mockRejectedValue(new ApiError(403, "forbidden"));
    const user = userEvent.setup();
    renderWizard();

    await user.type(screen.getByLabelText(/^Nom/), "Audit Alpha");
    await user.click(screen.getByRole("button", { name: "Créer le brouillon" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Votre rôle ne permet pas de créer un engagement (lead requis).",
    );
  });

  it("affiche l'erreur 400 d'autorisation", async () => {
    vi.mocked(uploadAuthorization).mockRejectedValue(new ApiError(400, "source invalide"));
    const user = userEvent.setup();
    renderWizard();

    await fillIdentity(user);
    await user.click(screen.getByRole("radio", { name: "Lien de programme" }));
    await user.type(screen.getByLabelText(/Lien du programme/), "https://example.com/rules");
    await user.click(screen.getByRole("button", { name: "Enregistrer l'autorisation" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("source invalide");
  });

  it("affiche l'erreur 400 du scope et reste sur l'étape", async () => {
    vi.mocked(addScope).mockRejectedValue(new ApiError(400, "scope invalide"));
    const user = userEvent.setup();
    renderWizard();

    await fillIdentity(user);
    await fillAuthorization(user);
    await user.type(screen.getByLabelText(/^Valeur/), "example.com");
    await user.click(screen.getByRole("button", { name: "Ajouter à la liste" }));
    await user.click(screen.getByRole("button", { name: "Valider le scope" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("scope invalide");
    expect(screen.getByRole("button", { name: "Valider le scope" })).toBeTruthy();
  });

  it("affiche l'erreur 409 d'activation sans naviguer", async () => {
    vi.mocked(activateEngagement).mockRejectedValue(new ApiError(409, "déjà activé"));
    const user = userEvent.setup();
    renderWizard();

    await fillIdentity(user);
    await fillAuthorization(user);
    await fillScope(user);
    await user.click(screen.getByRole("button", { name: "Activer l'engagement" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("déjà activé");
    expect(screen.getByTestId("location").textContent).toBe("/engagements");
  });

  it("affiche l'erreur 403 d'activation sans naviguer", async () => {
    vi.mocked(activateEngagement).mockRejectedValue(new ApiError(403, "forbidden"));
    const user = userEvent.setup();
    renderWizard();

    await fillIdentity(user);
    await fillAuthorization(user);
    await fillScope(user);
    await user.click(screen.getByRole("button", { name: "Activer l'engagement" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Votre rôle ne permet pas d'activer cet engagement (lead requis).",
    );
    expect(screen.getByTestId("location").textContent).toBe("/engagements");
  });
});
