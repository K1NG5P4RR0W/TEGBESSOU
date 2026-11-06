import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ApiError } from "./api/client";
import { AuthProvider } from "./auth/AuthProvider";
import { ProtectedRoute, PublicOnlyRoute } from "./auth/guards";
import { ThemeProvider } from "./design-system/theme";
import { Login } from "./pages/Login/Login";
import { Engagements } from "./pages/Engagements/Engagements";
import { EngagementDetail } from "./pages/Engagements/EngagementDetail";
import { AppLayout } from "./pages/_layout/AppLayout";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
          return false;
        }
        return failureCount < 1;
      },
    },
  },
});

export function App(): JSX.Element {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              <Route element={<PublicOnlyRoute />}>
                <Route path="/login" element={<Login />} />
              </Route>
              <Route element={<ProtectedRoute />}>
                <Route element={<AppLayout />}>
                  <Route path="/engagements" element={<Engagements />} />
                  <Route path="/engagements/:engagementId" element={<EngagementDetail />} />
                </Route>
              </Route>
              <Route path="/" element={<Navigate to="/engagements" replace />} />
              <Route path="*" element={<Navigate to="/engagements" replace />} />
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}
