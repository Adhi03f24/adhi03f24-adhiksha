"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";

import type { OfficerProfile } from "@/lib/types";

interface AuthContextValue {
  officer: OfficerProfile | null;
  loading: boolean;
  authenticated: boolean;
  authError: boolean;
  refreshOfficer: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  officer: null,
  loading: true,
  authenticated: false,
  authError: false,
  refreshOfficer: async () => {},
  logout: async () => {},
});

export function AuthProvider({ children }: { children: ReactNode }) {
  const [officer, setOfficer] = useState<OfficerProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [authError, setAuthError] = useState(false);

  const refreshOfficer = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/me", { cache: "no-store" });
      if (res.ok) {
        const data = (await res.json()) as { officer?: OfficerProfile };
        setOfficer(data.officer ?? null);
        setAuthError(false);
      } else {
        setOfficer(null);
        setAuthError(res.status === 401);
        if (
          res.status === 401 &&
          typeof window !== "undefined" &&
          window.location.pathname !== "/login"
        ) {
          window.location.replace("/login");
        }
      }
    } catch {
      setOfficer(null);
      setAuthError(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshOfficer();
  }, [refreshOfficer]);

  const logout = useCallback(async () => {
    await fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    setOfficer(null);
    if (typeof window !== "undefined") {
      window.location.replace("/login");
    }
  }, []);

  const authenticated =
    officer !== null &&
    (officer.auth_method === "local_jwt" || officer.auth_method === "oidc_jwt");

  return (
    <AuthContext.Provider
      value={{ officer, loading, authenticated, authError, refreshOfficer, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}
