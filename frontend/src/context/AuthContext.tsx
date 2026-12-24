import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { UserLoginRequest, UserResponse, UserSignupRequest } from '../types';
import { api } from '../services/api';
import { useNotifications } from './NotificationContext';

interface AuthContextValue {
  currentUser: UserResponse | null;
  authInitialized: boolean;
  login: (credentials: UserLoginRequest) => Promise<UserResponse>;
  signup: (payload: UserSignupRequest) => Promise<UserResponse>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { addNotification } = useNotifications();
  const [currentUser, setCurrentUser] = useState<UserResponse | null>(null);
  const [authInitialized, setAuthInitialized] = useState<boolean>(false);

  // Restore session on mount & listen for global 401 unauthorized events
  useEffect(() => {
    const controller = new AbortController();

    const unsubscribe = api.onUnauthorized(() => {
      setCurrentUser(null);
      addNotification(
        'Session Expired',
        'Your authentication session expired. Please sign in again.',
        'warning'
      );
    });

    api
      .getMe(controller.signal)
      .then((user) => {
        if (!controller.signal.aborted) {
          setCurrentUser(user);
          addNotification('Session Restored', `Authenticated as ${user.email}`, 'success');
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setCurrentUser(null);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setAuthInitialized(true);
        }
      });

    return () => {
      controller.abort();
      unsubscribe();
    };
  }, [addNotification]);

  const login = useCallback(
    async (credentials: UserLoginRequest): Promise<UserResponse> => {
      await api.login(credentials);
      const user = await api.getMe();
      setCurrentUser(user);
      addNotification('Signed In', `Authenticated as ${user.email}`, 'success');
      return user;
    },
    [addNotification]
  );

  const signup = useCallback(
    async (payload: UserSignupRequest): Promise<UserResponse> => {
      await api.signup(payload);
      await api.login({ email: payload.email, password: payload.password });
      const user = await api.getMe();
      setCurrentUser(user);
      addNotification('Account Created', `Signed in as ${user.email}`, 'success');
      return user;
    },
    [addNotification]
  );

  const logout = useCallback(() => {
    void api.logout();
    setCurrentUser(null);
    addNotification('Signed Out', 'Local session cleared.', 'info');
  }, [addNotification]);

  return (
    <AuthContext.Provider value={{ currentUser, authInitialized, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
