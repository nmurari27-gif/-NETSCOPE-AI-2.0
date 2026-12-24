import React, { createContext, useCallback, useContext, useState } from 'react';
import { SystemNotification } from '../types';

interface NotificationContextValue {
  notifications: SystemNotification[];
  unreadCount: number;
  addNotification: (
    title: string,
    message: string,
    type?: SystemNotification['type']
  ) => void;
  markAllRead: () => void;
  clearNotifications: () => void;
}

const NotificationContext = createContext<NotificationContextValue | undefined>(undefined);

let nextNotifId = 2;

export const NotificationProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [notifications, setNotifications] = useState<SystemNotification[]>([
    {
      id: 'notif-1',
      title: 'Netscope AI Initialized',
      message: 'Network intelligence & reconnaissance system ready.',
      timestamp: 'Just now',
      type: 'info',
      read: false,
    },
  ]);

  const addNotification = useCallback(
    (title: string, message: string, type: SystemNotification['type'] = 'info') => {
      const id = `notif-${nextNotifId++}`;
      const newNotif: SystemNotification = {
        id,
        title,
        message,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        type,
        read: false,
      };
      setNotifications((prev) => [newNotif, ...prev.slice(0, 19)]);
    },
    []
  );

  const markAllRead = useCallback(() => {
    setNotifications((prev) => prev.map((n) => (n.read ? n : { ...n, read: true })));
  }, []);

  const clearNotifications = useCallback(() => {
    setNotifications([]);
  }, []);

  const unreadCount = notifications.reduce((acc, n) => acc + (n.read ? 0 : 1), 0);

  return (
    <NotificationContext.Provider
      value={{
        notifications,
        unreadCount,
        addNotification,
        markAllRead,
        clearNotifications,
      }}
    >
      {children}
    </NotificationContext.Provider>
  );
};

export function useNotifications(): NotificationContextValue {
  const ctx = useContext(NotificationContext);
  if (!ctx) {
    throw new Error('useNotifications must be used within a NotificationProvider');
  }
  return ctx;
}
