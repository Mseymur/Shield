import React, { createContext, useState, useContext, useCallback, useMemo } from 'react';

const NotificationContext = createContext();
const DEFAULT_TIMEOUT_MS = 5000;

export function useNotification() {
  return useContext(NotificationContext);
}

let nextId = 0;

export function NotificationProvider({ children }) {
  const [notifications, setNotifications] = useState([]);

  const removeNotification = useCallback((id) => {
    setNotifications(prev => prev.filter(notification => notification.id !== id));
  }, []);

  // Stable callbacks: consumers list these in effect deps (e.g. the chat socket),
  // so a new identity per render would reconnect the socket on every toast.
  const addNotification = useCallback((notification) => {
    nextId += 1;
    const id = nextId;
    setNotifications(prev => [...prev, { id, ...notification, timestamp: new Date() }]);

    if (notification.timeout !== false) {
      setTimeout(() => removeNotification(id), notification.timeout || DEFAULT_TIMEOUT_MS);
    }
    return id;
  }, [removeNotification]);

  const clearNotifications = useCallback(() => setNotifications([]), []);
  const showSuccess = useCallback((message, options = {}) => addNotification({ type: 'success', message, ...options }), [addNotification]);
  const showError = useCallback((message, options = {}) => addNotification({ type: 'error', message, ...options }), [addNotification]);
  const showWarning = useCallback((message, options = {}) => addNotification({ type: 'warning', message, ...options }), [addNotification]);
  const showInfo = useCallback((message, options = {}) => addNotification({ type: 'info', message, ...options }), [addNotification]);

  const value = useMemo(() => ({
    notifications,
    addNotification,
    removeNotification,
    clearNotifications,
    showSuccess,
    showError,
    showWarning,
    showInfo
  }), [notifications, addNotification, removeNotification, clearNotifications, showSuccess, showError, showWarning, showInfo]);

  return (
    <NotificationContext.Provider value={value}>
      {children}
    </NotificationContext.Provider>
  );
}
