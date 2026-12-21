import React from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useNotification } from '../contexts/NotificationContext';

const ICONS = {
  success: 'check-circle',
  error: 'exclamation-triangle',
  warning: 'exclamation-triangle',
  info: 'info-circle'
};

const Notifications = () => {
  const { notifications, removeNotification } = useNotification();

  // The live regions stay mounted so screen readers announce new toasts.
  return (
    <div className="notifications-container" role="status" aria-live="polite">
      {notifications.map((notification) => (
        <div
          key={notification.id}
          className={`notification notification-${notification.type}`}
          role={notification.type === 'error' ? 'alert' : undefined}
        >
          <span className="notification-icon" aria-hidden="true">
            <FontAwesomeIcon icon={ICONS[notification.type] || ICONS.info} />
          </span>
          <div className="notification-content">{notification.message}</div>
          {notification.action && (
            <button
              type="button"
              className="notification-action"
              onClick={() => {
                notification.action.onClick();
                removeNotification(notification.id);
              }}
            >
              {notification.action.label}
            </button>
          )}
          <button
            type="button"
            className="notification-close"
            onClick={() => removeNotification(notification.id)}
            aria-label="Dismiss"
          >
            <FontAwesomeIcon icon="times" />
          </button>
        </div>
      ))}
    </div>
  );
};

export default Notifications;
