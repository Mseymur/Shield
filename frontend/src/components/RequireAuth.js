import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';

const RequireAuth = ({ children }) => {
  const { isAuthenticated, hasChecked } = useAuth();
  const location = useLocation();

  if (isAuthenticated) return children;

  // Don't bounce a signed-in user to /login before the server has answered.
  if (!hasChecked) {
    return (
      <div className="loading-screen" role="status">
        <div className="spinner" aria-hidden="true" />
        <span className="visually-hidden">Loading</span>
      </div>
    );
  }

  return <Navigate to="/login" state={{ from: location }} replace />;
};

export default RequireAuth;
