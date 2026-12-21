import React from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import Logo from '../components/Logo';
import './NotFound.css';

const NotFound = () => {
  const { isAuthenticated } = useAuth();

  return (
    <div className="page-narrow status-page">
      <div className="status-intro">
        <Logo size={40} />
        <h1>Page not found</h1>
        <p>This address doesn’t lead anywhere in Shield. Check the link, or start again from {isAuthenticated ? 'your chats' : 'the home page'}.</p>
      </div>
      <div className="status-actions">
        {isAuthenticated
          ? <Link to="/chat" className="btn btn-primary">Go to chats</Link>
          : <Link to="/" className="btn btn-primary">Go home</Link>}
        <button type="button" className="btn btn-quiet" onClick={() => window.history.back()}>Go back</button>
      </div>
    </div>
  );
};

export default NotFound;
