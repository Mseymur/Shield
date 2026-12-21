import React, { useEffect } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useAuth } from '../contexts/AuthContext';
import Logo from './Logo';
import './Header.css';
import Avatar from './Avatar';
import TabBar from './TabBar';
import useOwnPattern from '../useOwnPattern';

const ROOM_PATH = /^\/chat\/[^/]+$/;

const Header = () => {
  const { isAuthenticated, username, userId } = useAuth();
  const { pathname } = useLocation();
  const ownPattern = useOwnPattern(userId);

  // A chat room has its own bar on phones; base.css hides this header when body.in-room is set.
  useEffect(() => {
    document.body.classList.toggle('in-room', ROOM_PATH.test(pathname));
    return () => document.body.classList.remove('in-room');
  }, [pathname]);

  // The landing page brings its own floating nav
  if (pathname === '/') return null;

  return (
    <>
      <header className="header">
        <div className="header-inner">
          <Link to={isAuthenticated ? '/chat' : '/'} className="brand" aria-label="Shield home">
            <Logo size={24} />
            <span className="brand-name">Shield</span>
          </Link>

          <nav className={`header-nav${isAuthenticated ? ' header-nav-authed' : ''}`} aria-label="Main">
            {isAuthenticated ? (
              <>
                <NavLink to="/chat" end className="header-link">
                  <FontAwesomeIcon icon="comments" aria-hidden="true" />
                  <span>Chats</span>
                </NavLink>
                <NavLink to="/friends" className="header-link">
                  <FontAwesomeIcon icon="user-friends" aria-hidden="true" />
                  <span>Friends</span>
                </NavLink>
                <NavLink to="/profile" className="header-link header-account" aria-label="Account">
                  <Avatar seed={`user:${userId}`} variant={ownPattern} label={username} className="avatar-sm" />
                  <span className="header-account-name">{username}</span>
                </NavLink>
              </>
            ) : (
              // One guest action that fits the page; none while an account is being set up
              <>
                {!['/login', '/setup-2fa', '/welcome'].includes(pathname) && pathname !== '/signup' && (
                  <Link to="/login" className="btn btn-quiet btn-sm">Sign in</Link>
                )}
                {pathname === '/signup' && <Link to="/login" className="btn btn-secondary btn-sm">Sign in</Link>}
                {!['/signup', '/setup-2fa', '/welcome'].includes(pathname) && (
                  <Link to="/signup" className="btn btn-primary btn-sm">Create account</Link>
                )}
              </>
            )}
          </nav>
        </div>
      </header>
      {isAuthenticated && pathname !== '/welcome' && <TabBar />}
    </>
  );
};

export default Header;
