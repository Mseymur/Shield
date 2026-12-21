import React, { useEffect } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';

// Phones only (components.css hides it from 769px and inside a chat room): a floating glass tab bar
// with a separate round button for the page's main action, as in iOS 26: Add a friend on Friends, New chat elsewhere.
// On wider screens the header links do this job.
const TabBar = () => {
  const navigate = useNavigate();
  // Pages leave room for the bar by this class (components.css), not by :has(), which older iPhone Safari misapplies
  useEffect(() => {
    document.body.classList.add('has-tabbar');
    return () => document.body.classList.remove('has-tabbar');
  }, []);
  const onFriends = useLocation().pathname.startsWith('/friends');
  return (
    <nav className="tabbar" aria-label="Tabs">
      <div className="tabbar-tabs glass">
        <NavLink to="/chat" end className="tabbar-tab">
          <FontAwesomeIcon icon="comments" aria-hidden="true" />
          <span>Chats</span>
        </NavLink>
        <NavLink to="/friends" className="tabbar-tab">
          <FontAwesomeIcon icon="user-friends" aria-hidden="true" />
          <span>Friends</span>
        </NavLink>
        <NavLink to="/profile" className="tabbar-tab">
          <FontAwesomeIcon icon="user" aria-hidden="true" />
          <span>Account</span>
        </NavLink>
      </div>
      <button
        type="button"
        className="tabbar-fab glass"
        aria-label={onFriends ? 'Add a friend' : 'New chat'}
        onClick={() => (onFriends
          ? navigate('/friends', { state: { openAdd: true } })
          : navigate('/chat', { state: { openCreate: true } }))}
      >
        <FontAwesomeIcon icon={onFriends ? 'user-plus' : 'plus'} aria-hidden="true" />
      </button>
    </nav>
  );
};

export default TabBar;
