import React, { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../../contexts/AuthContext';
import MARKUP from './markup';
import startLanding from './effects';
import './Landing.css';

// The public home page. The markup is static and trusted; effects.js runs the demos and cleans up on unmount.
const Landing = () => {
  const rootRef = useRef(null);
  const navigate = useNavigate();
  const { isAuthenticated } = useAuth();

  useEffect(() => {
    document.body.classList.add('on-landing');
    return () => document.body.classList.remove('on-landing');
  }, []);

  useEffect(() => startLanding(rootRef.current, { navigate, isAuthenticated }), [navigate, isAuthenticated]);

  // Keyed on sign-in state: when it loads, the effects start again on fresh markup instead of running twice on the
  // same DOM (which doubled the live pill and the animated text)
  return <div key={String(isAuthenticated)} className="landing" ref={rootRef} dangerouslySetInnerHTML={{ __html: MARKUP }} />;
};

export default Landing;
