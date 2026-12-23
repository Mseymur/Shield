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

  // The effects write into the markup, so cleaning up also puts the original back: starting again (sign-in state
  // loads, or strict mode in development) then never runs on used markup, which doubled the live pill
  useEffect(() => {
    const root = rootRef.current;
    const stop = startLanding(root, { navigate, isAuthenticated });
    return () => { stop(); root.innerHTML = MARKUP; };
  }, [navigate, isAuthenticated]);

  return <div className="landing" ref={rootRef} dangerouslySetInnerHTML={{ __html: MARKUP }} />;
};

export default Landing;
