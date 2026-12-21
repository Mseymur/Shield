import React from 'react';
import { Navigate } from 'react-router-dom';
import Landing from './landing/Landing';

// Opened as an app (the desktop app, or added to a phone's Home Screen), Shield goes straight to your chats, or to
// sign-in when signed out (RequireAuth). In a browser tab, "/" is the landing page.
const isApp = () => window.location.protocol === 'app:'
  || window.matchMedia?.('(display-mode: standalone)').matches || window.navigator.standalone === true;

const Home = () => (isApp() ? <Navigate to="/chat" replace /> : <Landing />);

export default Home;
