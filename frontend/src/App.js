import React, { Suspense, lazy, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { library } from '@fortawesome/fontawesome-svg-core';
import {
  faShieldAlt, faComments, faUser, faUserPlus, faSignInAlt, faSignOutAlt,
  faSync, faPlus, faTimes, faArrowLeft, faArrowDown, faThumbtack, faImage, faPaperclip, faFile, faDownload, faShareAlt, faChevronRight,
  faUsers, faCalendarAlt, faCopy, faCheck, faPaperPlane, faInfoCircle,
  faKey, faCheckCircle, faClock, faLock, faUserMinus, faTrashAlt, faMobileAlt, faUserLock,
  faEye, faEyeSlash, faExclamationTriangle, faHistory, faMapMarkerAlt, faDesktop, 
  faGlobe, faTimesCircle, faHome, faMapSigns, faQuestionCircle, faUserFriends, faEllipsisH, faBell
} from '@fortawesome/free-solid-svg-icons';
import Header from './components/Header';
import Notifications from './components/Notifications';
import Home from './pages/Home';
import Login from './pages/Login';
import Signup from './pages/Signup';
import Setup2FA from './pages/Setup2FA';
import NotFound from './pages/NotFound';
import RequireAuth from './components/RequireAuth';
import LockScreen from './components/LockScreen';
import UpdateNotice from './components/UpdateNotice';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { NotificationProvider } from './contexts/NotificationContext';
import { E2EEProvider, useE2EE } from './contexts/E2EEContext';

// Signed-in pages load on demand: the landing page and sign-in don't download the chat app or its crypto
const ChatShell = lazy(() => import('./pages/ChatShell'));
const ChatRoom = lazy(() => import('./pages/ChatRoom'));
const Profile = lazy(() => import('./pages/Profile'));
const AppLink = lazy(() => import('./pages/AppLink'));
const NewMessageNotifier = lazy(() => import('./components/NewMessageNotifier'));
const StoredData = lazy(() => import('./pages/StoredData'));
const Friends = lazy(() => import('./pages/Friends'));
const Legal = lazy(() => import('./pages/legal/Legal'));
const Welcome = lazy(() => import('./pages/Welcome'));
const TermsScreen = lazy(() => import('./components/TermsScreen'));
const LocalLockScreen = lazy(() => import('./components/LocalLockScreen'));
const PasswordSetup = lazy(() => import('./components/PasswordSetup'));
const PageLoading = () => <div className="chats-loading"><div className="spinner" role="status" aria-label="Loading" /></div>;

// Add FontAwesome icons to library
library.add(
  faShieldAlt, faComments, faUser, faUserPlus, faSignInAlt, faSignOutAlt,
  faSync, faPlus, faTimes, faArrowLeft, faArrowDown, faThumbtack, faImage, faPaperclip, faFile, faDownload, faShareAlt, faChevronRight,
  faUsers, faCalendarAlt, faCopy, faCheck, faPaperPlane, faInfoCircle,
  faKey, faCheckCircle, faClock, faLock, faUserMinus, faTrashAlt, faMobileAlt, faUserLock,
  faEye, faEyeSlash, faExclamationTriangle, faHistory, faMapMarkerAlt, faDesktop, 
  faGlobe, faTimesCircle, faHome, faMapSigns, faQuestionCircle, faUserFriends, faEllipsisH, faBell
);

// While Shield is locked nothing else renders: chat pages unmount, so their decrypted messages leave memory and
// their polling stops. The same goes while the account has updated Terms to agree to, or this device's messages
// wait for the password.
const LockGate = ({ children }) => {
  const { isAuthenticated, isLocked, termsRequired } = useAuth();
  // This device keeps its messages under the password, and Shield has just opened: they stay shut until unlocked.
  // A device set up before that was the only way (1.0.9 and older) sets the password up once.
  const { localLocked, needsPasswordSetup } = useE2EE();
  if (!isAuthenticated || !(isLocked || termsRequired || localLocked || needsPasswordSetup)) return children;
  if (isLocked) return <main className="content-container"><LockScreen /></main>;
  let screen = <PasswordSetup />;
  if (termsRequired) screen = <TermsScreen />;
  else if (localLocked) screen = <LocalLockScreen />;
  return <main className="content-container"><Suspense fallback={<PageLoading />}>{screen}</Suspense></main>;
};

function Shield() {
  // Add class to body if app is in standalone mode (added to home screen)
  useEffect(() => {
    if (window.navigator.standalone || window.matchMedia('(display-mode: standalone)').matches) {
      document.body.classList.add('standalone-mode');
    }
  }, []);

  return (
    <Router>
      <AuthProvider>
        <NotificationProvider>
          <E2EEProvider>
            <div className="app-container">
              <LockGate>
                <Header />
                <Suspense fallback={null}><NewMessageNotifier /></Suspense>
                <main className="content-container">
                  <Suspense fallback={<PageLoading />}>
                  <Routes>
                    <Route path="/" element={<Home />} />
                    <Route path="/login" element={<Login />} />
                    <Route path="/signup" element={<Signup />} />
                    <Route path="/setup-2fa" element={<Setup2FA />} />
                    <Route path="/welcome" element={<Welcome />} />
                    <Route path="/terms" element={<Legal page="terms" />} />
                    <Route path="/privacy" element={<Legal page="privacy" />} />
                  
                    {/* The list and the open chat: side by side on wide screens (ChatShell) */}
                    <Route
                      path="/chat"
                      element={
                        <RequireAuth>
                          <ChatShell />
                        </RequireAuth>
                      }
                    >
                      <Route path=":chatId" element={<ChatRoom />} />
                    </Route>
                  
                    <Route 
                      path="/profile" 
                      element={
                        <RequireAuth>
                          <Profile />
                        </RequireAuth>
                      } 
                    />
                    <Route
                      path="/profile/:section"
                      element={
                        <RequireAuth>
                          <Profile />
                        </RequireAuth>
                      }
                    />
                  
                    <Route
                      path="/friends"
                      element={
                        <RequireAuth>
                          <Friends />
                        </RequireAuth>
                      }
                    />

                    <Route
                      path="/account/stored"
                      element={
                        <RequireAuth>
                          <StoredData />
                        </RequireAuth>
                      }
                    />

                    <Route path="/404" element={<NotFound />} />
                    <Route path="*" element={<Navigate to="/404" />} />
                  </Routes>
                  </Suspense>
                </main>
              </LockGate>
              <UpdateNotice />
              <Notifications />
            </div>
          </E2EEProvider>
        </NotificationProvider>
      </AuthProvider>
    </Router>
  );
}

// The desktop app's passkey step stands alone: no session is read, so a locked or signed-in website doesn't get in its way
const App = () => (window.location.pathname === '/app-link'
  ? <Suspense fallback={<PageLoading />}><AppLink /></Suspense> : <Shield />);

export default App; 