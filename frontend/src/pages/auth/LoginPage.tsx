/**
 * SQLShield Security Operations Center (SOC) Login Interface
 *
 * Implements:
 * 1. Accessible light enterprise login presentation.
 * 2. Strict backend contract alignment (username: min 3 chars, password: min 8 chars).
 * 3. Interactive password visibility toggle with accessibility attributes.
 * 4. Client-side and server-side validation error reporting with Pydantic extraction.
 * 5. Distinct handling for invalid credentials (401), inactive accounts (403), and network dropouts.
 * 6. In-memory access token + sessionStorage refresh token flow via AuthContext.
 * 7. Redirect preserving original protected route destination.
 * 8. Zero password persistence and zero token logging.
 */

import React, { useState, useEffect } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { Shield, Lock, AlertCircle, Eye, EyeOff, Loader2 } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { extractErrorMessage } from '../../utils/errors';

export const LoginPage: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, isAuthenticated, isLoading: isAuthLoading, error: contextError, clearError } = useAuth();
  const { showSuccess } = useToast();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Field-level validation states
  const [usernameTouched, setUsernameTouched] = useState(false);
  const [passwordTouched, setPasswordTouched] = useState(false);
  const [usernameError, setUsernameError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);

  // Retrieve origin route if redirected from a protected route
  const from = (location.state as { from?: { pathname: string } })?.from?.pathname || '/dashboard';

  // Synchronize context error (e.g. session expired) into local error banner
  useEffect(() => {
    if (contextError) {
      setErrorMessage(contextError);
    }
  }, [contextError]);

  // Validate fields dynamically
  const validateUsername = (val: string): string | null => {
    const trimmed = val.trim();
    if (!trimmed) {
      return 'Username or email is required.';
    }
    if (trimmed.length < 3) {
      return 'Username or email must be at least 3 characters.';
    }
    if (trimmed.length > 64) {
      return 'Username or email cannot exceed 64 characters.';
    }
    return null;
  };

  const validatePassword = (val: string): string | null => {
    if (!val) {
      return 'Password is required.';
    }
    if (val.length < 8) {
      return 'Password must be at least 8 characters.';
    }
    if (val.length > 128) {
      return 'Password cannot exceed 128 characters.';
    }
    return null;
  };

  const handleUsernameChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setUsername(val);
    if (usernameTouched) {
      setUsernameError(validateUsername(val));
    }
    if (errorMessage) {
      setErrorMessage(null);
      clearError();
    }
  };

  const handlePasswordChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setPassword(val);
    if (passwordTouched) {
      setPasswordError(validatePassword(val));
    }
    if (errorMessage) {
      setErrorMessage(null);
      clearError();
    }
  };

  // If already authenticated and not actively bootstrapping, redirect to destination
  if (isAuthenticated && !isAuthLoading) {
    return <Navigate to={from} replace />;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setUsernameTouched(true);
    setPasswordTouched(true);

    const uError = validateUsername(username);
    const pError = validatePassword(password);
    setUsernameError(uError);
    setPasswordError(pError);

    if (uError || pError) {
      setErrorMessage('Please correct the validation errors below.');
      return;
    }

    try {
      setSubmitting(true);
      setErrorMessage(null);
      clearError();

      const userProfile = await login({ username: username.trim(), password });
      showSuccess(
        `Welcome back, ${userProfile.full_name || userProfile.username}!`,
        'Session Initiated'
      );
      navigate(from, { replace: true });
    } catch (err: unknown) {
      const parsedError = extractErrorMessage(
        err,
        'Authentication failed. Please verify your credentials and try again.'
      );
      setErrorMessage(parsedError);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="sq-login">
      <section className="sq-login-story" aria-label="About SQLShield">
        <div className="sq-brand"><span className="sq-brand-mark"><Shield size={24}/></span>SQLShield</div>
        <div className="sq-eyebrow" style={{ color: '#C7D2FE' }}>Intelligent SQL injection detection and prevention</div>
        <h1>Understand the threat.<br/>Protect the operation.</h1>
        <p>One workspace for hybrid detection, explainable analysis, and verified gateway enforcement.</p>
        <ul><li><Shield size={18}/>Inspect inputs before protected execution</li><li><Eye size={18}/>Understand the evidence behind each decision</li><li><Lock size={18}/>Review activity with role-based access</li></ul>
      </section>
      <section className="sq-login-form-area" aria-label="Sign in">
        <div className="sq-login-form">
          <div className="sq-brand sq-login-mobile-brand"><span className="sq-brand-mark"><Shield size={22}/></span>SQLShield</div>
          <div className="sq-eyebrow">Security workspace</div>
          <h2>Welcome back</h2><p>Sign in to your SQLShield account.</p>
          {errorMessage && <div role="alert" data-testid="login-error-banner" className="sq-notice sq-error"><AlertCircle size={16} aria-hidden="true"/> {errorMessage}</div>}
          <form onSubmit={handleSubmit} noValidate>
            <div><label htmlFor="username">Username or email</label>
              <input id="username" name="username" autoComplete="username" value={username} onChange={handleUsernameChange} onBlur={() => { setUsernameTouched(true); setUsernameError(validateUsername(username)); }} disabled={submitting} aria-invalid={!!usernameError && usernameTouched} aria-describedby={usernameError ? 'username-error' : undefined} placeholder="Enter your username or email" required/>
              {usernameTouched && usernameError && <span id="username-error" className="sq-field-error" role="alert">{usernameError}</span>}
            </div>
            <div><label htmlFor="password">Password</label><div className="sq-password-field">
              <input id="password" name="password" type={showPassword ? 'text' : 'password'} autoComplete="current-password" value={password} onChange={handlePasswordChange} onBlur={() => { setPasswordTouched(true); setPasswordError(validatePassword(password)); }} disabled={submitting} aria-invalid={!!passwordError && passwordTouched} aria-describedby={passwordError ? 'password-error' : undefined} placeholder="Enter your password" required/>
              <button type="button" onClick={() => setShowPassword(v => !v)} disabled={submitting} aria-label={showPassword ? 'Hide password' : 'Show password'}>{showPassword ? <EyeOff size={18}/> : <Eye size={18}/>}</button>
            </div>{passwordTouched && passwordError && <span id="password-error" className="sq-field-error" role="alert">{passwordError}</span>}</div>
            <button className="sq-primary" type="submit" disabled={submitting} aria-busy={submitting}>{submitting ? <><Loader2 size={16} style={{ animation: 'spin 1s linear infinite' }}/> Authenticating session...</> : 'Sign In to SQLShield'}</button>
          </form>
          <p className="sq-login-footer">Authorized access only. Use the account assigned to you by your administrator.</p>
        </div>
      </section>
    </div>
  );
};
export default LoginPage;
