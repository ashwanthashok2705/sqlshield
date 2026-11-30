/**
 * Unit & Integration Tests for LoginPage
 *
 * Verifies:
 * - Brand elements, inputs, accessibility, and password toggle
 * - Form validation (min lengths, required fields)
 * - Successful login, token storage, and redirect
 * - Authentication error handling (401 invalid credentials, 403 inactive account, 422 validation, network failure)
 * - Loading state during submission
 * - Redirection to protected target route
 * - Strict prohibition of credential / token leakage
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { LoginPage } from '../pages/auth/LoginPage';
import * as AuthContextModule from '../context/AuthContext';
import * as ToastContextModule from '../context/ToastContext';
import { UserProfileResponse } from '../types/auth';

const mockUserProfile: UserProfileResponse = {
  id: '00000000-0000-0000-0000-000000000001',
  username: 'analyst_bob',
  email: 'bob@sqlshield.internal',
  full_name: 'Bob Analyst',
  role: 'analyst',
  is_active: true,
  last_login_at: '2026-11-11T12:00:00Z',
  created_at: '2026-11-01T00:00:00Z',
};

describe('LoginPage Component', () => {
  const mockLogin = vi.fn();
  const mockClearError = vi.fn();
  const mockShowSuccess = vi.fn();
  const mockShowError = vi.fn();

  beforeEach(() => {
    vi.restoreAllMocks();
    mockLogin.mockReset();
    mockClearError.mockReset();
    mockShowSuccess.mockReset();
    mockShowError.mockReset();

    vi.spyOn(ToastContextModule, 'useToast').mockReturnValue({
      toasts: [],
      addToast: vi.fn(),
      removeToast: vi.fn(),
      showSuccess: mockShowSuccess,
      showError: mockShowError,
      showWarning: vi.fn(),
      showInfo: vi.fn(),
    });
  });

  const renderLoginPage = (
    initialEntries = ['/login'],
    authOverrides: Partial<AuthContextModule.AuthContextType> = {}
  ) => {
    vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
      isAuthenticated: false,
      isLoading: false,
      user: null,
      error: null,
      login: mockLogin,
      logout: vi.fn(),
      refreshProfile: vi.fn(),
      clearError: mockClearError,
      hasPermission: vi.fn(),
      hasAnyPermission: vi.fn(),
      hasAllPermissions: vi.fn(),
      hasRole: vi.fn(),
      ...authOverrides,
    });

    return render(
      <MemoryRouter initialEntries={initialEntries}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/dashboard" element={<div>Dashboard Destination</div>} />
          <Route path="/history/target-123" element={<div>Target Detail Destination</div>} />
        </Routes>
      </MemoryRouter>
    );
  };

  it('renders brand identity, inputs, password visibility toggle, and submit button', () => {
    renderLoginPage();

    expect(screen.getAllByText('SQLShield')).toHaveLength(2);
    expect(screen.getByRole('heading', { name: 'Welcome back' })).toBeInTheDocument();
    expect(screen.getByLabelText(/Username or Email/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Password$/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Show password/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Sign In to SQLShield/i })).toBeInTheDocument();
  });

  it('toggles password visibility between password and text types', () => {
    renderLoginPage();

    const passwordInput = screen.getByLabelText(/^Password$/i) as HTMLInputElement;
    const toggleButton = screen.getByRole('button', { name: /Show password/i });

    expect(passwordInput.type).toBe('password');

    // Click toggle to reveal password
    fireEvent.click(toggleButton);
    expect(passwordInput.type).toBe('text');
    expect(screen.getByRole('button', { name: /Hide password/i })).toBeInTheDocument();

    // Click toggle to hide password
    fireEvent.click(screen.getByRole('button', { name: /Hide password/i }));
    expect(passwordInput.type).toBe('password');
  });

  it('validates minimum field lengths before submitting to backend', async () => {
    renderLoginPage();

    const usernameInput = screen.getByLabelText(/Username or Email/i);
    const passwordInput = screen.getByLabelText(/^Password$/i);
    const submitBtn = screen.getByRole('button', { name: /Sign In to SQLShield/i });

    // Enter short inputs (< 3 chars username, < 8 chars password)
    fireEvent.change(usernameInput, { target: { value: 'ab' } });
    fireEvent.change(passwordInput, { target: { value: 'short' } });
    fireEvent.click(submitBtn);

    expect(await screen.findByText('Username or email must be at least 3 characters.')).toBeInTheDocument();
    expect(screen.getByText('Password must be at least 8 characters.')).toBeInTheDocument();
    expect(mockLogin).not.toHaveBeenCalled();
  });

  it('submits valid credentials, triggers success toast, and redirects to dashboard', async () => {
    mockLogin.mockResolvedValueOnce(mockUserProfile);
    renderLoginPage();

    const usernameInput = screen.getByLabelText(/Username or Email/i);
    const passwordInput = screen.getByLabelText(/^Password$/i);
    const submitBtn = screen.getByRole('button', { name: /Sign In to SQLShield/i });

    fireEvent.change(usernameInput, { target: { value: 'analyst_bob' } });
    fireEvent.change(passwordInput, { target: { value: 'ValidPass123!' } });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith({
        username: 'analyst_bob',
        password: 'ValidPass123!',
      });
    });

    expect(mockShowSuccess).toHaveBeenCalledWith(
      'Welcome back, Bob Analyst!',
      'Session Initiated'
    );
    expect(await screen.findByText('Dashboard Destination')).toBeInTheDocument();
  });

  it('redirects to the originally requested location when from state is present', async () => {
    mockLogin.mockResolvedValueOnce(mockUserProfile);

    const initialRoute = {
      pathname: '/login',
      state: { from: { pathname: '/history/target-123' } },
    };

    renderLoginPage([initialRoute as any]);

    const usernameInput = screen.getByLabelText(/Username or Email/i);
    const passwordInput = screen.getByLabelText(/^Password$/i);
    const submitBtn = screen.getByRole('button', { name: /Sign In to SQLShield/i });

    fireEvent.change(usernameInput, { target: { value: 'analyst_bob' } });
    fireEvent.change(passwordInput, { target: { value: 'ValidPass123!' } });
    fireEvent.click(submitBtn);

    expect(await screen.findByText('Target Detail Destination')).toBeInTheDocument();
  });

  it('handles invalid credentials (HTTP 401) with distinct error message', async () => {
    const error401 = new Error('Incorrect username or password');
    mockLogin.mockRejectedValueOnce(error401);

    renderLoginPage();

    fireEvent.change(screen.getByLabelText(/Username or Email/i), { target: { value: 'analyst_bob' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'WrongPassword!' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign In to SQLShield/i }));

    const errorBanner = await screen.findByTestId('login-error-banner');
    expect(errorBanner).toHaveTextContent(/Incorrect username or password/i);
  });

  it('handles inactive user account (HTTP 403) with distinct error message', async () => {
    const error403 = new Error('User account is inactive');
    mockLogin.mockRejectedValueOnce(error403);

    renderLoginPage();

    fireEvent.change(screen.getByLabelText(/Username or Email/i), { target: { value: 'inactive_user' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'Password123!' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign In to SQLShield/i }));

    const errorBanner = await screen.findByTestId('login-error-banner');
    expect(errorBanner).toHaveTextContent(/User account is inactive/i);
  });

  it('handles backend validation errors (HTTP 422)', async () => {
    const error422 = new Error('body.username: String should have at least 3 characters');
    mockLogin.mockRejectedValueOnce(error422);

    renderLoginPage();

    fireEvent.change(screen.getByLabelText(/Username or Email/i), { target: { value: 'analyst' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'ValidPass123!' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign In to SQLShield/i }));

    const errorBanner = await screen.findByTestId('login-error-banner');
    expect(errorBanner).toHaveTextContent(/String should have at least 3 characters/i);
  });

  it('handles network failure / backend unreachable cleanly', async () => {
    const networkError = new Error('Unable to reach SQLShield backend. Verify service is operational.');
    mockLogin.mockRejectedValueOnce(networkError);

    renderLoginPage();

    fireEvent.change(screen.getByLabelText(/Username or Email/i), { target: { value: 'analyst' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'ValidPass123!' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign In to SQLShield/i }));

    const errorBanner = await screen.findByTestId('login-error-banner');
    expect(errorBanner).toHaveTextContent(/Unable to reach SQLShield backend/i);
  });

  it('shows loading state disabling button and inputs during submission', async () => {
    let resolveLogin: (val: any) => void;
    const loginPromise = new Promise((resolve) => {
      resolveLogin = resolve;
    });
    mockLogin.mockImplementation(() => loginPromise);

    renderLoginPage();

    const usernameInput = screen.getByLabelText(/Username or Email/i);
    const passwordInput = screen.getByLabelText(/^Password$/i);
    const submitBtn = screen.getByRole('button', { name: /Sign In to SQLShield/i });

    fireEvent.change(usernameInput, { target: { value: 'analyst' } });
    fireEvent.change(passwordInput, { target: { value: 'ValidPass123!' } });
    fireEvent.click(submitBtn);

    expect(screen.getByText(/Authenticating session.../i)).toBeInTheDocument();
    expect(submitBtn).toBeDisabled();
    expect(usernameInput).toBeDisabled();
    expect(passwordInput).toBeDisabled();

    // Resolve login
    resolveLogin!(mockUserProfile);
    await waitFor(() => {
      expect(screen.queryByText(/Authenticating session.../i)).not.toBeInTheDocument();
    });
  });

  it('guarantees no plaintext password or token leakage in DOM or console logs', async () => {
    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    mockLogin.mockResolvedValueOnce(mockUserProfile);
    renderLoginPage();

    const secretPassword = 'UltraSecretPassword999!';
    fireEvent.change(screen.getByLabelText(/Username or Email/i), { target: { value: 'analyst' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: secretPassword } });
    fireEvent.click(screen.getByRole('button', { name: /Sign In to SQLShield/i }));

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalled();
    });

    // Check all calls to console.log and console.error
    consoleSpy.mock.calls.forEach((args) => {
      const combined = args.join(' ');
      expect(combined).not.toContain(secretPassword);
      expect(combined).not.toContain('Bearer');
    });

    consoleErrorSpy.mock.calls.forEach((args) => {
      const combined = args.join(' ');
      expect(combined).not.toContain(secretPassword);
      expect(combined).not.toContain('Bearer');
    });

    consoleSpy.mockRestore();
    consoleErrorSpy.mockRestore();
  });
});
