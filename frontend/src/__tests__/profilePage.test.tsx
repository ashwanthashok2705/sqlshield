/**
 * Unit & Integration Tests for ProfilePage
 *
 * Verifies:
 * - Profile loading and display of all fields (full_name, username, email, role, status, creation date, last login)
 * - Self-role modification and self-deactivation protection (strictly read-only)
 * - Profile editing and validation (display name length, email format)
 * - Successful update via userService.updateUser and global AuthContext refresh
 * - API failure handling (409 conflict email, 422 validation, etc.)
 * - Password update validation (minimum 8 characters, password match) and submission
 * - Manual refresh of profile data
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ProfilePage } from '../pages/profile/ProfilePage';
import * as AuthContextModule from '../context/AuthContext';
import * as ToastContextModule from '../context/ToastContext';
import { userService } from '../services/userService';
import { UserProfileResponse } from '../types/auth';

const mockAnalystUser: UserProfileResponse = {
  id: '00000000-0000-0000-0000-000000000001',
  username: 'analyst_bob',
  email: 'bob@sqlshield.internal',
  full_name: 'Bob Analyst',
  role: 'analyst',
  is_active: true,
  last_login_at: '2026-11-11T12:00:00Z',
  created_at: '2026-11-01T00:00:00Z',
};

describe('ProfilePage Component', () => {
  const mockRefreshProfile = vi.fn();
  const mockShowSuccess = vi.fn();
  const mockShowError = vi.fn();

  beforeEach(() => {
    vi.restoreAllMocks();
    mockRefreshProfile.mockReset();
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

  const renderProfilePage = (
    user: UserProfileResponse | null = mockAnalystUser,
    isLoading = false
  ) => {
    vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
      isAuthenticated: !!user,
      isLoading,
      user,
      error: null,
      login: vi.fn(),
      logout: vi.fn(),
      refreshProfile: mockRefreshProfile,
      clearError: vi.fn(),
      hasPermission: vi.fn(),
      hasAnyPermission: vi.fn(),
      hasAllPermissions: vi.fn(),
      hasRole: vi.fn(),
    });

    return render(
      <MemoryRouter>
        <ProfilePage />
      </MemoryRouter>
    );
  };

  it('renders loading state when profile is actively fetching', () => {
    renderProfilePage(null, true);
    expect(screen.getByTestId('profile-loading')).toBeInTheDocument();
    expect(screen.getByText(/Loading authenticated profile data.../i)).toBeInTheDocument();
  });

  it('displays all backend profile fields correctly in view mode', () => {
    renderProfilePage();

    // Display Name
    expect(screen.getByTestId('profile-display-name')).toHaveTextContent('Bob Analyst');
    // Email
    expect(screen.getByTestId('profile-email-address')).toHaveTextContent('bob@sqlshield.internal');
    // Username
    expect(screen.getByTestId('profile-username')).toHaveTextContent('analyst_bob');
    // Role Badge
    const roleBadge = screen.getByTestId('profile-role-badge');
    expect(roleBadge).toHaveTextContent(/SOC Analyst/i);
    // Status Badge
    const statusBadge = screen.getByTestId('profile-status-badge');
    expect(statusBadge).toHaveTextContent(/Active Account/i);
    // User UUID
    expect(screen.getByText('00000000-0000-0000-0000-000000000001')).toBeInTheDocument();
    // Created timestamp
    expect(screen.getByTestId('profile-created-at')).toBeInTheDocument();
    // Last login timestamp
    expect(screen.getByTestId('profile-last-login')).toBeInTheDocument();
  });

  it('strictly protects against self-role modification and self-deactivation', () => {
    renderProfilePage();

    // Verify there are NO select, dropdown, or radio inputs for role or status
    expect(screen.queryByRole('combobox', { name: /role/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: /active|status/i })).not.toBeInTheDocument();

    // Verify immutable badges and RBAC guard notice
    expect(screen.getByText(/Role assignments and account activation states are managed exclusively through System Administration/i)).toBeInTheDocument();
    expect(screen.getByText('Immutable')).toBeInTheDocument();
  });

  it('allows entering and cancelling edit mode without saving changes', () => {
    renderProfilePage();

    const editBtn = screen.getByTestId('edit-profile-button');
    fireEvent.click(editBtn);

    const nameInput = screen.getByLabelText(/Full Display Name/i) as HTMLInputElement;
    const emailInput = screen.getByLabelText(/Email Address/i) as HTMLInputElement;

    expect(nameInput.value).toBe('Bob Analyst');
    expect(emailInput.value).toBe('bob@sqlshield.internal');

    // Modify input
    fireEvent.change(nameInput, { target: { value: 'Modified Name' } });
    expect(nameInput.value).toBe('Modified Name');

    // Cancel edit
    const cancelBtn = screen.getByTestId('cancel-profile-button');
    fireEvent.click(cancelBtn);

    // Verify back in view mode with original name
    expect(screen.getByTestId('profile-display-name')).toHaveTextContent('Bob Analyst');
    expect(screen.queryByLabelText(/Full Display Name/i)).not.toBeInTheDocument();
  });

  it('validates email format before submitting profile update', async () => {
    renderProfilePage();

    fireEvent.click(screen.getByTestId('edit-profile-button'));
    const emailInput = screen.getByLabelText(/Email Address/i);
    const saveBtn = screen.getByTestId('save-profile-button');

    // Enter invalid email
    fireEvent.change(emailInput, { target: { value: 'not-an-email' } });
    fireEvent.click(saveBtn);

    expect(await screen.findByText(/Please enter a valid email address/i)).toBeInTheDocument();
    expect(screen.getByTestId('profile-error-banner')).toHaveTextContent(/Please correct the validation errors/i);
  });

  it('successfully updates profile details, refreshes AuthContext, and displays success notification', async () => {
    const updateSpy = vi.spyOn(userService, 'updateUser').mockResolvedValueOnce({
      ...mockAnalystUser,
      full_name: 'Bob J. Analyst',
      email: 'bob.new@sqlshield.internal',
      updated_at: '2026-11-11T13:00:00Z',
    });
    mockRefreshProfile.mockResolvedValueOnce({
      ...mockAnalystUser,
      full_name: 'Bob J. Analyst',
      email: 'bob.new@sqlshield.internal',
    });

    renderProfilePage();

    fireEvent.click(screen.getByTestId('edit-profile-button'));

    const nameInput = screen.getByLabelText(/Full Display Name/i);
    const emailInput = screen.getByLabelText(/Email Address/i);
    const saveBtn = screen.getByTestId('save-profile-button');

    fireEvent.change(nameInput, { target: { value: 'Bob J. Analyst' } });
    fireEvent.change(emailInput, { target: { value: 'bob.new@sqlshield.internal' } });
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(mockAnalystUser.id, {
        full_name: 'Bob J. Analyst',
        email: 'bob.new@sqlshield.internal',
      });
    });

    expect(mockRefreshProfile).toHaveBeenCalledTimes(1);
    expect(mockShowSuccess).toHaveBeenCalledWith(
      'Profile information updated successfully.',
      'Profile Saved'
    );
  });

  it('handles backend conflict error during profile update (e.g. email already registered)', async () => {
    vi.spyOn(userService, 'updateUser').mockRejectedValueOnce(
      new Error("Email 'already.taken@sqlshield.internal' is already registered")
    );

    renderProfilePage();

    fireEvent.click(screen.getByTestId('edit-profile-button'));

    const emailInput = screen.getByLabelText(/Email Address/i);
    fireEvent.change(emailInput, { target: { value: 'already.taken@sqlshield.internal' } });
    fireEvent.click(screen.getByTestId('save-profile-button'));

    const errorBanner = await screen.findByTestId('profile-error-banner');
    expect(errorBanner).toHaveTextContent(/already registered/i);
    expect(mockRefreshProfile).not.toHaveBeenCalled();
  });

  it('validates password requirements (length >= 8 and matching confirmation)', async () => {
    renderProfilePage();

    fireEvent.click(screen.getByTestId('change-password-button'));

    const newPassInput = screen.getByTestId('new-password-input');
    const confirmPassInput = screen.getByTestId('confirm-password-input');
    const submitBtn = screen.getByTestId('submit-password-button');

    // 1. Too short
    fireEvent.change(newPassInput, { target: { value: 'short' } });
    fireEvent.change(confirmPassInput, { target: { value: 'short' } });
    fireEvent.click(submitBtn);

    expect(await screen.findByText('Password must be at least 8 characters long.')).toBeInTheDocument();

    // 2. Mismatched confirmation
    fireEvent.change(newPassInput, { target: { value: 'NewPassword123!' } });
    fireEvent.change(confirmPassInput, { target: { value: 'DifferentPassword123!' } });
    fireEvent.click(submitBtn);

    expect(await screen.findByText('Passwords do not match.')).toBeInTheDocument();
  });

  it('successfully updates password via userService.updateUser', async () => {
    const updateSpy = vi.spyOn(userService, 'updateUser').mockResolvedValueOnce({
      ...mockAnalystUser,
      updated_at: '2026-11-11T14:00:00Z',
    });

    renderProfilePage();

    fireEvent.click(screen.getByTestId('change-password-button'));

    fireEvent.change(screen.getByTestId('new-password-input'), { target: { value: 'BrandNewSecurePassword123!' } });
    fireEvent.change(screen.getByTestId('confirm-password-input'), { target: { value: 'BrandNewSecurePassword123!' } });
    fireEvent.click(screen.getByTestId('submit-password-button'));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(mockAnalystUser.id, {
        password: 'BrandNewSecurePassword123!',
      });
    });

    expect(await screen.findByTestId('password-success-banner')).toHaveTextContent(/successfully updated/i);
    expect(mockShowSuccess).toHaveBeenCalledWith(
      'Password updated successfully.',
      'Security Credentials'
    );
  });

  it('handles backend error during password update', async () => {
    vi.spyOn(userService, 'updateUser').mockRejectedValueOnce(
      new Error('Password does not meet backend security criteria')
    );

    renderProfilePage();

    fireEvent.click(screen.getByTestId('change-password-button'));

    fireEvent.change(screen.getByTestId('new-password-input'), { target: { value: 'ValidPass123!' } });
    fireEvent.change(screen.getByTestId('confirm-password-input'), { target: { value: 'ValidPass123!' } });
    fireEvent.click(screen.getByTestId('submit-password-button'));

    const errorBanner = await screen.findByTestId('password-error-banner');
    expect(errorBanner).toHaveTextContent(/does not meet backend security criteria/i);
  });

  it('triggers manual refresh when Refresh Profile button is clicked', async () => {
    mockRefreshProfile.mockResolvedValueOnce(mockAnalystUser);
    renderProfilePage();

    const refreshBtn = screen.getByRole('button', { name: /Refresh profile details/i });
    fireEvent.click(refreshBtn);

    await waitFor(() => {
      expect(mockRefreshProfile).toHaveBeenCalledTimes(1);
    });

    expect(mockShowSuccess).toHaveBeenCalledWith(
      'User profile data refreshed from server.',
      'Refreshed'
    );
  });
});
