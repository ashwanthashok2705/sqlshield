/**
 * SQLShield User Account Profile Interface
 *
 * Implements:
 * 1. Self-service profile visualization conforming to backend schemas (auth/me & users/{id}).
 * 2. Displays only backend-supported fields: full_name, username, email, role, is_active, created_at, last_login_at.
 * 3. Editable fields (full_name, email) with validation and save/cancel lifecycle.
 * 4. Password update functionality with min 8 char validation and visibility toggles.
 * 5. Strict self-role modification and self-deactivation protection (roles and status are read-only).
 * 6. Global session synchronization via refreshProfile upon successful update.
 * 7. Dark SOC cybersecurity styling (#F5F7FA, #FFFFFF, #4F46E5, JetBrains Mono for metadata).
 */

import React, { useState, useEffect } from 'react';
import {
  User,
  Mail,
  Shield,
  Key,
  Calendar,
  Clock,
  CheckCircle2,
  AlertCircle,
  Edit3,
  X,
  Save,
  Eye,
  EyeOff,
  RefreshCw,
  Lock,
  Copy,
  Check,
  Activity,
  Loader2,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { userService } from '../../services/userService';
import { getRoleBadgeStyle, getRoleDisplayName, getRolePermissions } from '../../utils/rbac';
import { extractErrorMessage } from '../../utils/errors';

export const ProfilePage: React.FC = () => {
  const { user, refreshProfile, isLoading: isAuthLoading } = useAuth();
  const { showSuccess, showError } = useToast();

  // Profile Edit State
  const [isEditingProfile, setIsEditingProfile] = useState<boolean>(false);
  const [fullNameInput, setFullNameInput] = useState<string>('');
  const [emailInput, setEmailInput] = useState<string>('');
  const [isSavingProfile, setIsSavingProfile] = useState<boolean>(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [fullNameError, setFullNameError] = useState<string | null>(null);
  const [emailError, setEmailError] = useState<string | null>(null);

  // Password Change State
  const [isChangingPassword, setIsChangingPassword] = useState<boolean>(false);
  const [newPassword, setNewPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showNewPassword, setShowNewPassword] = useState<boolean>(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState<boolean>(false);
  const [isSavingPassword, setIsSavingPassword] = useState<boolean>(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null);
  const [newPasswordError, setNewPasswordError] = useState<string | null>(null);
  const [confirmPasswordError, setConfirmPasswordError] = useState<string | null>(null);

  // Manual Profile Refresh State
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<boolean>(false);

  // Synchronize inputs when user state updates
  useEffect(() => {
    if (user) {
      setFullNameInput(user.full_name || '');
      setEmailInput(user.email || '');
    }
  }, [user]);

  // Validation functions
  const validateFullName = (val: string): string | null => {
    if (val.length > 128) {
      return 'Display name cannot exceed 128 characters.';
    }
    return null;
  };

  const validateEmail = (val: string): string | null => {
    const trimmed = val.trim();
    if (!trimmed) {
      return 'Email address is required.';
    }
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailPattern.test(trimmed)) {
      return 'Please enter a valid email address (e.g. user@domain.com).';
    }
    if (trimmed.length > 255) {
      return 'Email cannot exceed 255 characters.';
    }
    return null;
  };

  const validateNewPassword = (val: string): string | null => {
    if (!val) {
      return 'New password is required.';
    }
    if (val.length < 8) {
      return 'Password must be at least 8 characters long.';
    }
    if (val.length > 128) {
      return 'Password cannot exceed 128 characters.';
    }
    return null;
  };

  const validateConfirmPassword = (val: string, targetNewPass: string): string | null => {
    if (!val) {
      return 'Please confirm your new password.';
    }
    if (val !== targetNewPass) {
      return 'Passwords do not match.';
    }
    return null;
  };

  const handleManualRefresh = async () => {
    try {
      setIsRefreshing(true);
      const updated = await refreshProfile();
      if (updated) {
        showSuccess('User profile data refreshed from server.', 'Refreshed');
      }
    } catch {
      showError('Failed to refresh user profile.', 'Error');
    } finally {
      setIsRefreshing(false);
    }
  };

  const handleCopyId = () => {
    if (user?.id) {
      navigator.clipboard.writeText(user.id);
      setCopiedId(true);
      setTimeout(() => setCopiedId(false), 2000);
    }
  };

  const handleStartEditProfile = () => {
    if (user) {
      setFullNameInput(user.full_name || '');
      setEmailInput(user.email || '');
      setFullNameError(null);
      setEmailError(null);
      setProfileError(null);
      setIsEditingProfile(true);
    }
  };

  const handleCancelEditProfile = () => {
    if (user) {
      setFullNameInput(user.full_name || '');
      setEmailInput(user.email || '');
    }
    setFullNameError(null);
    setEmailError(null);
    setProfileError(null);
    setIsEditingProfile(false);
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;

    const fnErr = validateFullName(fullNameInput);
    const emErr = validateEmail(emailInput);
    setFullNameError(fnErr);
    setEmailError(emErr);

    if (fnErr || emErr) {
      setProfileError('Please correct the validation errors before saving.');
      return;
    }

    try {
      setIsSavingProfile(true);
      setProfileError(null);

      const payload = {
        full_name: fullNameInput.trim() ? fullNameInput.trim() : null,
        email: emailInput.trim().toLowerCase(),
      };

      await userService.updateUser(user.id, payload);
      await refreshProfile();

      showSuccess('Profile information updated successfully.', 'Profile Saved');
      setIsEditingProfile(false);
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to update profile details.');
      setProfileError(msg);
    } finally {
      setIsSavingProfile(false);
    }
  };

  const handleStartPasswordChange = () => {
    setNewPassword('');
    setConfirmPassword('');
    setNewPasswordError(null);
    setConfirmPasswordError(null);
    setPasswordError(null);
    setPasswordSuccess(null);
    setIsChangingPassword(true);
  };

  const handleCancelPasswordChange = () => {
    setNewPassword('');
    setConfirmPassword('');
    setNewPasswordError(null);
    setConfirmPasswordError(null);
    setPasswordError(null);
    setIsChangingPassword(false);
  };

  const handleSavePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;

    const npErr = validateNewPassword(newPassword);
    const cpErr = validateConfirmPassword(confirmPassword, newPassword);
    setNewPasswordError(npErr);
    setConfirmPasswordError(cpErr);

    if (npErr || cpErr) {
      setPasswordError('Please correct the password errors before submitting.');
      return;
    }

    try {
      setIsSavingPassword(true);
      setPasswordError(null);
      setPasswordSuccess(null);

      await userService.updateUser(user.id, {
        password: newPassword,
      });

      setNewPassword('');
      setConfirmPassword('');
      setPasswordSuccess('Account password has been successfully updated.');
      showSuccess('Password updated successfully.', 'Security Credentials');
      setTimeout(() => {
        setIsChangingPassword(false);
      }, 1500);
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to update account password.');
      setPasswordError(msg);
    } finally {
      setIsSavingPassword(false);
    }
  };

  if (isAuthLoading && !user) {
    return (
      <div
        data-testid="profile-loading"
        style={{
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          minHeight: '400px',
          gap: '12px',
          color: 'var(--text-secondary)',
        }}
      >
        <Loader2 size={32} color="#4F46E5" className="animate-spin" style={{ animation: 'spin 1s linear infinite' }} />
        <span>Loading authenticated profile data...</span>
      </div>
    );
  }

  const roleBadgeStyle = user ? getRoleBadgeStyle(user.role) : null;
  const permissions = user ? getRolePermissions(user.role) : [];

  // Format ISO timestamps
  const formatTimestamp = (isoString?: string | null): string => {
    if (!isoString) return 'Not available';
    try {
      const date = new Date(isoString);
      return (
        date.toLocaleString('en-US', {
          year: 'numeric',
          month: 'short',
          day: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false,
          timeZoneName: 'short',
        })
      );
    } catch {
      return isoString;
    }
  };

  return (
    <div
      data-testid="profile-page" className="sq-profile"
      style={{
        maxWidth: '1000px',
        margin: '0 auto',
        display: 'flex',
        flexDirection: 'column',
        gap: '24px',
        fontFamily: "'Plus Jakarta Sans', system-ui, -apple-system, sans-serif",
      }}
    >
      {/* Page Header with Action Bar */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '16px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: '48px',
              height: '48px',
              borderRadius: '10px',
              backgroundColor: 'rgba(79, 70, 229, 0.1)',
              border: '1px solid rgba(79, 70, 229, 0.3)',
              boxShadow: '0 0 15px rgba(79, 70, 229, 0.15)',
            }}
          >
            <Shield size={26} color="#4F46E5" />
          </div>
          <div>
            <h1
              style={{
                fontSize: '1.5rem',
                fontWeight: 800,
                color: '#1E293B',
                letterSpacing: '-0.02em',
                margin: 0,
              }}
            >
              User Account Profile
            </h1>
            <p style={{ fontSize: '0.8125rem', color: '#64748B', margin: '4px 0 0 0' }}>
              Identity, credentials, and access role verification
            </p>
          </div>
        </div>

        <button
          onClick={handleManualRefresh}
          disabled={isRefreshing}
          aria-label="Refresh profile details"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '8px 14px',
            borderRadius: '6px',
            backgroundColor: 'rgba(255, 255, 255, 0.04)',
            border: '1px solid var(--border-subtle)',
            color: '#1E293B',
            fontSize: '0.8125rem',
            fontWeight: 600,
            cursor: isRefreshing ? 'wait' : 'pointer',
            transition: 'all 0.2s ease',
          }}
        >
          <RefreshCw
            size={14}
            color="#4F46E5"
            style={{ animation: isRefreshing ? 'spin 1s linear infinite' : 'none' }}
          />
          <span>{isRefreshing ? 'Refreshing...' : 'Refresh Profile'}</span>
        </button>
      </div>

      {/* Main Identity Banner Card */}
      <div
        style={{
          padding: '24px 28px',
          borderRadius: '12px',
          backgroundColor: 'var(--bg-secondary)',
          border: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '20px',
        }}
      >
        <div className="sq-profile-identity" style={{ display: 'flex', alignItems: 'center', gap: '20px' }}>
          {/* Avatar Icon */}
          <div
            style={{
              width: '64px',
              height: '64px',
              borderRadius: '50%',
              backgroundColor: 'rgba(79, 70, 229, 0.1)',
              border: `2px solid ${roleBadgeStyle?.border || '#4F46E5'}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '1.5rem',
              fontWeight: 800,
              color: '#4F46E5',
              boxShadow: '0 0 20px rgba(79, 70, 229, 0.2)',
            }}
          >
            {user?.full_name ? user.full_name.charAt(0).toUpperCase() : user?.username.charAt(0).toUpperCase()}
          </div>

          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
              <span style={{ fontSize: '1.25rem', fontWeight: 800, color: '#1E293B' }}>
                {user?.full_name || user?.username}
              </span>
              {/* Account Status Pill */}
              <span
                data-testid="profile-status-badge"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '2px 8px',
                  borderRadius: '12px',
                  fontSize: '0.8125rem',
                  fontWeight: 700,
                  backgroundColor: user?.is_active ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)',
                  color: user?.is_active ? '#047857' : '#B91C1C',
                  border: user?.is_active ? '1px solid rgba(16, 185, 129, 0.3)' : '1px solid rgba(244, 63, 94, 0.3)',
                }}
              >
                <span
                  style={{
                    width: '6px',
                    height: '6px',
                    borderRadius: '50%',
                    backgroundColor: user?.is_active ? '#047857' : '#B91C1C',
                  }}
                />
                {user?.is_active ? 'Active Account' : 'Inactive'}
              </span>

              {/* Role Badge */}
              {user && roleBadgeStyle && (
                <span
                  data-testid="profile-role-badge"
                  style={{
                    padding: '2px 8px',
                    borderRadius: '12px',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    fontFamily: "'JetBrains Mono', monospace",
                    textTransform: 'uppercase',
                    backgroundColor: roleBadgeStyle.bg,
                    color: roleBadgeStyle.color,
                    border: `1px solid ${roleBadgeStyle.border}`,
                  }}
                >
                  {getRoleDisplayName(user.role)}
                </span>
              )}
            </div>

            {/* Email and System UUID chip */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '16px',
                marginTop: '6px',
                flexWrap: 'wrap',
                fontSize: '0.8125rem',
                color: '#64748B',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Mail size={14} color="#64748b" />
                <span>{user?.email}</span>
              </div>
              <div className="sq-profile-id" style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                <span style={{ color: '#64748b' }}>ID:</span>
                <span
                  style={{
                    fontFamily: "'JetBrains Mono', monospace",
                    fontSize: '0.8125rem',
                    color: 'var(--text-primary)',
                  }}
                >
                  {user?.id}
                </span>
                <button
                  type="button"
                  onClick={handleCopyId}
                  title="Copy User UUID"
                  style={{
                    background: 'none',
                    border: 'none',
                    padding: '2px',
                    cursor: 'pointer',
                    color: copiedId ? '#047857' : '#64748b',
                  }}
                >
                  {copiedId ? <Check size={12} /> : <Copy size={12} />}
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Quick Edit Profile Button */}
        {!isEditingProfile && (
          <button
            onClick={handleStartEditProfile}
            data-testid="edit-profile-button"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '8px 16px',
              borderRadius: '6px',
              backgroundColor: 'rgba(79, 70, 229, 0.1)',
              border: '1px solid rgba(79, 70, 229, 0.3)',
              color: '#4F46E5',
              fontSize: '0.8125rem',
              fontWeight: 700,
              cursor: 'pointer',
              transition: 'all 0.2s ease',
            }}
          >
            <Edit3 size={14} />
            <span>Edit Profile</span>
          </button>
        )}
      </div>

      {/* Grid Layout: Profile Details & Security Credentials */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 440px), 1fr))',
          gap: '24px',
        }}
      >
        {/* Section 1: Profile Information (Editable full_name & email) */}
        <div
          style={{
            padding: '24px',
            borderRadius: '12px',
            backgroundColor: 'var(--bg-secondary)',
            border: '1px solid var(--border-subtle)',
          }}
        >
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '20px',
              borderBottom: '1px solid var(--border-subtle)',
              paddingBottom: '12px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <User size={18} color="#4F46E5" />
              <h2 style={{ fontSize: '1rem', fontWeight: 700, color: '#1E293B', margin: 0 }}>
                General Information
              </h2>
            </div>
            {isEditingProfile && (
              <span
                style={{
                  fontSize: '0.8125rem',
                  color: '#4F46E5',
                  backgroundColor: 'rgba(79, 70, 229, 0.1)',
                  padding: '2px 8px',
                  borderRadius: '4px',
                  fontWeight: 600,
                }}
              >
                Editing
              </span>
            )}
          </div>

          {profileError && (
            <div
              role="alert"
              data-testid="profile-error-banner"
              style={{
                display: 'flex',
                alignItems: 'flex-start',
                gap: '8px',
                padding: '10px 12px',
                borderRadius: '6px',
                backgroundColor: 'rgba(244, 63, 94, 0.1)',
                border: '1px solid rgba(244, 63, 94, 0.3)',
                color: '#B91C1C',
                fontSize: '0.8125rem',
                marginBottom: '16px',
              }}
            >
              <AlertCircle size={15} color="#DC2626" style={{ flexShrink: 0, marginTop: '2px' }} />
              <span>{profileError}</span>
            </div>
          )}

          {isEditingProfile ? (
            /* Edit Form */
            <form noValidate onSubmit={handleSaveProfile} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              {/* Full Name Field */}
              <div>
                <label
                  htmlFor="full_name"
                  style={{
                    display: 'block',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: '#64748B',
                    marginBottom: '6px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                  }}
                >
                  Full Display Name
                </label>
                <input
                  id="full_name"
                  type="text"
                  maxLength={128}
                  value={fullNameInput}
                  onChange={(e) => {
                    setFullNameInput(e.target.value);
                    setFullNameError(validateFullName(e.target.value));
                  }}
                  placeholder="e.g. John Doe"
                  disabled={isSavingProfile}
                  style={{
                    width: '100%',
                    padding: '10px 12px',
                    borderRadius: '6px',
                    backgroundColor: 'rgba(255, 255, 255, 0.04)',
                    border: fullNameError ? '1px solid #DC2626' : '1px solid var(--border-subtle)',
                    color: '#1E293B',
                    fontSize: '0.875rem',
                    outline: 'none',
                  }}
                />
                {fullNameError && (
                  <span style={{ fontSize: '0.8125rem', color: '#B91C1C', marginTop: '4px', display: 'block' }}>
                    {fullNameError}
                  </span>
                )}
              </div>

              {/* Email Address Field */}
              <div>
                <label
                  htmlFor="email"
                  style={{
                    display: 'block',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: '#64748B',
                    marginBottom: '6px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                  }}
                >
                  Email Address
                </label>
                <input
                  id="email"
                  type="email"
                  required
                  value={emailInput}
                  onChange={(e) => {
                    setEmailInput(e.target.value);
                    setEmailError(validateEmail(e.target.value));
                  }}
                  placeholder="e.g. user@sqlshield.internal"
                  disabled={isSavingProfile}
                  style={{
                    width: '100%',
                    padding: '10px 12px',
                    borderRadius: '6px',
                    backgroundColor: 'rgba(255, 255, 255, 0.04)',
                    border: emailError ? '1px solid #DC2626' : '1px solid var(--border-subtle)',
                    color: '#1E293B',
                    fontSize: '0.875rem',
                    outline: 'none',
                  }}
                />
                {emailError && (
                  <span style={{ fontSize: '0.8125rem', color: '#B91C1C', marginTop: '4px', display: 'block' }}>
                    {emailError}
                  </span>
                )}
              </div>

              {/* Read-Only Username Notice */}
              <div
                style={{
                  padding: '10px 12px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(255, 255, 255, 0.02)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.8125rem',
                  color: '#64748b',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                }}
              >
                <Lock size={14} color="#64748b" />
                <span>
                  Username (<strong>{user?.username}</strong>) is an immutable system identifier.
                </span>
              </div>

              {/* Actions */}
              <div style={{ display: 'flex', gap: '10px', marginTop: '8px' }}>
                <button
                  type="submit"
                  disabled={isSavingProfile}
                  data-testid="save-profile-button"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '9px 16px',
                    borderRadius: '6px',
                    background: 'var(--accent-cyan)',
                    border: 'none',
                    color: '#FFFFFF',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    cursor: isSavingProfile ? 'wait' : 'pointer',
                  }}
                >
                  {isSavingProfile ? (
                    <>
                      <Loader2 size={14} className="animate-spin" style={{ animation: 'spin 1s linear infinite' }} />
                      <span>Saving...</span>
                    </>
                  ) : (
                    <>
                      <Save size={14} />
                      <span>Save Changes</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handleCancelEditProfile}
                  disabled={isSavingProfile}
                  data-testid="cancel-profile-button"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '9px 16px',
                    borderRadius: '6px',
                    backgroundColor: 'transparent',
                    border: '1px solid var(--border-subtle)',
                    color: '#64748B',
                    fontSize: '0.8125rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  <X size={14} />
                  <span>Cancel</span>
                </button>
              </div>
            </form>
          ) : (
            /* View Mode */
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div
                style={{
                  padding: '12px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(255, 255, 255, 0.02)',
                  border: '1px solid rgba(255, 255, 255, 0.04)',
                }}
              >
                <span style={{ fontSize: '0.8125rem', color: '#64748b', textTransform: 'uppercase', fontWeight: 700 }}>
                  Display Name
                </span>
                <div data-testid="profile-display-name" style={{ fontSize: '0.875rem', fontWeight: 600, color: '#1E293B', marginTop: '2px' }}>
                  {user?.full_name || <em style={{ color: '#64748b' }}>Not specified</em>}
                </div>
              </div>

              <div
                style={{
                  padding: '12px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(255, 255, 255, 0.02)',
                  border: '1px solid rgba(255, 255, 255, 0.04)',
                }}
              >
                <span style={{ fontSize: '0.8125rem', color: '#64748b', textTransform: 'uppercase', fontWeight: 700 }}>
                  Email Address
                </span>
                <div data-testid="profile-email-address" style={{ fontSize: '0.875rem', fontWeight: 600, color: '#1E293B', marginTop: '2px' }}>
                  {user?.email}
                </div>
              </div>

              <div
                style={{
                  padding: '12px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(255, 255, 255, 0.02)',
                  border: '1px solid rgba(255, 255, 255, 0.04)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                }}
              >
                <div>
                  <span style={{ fontSize: '0.8125rem', color: '#64748b', textTransform: 'uppercase', fontWeight: 700 }}>
                    Username
                  </span>
                  <div
                    data-testid="profile-username"
                    style={{
                      fontSize: '0.875rem',
                      fontWeight: 600,
                      color: '#4F46E5',
                      fontFamily: "'JetBrains Mono', monospace",
                      marginTop: '2px',
                    }}
                  >
                    {user?.username}
                  </div>
                </div>
                <span
                  title="Username cannot be altered"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontSize: '0.8125rem',
                    color: '#64748b',
                    padding: '2px 8px',
                    borderRadius: '4px',
                    backgroundColor: 'rgba(255, 255, 255, 0.03)',
                  }}
                >
                  <Lock size={11} />
                  <span>Immutable</span>
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Section 2: Security & Credentials (Password Update) */}
        <div
          style={{
            padding: '24px',
            borderRadius: '12px',
            backgroundColor: 'var(--bg-secondary)',
            border: '1px solid var(--border-subtle)',
          }}
        >
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '20px',
              borderBottom: '1px solid var(--border-subtle)',
              paddingBottom: '12px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Key size={18} color="#4F46E5" />
              <h2 style={{ fontSize: '1rem', fontWeight: 700, color: '#1E293B', margin: 0 }}>
                Security Credentials
              </h2>
            </div>
          </div>

          {passwordSuccess && (
            <div
              role="status"
              data-testid="password-success-banner"
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '10px 12px',
                borderRadius: '6px',
                backgroundColor: 'rgba(16, 185, 129, 0.1)',
                border: '1px solid rgba(16, 185, 129, 0.3)',
                color: '#047857',
                fontSize: '0.8125rem',
                marginBottom: '16px',
              }}
            >
              <CheckCircle2 size={16} color="#059669" />
              <span>{passwordSuccess}</span>
            </div>
          )}

          {passwordError && (
            <div
              role="alert"
              data-testid="password-error-banner"
              style={{
                display: 'flex',
                alignItems: 'flex-start',
                gap: '8px',
                padding: '10px 12px',
                borderRadius: '6px',
                backgroundColor: 'rgba(244, 63, 94, 0.1)',
                border: '1px solid rgba(244, 63, 94, 0.3)',
                color: '#B91C1C',
                fontSize: '0.8125rem',
                marginBottom: '16px',
              }}
            >
              <AlertCircle size={15} color="#DC2626" style={{ flexShrink: 0, marginTop: '2px' }} />
              <span>{passwordError}</span>
            </div>
          )}

          {isChangingPassword ? (
            /* Password Change Form */
            <form noValidate onSubmit={handleSavePassword} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              {/* New Password */}
              <div>
                <label
                  htmlFor="new_password"
                  style={{
                    display: 'block',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: '#64748B',
                    marginBottom: '6px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                  }}
                >
                  New Password (min 8 chars)
                </label>
                <div style={{ position: 'relative' }}>
                  <input
                    id="new_password"
                    data-testid="new-password-input"
                    type={showNewPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    required
                    value={newPassword}
                    onChange={(e) => {
                      setNewPassword(e.target.value);
                      setNewPasswordError(validateNewPassword(e.target.value));
                    }}
                    disabled={isSavingPassword}
                    placeholder="••••••••••••"
                    style={{
                      width: '100%',
                      boxSizing: 'border-box',
                      padding: '10px 38px 10px 12px',
                      borderRadius: '6px',
                      backgroundColor: 'rgba(255, 255, 255, 0.04)',
                      border: newPasswordError ? '1px solid #DC2626' : '1px solid var(--border-subtle)',
                      color: '#1E293B',
                      fontSize: '0.875rem',
                      outline: 'none',
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => setShowNewPassword((prev) => !prev)}
                    aria-label={showNewPassword ? 'Hide new password' : 'Show new password'}
                    style={{
                      position: 'absolute',
                      right: '10px',
                      top: '50%',
                      transform: 'translateY(-50%)',
                      background: 'none',
                      border: 'none',
                      padding: '2px',
                      cursor: 'pointer',
                      color: showNewPassword ? '#4F46E5' : '#64748b',
                    }}
                  >
                    {showNewPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {newPasswordError && (
                  <span style={{ fontSize: '0.8125rem', color: '#B91C1C', marginTop: '4px', display: 'block' }}>
                    {newPasswordError}
                  </span>
                )}
              </div>

              {/* Confirm Password */}
              <div>
                <label
                  htmlFor="confirm_password"
                  style={{
                    display: 'block',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: '#64748B',
                    marginBottom: '6px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                  }}
                >
                  Confirm New Password
                </label>
                <div style={{ position: 'relative' }}>
                  <input
                    id="confirm_password"
                    data-testid="confirm-password-input"
                    type={showConfirmPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    required
                    value={confirmPassword}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      setConfirmPasswordError(validateConfirmPassword(e.target.value, newPassword));
                    }}
                    disabled={isSavingPassword}
                    placeholder="••••••••••••"
                    style={{
                      width: '100%',
                      boxSizing: 'border-box',
                      padding: '10px 38px 10px 12px',
                      borderRadius: '6px',
                      backgroundColor: 'rgba(255, 255, 255, 0.04)',
                      border: confirmPasswordError ? '1px solid #DC2626' : '1px solid var(--border-subtle)',
                      color: '#1E293B',
                      fontSize: '0.875rem',
                      outline: 'none',
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => setShowConfirmPassword((prev) => !prev)}
                    aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                    style={{
                      position: 'absolute',
                      right: '10px',
                      top: '50%',
                      transform: 'translateY(-50%)',
                      background: 'none',
                      border: 'none',
                      padding: '2px',
                      cursor: 'pointer',
                      color: showConfirmPassword ? '#4F46E5' : '#64748b',
                    }}
                  >
                    {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {confirmPasswordError && (
                  <span style={{ fontSize: '0.8125rem', color: '#B91C1C', marginTop: '4px', display: 'block' }}>
                    {confirmPasswordError}
                  </span>
                )}
              </div>

              {/* Password Policy Note */}
              <div
                style={{
                  fontSize: '0.8125rem',
                  color: '#64748b',
                  lineHeight: 1.4,
                }}
              >
                Password will be hashed using Argon2id with 64MB memory cost on the backend.
              </div>

              {/* Actions */}
              <div style={{ display: 'flex', gap: '10px', marginTop: '8px' }}>
                <button
                  type="submit"
                  disabled={isSavingPassword}
                  data-testid="submit-password-button"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '9px 16px',
                    borderRadius: '6px',
                    background: 'var(--accent-cyan)',
                    border: 'none',
                    color: '#FFFFFF',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    cursor: isSavingPassword ? 'wait' : 'pointer',
                  }}
                >
                  {isSavingPassword ? (
                    <>
                      <Loader2 size={14} className="animate-spin" style={{ animation: 'spin 1s linear infinite' }} />
                      <span>Updating...</span>
                    </>
                  ) : (
                    <>
                      <Check size={14} />
                      <span>Update Password</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handleCancelPasswordChange}
                  disabled={isSavingPassword}
                  data-testid="cancel-password-button"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '9px 16px',
                    borderRadius: '6px',
                    backgroundColor: 'transparent',
                    border: '1px solid var(--border-subtle)',
                    color: '#64748B',
                    fontSize: '0.8125rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  <X size={14} />
                  <span>Cancel</span>
                </button>
              </div>
            </form>
          ) : (
            /* View Mode */
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div
                style={{
                  padding: '12px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(255, 255, 255, 0.02)',
                  border: '1px solid rgba(255, 255, 255, 0.04)',
                }}
              >
                <span style={{ fontSize: '0.8125rem', color: '#64748b', textTransform: 'uppercase', fontWeight: 700 }}>
                  Password Status
                </span>
                <div style={{ fontSize: '0.875rem', fontWeight: 600, color: '#1E293B', marginTop: '2px' }}>
                  •••••••••••••••• (Argon2id Hash Protected)
                </div>
              </div>

              <div
                style={{
                  padding: '12px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(79, 70, 229, 0.04)',
                  border: '1px solid rgba(79, 70, 229, 0.15)',
                  fontSize: '0.8125rem',
                  color: '#64748B',
                  lineHeight: 1.5,
                }}
              >
                Passwords can be updated self-service using standard Argon2id credential hashing. Administrative users
                cannot view your plaintext password.
              </div>

              <button
                onClick={handleStartPasswordChange}
                data-testid="change-password-button"
                style={{
                  alignSelf: 'flex-start',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '8px 16px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(255, 255, 255, 0.04)',
                  border: '1px solid var(--border-subtle)',
                  color: '#1E293B',
                  fontSize: '0.8125rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                  transition: 'all 0.2s ease',
                }}
              >
                <Key size={14} color="#4F46E5" />
                <span>Change Password</span>
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Section 3: RBAC & System Audit Metadata (Protected Read-Only) */}
      <div
        style={{
          padding: '24px',
          borderRadius: '12px',
          backgroundColor: 'var(--bg-secondary)',
          border: '1px solid var(--border-subtle)',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            marginBottom: '20px',
            borderBottom: '1px solid var(--border-subtle)',
            paddingBottom: '12px',
          }}
        >
          <Activity size={18} color="#4F46E5" />
          <h2 style={{ fontSize: '1rem', fontWeight: 700, color: '#1E293B', margin: 0 }}>
            Role Privileges & Forensic Metadata
          </h2>
        </div>

        {/* Protection Notice Against Self-Role Escalation / Self-Deactivation */}
        <div
          style={{
            padding: '12px 16px',
            borderRadius: '6px',
            backgroundColor: 'rgba(59, 130, 246, 0.08)',
            border: '1px solid rgba(59, 130, 246, 0.25)',
            color: '#4338CA',
            fontSize: '0.8125rem',
            lineHeight: 1.5,
            marginBottom: '20px',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
          }}
        >
          <Lock size={16} color="#4338CA" style={{ flexShrink: 0 }} />
          <span>
            <strong>RBAC Guard Active:</strong> Role assignments and account activation states are managed
            exclusively through System Administration (<code>/admin/users</code>). Self-role escalation and self-deactivation are strictly prohibited.
          </span>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: '16px',
          }}
        >
          {/* Assigned Role Card */}
          <div
            style={{
              padding: '14px',
              borderRadius: '8px',
              backgroundColor: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid var(--border-subtle)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#64748b', fontSize: '0.8125rem', textTransform: 'uppercase', fontWeight: 700 }}>
              <Shield size={14} color="#4F46E5" />
              <span>Assigned RBAC Role</span>
            </div>
            <div
              style={{
                fontSize: '0.9375rem',
                fontWeight: 700,
                color: roleBadgeStyle?.color || '#4F46E5',
                fontFamily: "'JetBrains Mono', monospace",
                marginTop: '6px',
              }}
            >
              {user?.role ? getRoleDisplayName(user.role) : 'N/A'}
            </div>
            <div style={{ fontSize: '0.8125rem', color: '#64748b', marginTop: '4px' }}>
              {permissions.length} active permissions granted
            </div>
          </div>

          {/* Account Status Card */}
          <div
            style={{
              padding: '14px',
              borderRadius: '8px',
              backgroundColor: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid var(--border-subtle)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#64748b', fontSize: '0.8125rem', textTransform: 'uppercase', fontWeight: 700 }}>
              <CheckCircle2 size={14} color={user?.is_active ? '#047857' : '#B91C1C'} />
              <span>Account Status</span>
            </div>
            <div
              style={{
                fontSize: '0.9375rem',
                fontWeight: 700,
                color: user?.is_active ? '#047857' : '#B91C1C',
                marginTop: '6px',
              }}
            >
              {user?.is_active ? 'Active & Authorized' : 'Inactive'}
            </div>
            <div style={{ fontSize: '0.8125rem', color: '#64748b', marginTop: '4px' }}>
              Single-use refresh token rotation
            </div>
          </div>

          {/* Created At Card */}
          <div
            style={{
              padding: '14px',
              borderRadius: '8px',
              backgroundColor: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid var(--border-subtle)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#64748b', fontSize: '0.8125rem', textTransform: 'uppercase', fontWeight: 700 }}>
              <Calendar size={14} color="#4338CA" />
              <span>Provisioned On</span>
            </div>
            <div
              data-testid="profile-created-at"
              style={{
                fontSize: '0.8125rem',
                fontWeight: 600,
                color: '#1E293B',
                fontFamily: "'JetBrains Mono', monospace",
                marginTop: '6px',
              }}
            >
              {formatTimestamp(user?.created_at)}
            </div>
            <div style={{ fontSize: '0.8125rem', color: '#64748b', marginTop: '4px' }}>
              Account inception timestamp
            </div>
          </div>

          {/* Last Login Card */}
          <div
            style={{
              padding: '14px',
              borderRadius: '8px',
              backgroundColor: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid var(--border-subtle)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#64748b', fontSize: '0.8125rem', textTransform: 'uppercase', fontWeight: 700 }}>
              <Clock size={14} color="#B45309" />
              <span>Last Login Session</span>
            </div>
            <div
              data-testid="profile-last-login"
              style={{
                fontSize: '0.8125rem',
                fontWeight: 600,
                color: '#1E293B',
                fontFamily: "'JetBrains Mono', monospace",
                marginTop: '6px',
              }}
            >
              {user?.last_login_at ? formatTimestamp(user.last_login_at) : 'Current active session'}
            </div>
            <div style={{ fontSize: '0.8125rem', color: '#64748b', marginTop: '4px' }}>
              Recorded by backend audit trail
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ProfilePage;
