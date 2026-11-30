/**
 * SQLShield Client Token Management & Security Architecture
 *
 * SECURITY DESIGN & THREAT MODEL NOTES:
 * =====================================
 * 1. ACCESS TOKEN (JWT):
 *    - Maintained STRICTLY IN-MEMORY within closure scope.
 *    - Never written to localStorage, sessionStorage, cookies, or window globals.
 *    - Lifetime: 60 minutes (as configured in backend settings).
 *    - Memory storage eliminates persistent token theft from disk.
 *
 * 2. REFRESH TOKEN (Opaque String):
 *    - Maintained in `sessionStorage` per the approved SQLShield architecture.
 *    - Tab-scoped: Isolated to the current browser tab and destroyed when the tab closes.
 *    - XSS Exposure Limitation:
 *      * NOTICE: Any cross-site scripting (XSS) vulnerability that executes within this
 *        origin could theoretically access `sessionStorage.getItem(REFRESH_TOKEN_KEY)`.
 *      * Mitigations implemented:
 *        a) React's default JSX string escaping prevents typical reflected XSS.
 *        b) Zero usage of `dangerouslySetInnerHTML` throughout the application.
 *        c) Backend enforces atomic single-use refresh token rotation (SEC-P9-002).
 *        d) Backend implements automated reuse detection: attempting to reuse an invalidated
 *           or rotated token revokes all existing refresh sessions for that user account.
 *        e) Refresh tokens are never logged or echoed in frontend console output.
 */

const REFRESH_TOKEN_KEY = 'sqlshield_refresh_token';

// In-memory access token storage (isolated from window / DOM storage)
let inMemoryAccessToken: string | null = null;

// Session epoch counter to guard against in-flight token refresh races upon logout
let sessionEpoch = 0;

/**
 * Retrieve current session epoch. Incremented whenever auth tokens are cleared.
 */
export const getSessionEpoch = (): number => {
  return sessionEpoch;
};

// Session expiration event dispatching
type SessionExpiredCallback = () => void;
const sessionExpiredListeners: Set<SessionExpiredCallback> = new Set();

/**
 * Retrieve the current in-memory access token.
 */
export const getAccessToken = (): string | null => {
  return inMemoryAccessToken;
};

/**
 * Set the in-memory access token.
 */
export const setAccessToken = (token: string | null): void => {
  inMemoryAccessToken = token;
};

/**
 * Clear the in-memory access token.
 */
export const clearAccessToken = (): void => {
  inMemoryAccessToken = null;
};

/**
 * Retrieve the refresh token from sessionStorage.
 */
export const getRefreshToken = (): string | null => {
  try {
    return sessionStorage.getItem(REFRESH_TOKEN_KEY);
  } catch {
    return null;
  }
};

/**
 * Store the refresh token in sessionStorage.
 */
export const setRefreshToken = (token: string): void => {
  try {
    sessionStorage.setItem(REFRESH_TOKEN_KEY, token);
  } catch {
    // sessionStorage quota exceeded or unavailable (private mode)
  }
};

/**
 * Remove the refresh token from sessionStorage.
 */
export const clearRefreshToken = (): void => {
  try {
    sessionStorage.removeItem(REFRESH_TOKEN_KEY);
  } catch {
    // ignore storage removal errors
  }
};

/**
 * Clear all authentication tokens (both in-memory access token and sessionStorage refresh token).
 */
export const clearAuthTokens = (): void => {
  sessionEpoch += 1;
  clearAccessToken();
  clearRefreshToken();
};

/**
 * Subscribe to session expired notifications.
 */
export const onSessionExpired = (callback: SessionExpiredCallback): (() => void) => {
  sessionExpiredListeners.add(callback);
  return () => {
    sessionExpiredListeners.delete(callback);
  };
};

/**
 * Notify all listeners that the session has expired and cannot be refreshed.
 */
export const notifySessionExpired = (): void => {
  clearAuthTokens();
  sessionExpiredListeners.forEach((callback) => {
    try {
      callback();
    } catch {
      // guard against callback exception
    }
  });
};
