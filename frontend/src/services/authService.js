/**
 * Authentication and Session Management Service
 * Primary: Local Node.js backend (server/index.js) — /api/auth/register + /api/auth/login
 * Secondary: Supabase Auth (used for session subscription if configured and reachable).
 *
 * SECURITY RULES ENFORCED:
 * 1. Zero hardcoded admin credentials.
 * 2. Passwords are NEVER stored in plain text, local storage, or session storage.
 * 3. The local backend stores password hashes (SHA-256 + random salt) in server/data/users_database.json
 * 4. Never uses Supabase service-role secret key.
 */

import { supabase, isSupabaseConfigured } from "./supabaseClient";

const SESSION_STORAGE_KEY = "aegischain_auth_session";

// Local backend URL — set VITE_BACKEND_URL in frontend/.env (default: http://localhost:5001)
const BACKEND_URL = (import.meta.env.VITE_BACKEND_URL || "http://localhost:5001").replace(/\/$/, "");

/**
 * Validates basic email address format.
 * @param {string} email
 * @returns {boolean}
 */
export function isValidEmail(email) {
  if (!email || typeof email !== "string") return false;
  const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return re.test(email.trim());
}

/**
 * Registers a new user account using the local backend.
 *
 * @param {string} email User's email address
 * @param {string} password User's password
 * @param {string} confirmPassword Confirmation password
 * @returns {Promise<Object>} Status object with created user or confirmation message
 */
export async function signUpUser(email, password, confirmPassword) {
  if (!email || !email.trim()) {
    throw new Error("Email address is required.");
  }

  const cleanEmail = email.trim().toLowerCase();

  if (!isValidEmail(cleanEmail)) {
    throw new Error("Please enter a valid email address (e.g. user@gmail.com).");
  }

  if (!password) {
    throw new Error("Password is required.");
  }

  if (password.length < 6) {
    throw new Error("Password must be at least 6 characters long.");
  }

  if (password !== confirmPassword) {
    throw new Error("Passwords do not match. Please verify your entries.");
  }

  let res;
  try {
    res = await fetch(`${BACKEND_URL}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: cleanEmail, password })
    });
  } catch (networkErr) {
    throw new Error(
      `Cannot reach backend server at ${BACKEND_URL}. Make sure the backend is running: npm run backend`
    );
  }

  const data = await res.json();

  if (!res.ok) {
    const msg = data.error || "Registration failed.";
    if (msg.toLowerCase().includes("already exists")) {
      throw new Error("An account with this email address already exists. Please sign in.");
    }
    throw new Error(msg);
  }

  const sessionUser = data.user;
  if (sessionUser) {
    saveSession(sessionUser);
  }

  return {
    user: sessionUser,
    requiresEmailConfirmation: false,
    message: data.message || "Account created successfully! You are now logged in."
  };
}

/**
 * Authenticates user credentials using the local backend.
 *
 * @param {string} email User's email address
 * @param {string} password User's password
 * @returns {Promise<Object>} Authenticated user session object (excluding password)
 */
export async function loginUser(email, password) {
  if (!email || !email.trim()) {
    throw new Error("Please enter your email address.");
  }
  if (!password) {
    throw new Error("Please enter your password.");
  }

  const cleanEmail = email.trim().toLowerCase();

  let res;
  try {
    res = await fetch(`${BACKEND_URL}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: cleanEmail, password })
    });
  } catch (networkErr) {
    throw new Error(
      `Cannot reach backend server at ${BACKEND_URL}. Make sure the backend is running: npm run backend`
    );
  }

  const data = await res.json();

  if (!res.ok) {
    if (res.status === 401) {
      throw new Error("Invalid email address or password. Please check your credentials.");
    }
    throw new Error(data.error || "Authentication failed.");
  }

  if (!data.user) {
    throw new Error("Login failed. Could not retrieve user profile.");
  }

  saveSession(data.user);
  return data.user;
}

/**
 * Saves authenticated user session object (WITHOUT password) to sessionStorage.
 */
function saveSession(sessionUser) {
  if (typeof sessionStorage !== "undefined" && sessionUser) {
    try {
      sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(sessionUser));
    } catch (e) {
      console.warn("Could not save session:", e);
    }
  }
}

/**
 * Clears current session and logs out user from Supabase.
 */
export async function logoutUser() {
  if (isSupabaseConfigured() && supabase) {
    try {
      await supabase.auth.signOut();
    } catch (e) {
      // Ignore signOut cleanup errors
    }
  }

  if (typeof sessionStorage !== "undefined") {
    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch (e) {
      // Ignore
    }
  }
}

/**
 * Checks if an active user session exists.
 * @returns {boolean}
 */
export function isAuthenticated() {
  return getCurrentUser() !== null;
}

/**
 * Retrieves current active user session from session storage cache.
 * @returns {Object|null}
 */
export function getCurrentUser() {
  if (typeof sessionStorage === "undefined") return null;
  try {
    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const user = JSON.parse(raw);
    if (user && (user.email || user.id)) {
      return user;
    }
  } catch (e) {
    return null;
  }
  return null;
}

/**
 * Asynchronously checks active session on page refresh/load.
 * Falls back to sessionStorage cache if Supabase is not reachable.
 * @returns {Promise<Object|null>}
 */
export async function fetchActiveSupabaseSession() {
  if (isSupabaseConfigured() && supabase) {
    try {
      const { data: { session } } = await supabase.auth.getSession();
      if (session && session.user) {
        const sessionUser = {
          id: session.user.id,
          email: session.user.email,
          displayName: session.user.email.split("@")[0],
          role: "Evidence Auditor",
          loginTimestamp: Date.now()
        };
        saveSession(sessionUser);
        return sessionUser;
      }
    } catch (e) {
      // Supabase not reachable — fall through to local session cache
    }
  }
  return getCurrentUser();
}

/**
 * Subscribes to real-time Supabase auth state changes.
 * If Supabase is not configured/reachable, returns a no-op unsubscribe.
 * @param {Function} callback
 * @returns {Function} Unsubscribe function
 */
export function subscribeToAuthChanges(callback) {
  if (isSupabaseConfigured() && supabase) {
    try {
      const { data: { subscription } } = supabase.auth.onAuthStateChange((event, session) => {
        if (session && session.user) {
          const userObj = {
            id: session.user.id,
            email: session.user.email,
            displayName: session.user.email.split("@")[0],
            role: "Evidence Auditor",
            loginTimestamp: Date.now()
          };
          saveSession(userObj);
          callback(userObj);
        } else if (event === "SIGNED_OUT") {
          logoutUser();
          callback(null);
        }
      });

      return () => {
        subscription?.unsubscribe();
      };
    } catch (e) {
      // Supabase not reachable — return no-op
    }
  }

  return () => {};
}
