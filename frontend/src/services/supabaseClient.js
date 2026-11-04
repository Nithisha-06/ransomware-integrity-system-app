/**
 * Supabase Storage Client (Client-Side)
 *
 * Exclusively uses client-safe public anonymous credentials:
 * - VITE_SUPABASE_URL
 * - VITE_SUPABASE_ANON_KEY
 *
 * Under NO circumstances should the Supabase service-role secret key be used here!
 */

import { createClient } from "@supabase/supabase-js";

export const SUPABASE_EVIDENCE_BUCKET = "ransomware-evidence";

const rawUrlInput = (import.meta.env.VITE_SUPABASE_URL || import.meta.env.SUPABASE_URL || "").trim();
const rawKey = (import.meta.env.VITE_SUPABASE_ANON_KEY || "").trim();

// Sanitize URL by removing trailing REST endpoints or trailing slashes
const sanitizeSupabaseUrl = (url) => {
  if (!url) return "";
  return url.replace(/\/rest\/v1\/?$/i, "").replace(/\/+$/, "");
};

const rawUrl = sanitizeSupabaseUrl(rawUrlInput);

// Check if credentials are authentic and not placeholder templates
export const isSupabaseConfigured = () => {
  if (!rawUrl || !rawKey) return false;
  if (rawUrl.includes("your-project") || rawUrl.includes("example.com")) return false;
  if (rawKey.includes("your-supabase-anon-key") || rawKey.length < 15) return false;
  return true;
};

// Initialize Supabase instance only if valid credentials are present
export const supabase = isSupabaseConfigured()
  ? createClient(rawUrl, rawKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true
      }
    })
  : null;

export const getSupabaseConfigStatus = () => {
  const configured = isSupabaseConfigured();
  return {
    configured,
    bucketName: SUPABASE_EVIDENCE_BUCKET,
    urlPreview: configured ? rawUrl : "Not configured",
    message: configured
      ? "Supabase cloud storage connected and ready."
      : "Cloud storage is not configured."
  };
};
