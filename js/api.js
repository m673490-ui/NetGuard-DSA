/**
 * Centralized API URL builder and safe JSON parser so NetGuard works identically
 * on AI Studio, Netlify Functions, and decoupled frontend/backend deployments.
 */

const rawBase =
  (typeof import.meta !== 'undefined' && import.meta.env && typeof import.meta.env.VITE_API_BASE_URL === 'string'
    ? import.meta.env.VITE_API_BASE_URL
    : '') || '';

export const API_BASE_URL = rawBase.trim().replace(/\/+$/, '');

export function apiUrl(path) {
  const cleanPath = String(path || '').startsWith('/') ? String(path) : `/${path}`;
  if (!API_BASE_URL) return cleanPath;
  return `${API_BASE_URL}${cleanPath}`;
}

export function isNetlifyStaticOrigin() {
  if (typeof window === 'undefined' || !window.location?.hostname) return false;
  return /\.netlify\.(app|live)$/i.test(window.location.hostname) && !API_BASE_URL;
}

/**
 * Parses JSON responses safely without throwing SyntaxError when a static host
 * returns an HTML 404 or SPA fallback instead of an API JSON payload.
 */
export async function readJsonSafe(res) {
  const contentType = (res.headers?.get?.('content-type') || '').toLowerCase();
  const text = await res.text().catch(() => '');
  if (!text) {
    return { data: null, isHtml: false, rawText: '' };
  }
  const looksLikeHtml = contentType.includes('text/html') || /^\s*<!doctype\s+html/i.test(text) || /^\s*<html/i.test(text);
  if (looksLikeHtml) {
    return { data: null, isHtml: true, rawText: text };
  }
  try {
    return { data: JSON.parse(text), isHtml: false, rawText: text };
  } catch {
    return { data: null, isHtml: false, rawText: text };
  }
}

export function formatAuthConnectionError(res, parsed, fallbackMessage) {
  if (parsed?.data?.error) {
    return parsed.data.error;
  }
  if (parsed?.isHtml) {
    return 'Authentication API endpoint returned HTML instead of JSON. Deploy with Netlify Functions (netlify.toml) and set DATABASE_URL, or set VITE_API_BASE_URL to your hosted NetGuard backend URL.';
  }
  if (res && res.status === 503) {
    return 'Authentication server database is not configured yet. Set DATABASE_URL in Netlify Environment variables or configure VITE_API_BASE_URL.';
  }
  if (res && res.status === 404) {
    return 'Authentication API route was not found on this host. Verify Netlify Functions deployment or VITE_API_BASE_URL.';
  }
  return fallbackMessage || 'Unable to reach authentication server.';
}
