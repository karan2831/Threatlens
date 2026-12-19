const DEFAULT_SERVER_API_URL = 'http://127.0.0.1:8000';
const DEFAULT_CLIENT_API_URL = 'http://localhost:8000';

/**
 * Resolve the FastAPI backend base URL dynamically for server vs. browser contexts.
 * - Server-side (NextAuth route handlers): API_URL -> NEXT_PUBLIC_API_URL -> http://127.0.0.1:8000
 * - Browser-side: NEXT_PUBLIC_API_URL -> current window hostname on port 8000
 */
export function getApiBaseUrl(): string {
  if (typeof window === 'undefined') {
    return (
      process.env.API_URL ||
      process.env.NEXT_PUBLIC_API_URL ||
      DEFAULT_SERVER_API_URL
    ).replace(/\/+$/, '');
  }

  if (process.env.NEXT_PUBLIC_API_URL) {
    return process.env.NEXT_PUBLIC_API_URL.replace(/\/+$/, '');
  }

  const protocol = window.location.protocol === 'https:' ? 'https:' : 'http:';
  return `${protocol}//${window.location.hostname}:8000`;
}

export function getWsBaseUrl(): string {
  return getApiBaseUrl().replace(/^http(s?):\/\//i, 'ws$1://');
}

export const API_BASE_URL = (
  (typeof window === 'undefined' ? process.env.API_URL : undefined) ||
  process.env.NEXT_PUBLIC_API_URL ||
  (typeof window !== 'undefined'
    ? `${window.location.protocol === 'https:' ? 'https:' : 'http:'}//${window.location.hostname}:8000`
    : DEFAULT_CLIENT_API_URL)
).replace(/\/+$/, '');

export const WS_BASE_URL = API_BASE_URL.replace(/^http(s?):\/\//i, 'ws$1://');
