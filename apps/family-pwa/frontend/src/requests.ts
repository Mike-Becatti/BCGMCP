export class ApiError extends Error {
  constructor(message: string, public status: number, public outcome?: string) { super(message); }
}

export function errorMessage(detail: unknown, status: number): string {
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (Array.isArray(detail)) {
    const messages = detail.flatMap(value => {
      if (!value || typeof value !== 'object') return [];
      const entry = value as { msg?: unknown; loc?: unknown };
      if (typeof entry.msg !== 'string') return [];
      // Pydantic details can also contain submitted values. Only use field and
      // validation message, never stringify the full response or input.
      const field = Array.isArray(entry.loc) ? entry.loc.filter(part => typeof part === 'string' && !['body', 'query', 'path'].includes(part)).join(' ') : '';
      return [`${field ? `${field}: ` : ''}${entry.msg}`];
    });
    if (messages.length) return messages.join(' ');
  }
  return status === 401 ? 'Your session ended. Sign in again.' : status === 403 ? 'This action is not available to your account.' : `Request failed (${status}). Please check your connection.`;
}

export async function api<T>(path: string, init?: RequestInit, onHeaders?: (headers: Headers) => void): Promise<T> {
  const response = await fetch(path, { credentials: 'same-origin', ...init });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const body = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
    if (response.status === 401 && path !== '/api/me' && !path.startsWith('/api/auth/')) window.dispatchEvent(new Event('home-session-expired'));
    throw new ApiError(errorMessage(body.detail, response.status), response.status, typeof body.outcome === 'string' ? body.outcome : undefined);
  }
  onHeaders?.(response.headers);
  return response.json() as Promise<T>;
}

export type ActionStatus = { state: string; local_state: string; cancellation_requested?: boolean };
export function receiptText(status: ActionStatus): string {
  if (status.local_state === 'cancellation_pending') return 'Cancellation pending. The action has not been confirmed as cancelled.';
  switch (status.state) {
    case 'rejected': return 'Change cancelled.';
    case 'succeeded': return 'Change completed.';
    case 'failed_before_effect': return 'The action failed before making the change.';
    case 'ambiguous_after_dispatch': return 'The outcome is uncertain. Check the task before making another change; do not repeat this action.';
    case 'expired': return 'This review expired.';
    default: return `Action status: ${status.state.replaceAll('_', ' ')}. Check status before making another change.`;
  }
}

export function reviewExpired(expiresAt: string, now: number): boolean {
  const expiry = Date.parse(expiresAt);
  return !Number.isFinite(expiry) || expiry <= now;
}

// A confirmation is claimed before its POST, even if the response is lost.
export class SubmissionGate {
  private sent = new Set<string>();
  claim(id: string): boolean { if (this.sent.has(id)) return false; this.sent.add(id); return true; }
  has(id: string): boolean { return this.sent.has(id); }
}
