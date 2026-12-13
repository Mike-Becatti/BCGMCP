import { ApiError } from './requests';
import { CalendarWorkspacePorts } from './sourceReads';

// Handwritten consumer of the reviewed runtime OpenAPI, not a generated client.
// Session expiry is deliberately NOT dispatched here: the current Workspace
// generation alone may invoke the parent's reauthentication callback.
async function get(path: string, signal: AbortSignal): Promise<unknown> {
  try {
    const response = await fetch(path, { method: 'GET', credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' }, signal });
    if (!response.ok) throw new ApiError(response.status === 401 ? 'Your session ended. Sign in again.' : response.status === 403 ? 'Calendars are not available to your account.' : 'Calendar is unavailable. Refresh to try again.', response.status);
    return await response.json();
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (signal.aborted) throw new DOMException('The read was cancelled.', 'AbortError');
    throw new ApiError('Calendar is unavailable. Refresh to try again.', 0);
  }
}
export const sourceHttp: CalendarWorkspacePorts = Object.freeze({
  view: ({ signal }) => get('/api/source-reads/google/view', signal),
  read: ({ sourceId, chosenDate, kind, ceiling, signal }) => {
    const query = new URLSearchParams({ chosen_date: chosenDate, kind, ceiling });
    return get(`/api/source-reads/google/${encodeURIComponent(sourceId)}/calendar?${query}`, signal);
  },
});
