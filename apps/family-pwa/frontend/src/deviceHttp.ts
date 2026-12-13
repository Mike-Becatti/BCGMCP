import { ApiError } from './requests';
import { DevicePorts } from './deviceReads';

// Handwritten consumer of captured runtime OpenAPI. Only the current Workspace
// guard may request reauthentication; this adapter never dispatches expiry.
async function get(path: string, signal: AbortSignal): Promise<unknown> {
  try {
    const response = await fetch(path, { method: 'GET', credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' }, signal });
    if (!response.ok) throw new ApiError(response.status === 401 ? 'Your session ended. Sign in again.' : response.status === 403 ? 'Devices are not available to your account.' : 'Devices are unavailable. Refresh to try again.', response.status);
    return await response.json();
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (signal.aborted) throw new DOMException('The read was cancelled.', 'AbortError');
    throw new ApiError('Devices are unavailable. Refresh to try again.', 0);
  }
}
export const deviceHttp: DevicePorts = Object.freeze({
  view: ({ signal }) => get('/api/source-reads/home-assistant/view', signal),
  read: ({ sourceId, bindingId, signal }) => get(`/api/source-reads/home-assistant/${encodeURIComponent(sourceId)}/devices/${encodeURIComponent(bindingId)}`, signal),
});
