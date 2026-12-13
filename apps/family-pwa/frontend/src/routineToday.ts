import type { RoutineToday, Task } from './taskForm';
import type { Requester } from './Tasks';
import { ApiError } from './requests';

export const completeRoutineTool = 'todoist_complete_daily_routine';
export type RoutineScope = { timezone?: string; date: string | null };
export type RoutinePage = { schema_version: 1; items: Task[]; next_cursor: string | null };
export type CompletionReference = { taskId: string; proposalId: string; binding: string; date: string; timezone: string; submittedBinding?: string };
export type CompletionVerifications = Record<string, CompletionReference>;
export type RoutineStatus = { state: 'done' | 'not_done' | 'unknown' | 'verifying'; label: string; canComplete: boolean; hint?: string; asOf?: string };
const reasons = new Set([null, 'budget_exhausted', 'history_unavailable', 'incomplete_history', 'invalid_history', 'reversal', 'resource_changed']);
const utc = (value: unknown): value is string => typeof value === 'string' && /(?:Z|\+00:00)$/i.test(value) && Number.isFinite(Date.parse(value));

export function validRoutineToday(task: Task): RoutineToday | undefined {
  const today = task.today;
  if (!today || !/^\d{4}-\d{2}-\d{2}$/.test(today.date) || typeof today.timezone !== 'string' || !today.timezone || !utc(today.as_of)
    || !['completed', 'not_completed', 'unknown'].includes(today.state) || !reasons.has(today.reason)
    || (today.state === 'completed' ? !utc(today.completed_at) : today.completed_at !== null)
    || (today.state === 'unknown') !== (today.reason !== null)) return undefined;
  return today;
}

function pageScope(items: Task[], timezone?: string): RoutineScope {
  const dates = new Set<string>();
  for (const task of items) {
    const today = validRoutineToday(task);
    if (!today) continue;
    if (today.timezone !== timezone) throw new Error('The routine calendar changed. Refresh routines.');
    dates.add(today.date);
  }
  if (dates.size > 1) throw new Error('The routine calendar changed. Refresh routines.');
  return { timezone, date: [...dates][0] || null };
}

export async function readRoutinePage(api: Requester, headers: HeadersInit, deviceTimezone?: string,
  continuation?: { cursor: string; scope: RoutineScope }, onRestart?: () => boolean | void): Promise<RoutinePage & { scope: RoutineScope; replace: boolean; notice?: string }> {
  async function read(timezone?: string, cursor?: string) {
    const query = new URLSearchParams({ connector: 'todoist' });
    if (timezone) query.set('calendar_timezone', timezone);
    if (cursor) query.set('cursor', cursor);
    const page = await api<RoutinePage>(`/api/tasks?${query}`, { headers });
    if (page.schema_version !== 1 || !Array.isArray(page.items)) throw new Error('The routine list is unavailable.');
    return { ...page, scope: pageScope(page.items, timezone) };
  }
  if (!continuation) return { ...await read(deviceTimezone), replace: true };
  const restart = async () => {
    if (onRestart?.() === false) throw new Error('This routine read is no longer active.');
    return { ...await read(deviceTimezone), replace: true, notice: 'The routine calendar or page changed. Showing a fresh list.' };
  };
  if (continuation.scope.timezone !== deviceTimezone) return restart();
  let page: Awaited<ReturnType<typeof read>>;
  try { page = await read(continuation.scope.timezone, continuation.cursor); }
  catch (error) {
    // The PWA can surface a Core cursor rejection as a generic MCP 502. One
    // cursorless read recovers that boundary; authority denials never retry.
    if (error instanceof ApiError && [400, 409, 410, 422, 502].includes(error.status)) return restart();
    throw error;
  }
  if (page.scope.date !== continuation.scope.date) return restart();
  return { ...page, replace: false };
}

export function routineStatus(task: Task, scope?: RoutineScope, verifying?: CompletionReference): RoutineStatus {
  if (verifying?.taskId === task.id && (!scope?.date || scope.date === verifying.date) && (!scope?.timezone || scope.timezone === verifying.timezone)) {
    return { state: 'verifying', label: 'Verifying', canComplete: false, hint: 'Completion recorded; verifying Todoist. Refresh to check again.' };
  }
  const today = validRoutineToday(task);
  if (!today || !scope?.date || !scope.timezone || today.date !== scope.date || today.timezone !== scope.timezone || today.state === 'unknown') {
    return { state: 'unknown', label: 'Unknown', canComplete: false, hint: 'Daily status is unavailable. Refresh to check.' };
  }
  if (today.state === 'completed') return { state: 'done', label: 'Done', canComplete: false, asOf: today.as_of };
  const canComplete = task.can_complete_today === true && task.allowed_operations.includes(completeRoutineTool);
  const nextDue = task.due?.display || task.due?.date || task.due?.datetime;
  return { state: 'not_done', label: 'Not done', canComplete, asOf: today.as_of, hint: canComplete ? undefined : nextDue ? `Next due: ${nextDue}` : 'Completion is unavailable for this occurrence.' };
}

export function reconcileCompletionVerifications(current: CompletionVerifications, tasks: Task[], scope: RoutineScope): CompletionVerifications {
  let next = current;
  for (const [id, reference] of Object.entries(current)) {
    const today = tasks.find(task => task.id === id)?.today;
    const newCalendar = Boolean(scope.date && scope.timezone && (scope.date !== reference.date || scope.timezone !== reference.timezone));
    const verified = tasks.some(task => task.id === id && validRoutineToday(task)?.state === 'completed' && today?.date === reference.date && today.timezone === reference.timezone);
    if (newCalendar || verified) { if (next === current) next = { ...current }; delete next[id]; }
  }
  return next;
}

export function recordedCompletion(proposalId: string, state: string, tracked?: CompletionReference): CompletionReference | undefined {
  return state === 'succeeded' && tracked?.proposalId === proposalId && tracked.submittedBinding === tracked.binding ? tracked : undefined;
}
