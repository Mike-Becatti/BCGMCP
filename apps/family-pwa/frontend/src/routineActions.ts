import type { Operation, Task } from './taskForm';
import type { Preview, Requester } from './Tasks';
import { completeRoutineTool, CompletionReference, RoutineScope, routineStatus } from './routineToday';

export const renameRoutineTool = 'todoist_update_daily_routine';
export type RoutineNameDraft = { baseline: string; value: string };
export type RoutineNameDrafts = Record<string, RoutineNameDraft>;

export function routineNameError(name: string): string | null {
  if (!name.trim()) return 'Enter a routine name.';
  if (name.length > 2048) return 'Use a name of 2,048 characters or fewer.';
  return null;
}

export function reconcileRoutineNames(drafts: RoutineNameDrafts, tasks: Task[]): RoutineNameDrafts {
  let next = drafts;
  for (const task of tasks) {
    const current = drafts[task.id];
    if (!current || current.baseline === task.title) continue;
    if (next === drafts) next = { ...drafts };
    next[task.id] = { baseline: task.title, value: current.value === current.baseline || current.value === task.title ? task.title : current.value };
  }
  return next;
}

export function routineRenameIntent(task: Task, name: string, operation: Operation): { task_id: string; content: string } {
  const error = routineNameError(name);
  if (error) throw new Error(error);
  if (name === task.title) throw new Error('The routine name has not changed.');
  if (task.provider !== 'todoist' || !task.allowed_operations.includes(renameRoutineTool)) throw new Error('Renaming this routine is unavailable.');
  const schema = operation.input_schema;
  if (operation.tool_name !== renameRoutineTool || schema.type !== 'object' || schema.additionalProperties !== false
    || schema.properties?.task_id?.type !== 'string' || schema.properties?.content?.type !== 'string'
    || !schema.required?.includes('task_id') || schema.required.some(field => !['task_id', 'content'].includes(field))) {
    throw new Error('This routine name form is unavailable.');
  }
  // The server accepts more edit fields. This UI deliberately submits only the
  // selected opaque target and the exact reviewed name, never another setting.
  return { task_id: task.id, content: name };
}

export async function prepareRoutineRename(task: Task, name: string, api: Requester, headers: (mutating?: boolean) => HeadersInit): Promise<Preview> {
  const error = routineNameError(name);
  if (error) throw new Error(error);
  if (name === task.title) throw new Error('The routine name has not changed.');
  if (task.provider !== 'todoist' || !task.allowed_operations.includes(renameRoutineTool)) throw new Error('Renaming this routine is unavailable.');
  const options = await api<{ operations: Operation[] }>(`/api/tasks/options?tool_name=${renameRoutineTool}&target_id=${encodeURIComponent(task.id)}`, { headers: headers() });
  const operation = options.operations.find(operation => operation.tool_name === renameRoutineTool);
  if (!operation) throw new Error('Renaming this routine is unavailable.');
  const intent = routineRenameIntent(task, name, operation);
  return api<Preview>('/api/task-proposals', { method: 'POST', headers: headers(true), body: JSON.stringify({ tool_name: renameRoutineTool, arguments: intent }) });
}

export async function prepareRoutineCompletion(task: Task, scope: RoutineScope, api: Requester, headers: (mutating?: boolean) => HeadersInit): Promise<{ preview: Preview; reference: CompletionReference }> {
  if (task.provider !== 'todoist' || !routineStatus(task, scope).canComplete || !task.today) throw new Error('Refresh this routine before marking it done.');
  const options = await api<{ operations: Operation[] }>(`/api/tasks/options?tool_name=${completeRoutineTool}&target_id=${encodeURIComponent(task.id)}`, { headers: headers() });
  const operation = options.operations.find(operation => operation.tool_name === completeRoutineTool);
  const schema = operation?.input_schema;
  if (!schema || schema.type !== 'object' || schema.additionalProperties !== false || schema.properties?.task_id?.type !== 'string'
    || !schema.required?.includes('task_id') || schema.required.some(field => field !== 'task_id')) throw new Error('This routine completion is unavailable.');
  const preview = await api<Preview>('/api/task-proposals', { method: 'POST', headers: headers(true), body: JSON.stringify({ tool_name: completeRoutineTool, arguments: { task_id: task.id } }) });
  if (preview.tool_name !== completeRoutineTool) throw new Error('The completion review did not match this action.');
  return { preview, reference: { taskId: task.id, proposalId: preview.proposal_id, binding: preview.binding_sha256, date: task.today.date, timezone: task.today.timezone } };
}
