import { FormEvent, useEffect, useId, useState } from 'react';
import type { Task } from './taskForm';
import { reconcileRoutineNames, renameRoutineTool, routineNameError, RoutineNameDrafts } from './routineActions';
import { completeRoutineTool, RoutineScope, RoutineStatus, validRoutineToday } from './routineToday';
import { readableDue } from './taskForm';

export default function Routines({ tasks, editing, disabled, scope, statusFor, onRename, onComplete, onDraftCountChange }: {
  tasks: Task[]; editing: boolean; disabled: boolean; scope?: RoutineScope; statusFor: (task: Task) => RoutineStatus;
  onRename: (task: Task, name: string) => Promise<boolean>; onComplete: (task: Task) => void;
  onDraftCountChange: (count: number) => void;
}) {
  const [drafts, setDrafts] = useState<RoutineNameDrafts>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const prefix = useId();
  useEffect(() => { setDrafts(current => reconcileRoutineNames(current, tasks)); }, [tasks]);
  const count = Object.values(drafts).filter(draft => draft.value !== draft.baseline).length;
  const checked = tasks.map(validRoutineToday).filter(today => today && today.date === scope?.date && today.timezone === scope?.timezone).map(today => today!.as_of).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  useEffect(() => { onDraftCountChange(count); }, [count, onDraftCountChange]);

  function update(task: Task, value: string) {
    setDrafts(current => ({ ...current, [task.id]: { baseline: task.title, value } }));
    setErrors(current => { const next = { ...current }; delete next[task.id]; return next; });
  }
  async function submit(event: FormEvent, task: Task, name: string) {
    event.preventDefault();
    if (disabled || !editing || name === task.title) return;
    const error = routineNameError(name);
    if (error) { setErrors(current => ({ ...current, [task.id]: error })); document.getElementById(`${prefix}-${task.id}`)?.focus(); return; }
    await onRename(task, name);
  }
  return <div className="routine-list">
    {tasks.length > 0 && <p className="routine-calendar">{scope?.date && scope.timezone ? <>Status for {scope.date} · {scope.timezone}{checked && <small>Checked <time dateTime={checked}>{readableDue(checked, scope.timezone)}</time></small>}</> : 'Daily status is unavailable. Refresh to check.'}</p>}
    {editing && <p className="routine-edit-help">Change a name, then review it. Each rename needs its own confirmation. Finish editing keeps unreviewed name drafts.</p>}
    {tasks.map(task => {
      const current = drafts[task.id];
      const draft = current && current.value !== current.baseline ? current.value : task.title;
      const dirty = draft !== task.title;
      const canRename = task.allowed_operations.includes(renameRoutineTool);
      const status = statusFor(task), symbol = status.state === 'done' ? '✓' : status.state === 'not_done' ? '×' : status.state === 'verifying' ? '…' : '?';
      const id = `${prefix}-${task.id}`, errorId = `${id}-error`;
      return <article className="routine-row" key={task.id}>
        {editing && canRename ? <form className="routine-name-form" onSubmit={event => void submit(event, task, draft)} noValidate>
          <label className="sr-only" htmlFor={id}>Routine name for {task.title}</label>
          <input id={id} type="text" value={draft} maxLength={2048} required disabled={disabled} aria-invalid={Boolean(errors[task.id])} aria-describedby={errors[task.id] ? errorId : undefined} onChange={event => update(task, event.target.value)} />
          <div className="routine-name-actions"><button type="submit" disabled={disabled || !dirty}>Review name</button>{dirty && <button type="button" disabled={disabled} onClick={() => update(task, task.title)}>Reset</button>}</div>
          {errors[task.id] && <p id={errorId} className="field-error" role="alert">{errors[task.id]}</p>}
        </form> : <><div className="routine-name"><h3>{task.title}</h3>{dirty && <small>Name draft kept</small>}{status.hint && <p className="routine-hint">{status.hint}</p>}</div>
          <div className="routine-status-actions"><span className={`routine-status routine-${status.state}`}><span aria-hidden="true">{symbol}</span><span>{status.label}</span></span>
            {status.state === 'not_done' && status.canComplete && task.can_complete_today === true && task.allowed_operations.includes(completeRoutineTool) && !editing && <button className="routine-mark-done" disabled={disabled} aria-label={`Review marking done: ${task.title}. Currently ${status.label.toLowerCase()}.`} onClick={() => onComplete(task)}>Mark done</button>}</div></>}
      </article>;
    })}
  </div>;
}
