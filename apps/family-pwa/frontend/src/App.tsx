import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import Tasks, { HumanReview, Review } from './Tasks';
import { ActionStatus, api, ApiError, receiptText, reviewExpired, SubmissionGate } from './requests';
import ICloudEvents from './ICloudEvents';
import CalendarWorkspace from './CalendarWorkspace';
import { sourceHttp } from './sourceHttp';
import FinanceWorkspace from './FinanceWorkspace';
import DevicesWorkspace from './DevicesWorkspace';
import { deviceHttp } from './deviceHttp';

type Identity = {
  login: string;
  display_name: string;
  role: string;
  capabilities?: { chat: boolean; tools: boolean; icloud?: boolean; icloud_shared?: boolean; finance?: boolean; finance_preview?: boolean; finance_tools?: string[] };
};

type ChatMessage = {
  id: string;
  role: "user" | "assistant";
  content: string;
  calendar?: boolean;
};

type PendingAction = {
  id: string;
  tool_name: string;
  arguments?: Record<string, unknown>;
  expires_at: string;
  canonical_preview?: HumanReview;
  binding_sha256?: string;
  cancellation_requested?: boolean;
  state?: string;
  local_state?: string;
};

type ChatResponse = {
  conversation_id: string;
  message: string;
  pending_action: PendingAction | null;
  action_status?: ActionStatus | null;
};

type LoginChallenge = {
  challenge_id: string;
  expires_at: string;
};

const devUser = import.meta.env.VITE_DEV_USER as string | undefined;

function requestHeaders(mutating = false): HeadersInit {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (mutating) {
    headers["Content-Type"] = "application/json";
    headers["X-Home-PWA-CSRF"] = "1";
  }
  if (devUser) headers["X-Dev-User"] = devUser;
  return headers;
}

export function ChatConfirmation({ pending, busy, submitted, cancellationRequested: requested, status, now, onConfirm, onCancel, onStatus }: {
  pending: PendingAction; busy: boolean; submitted: boolean; cancellationRequested: boolean; status: ActionStatus | null; now: number;
  onConfirm: () => void; onCancel: () => void; onStatus: () => void;
}) {
  const expired = reviewExpired(pending.expires_at, now);
  const cancellationRequested = requested || Boolean(pending.cancellation_requested || status?.cancellation_requested || status?.local_state === 'cancellation_pending');
  const reviewAvailable = Boolean(pending.canonical_preview && pending.binding_sha256);
  const cancellationState = status?.state || pending.state;
  const retryCancellation = cancellationRequested && ['proposed', 'confirmed'].includes(cancellationState || '');
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, [pending.id]);
  return <section className="confirmation" aria-label="Confirmation required">
    <h2 tabIndex={-1} ref={heading}>{cancellationRequested ? 'Cancellation status' : 'Review this change'}</h2>
    {pending.canonical_preview ? <Review review={pending.canonical_preview} /> : <p>{cancellationRequested ? 'Cancellation was requested. This proposal can no longer be confirmed here.' : 'The human-readable review is unavailable. Cancel this proposal before preparing another change.'}</p>}
    <p>{submitted || cancellationRequested ? 'The outcome must be checked; the review expiry does not establish what happened.' : expired ? 'This review has expired. Cancel it before preparing a new change.' : `This exact action will run once. Expires ${new Date(pending.expires_at).toLocaleString()}.`}</p>
    <div className="confirmation-actions"><button className="secondary" disabled={busy || submitted || (cancellationRequested && !retryCancellation)} onClick={onCancel}>{cancellationRequested ? 'Retry cancellation' : 'Cancel change'}</button><button className="primary" disabled={busy || submitted || cancellationRequested || expired || !reviewAvailable} onClick={onConfirm}>{busy && submitted ? 'Confirming…' : 'Confirm change'}</button></div>
    {(submitted || cancellationRequested) && <><p>{submitted ? 'Confirmation was submitted. Check its status before making another change.' : 'Cancellation was requested. Check its canonical status before making another change.'}</p><button disabled={busy} onClick={onStatus}>Check action status</button></>}
    {status && <p role="status">{receiptText(status)}</p>}
  </section>;
}

export default function App() {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [authCheckFailed, setAuthCheckFailed] = useState(false);
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [challenge, setChallenge] = useState<LoginChallenge | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [screen, setScreen] = useState<'chat' | 'todoist' | 'trello' | 'calendar' | 'devices' | 'finance'>('chat');
  const [visited, setVisited] = useState<('todoist' | 'trello')[]>([]);
  const [taskBusy, setTaskBusy] = useState({ todoist: false, trello: false });
  const [taskUnfinished, setTaskUnfinished] = useState({ todoist: false, trello: false });
  const reportTodoistBusy = useCallback((value: boolean) => setTaskBusy(current => current.todoist === value ? current : { ...current, todoist: value }), []);
  const reportTrelloBusy = useCallback((value: boolean) => setTaskBusy(current => current.trello === value ? current : { ...current, trello: value }), []);
  const reportTodoistUnfinished = useCallback((value: boolean) => setTaskUnfinished(current => current.todoist === value ? current : { ...current, todoist: value }), []);
  const reportTrelloUnfinished = useCallback((value: boolean) => setTaskUnfinished(current => current.trello === value ? current : { ...current, trello: value }), []);
  const [submitted, setSubmitted] = useState(false);
  const [cancellationRequested, setCancellationRequested] = useState(false);
  const [actionStatus, setActionStatus] = useState<ActionStatus | null>(null);
  const [now, setNow] = useState(Date.now());
  const sent = useRef(new SubmissionGate());
  const bottom = useRef<HTMLDivElement>(null);
  const chatRequest = useRef<AbortController | null>(null);
  const chatHeading = useRef<HTMLHeadingElement>(null);
  const [calendarBusy, setCalendarBusy] = useState(false);
  const anyBusy = busy || calendarBusy || taskBusy.todoist || taskBusy.trello;
  const epoch = useRef(0);
  const [sessionEpoch, setSessionEpoch] = useState(0);
  const deviceEntry = useRef<object | null>(null);
  if (screen !== 'devices') deviceEntry.current = null;
  else if (!deviceEntry.current) deviceEntry.current = {};
  const currentDeviceEntry = deviceEntry.current;

  async function checkSession() {
    const started = epoch.current;
    setAuthChecking(true); setAuthCheckFailed(false); setError(null);
    try { const current = await api<Identity>('/api/me', { headers: requestHeaders() }); if (epoch.current !== started) return; clearPrivateState(); setIdentity(current); }
    catch (caught) { if (epoch.current === started && !(caught instanceof ApiError && caught.status === 401)) { setError((caught as Error).message); setAuthCheckFailed(true); } }
    finally { if (epoch.current === started) setAuthChecking(false); }
  }
  useEffect(() => { void checkSession(); }, []);
  function clearPrivateState() {
    // Invalidate async work synchronously, before React renders/unmounts children.
    chatRequest.current?.abort();
    epoch.current++; setSessionEpoch(epoch.current);
    setIdentity(null); setMessages([]); setDraft(''); setConversationId(null); setPending(null);
    setSubmitted(false); setCancellationRequested(false); setActionStatus(null); sent.current = new SubmissionGate();
    setCalendarBusy(false); setVisited([]); setTaskBusy({ todoist: false, trello: false }); setTaskUnfinished({ todoist: false, trello: false }); setScreen('chat'); setChallenge(null); setCode('');
    setEmail(''); setBusy(false); setAuthChecking(false); setAuthCheckFailed(false);
  }
  function sessionEnded() { clearPrivateState(); setError('Your session ended. Sign in again. A previous action’s result cannot be verified in a new session; do not assume it failed or repeat it.'); }
  useEffect(() => {
    const ended = () => sessionEnded();
    window.addEventListener('home-session-expired', ended);
    return () => { chatRequest.current?.abort(); epoch.current++; window.removeEventListener('home-session-expired', ended); };
  }, []);
  useEffect(() => {
    if (!pending && !challenge) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [pending, challenge]);

  useEffect(() => {
    if (screen === 'chat') bottom.current?.scrollIntoView({ behavior: 'auto' });
  }, [messages, pending, screen]);

  async function send(event: FormEvent) {
    event.preventDefault();
    const content = draft.trim();
    if (!content || busy || pending) return;
    const started = epoch.current;
    setError(null);
    setBusy(true);
    setMessages((current) => [...current.filter(m => !m.calendar), { id: crypto.randomUUID(), role: "user", content }]);
    try {
      const controller = new AbortController();
      chatRequest.current = controller;
      let calendar = false;
      const result = await api<ChatResponse>("/api/chat", {
        method: "POST",
        headers: requestHeaders(true),
        signal: controller.signal,
        body: JSON.stringify({ conversation_id: conversationId, message: content })
      }, headers => { calendar = headers?.get("X-Home-Calendar") === "1"; });
      if (controller.signal.aborted) return;
      if (epoch.current !== started) return;
      setConversationId(result.conversation_id);
      setDraft(current => current.trim() === content ? '' : current);
      setMessages((current) => [
        ...current.map((item, i) => calendar && i === current.length - 1 ? { ...item, calendar } : item),
        { id: crypto.randomUUID(), role: "assistant", content: result.message, calendar }
      ]);
      setPending(result.pending_action);
      setSubmitted(result.pending_action ? sent.current.has(result.pending_action.id) : false); setCancellationRequested(Boolean(result.pending_action?.cancellation_requested)); setActionStatus(result.action_status || null);
    } catch (caught) {
      if (epoch.current !== started) return;
      setError(`${(caught as Error).message} No automatic retry was made.${!(caught instanceof ApiError) || caught.status >= 500 || caught.outcome === 'ambiguous' ? ' Your message may have been received. Check the conversation before sending it again.' : ''}`);
    } finally {
      if (epoch.current === started) { chatRequest.current = null; setBusy(false); }
    }
  }

  async function resolve(action: "confirm" | "reject") {
    if (!pending || busy || submitted) return;
    if (action === 'confirm' && (cancellationRequested || pending.cancellation_requested || reviewExpired(pending.expires_at, Date.now()) || !pending.canonical_preview || !pending.binding_sha256 || !sent.current.claim(pending.id))) return;
    const started = epoch.current;
    if (action === 'confirm') setSubmitted(true); else setCancellationRequested(true);
    setBusy(true);
    setError(null);
    try {
      const result = await api<ChatResponse>(`/api/actions/${encodeURIComponent(pending.id)}/${action}`, {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify(action === 'confirm' && pending.binding_sha256 ? { binding_sha256: pending.binding_sha256 } : {})
      });
      if (epoch.current !== started) return;
      setPending(result.pending_action);
      setActionStatus(result.action_status || null);
      setSubmitted(result.pending_action ? sent.current.has(result.pending_action.id) : false);
      setCancellationRequested(Boolean(result.pending_action?.cancellation_requested) || (action === 'reject' && Boolean(result.pending_action)));
      setMessages((current) => [
        ...current,
        { id: crypto.randomUUID(), role: "assistant", content: result.message }
      ]);
    } catch (caught) {
      if (epoch.current !== started) return;
      setError(`${(caught as Error).message} Check action status before making another change.`);
    } finally {
      if (epoch.current === started) setBusy(false);
    }
  }

  async function checkActionStatus() {
    if (!pending || busy) return;
    const started = epoch.current;
    setBusy(true); setError(null);
    try {
      const result = await api<ActionStatus>(`/api/task-proposals/${encodeURIComponent(pending.id)}/status`, { headers: requestHeaders() });
      if (epoch.current !== started) return;
      setActionStatus(result);
      if (result.cancellation_requested || result.local_state === 'cancellation_pending') setCancellationRequested(true);
      if (['succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'rejected', 'expired'].includes(result.state)) {
        setPending(null);
        setMessages(current => [...current, { id: crypto.randomUUID(), role: 'assistant', content: receiptText(result) }]);
      }
    } catch (caught) { if (epoch.current === started) setError(`${(caught as Error).message} The previous action has not been verified here. Do not repeat it.`); }
    finally { if (epoch.current === started) setBusy(false); }
  }

  async function requestCode(event: FormEvent) {
    event.preventDefault();
    if (!email.trim() || busy) return;
    const started = epoch.current;
    setBusy(true);
    setError(null);
    try {
      const result = await api<LoginChallenge>("/api/auth/request-code", {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify({ email: email.trim() })
      });
      if (epoch.current !== started) return;
      setChallenge(result);
    } catch (caught) {
      if (epoch.current === started) setError((caught as Error).message);
    } finally {
      if (epoch.current === started) setBusy(false);
    }
  }

  async function verifyCode(event: FormEvent) {
    event.preventDefault();
    if (!challenge || !code.trim() || busy) return;
    const started = epoch.current;
    setBusy(true);
    setError(null);
    try {
      await api<{ status: string }>("/api/auth/verify-code", {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify({ challenge_id: challenge.challenge_id, code: code.trim() })
      });
      if (epoch.current !== started) return;
      const current = await api<Identity>("/api/me", { headers: requestHeaders() });
      if (epoch.current !== started) return;
      clearPrivateState(); setIdentity(current);
    } catch (caught) {
      if (epoch.current === started) setError((caught as Error).message);
    } finally {
      if (epoch.current === started) setBusy(false);
    }
  }

  async function logout() {
    if (anyBusy) return;
    if ((pending || draft.trim() || taskUnfinished.todoist || taskUnfinished.trello || actionStatus?.state === 'ambiguous_after_dispatch') && !window.confirm('Signing out discards drafts and ends access to this session’s pending action status. Check any submitted action before signing out. Sign out now?')) return;
    const started = epoch.current;
    setBusy(true);
    setError(null);
    try {
      await api<{ status: string }>("/api/auth/logout", {
        method: "POST",
        headers: requestHeaders(true),
        body: "{}"
      });
      if (epoch.current !== started) return;
      clearPrivateState();
    } catch (caught) {
      if (epoch.current !== started) return;
      if (caught instanceof ApiError && caught.status === 401) clearPrivateState();
      setError((caught as Error).message);
    } finally {
      if (epoch.current === started) setBusy(false);
    }
  }

  if (authChecking) {
    return <main className="auth-shell"><div className="auth-card"><p role="status">Checking your secure session…</p></div></main>;
  }

  if (authCheckFailed) return <main className="auth-shell"><section className="auth-card"><h1>Home is unavailable</h1><p>Your session could not be checked.</p><div className="error" role="alert">{error}</div><button className="primary" onClick={() => void checkSession()}>Check session again</button></section></main>;

  if (!identity) {
    return (
      <main className="auth-shell">
        <section className="auth-card">
          <div className="welcome-icon">⌂</div>
          <p className="eyebrow auth-eyebrow">BCG FAMILY</p>
          <h1>Sign in to Home</h1>
          <p>Use the preapproved family email address connected to your private Home account.</p>
          {!challenge ? (
            <form onSubmit={requestCode}>
              <label htmlFor="email">Email address</label>
              <input id="email" type="email" autoComplete="email" value={email} disabled={busy} onChange={(event) => setEmail(event.target.value)} required />
              <button className="primary" disabled={busy || !email.trim()}>{busy ? 'Requesting code…' : 'Send one-time code'}</button>
            </form>
          ) : (
            <form onSubmit={verifyCode}>
              <label htmlFor="code">One-time code</label>
              <input id="code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={32} autoFocus disabled={busy} aria-describedby="code-help" value={code} onChange={(event) => setCode(event.target.value)} required />
              <small id="code-help">{reviewExpired(challenge.expires_at, now) ? 'This code has expired. Request a new code to continue.' : `If your email is approved and delivery succeeds, you’ll receive a code. It expires at ${new Date(challenge.expires_at).toLocaleTimeString()}. Check your spam folder if needed.`}</small>
              <button className="primary" disabled={busy || !code.trim() || reviewExpired(challenge.expires_at, now)}>{busy ? 'Verifying…' : 'Verify and sign in'}</button>
              <button className="link-button" type="button" disabled={busy} onClick={() => { setChallenge(null); setCode(""); }}>{reviewExpired(challenge.expires_at, now) ? 'Request a new code' : 'Use another email'}</button>
            </form>
          )}
          {error && <div className="error" role="alert">{error}</div>}
          <footer>Private · Available only on your family tailnet</footer>
        </section>
      </main>
    );
  }

  if (identity.capabilities?.chat === false) {
    return (
      <main className="auth-shell">
        <section className="auth-card">
          <h1>You’re signed in</h1>
          <p>Welcome, {identity.display_name}.</p>
          <p>Chat and task tools are unavailable during this login test.</p>
          <button className="primary" onClick={logout} disabled={busy}>Sign out</button>
          {error && <div className="error" role="alert">{error}</div>}
        </section>
      </main>
    );
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <div className="brand-mark" aria-hidden="true">⌂</div>
        <div>
          <p className="eyebrow">BCG FAMILY</p>
          <h1>Home</h1>
        </div>
        <div className="account"><span className="identity">
          <span className="status-dot" />
          {identity.display_name}
        </span><button className="sign-out" onClick={logout} disabled={anyBusy}>Sign out</button></div>
      </header>

      <nav className={identity.capabilities?.finance ? "home-tabs has-finance" : "home-tabs"} aria-label="Home sections">{([['chat', 'Chat'], ['todoist', 'My routines'], ['trello', 'Home board'], ['calendar', 'Calendar'], ['devices', 'Devices'], ['finance', 'Finance']] as const).filter(([id]) => id !== 'finance' || identity.capabilities?.finance).map(([id, label]) => <button key={id} aria-current={screen === id ? 'page' : undefined} disabled={anyBusy} onClick={() => { if (id !== "chat") { chatRequest.current?.abort(); setMessages(current => current.filter(m => !m.calendar)); } setScreen(id); if (id === 'todoist' || id === 'trello') setVisited(current => current.includes(id) ? current : [...current, id]); }}>{label}</button>)}</nav>

      {screen === 'finance' && identity.capabilities?.finance && <div className="section-panel">
        <FinanceWorkspace key={sessionEpoch} headers={requestHeaders} canPreview={!!identity.capabilities.finance_preview}
          tools={identity.capabilities.finance_tools}
          onExpired={() => { if (epoch.current === sessionEpoch) sessionEnded(); }} />
      </div>}
      {screen === 'calendar' && <div className="section-panel">{identity.capabilities?.icloud_shared && <ICloudEvents key={"icloud-" + sessionEpoch} manage={Boolean(identity.capabilities.icloud)} now={now} headers={requestHeaders} onBusy={setCalendarBusy} />}<CalendarWorkspace key={sessionEpoch} requestKey={String(sessionEpoch)} view={sourceHttp.view} read={sourceHttp.read} onReauthenticate={() => { if (epoch.current === sessionEpoch) sessionEnded(); }} /></div>}
      {screen === 'devices' && <div className="section-panel"><DevicesWorkspace key={sessionEpoch} requestKey={String(sessionEpoch)} view={deviceHttp.view} read={deviceHttp.read} onReauthenticate={() => { if (epoch.current === sessionEpoch && currentDeviceEntry && deviceEntry.current === currentDeviceEntry) sessionEnded(); }} /></div>}

      {visited.map(connector => <div className="section-panel" key={connector} hidden={screen !== connector}><Tasks connector={connector} api={api} headers={requestHeaders} onBusyChange={connector === 'todoist' ? reportTodoistBusy : reportTrelloBusy} onUnfinishedChange={connector === 'todoist' ? reportTodoistUnfinished : reportTrelloUnfinished} /></div>)}
      <div className="section-panel chat-panel" hidden={screen !== 'chat'}>

      <section className="conversation" aria-label="Chat" aria-live="polite">
        <h2 className="sr-only" tabIndex={-1} ref={chatHeading}>Chat with Home</h2>
        {messages.length === 0 && !error && (
          <div className="welcome">
            <div className="welcome-icon">⌂</div>
            <h2>What can I help with?</h2>
            <p>Ask about your calendar, family routines or the Home board. I’ll always ask before changing anything.</p>
            <div className="suggestions">
              {["What do I have tomorrow?", "What’s on our Home board?", "Show today’s routines", "Help me add a family task"].map((text) => (
                <button key={text} type="button" onClick={() => setDraft(text)}>{text}</button>
              ))}
            </div>
          </div>
        )}

        {messages.map((message) => (
          <article key={message.id} className={`message ${message.role}`}>
            <div className="message-label">{message.role === "user" ? "You" : "Home"}</div>
            <p>{message.content}</p>
          </article>
        ))}

        {pending && (
          <ChatConfirmation pending={pending} busy={busy} submitted={submitted} cancellationRequested={cancellationRequested} status={actionStatus} now={now} onConfirm={() => void resolve('confirm')} onCancel={() => void resolve('reject')} onStatus={() => void checkActionStatus()} />
        )}
        {actionStatus && !pending && <section className="task-receipt" role="status"><h2>Action status</h2><p>{receiptText(actionStatus)}</p></section>}

        {busy && <p role="status">{pending ? 'Checking your action…' : 'Waiting for Home…'}</p>}
        {error && <div className="error" role="alert">{error}</div>}
        <div ref={bottom} />
      </section>

      <form className="composer" onSubmit={send}>
        <label className="sr-only" htmlFor="message">Message Home</label>
        <textarea
          id="message"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
              event.preventDefault();
              event.currentTarget.form?.requestSubmit();
            }
          }}
          placeholder={pending ? "Confirm or cancel the pending change" : "Message Home…"}
          rows={1}
          disabled={busy || Boolean(pending)}
          maxLength={8000}
        />
        <button className="send" disabled={busy || Boolean(pending) || !draft.trim()} aria-label="Send message">↑</button>
      </form>
      </div>
      <footer>Private · Available only on your family tailnet</footer>
    </main>
  );
}
