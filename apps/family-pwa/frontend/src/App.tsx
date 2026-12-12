import { FormEvent, useEffect, useRef, useState } from "react";
import Tasks, { HumanReview, Review } from './Tasks';

type Identity = {
  login: string;
  display_name: string;
  role: string;
  capabilities?: { chat: boolean; tools: boolean };
};

type ChatMessage = {
  id: string;
  role: "user" | "assistant";
  content: string;
};

type PendingAction = {
  id: string;
  tool_name: string;
  arguments?: Record<string, unknown>;
  expires_at: string;
  canonical_preview?: HumanReview;
  binding_sha256?: string;
};

type ChatResponse = {
  conversation_id: string;
  message: string;
  pending_action: PendingAction | null;
};

type LoginChallenge = {
  challenge_id: string;
  expires_at: string;
};

class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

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

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, { credentials: "same-origin", ...init });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({ detail: "Request failed." }));
    throw new ApiError(payload.detail || `Request failed (${response.status}).`, response.status);
  }
  return response.json() as Promise<T>;
}

export default function App() {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [challenge, setChallenge] = useState<LoginChallenge | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [screen, setScreen] = useState<'chat' | 'todoist' | 'trello'>('chat');
  const bottom = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api<Identity>("/api/me", { headers: requestHeaders() })
      .then(setIdentity)
      .catch((caught: ApiError) => {
        if (caught.status !== 401) setError(caught.message);
      })
      .finally(() => setAuthChecking(false));
  }, []);

  useEffect(() => {
    bottom.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, pending]);

  async function send(event: FormEvent) {
    event.preventDefault();
    const content = draft.trim();
    if (!content || busy || pending) return;
    setDraft("");
    setError(null);
    setBusy(true);
    setMessages((current) => [...current, { id: crypto.randomUUID(), role: "user", content }]);
    try {
      const result = await api<ChatResponse>("/api/chat", {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify({ conversation_id: conversationId, message: content })
      });
      setConversationId(result.conversation_id);
      setMessages((current) => [
        ...current,
        { id: crypto.randomUUID(), role: "assistant", content: result.message }
      ]);
      setPending(result.pending_action);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function resolve(action: "confirm" | "reject") {
    if (!pending || busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api<ChatResponse>(`/api/actions/${pending.id}/${action}`, {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify(action === 'confirm' && pending.binding_sha256 ? { binding_sha256: pending.binding_sha256 } : {})
      });
      setPending(null);
      setMessages((current) => [
        ...current,
        { id: crypto.randomUUID(), role: "assistant", content: result.message }
      ]);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function requestCode(event: FormEvent) {
    event.preventDefault();
    if (!email.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api<LoginChallenge>("/api/auth/request-code", {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify({ email: email.trim() })
      });
      setChallenge(result);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function verifyCode(event: FormEvent) {
    event.preventDefault();
    if (!challenge || !code.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api<{ status: string }>("/api/auth/verify-code", {
        method: "POST",
        headers: requestHeaders(true),
        body: JSON.stringify({ challenge_id: challenge.challenge_id, code: code.trim() })
      });
      const current = await api<Identity>("/api/me", { headers: requestHeaders() });
      setIdentity(current);
      setCode("");
      setChallenge(null);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api<{ status: string }>("/api/auth/logout", {
        method: "POST",
        headers: requestHeaders(true),
        body: "{}"
      });
      setIdentity(null);
      setMessages([]);
      setConversationId(null);
      setPending(null);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (authChecking) {
    return <main className="auth-shell"><div className="auth-card"><p>Checking your secure session…</p></div></main>;
  }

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
              <input id="email" type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
              <button className="primary" disabled={busy || !email.trim()}>Send one-time code</button>
            </form>
          ) : (
            <form onSubmit={verifyCode}>
              <label htmlFor="code">One-time code</label>
              <input id="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(event) => setCode(event.target.value)} required />
              <small>Enter the code sent to your email. It expires at {new Date(challenge.expires_at).toLocaleTimeString()}.</small>
              <button className="primary" disabled={busy || !code.trim()}>Verify and sign in</button>
              <button className="link-button" type="button" disabled={busy} onClick={() => { setChallenge(null); setCode(""); }}>Use another email</button>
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
        <button className="identity" title={`${identity.login} · Sign out`} onClick={logout} disabled={busy}>
          <span className="status-dot" />
          {identity.display_name}
        </button>
      </header>

      <nav className="home-tabs" aria-label="Home sections">{([['chat', 'Chat'], ['todoist', 'My routines'], ['trello', 'Home board']] as const).map(([id, label]) => <button key={id} aria-current={screen === id ? 'page' : undefined} disabled={busy || Boolean(pending)} onClick={() => setScreen(id)}>{label}</button>)}</nav>

      {screen !== 'chat' ? <Tasks key={screen} connector={screen} api={api} headers={requestHeaders} /> : <>

      <section className="conversation" aria-live="polite">
        {messages.length === 0 && !error && (
          <div className="welcome">
            <div className="welcome-icon">⌂</div>
            <h2>What can I help with?</h2>
            <p>Ask about family routines or the Home board. I’ll always ask before changing anything.</p>
            <div className="suggestions">
              {["What’s on our Home board?", "Show today’s routines", "Help me add a family task"].map((text) => (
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
          <section className="confirmation" aria-label="Confirmation required">
            <div className="confirmation-heading">
              <span>Confirmation required</span>
              <small>{pending.tool_name}</small>
            </div>
            {pending.canonical_preview ? <Review review={pending.canonical_preview} /> : <pre>{JSON.stringify(pending.arguments, null, 2)}</pre>}
            <p>This exact action will run once. It expires at {new Date(pending.expires_at).toLocaleTimeString()}.</p>
            <div className="confirmation-actions">
              <button className="secondary" disabled={busy} onClick={() => resolve("reject")}>Cancel</button>
              <button className="primary" disabled={busy} onClick={() => resolve("confirm")}>Confirm change</button>
            </div>
          </section>
        )}

        {busy && <div className="thinking"><span /><span /><span /></div>}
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
            if (event.key === "Enter" && !event.shiftKey) {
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
      </>}
      <footer>Private · Available only on your family tailnet</footer>
    </main>
  );
}
