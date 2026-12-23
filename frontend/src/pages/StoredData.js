import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiFetch } from '../api';
import './StoredData.css';

// Everything Shield's server stores about this account, from GET /api/account/stored, shown as returned.
// two_factor.storage and not_included are the security team's exact wording: render them verbatim.
const when = (value) => {
  if (!value) return 'Never';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
};
const minutes = (value) => (value ? `After ${value} minutes` : 'Off');
const days = (value) => (value ? `After ${value} days away` : 'Off');

const Section = ({ id, title, count, children }) => (
  <section className="panel stored-section" aria-labelledby={id}>
    <h2 id={id} className="panel-title">{title}{count !== undefined && <span className="stored-count"> {count}</span>}</h2>
    {children}
  </section>
);

const Empty = ({ children }) => <p className="form-text">{children}</p>;

const Pairs = ({ rows }) => (
  <dl className="stored-pairs">
    {rows.map(([label, value]) => (
      <React.Fragment key={label}><dt>{label}</dt><dd>{value}</dd></React.Fragment>
    ))}
  </dl>
);

const StoredData = () => {
  const [state, setState] = useState({ status: 'loading', data: null, error: '' });

  const load = useCallback(async () => {
    setState({ status: 'loading', data: null, error: '' });
    const { ok, data, error } = await apiFetch('/api/account/stored');
    setState(ok ? { status: 'ready', data, error: '' } : { status: 'failed', data: null, error });
  }, []);

  useEffect(() => { load(); }, [load]);

  if (state.status === 'loading') {
    return <div className="loading-screen" role="status"><div className="spinner" aria-hidden="true" /><span className="visually-hidden">Loading</span></div>;
  }
  if (state.status === 'failed') {
    return (
      <div className="page-narrow">
        <div className="empty-state" role="alert">
          <h2>Couldn’t load your data</h2>
          <p>{state.error}</p>
          <button type="button" className="btn btn-secondary" onClick={load}>Try again</button>
        </div>
      </div>
    );
  }

  const { account, passkeys, sessions, devices, chats, join_requests: joinRequests, contacts = [], friend_code: friendCode, blocks, login_history: history, counts, retention, not_included: notIncluded } = state.data;

  return (
    <div className="page stored">
      <div className="page-header stored-header">
        <div>
          <h1>What Shield stores about you</h1>
          <p>Everything Shield’s server keeps about your account, exactly as it holds it. Secrets are shown by type, never by value.</p>
        </div>
        <Link to="/profile" className="btn btn-secondary btn-sm">Back to account</Link>
      </div>

      <div className="stored-counts" aria-label="Message and key counts">
        {[
          ['Encrypted messages you sent', counts.encrypted_messages],
          ['Older server-encrypted messages', counts.older_server_encrypted_messages],
          ['Key packages', counts.key_packages],
          ['Welcomes', counts.welcomes],
        ].map(([label, value]) => (
          <div key={label} className="stored-stat"><span className="stored-stat-number">{value}</span><span>{label}</span></div>
        ))}
      </div>

      <Section id="stored-account" title="Account">
        <Pairs rows={[
          ['Username', account.username],
          ['Account ID', <span className="mono">{account.user_id}</span>],
          ['Password', `Stored as a ${account.password.algorithm} hash, never as the password itself`],
          ['Two-factor sign-in', <>{account.two_factor.enabled ? 'On. ' : 'Off. '}{account.two_factor.storage}</>],
          ['Pattern', `Pattern ${account.pattern_variant + 1} of 6`],
          ['Auto-lock', minutes(account.autolock_minutes)],
          ['Delete account if away', days(account.inactive_delete_days)],
          ['Last active', when(account.last_active_at)],
        ]} />
      </Section>

      <Section id="stored-passkeys" title="Passkeys" count={passkeys.length}>
        {passkeys.length === 0 ? <Empty>No passkeys.</Empty> : (
          <ul className="list">
            {passkeys.map((p) => (
              <li key={p.credential} className="list-row">
                <span className="list-row-main">
                  <span className="list-row-title">{p.name || 'Passkey'}</span>
                  <span className="list-row-meta">{p.security_key ? 'Security key. ' : ''}Credential <span className="mono">{p.credential}…</span>{p.synced ? ', synced across devices' : ''}. Added {when(p.created_at)}, last used {when(p.last_used_at)}.</span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="stored-sessions" title="Sessions" count={sessions.length}>
        <ul className="list">
          {sessions.map((s, i) => (
            <li key={`${s.created_at}-${i}`} className="list-row">
              <span className="list-row-main">
                <span className="list-row-title">Signed in {when(s.created_at)}{s.this_device && <span className="badge badge-accent">This device</span>}</span>
                <span className="list-row-meta">
                  {s.ended ? 'Signed out because you signed in on another device; deleted within a day' : (s.locked ? 'Locked' : 'Unlocked')}. Session identifiers are never shown.
                </span>
              </span>
            </li>
          ))}
        </ul>
      </Section>

      <Section id="stored-devices" title="Devices for encrypted chats" count={devices.length}>
        {devices.length === 0 ? <Empty>No devices yet.</Empty> : (
          <ul className="list">
            {devices.map((d) => (
              <li key={d.id} className="list-row">
                <span className="list-row-main">
                  <span className="list-row-title">Device {d.id}{d.revoked_at && <span className="badge badge-danger">Revoked</span>}</span>
                  <span className="list-row-meta">Key fingerprint <span className="mono">{d.key_fingerprint}</span>. Added {when(d.created_at)}, last seen {when(d.last_seen_at)}{d.revoked_at ? `, revoked ${when(d.revoked_at)}` : ''}.</span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="stored-chats" title="Chats" count={chats.length}>
        {chats.length === 0 ? <Empty>You’re not in any chats.</Empty> : (
          <ul className="list">
            {chats.map((c) => (
              <li key={c.id} className="list-row">
                <span className="list-row-main">
                  <span className="list-row-title">{c.name ?? 'Encrypted name (only members’ devices can read it)'}</span>
                  <span className="list-row-meta">{c.role === 'owner' ? 'Owner' : 'Member'}, {c.end_to_end_encrypted ? 'end-to-end encrypted' : 'server-encrypted'}. Created {when(c.created_at)}.{c.name != null && ' The server can read this name.'}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="stored-requests" title="Pending join requests" count={joinRequests.length}>
        {joinRequests.length === 0 ? <Empty>None.</Empty> : (
          <ul className="list">
            {joinRequests.map((r) => (
              <li key={`${r.chat_id}-${r.device_id}`} className="list-row">
                <span className="list-row-main"><span className="list-row-title">Chat {r.chat_id}, device {r.device_id}</span><span className="list-row-meta">Asked {when(r.created_at)}</span></span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="stored-friends" title="Friends" count={contacts.length}>
        {contacts.length === 0 ? <Empty>None yet.</Empty> : (
          <ul className="list">
            {contacts.map((c) => (
              <li key={c.user_id} className="list-row">
                <span className="list-row-main"><span className="list-row-title"><bdi>{c.username}</bdi></span><span className="list-row-meta">Friends since {when(c.created_at)}, chat {c.chat_id}</span></span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="stored-friend-code" title="Your friend code">
        {friendCode ? (
          <>
            <p className="form-text">
              Only a fingerprint (SHA-256) of your code is stored, never the code itself. It works until {when(friendCode.expires_at)}.
            </p>
            <p className="mono form-text">{friendCode.code_hash}</p>
          </>
        ) : <Empty>None.</Empty>}
      </Section>

      <Section id="stored-blocks" title="People you’ve blocked" count={blocks.length}>
        {blocks.length === 0 ? <Empty>No one.</Empty> : (
          <ul className="list">
            {blocks.map((b) => (
              <li key={b.user_id} className="list-row">
                <span className="list-row-main"><span className="list-row-title">{b.username}</span><span className="list-row-meta">Blocked {when(b.created_at)}</span></span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="stored-history" title="Sign-in history" count={history.length}>
        <p className="form-text">Kept for {retention.login_history_days} days, then deleted.</p>
        {history.length === 0 ? <Empty>No sign-ins recorded.</Empty> : (
          <div className="stored-table-wrap">
            <table className="stored-table">
              <thead><tr><th scope="col">When</th><th scope="col">Result</th><th scope="col">Network</th><th scope="col">Location</th><th scope="col">Browser</th></tr></thead>
              <tbody>
                {history.map((h, i) => (
                  <tr key={`${h.timestamp}-${i}`}>
                    <td>{when(h.timestamp)}</td>
                    <td>{h.success ? 'Signed in' : <span className="badge badge-danger">Failed</span>}</td>
                    <td className="mono">{h.ip_address}</td>
                    <td>{h.location || 'Unknown'}</td>
                    <td className="stored-ua">{h.user_agent}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section id="stored-retention" title="How long things are kept">
        <Pairs rows={[
          ['Sign-in history', `${retention.login_history_days} days`],
          ['Sessions', `At most ${retention.session_max_days} days`],
        ]} />
      </Section>

      <Section id="stored-not-included" title="Not on this page">
        <ul className="stored-notes">
          {notIncluded.map((line) => <li key={line}>{line}</li>)}
        </ul>
      </Section>
    </div>
  );
};

export default StoredData;
