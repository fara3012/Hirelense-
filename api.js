/**
 * Shared API helpers and small DOM utilities used across the app.
 * Backend base URL points at the local U29 server — change API if you proxy.
 */

const API = 'http://127.0.0.1:8000';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

/** Escape text before injecting into HTML. */
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch])
  );
}

/** Replace the main content area. */
function page(html) {
  $('#app').innerHTML = html;
}

/** Short-lived toast at the bottom-right. Type can be 'success' | 'error'. */
function toast(message, type = '') {
  const el = $('#toast');
  el.textContent = message;
  el.className = 'toast' + (type ? ` ${type}` : '');
  el.style.display = 'block';
  clearTimeout(el._hideTimer);
  el._hideTimer = setTimeout(() => {
    el.style.display = 'none';
  }, 4800);
}

/**
 * Authenticated fetch against the backend.
 * On 401 with an existing token we clear the session and send the user to login.
 */
async function api(path, method = 'GET', body) {
  const headers = {};
  const token = sessionStorage.token;

  if (token) headers.Authorization = `Bearer ${token}`;

  let payload = body;
  if (body && !(body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }

  const response = await fetch(API + path, { method, headers, body: payload });
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    if (response.status === 401 && token) {
      sessionStorage.clear();
      location.hash = 'login';
    }

    const detail = data.detail || data.message || response.statusText;
    let message;

    if (typeof detail === 'string') {
      message = detail;
    } else if (Array.isArray(detail)) {
      message = detail.map(item => item.msg || item.message || JSON.stringify(item)).join('; ');
    } else if (detail && typeof detail === 'object') {
      message = detail.message || JSON.stringify(detail);
    } else {
      message = String(detail);
    }

    const error = new Error(message);
    error.status = response.status;
    throw error;
  }

  return data;
}

/** Download a CV (or any protected file) using the current bearer token. */
async function openFile(path) {
  const response = await fetch(API + path, {
    headers: { Authorization: `Bearer ${sessionStorage.token}` },
  });

  if (!response.ok) {
    toast('Could not open the CV.', 'error');
    return;
  }

  const blob = await response.blob();
  const link = document.createElement('a');
  const contentType = response.headers.get('content-type') || '';

  link.href = URL.createObjectURL(blob);
  link.download = contentType.includes('pdf') ? 'cv.pdf' : 'cv.docx';
  link.click();

  setTimeout(() => URL.revokeObjectURL(link.href), 2000);
}

/**
 * Render almost any API value as safe HTML.
 * Objects skip keys that look like ids; arrays become compact lists.
 */
function show(value) {
  if (value === null || value === undefined || value === '') {
    return '<span class="muted">None</span>';
  }

  if (Array.isArray(value)) {
    if (!value.length) return show('');
    return `<ul class="compact">${value.map(item => `<li>${show(item)}</li>`).join('')}</ul>`;
  }

  if (typeof value === 'object') {
    return Object.entries(value)
      .filter(([key]) => !/(^|_)id$/.test(key))
      .map(([key, item]) => {
        const label = esc(key.replace(/_/g, ' '));
        return `<div><b>${label}:</b> ${show(item)}</div>`;
      })
      .join('');
  }

  return esc(value);
}

/**
 * Wire click handlers that call an async action, show a toast, then re-render.
 * Return false from the handler to skip the automatic re-render.
 */
function on(selector, handler, successMessage = 'Saved') {
  $$(selector).forEach(element => {
    element.onclick = async event => {
      event.preventDefault();
      if (element.disabled) return;
      element.disabled = true;
      try {
        const result = await handler(element);
        if (result !== false) {
          toast(typeof result === 'string' ? result : successMessage, 'success');
          await render();
        }
      } catch (error) {
        toast(error.message || String(error), 'error');
      } finally {
        element.disabled = false;
      }
    };
  });
}

/** Keep candidates distinguishable during anonymity without revealing their names. */
function candidateLabel(candidate, fallback = '') {
  const ref = candidate.candidate_ref || (candidate.candidate_id ? 'Candidate-' + candidate.candidate_id.slice(0, 8).toUpperCase() : fallback);
  const name = candidate.full_name || candidate.candidate_name;
  return candidate.identity_hidden || name === '[Identity hidden]' || !name ? (ref || 'Candidate') : name;
}

/** Interpret actual outbox results; HTTP success is not confirmation of delivery. */
function emailDeliveryFeedback(result, label = 'Email') {
  const delivery = result?.interview_invitation || result?.email || result?.tracking_email ||
    result?.offer_notification || result?.tracking || result?.candidate_email || result;
  const state = String(delivery?.status || '').toLowerCase();
  const reason = delivery?.reason || delivery?.last_error || '';
  const suffix = reason ? ` — ${reason}` : '';
  if (state === 'sent') {
    return { message: `${label} ${delivery.already_sent ? 'was already sent' : 'sent successfully'}.`, type: 'success' };
  }
  if (['failed', 'not_sent', 'not_queued'].includes(state)) {
    return { message: `${label} ${state.replace(/_/g, ' ')}${suffix}.`, type: 'error' };
  }
  if (['queued', 'sending', 'in_progress', 'draft'].includes(state)) {
    return { message: `${label} ${state.replace(/_/g, ' ')}; sending has not been confirmed.`, type: '' };
  }
  return { message: `${label}: sending not confirmed${state ? ` (${state})` : ''}${suffix}.`, type: '' };
}

/** Stage badge with a colour class derived from the stage name. */
function stageBadge(stage) {
  const label = stage || 'Applied';
  const className = 'badge stage-' + String(label).replace(/\s+/g, '-');
  return `<span class="${className}">${esc(label)}</span>`;
}

/** Small skill chips; pass gap=true for the amber “missing skill” style. */
function skillTags(list, gap = false) {
  if (!list || !list.length) return '<span class="muted">None</span>';

  const items = Array.isArray(list) ? list : [list];
  return items
    .map(item => {
      const name = typeof item === 'string' ? item : item.name || item.competency || item;
      return `<span class="skill-tag${gap ? ' gap-tag' : ''}">${esc(name)}</span>`;
    })
    .join('');
}
