/**
 * Auth, candidate apply/track, and the top-level hash router.
 * Role-specific pages live in hr.js and interview.js.
 */

function loginPage() {
  page(`
    <div class="login-wrap">
      <form class="card" id="loginForm">
        <h2>Staff sign-in</h2>
        <p class="hint">Sign in with your username or email</p>

        <label for="identifier">Username or email</label>
        <input
          id="identifier"
          type="text"
          autocomplete="username"
          placeholder="username or email@company.com"
          required
        >

        <label for="pw">Password</label>
        <input
          id="pw"
          type="password"
          autocomplete="current-password"
          placeholder="Password"
          required
        >

        <button type="submit" id="login" style="width:100%;margin-top:8px">
          Sign in
        </button>
      </form>
    </div>
  `);

  $('#loginForm').onsubmit = async event => {
    event.preventDefault();
    const submit = $('#login');
    if (submit.disabled) return;
    submit.disabled = true;
    try {
      const identifier = ($('#identifier').value || '').trim();
      const password = $('#pw').value;

      if (!identifier || !password) {
        throw new Error('Enter your username or email and password.');
      }

      // Backend accepts either field; send the one that matches the input shape.
      const body = identifier.includes('@')
        ? { email: identifier, password }
        : { username: identifier, password };

      const result = await api('/auth/login', 'POST', body);

      sessionStorage.token = result.access_token;
      sessionStorage.role = result.role;
      sessionStorage.user = result.email || identifier;

      location.hash = 'home';
      toast('Signed in successfully', 'success');
    } catch (error) {
      toast(error.message || 'Sign-in failed', 'error');
    } finally {
      submit.disabled = false;
    }
  };
}

async function applyPage(roleId) {
  const { notice, retention_notice: retentionNotice } = await api('/application/ai-notice');

  page(`
    <form class="card" style="max-width:520px;margin:24px auto" id="applyForm">
      <h2>Apply for this role</h2>

      <div class="notice-box">
        ${esc(notice || 'Our system uses AI for screening.')}
        ${retentionNotice ? `<p>${esc(retentionNotice)}</p>` : ''}
      </div>

      <label class="inline">
        <input type="checkbox" id="ok">
        I have read the AI screening and data-retention notice
      </label>

      <label for="cv" style="margin-top:12px">Upload your CV (PDF or DOCX)</label>
      <input
        type="file"
        id="cv"
        accept=".pdf,.docx,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        required
      >

      <button type="submit" id="send" style="width:100%;margin-top:8px">
        Submit application
      </button>
    </form>
  `);

  $('#applyForm').onsubmit = async event => {
    event.preventDefault();
    const submit = $('#send');
    if (submit.disabled) return;
    submit.disabled = true;
    try {
      if (!$('#ok').checked) {
        throw new Error('Please acknowledge the AI screening notice.');
      }

      const file = $('#cv').files[0];
      if (!file) throw new Error('Choose a PDF or DOCX file.');

      const form = new FormData();
      form.append('role_id', roleId);
      form.append('ai_notice_acknowledged', 'true');
      form.append('cv', file);

      const result = await api('/applications', 'POST', form);
      const item = (result.files || [])[0];
      if (result.successful !== 1 || item?.status !== 'success') {
        throw new Error(item?.message || 'The CV could not be processed. Please check the file and try again.');
      }
      const tracking = emailDeliveryFeedback(item.tracking, 'Tracking email');
      page(`
        <div class="card" style="max-width:520px;margin:24px auto">
          <h2>Application received</h2>
          <p>${esc(result.message || 'Your application has been submitted.')}</p>
          <p class="muted">${esc(tracking.message)} ${item.tracking?.status === 'sent' ? 'Check your email for your private tracking link.' : 'Contact HR if you do not receive a tracking link.'}</p>
        </div>
      `);

      toast('Application sent', 'success');
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      submit.disabled = false;
    }
  };
}

async function trackPage(token) {
  try {
    const data = await api('/public/applications/track/' + encodeURIComponent(token));

    page(`
      <div class="card" style="max-width:560px;margin:24px auto">
        <h2>Your application status</h2>
        ${show(data)}
      </div>
    `);
  } catch (error) {
    page(`
      <div class="card">
        <h2>Tracking</h2>
        <p>${esc(error.message)}</p>
      </div>
    `);
  }
}

/**
 * Hash router. Public routes (apply / track) work without a session;
 * everything else requires a role and is delegated to the matching page module.
 */
async function render() {
  const parts = location.hash.slice(1).split('/');
  const route = parts[0] || '';
  const argA = parts[1];
  const argB = parts[2];
  const role = sessionStorage.role;

  const nav = $('#nav');

  if (role) {
    nav.innerHTML = `
      <a href="#home">Home</a>
      ${role === 'hr' ? '<a href="#salary">Salary settings</a>' : ''}
      <button class="alt" id="out">Sign out</button>
    `;
    $('#out').onclick = () => {
      sessionStorage.clear();
      location.hash = 'login';
    };
  } else {
    nav.innerHTML = '';
  }

  try {
    if (route === 'apply') return await applyPage(argA);
    if (route === 'track') return await trackPage(argA);
    if (!role) return loginPage();

    const homeByRole = {
      hr: rolesPage,
      interviewer: dashboardPage,
      manager: inboxPage,
    };

    const routesByRole = {
      hr: {
        role: rolePage,
        candidate: candidatePage,
        salary: salaryPage,
      },
      interviewer: {
        interview: workspacePage,
      },
      manager: {
        review: reviewPage,
        compare: comparePage,
      },
    };

    const routes = routesByRole[role] || {};
    const home = homeByRole[role];

    if (routes[route]) {
      const args = [argA, argB].filter(Boolean);
      await routes[route](...args);
    } else if (home) {
      await home();
    } else {
      page('<div class="card">Unknown role. Please sign in again.</div>');
    }
  } catch (error) {
    page(`
      <div class="card">
        <p>${esc(error.message)}</p>
        <a href="#home">Go home</a>
      </div>
    `);
  }
}

window.onhashchange = render;
render();
