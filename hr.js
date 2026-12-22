/**
 * HR recruiter views: role list, role detail (competencies + ranking + upload),
 * candidate profile, and salary settings.
 */

/** Split a textarea into competency objects for the save endpoint. */
function linesToCompetencies(text, type) {
  return text
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
    .map(name => ({ name, type }));
}

async function rolesPage() {
  const { roles } = await api('/roles');

  page(`
    <div class="page-header">
      <h2>Open roles</h2>
    </div>

    <div class="card">
      ${roles?.length ? `
        <table>
          <thead>
            <tr><th>Role</th><th>Status</th></tr>
          </thead>
          <tbody>
            ${roles.map(role => `
              <tr>
                <td><a href="#role/${role.id}"><b>${esc(role.title)}</b></a></td>
                <td>${stageBadge(role.status)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      ` : '<div class="empty">No roles yet. Create one below.</div>'}
    </div>

    <form class="card" id="createRoleForm">
      <h3>Create a role</h3>

      <label for="title">Job title</label>
      <input id="title" placeholder="e.g. Software Engineer" required>

      <label for="jd">Job description</label>
      <textarea id="jd" rows="6" placeholder="Paste the full job description…"></textarea>

      <label for="jdfile">Or upload a description file (PDF / DOCX)</label>
      <input type="file" id="jdfile" accept=".pdf,.docx">

      <button type="submit" id="create">Create and extract competencies</button>
    </form>
  `);

  $('#createRoleForm').onsubmit = async event => {
    event.preventDefault();

    try {
      const file = $('#jdfile').files[0];

      if (file) {
        const form = new FormData();
        form.append('title', $('#title').value);
        form.append('job_description_file', file);
        await api('/roles/from-file', 'POST', form);
      } else {
        await api('/roles', 'POST', {
          title: $('#title').value,
          job_description: $('#jd').value,
        });
      }

      toast('Role created', 'success');
      await render();
    } catch (error) {
      toast(error.message, 'error');
    }
  };
}

/**
 * Role detail: edit competencies, upload CVs, filter/sort rankings, toggle anonymisation.
 * Filter state is kept in the function arguments so back/forward and re-renders stay consistent.
 */
async function rolePage(
  roleId,
  sortOrder = 'desc',
  missingMustOnly = false,
  minScore = 0,
  maxScore = 100,
  skillFilter = ''
) {
  const role = await api('/roles/' + roleId);

  const query = new URLSearchParams({
    order: sortOrder,
    missing_must_only: missingMustOnly,
    min_score: minScore,
    max_score: maxScore,
  });
  if (skillFilter) query.set('skill', skillFilter);

  const [rankings, anonymisation, applications] = await Promise.all([
    api(`/roles/${roleId}/rankings?${query}`),
    api(`/roles/${roleId}/anonymisation`),
    api(`/roles/${roleId}/applications`),
  ]);

  const competencyNames = type =>
    (role.competencies?.[type] || []).map(item => item.name).join('\n');

  const candidates = rankings.candidates || rankings.rankings || [];
  const applicationList = applications.applications || [];

  page(`
    <a class="back-link" href="#home">← All roles</a>

    <div class="page-header">
      <div>
        <h2>${esc(role.title)}</h2>
        <p class="meta">
          Application link:
          <a href="#apply/${roleId}">${location.origin}${location.pathname}#apply/${roleId}</a>
        </p>
      </div>
    </div>

    <div class="card">
      <h3>Competencies (one per line — order is saved)</h3>
      <div class="grid grid-2">
        <label>
          Must-have
          <textarea id="must" rows="6">${esc(competencyNames('must_have'))}</textarea>
        </label>
        <label>
          Nice-to-have
          <textarea id="nice" rows="6">${esc(competencyNames('nice_to_have'))}</textarea>
        </label>
      </div>
      <button id="saveComp">Save competencies</button>
    </div>

    <div class="card">
      <h3>Upload CVs (PDF or DOCX)</h3>
      <input type="file" id="cvs" multiple accept=".pdf,.docx">
      <button id="upload">Upload and parse</button>
      <div id="results" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h3>Ranked candidates</h3>

      <div class="filters">
        <div class="field">
          <label>Min score</label>
          <input type="number" id="minScore" min="0" max="100" step="1" value="${minScore}">
        </div>
        <div class="field">
          <label>Max score</label>
          <input type="number" id="maxScore" min="0" max="100" step="1" value="${maxScore}">
        </div>
        <div class="field" style="max-width:200px;flex:1.4">
          <label>Skill filter</label>
          <input type="text" id="skillFilter" placeholder="e.g. Java" value="${esc(skillFilter)}">
        </div>
        <button class="alt" id="applyFilters">Apply filters</button>
        <button class="alt" id="sort">
          Score: ${sortOrder === 'desc' ? 'high → low' : 'low → high'}
        </button>
        <button class="alt" id="missing">
          ${missingMustOnly ? 'Show all' : 'Only missing must-haves'}
        </button>
        <button class="alt" id="anon">
          Anonymised view: ${anonymisation.anonymised ? 'ON' : 'OFF'}
        </button>
      </div>

      ${candidates.length ? `
        <table>
          <thead>
            <tr>
              <th>Candidate</th>
              <th>Score</th>
              <th>Missing must-haves</th>
              <th>Stage</th>
            </tr>
          </thead>
          <tbody>
            ${candidates.map(candidate => {
              const application = applicationList.find(
                item => item.candidate_id === candidate.candidate_id
              ) || {};
              const missing = candidate.missing_must_have_competencies || [];
              const displayName = candidateLabel({ ...candidate, ...application });

              return `
                <tr>
                  <td>
                    <a href="#candidate/${roleId}/${candidate.candidate_id}">
                      <b>${esc(displayName)}</b>
                    </a>
                    ${candidate.is_shortlisted ? ' <span class="star" title="Shortlisted">★</span>' : ''}
                  </td>
                  <td><span class="score-pill">${candidate.score ?? '—'}/100</span></td>
                  <td>
                    ${missing.length
                      ? esc(missing.map(item => item.name || item).join(', '))
                      : '<span class="muted">None</span>'}
                  </td>
                  <td>${stageBadge(candidate.current_stage)}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      ` : '<div class="empty">No candidates match the current filters.</div>'}
    </div>
  `);

  on('#saveComp', () =>
    api(`/roles/${roleId}/competencies`, 'PUT', {
      competencies: [
        ...linesToCompetencies($('#must').value, 'must_have'),
        ...linesToCompetencies($('#nice').value, 'nice_to_have'),
      ],
    })
  );

  on('#upload', async () => {
    const files = [...$('#cvs').files];
    if (!files.length) throw new Error('Select at least one PDF or DOCX file.');

    const form = new FormData();
    files.forEach(file => form.append('files', file));

    const uploadResult = await api(`/roles/${roleId}/cvs`, 'POST', form);
    const items = uploadResult.files || [];
    // Upload API reports per-file outcomes, including HTTP 202 responses with failed files.
    // Refresh once, keeping the current filters, then retain the evidence in the existing results area.
    if (location.hash === `#role/${roleId}`) {
      await rolePage(roleId, sortOrder, missingMustOnly, minScore, maxScore, skillFilter);
      $('#results').innerHTML = items.length
        ? `<div class="${uploadResult.failed ? 'gap' : 'good'}">
            ${items.map(item => `<div><b>${esc(item.filename)}</b>: ${esc(item.status)} ${esc(item.message || '')}</div>`).join('')}
           </div>`
        : show(uploadResult);
    }
    toast(`${uploadResult.successful || 0} CV(s) processed; ${uploadResult.failed || 0} failed.`,
      uploadResult.failed ? 'error' : 'success');
    return false;
  }, 'CVs uploaded');

  on('#sort', async () => {
    await rolePage(
      roleId,
      sortOrder === 'desc' ? 'asc' : 'desc',
      missingMustOnly,
      minScore,
      maxScore,
      skillFilter
    );
    return false;
  });

  on('#missing', async () => {
    await rolePage(roleId, sortOrder, !missingMustOnly, minScore, maxScore, skillFilter);
    return false;
  });

  on('#anon', () =>
    api(`/roles/${roleId}/anonymisation`, 'PATCH', {
      anonymised: !anonymisation.anonymised,
    })
  );

  on('#applyFilters', async () => {
    const minRaw = ($('#minScore').value || '').trim();
    const maxRaw = ($('#maxScore').value || '').trim();
    const nextMin = minRaw === '' ? 0 : Number(minRaw);
    const nextMax = maxRaw === '' ? 100 : Number(maxRaw);
    const nextSkill = ($('#skillFilter').value || '').trim();

    if (!Number.isFinite(nextMin) || !Number.isFinite(nextMax)) {
      throw new Error('Score filters must be numbers between 0 and 100.');
    }
    if (nextMin < 0 || nextMin > 100 || nextMax < 0 || nextMax > 100) {
      throw new Error('Score filters must be between 0 and 100.');
    }
    if (nextMin > nextMax) {
      throw new Error('Minimum score cannot be greater than maximum score.');
    }

    await rolePage(roleId, sortOrder, missingMustOnly, nextMin, nextMax, nextSkill);
    return false;
  });
}

async function candidatePage(roleId, candidateId) {
  const [candidate, evidence, history, notifications] = await Promise.all([
    api('/candidates/' + candidateId),
    api(`/roles/${roleId}/candidates/${candidateId}/evidence-snippets`).catch(() => ({})),
    api(`/applications/${candidateId}/history`).catch(() => ({ history: [] })),
    api(`/hr/candidates/${candidateId}/notification-history`).catch(() => ({ notifications: [] })),
  ]);

  const missingRequiredFields = candidate.missing_required_fields || [];
  const evidenceNeedsReview =
    evidence.human_review_required ||
    (evidence.competencies || []).some(
      item =>
        item.evidence_status === 'review_required' ||
        ((item.present || item.match_status === 'matched') && !(item.evidence_snippets || []).length)
    );
  const needsManualReview =
    Boolean(candidate.review_required) ||
    missingRequiredFields.length > 0 ||
    evidenceNeedsReview;

  const currentStage = candidate.current_stage || 'Applied';
  const isFinalStage = ['Offer', 'Rejected'].includes(currentStage);

  const reviewReasons = [];
  if (candidate.review_required) {
    reviewReasons.push('Parser flagged this profile for manual review.');
  }
  if (missingRequiredFields.length) {
    reviewReasons.push(
      'Missing required fields: ' + missingRequiredFields.map(field => esc(field)).join(', ')
    );
  }
  if (evidenceNeedsReview) {
    reviewReasons.push(
      'One or more matched competencies lack a verified CV evidence snippet.'
    );
  }

  page(`
    <a class="back-link" href="#role/${roleId}">← Back to role</a>

    <div class="workspace-header">
      <div>
        <h2>
          ${esc(candidateLabel(candidate, candidateId))}
          ${stageBadge(currentStage)}
        </h2>
        ${candidate.is_shortlisted ? '<span class="star">★ Shortlisted</span>' : ''}
      </div>
    </div>

    ${needsManualReview ? `
      <div class="flag-banner">
        ⚠ Manual review recommended
        <ul class="compact" style="margin:6px 0 0">
          ${reviewReasons.map(reason => `<li>${reason}</li>`).join('')}
        </ul>
      </div>
    ` : ''}

    <div class="grid">
      <div class="card">
        <h3>Profile</h3>
        ${show({
          email: candidate.email,
          phone: candidate.phone,
          skills: candidate.skills,
          experience: candidate.experience_details || candidate.experience,
          education: candidate.education,
        })}
        <div class="actions">
          <button class="alt" id="cv" ${candidate.identity_hidden ? 'disabled title="Original CV is unavailable while anonymised"' : ''}>Download CV</button>
          <button class="alt" id="anon" ${candidate.identity_hidden && ['Applied', 'Screening'].includes(currentStage) ? 'disabled title="Identity remains protected until the Interview stage"' : ''}>
            ${candidate.identity_hidden ? 'Show identity' : 'Anonymise'}
          </button>
        </div>
      </div>

      <div class="card">
        <h3>
          Match score
          <span class="score-pill">${evidence.match_score ?? candidate.match_score ?? '—'}/100</span>
        </h3>
        ${(evidence.competencies || []).map(item => `
          <div class="${(item.evidence_snippets || []).length ? 'good' : 'gap'}">
            <b>${esc(item.competency || item.name)}</b>
            <span class="muted">(${esc(item.requirement_type || '')})</span>:
            ${esc(item.match_status || (item.present ? 'matched' : 'not matched'))}
            ${item.evidence_status === 'review_required'
              ? ' <span class="badge flag">Review</span>'
              : ''}
            ${(item.evidence_snippets || []).map(snippet => `
              <div class="quote">“${esc(snippet.excerpt || snippet)}”</div>
            `).join('')}
          </div>
        `).join('') || '<p class="muted">No competency breakdown yet.</p>'}
      </div>
    </div>

    <div class="card">
      <h3>Hiring stage</h3>

      <label for="stage">New stage</label>
      <select id="stage">
        ${['Applied', 'Screening', 'Interview', 'Offer', 'Rejected'].map(stage => `
          <option value="${stage}" ${stage === currentStage ? 'selected' : ''}>${stage}</option>
        `).join('')}
      </select>

      <div id="reasonWrap" style="display:none">
        <label for="stageReason">
          Reason <span class="req">*</span>
          <span class="optional">(required for Offer / Rejected)</span>
        </label>
        <textarea
          id="stageReason"
          rows="2"
          placeholder="Explain why this stage change is being made…"
        ></textarea>
      </div>

      <div class="actions">
        <button
          id="move"
          ${isFinalStage ? 'disabled title="Final stage — use manager decision if needed"' : ''}
        >
          Change stage
        </button>
        <button class="alt" id="short">
          ${candidate.is_shortlisted ? 'Remove from shortlist' : 'Shortlist'}
        </button>
      </div>
    </div>

    <div class="card">
      <h3>Interview assignment & invitation</h3>

      <label for="email">Interviewer email</label>
      <input id="email" type="email" placeholder="interviewer@example.com">
      <button id="assign">Assign interviewer</button>

      <div class="grid grid-2" style="margin-top:12px">
        <div>
          <label for="date">Interview date</label>
          <input id="date" type="date">
        </div>
        <div>
          <label for="time">Interview time</label>
          <input id="time" type="time">
        </div>
      </div>

      <label for="link">Meeting link</label>
      <input id="link" placeholder="https://…">

      <button id="invite">Send interview invitation</button>
      <p class="muted" id="inviteHint" style="margin-top:8px">
        Enter verified scheduling details. Email status is reported after the request; sending depends on mail server configuration.
      </p>
    </div>

    <div class="card">
      <h3>History</h3>
      ${show(history.history)}
    </div>

    <div class="card">
      <h3>Email notifications</h3>
      ${show(notifications.notifications)}
      <div class="actions">
        ${['tracking-email', 'interview-invitation', 'rejection-email', 'offer-notification']
          .map(key => `
            <button class="alt" data-retry="${key}">
              Retry ${key.replace(/-/g, ' ')}
            </button>
          `).join('')}
      </div>
    </div>
  `);

  // Show the reason field only when moving to a stage that requires one.
  const stageSelect = $('#stage');
  const reasonWrap = $('#reasonWrap');

  const updateReasonVisibility = () => {
    const value = stageSelect.value;
    reasonWrap.style.display =
      value === 'Offer' || value === 'Rejected' ? 'block' : 'none';
  };

  stageSelect.onchange = updateReasonVisibility;
  updateReasonVisibility();

  $('#cv').onclick = () => openFile(`/candidates/${candidateId}/cv`);

  on('#anon', () =>
    api(`/candidates/${candidateId}/anonymisation`, 'PATCH', {
      anonymised: !candidate.identity_hidden,
    })
  );

  on('#move', async () => {
    const stage = $('#stage').value;
    const reason = ($('#stageReason')?.value || '').trim();

    if ((stage === 'Offer' || stage === 'Rejected') && !reason) {
      throw new Error('A reason is required when moving to Offer or Rejected.');
    }

    await api(`/applications/${candidateId}/stage`, 'PATCH', {
      stage,
      reason: reason || null,
    });

    return 'Stage changed';
  });

  on('#short', () =>
    api(`/applications/${candidateId}/shortlist`, 'PATCH', {
      shortlisted: !candidate.is_shortlisted,
    })
  );

  on('#assign', () =>
    api(`/applications/${candidateId}/interviewer-assignment`, 'POST', {
      interviewer_email: $('#email').value,
    }),
    'Interviewer assigned'
  );

  on('#invite', async () => {
    const result = await api(`/hr/candidates/${candidateId}/interview-invitation`, 'POST', {
      interview_date: $('#date').value,
      interview_time: $('#time').value,
      meeting_link: $('#link').value,
      send_email: true,
    });

    const feedback = emailDeliveryFeedback(result, 'Interview invitation');
    await render();
    toast(feedback.message, feedback.type);
    return false;
  }, 'Invitation processed');

  on('[data-retry]', async button => {
    const result = await api(`/hr/candidates/${candidateId}/${button.dataset.retry}/retry`, 'POST');
    const feedback = emailDeliveryFeedback(result, 'Email retry');
    await render();
    toast(feedback.message, feedback.type);
    return false;
  });
}

async function salaryPage() {
  const [salaryData, salarySettings] = await Promise.all([
    api('/hr/salary-data'),
    api('/hr/salary-settings'),
  ]);

  page(`
    <div class="page-header"><h2>Salary settings</h2></div>

    <div class="card">
      <h3>Salary records</h3>
      ${show(salaryData.salary_records || salaryData)}
    </div>

    <div class="card">
      <h3>Settings</h3>
      ${show(salarySettings.salary_settings || salarySettings)}

      <label for="k">Setting key</label>
      <input id="k" placeholder="Setting key">

      <label for="v">Value</label>
      <input id="v" placeholder="Value">

      <button id="save">Save setting</button>
    </div>
  `);

  on('#save', () =>
    api('/hr/salary-settings', 'PUT', {
      setting_key: $('#k').value,
      setting_value: $('#v').value,
    })
  );
}
