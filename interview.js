/**
 * Interviewer workspace and hiring-manager review flows.
 * Optional endpoints that may 404 before data exists are wrapped with maybe().
 */

const maybe = path => api(path).catch(error => {
  if (error.status === 404) return {};
  throw error;
});

async function dashboardPage() {
  const data = await api('/interviewer/dashboard');
  const candidates = data.candidates || [];

  page(`
    <div class="page-header"><h2>My interviews</h2></div>

    ${candidates.length
      ? candidates.map(candidate => `
        <div class="card">
          <a href="#interview/${candidate.candidate_id}">
            <b>${esc(candidateLabel(candidate))}</b>
          </a>
          <div class="muted">
            ${esc(candidate.role_title || '')}
            · ${esc(candidate.interview_date || '')}
            ${esc(candidate.interview_time || '')}
          </div>
        </div>
      `).join('')
      : '<div class="card empty">No interviews scheduled.</div>'}
  `);
}

/**
 * Full interview workspace: competency overview, AI questions, rubric, notes, recommendation.
 * Once feedback is submitted the form locks so the interviewer cannot edit further.
 */
async function workspacePage(candidateId) {
  const base = '/interviewer/candidates/' + candidateId;

  const candidate = await api(base);

  const [packResult, rubric, notesResult, recommendation, submission] = await Promise.all([
    maybe(base + '/question-pack').then(data => ({ pack: data.pack || null })),
    api(base + '/rubric'),
    maybe(base + '/notes'),
    maybe(base + '/recommendation'),
    maybe(base + '/feedback/submission'),
  ]);

  const submitted = !!(submission.submitted || submission.status === 'submitted');
  const savedEvaluation = rubric.evaluation;
  const savedRecommendation = recommendation.recommendation?.recommendation ||
    (typeof recommendation.recommendation === 'string' ? recommendation.recommendation : null);

  const scoreFor = category =>
    category.score ??
    savedEvaluation?.scores?.find(
      item => item.category_id === (category.category_id || category.id)
    )?.score;

  const questions = packResult.pack?.questions || (Array.isArray(packResult.pack) ? packResult.pack : []);
  // Backend wraps the note payload: { notes: { notes_text, ... } }
  const notesText =
    notesResult?.notes?.notes_text ||
    notesResult?.notes_text ||
    (typeof notesResult?.notes === 'string' ? notesResult.notes : '') ||
    '';

  const matchedSkills = candidate.matched_skills || candidate.skills || [];
  const skillGaps = [
    ...new Set(
      questions
        .filter(question => question.evidence_status === 'missing_or_not_evidenced')
        .map(question => question.competency_name || question.competency)
        .filter(Boolean)
    ),
  ];

  page(`
    <a class="back-link" href="#home">← My interviews</a>

    <div class="workspace-header">
      <div>
        <h2>${esc(candidateLabel(candidate, candidateId))}</h2>
        <p class="role-title">${esc(candidate.role_title || '')}</p>
      </div>
      ${stageBadge(
        submitted
          ? 'Pending Manager Review'
          : candidate.current_stage || 'Interview stage'
      )}
    </div>

    <div class="grid">
      <div class="card">
        <h3>Competency overview</h3>

        <div class="good">
          <b>${candidate.matched_skills ? 'Matched skills' : 'Extracted CV skills'}</b><br>
          ${skillTags(matchedSkills)}
        </div>

        <div class="gap">
          <b>Skill gaps to assess</b><br>
          ${skillTags(skillGaps, true)}
        </div>

        <h3 style="margin-top:14px">CV evidence</h3>
        <div class="quote">
          ${esc(
            (typeof (candidate.experience_details || candidate.experience) === 'string'
              ? candidate.experience_details || candidate.experience
              : JSON.stringify(candidate.experience_details || candidate.experience || ''))
            || 'No excerpt available'
          )}
        </div>
        <p class="muted" style="font-size:0.82rem;margin-top:4px">Source: candidate CV</p>
      </div>

      <div class="card">
        <h3>✧ AI question pack</h3>

        ${packResult.pack
          ? questions.map(question => {
              const questionId = question.id || question.question_id;
              return `
                <div class="q-item">
                  <textarea
                    data-q="${esc(questionId)}"
                    rows="2"
                    ${submitted ? 'disabled' : ''}
                  >${esc(question.question_text || question.text || '')}</textarea>
                  <div class="q-meta">
                    <span>${esc(question.competency_name || question.competency || 'General')}</span>
                    <label class="inline">
                      <input
                        type="checkbox"
                        data-asked="${esc(questionId)}"
                        ${question.is_asked ? 'checked' : ''}
                        ${submitted ? 'disabled' : ''}
                      >
                      Asked
                    </label>
                  </div>
                </div>
              `;
            }).join('') + (submitted ? '' : '<button id="editQ">Save questions</button>')
          : submitted
            ? '<p class="muted">No questions generated.</p>'
            : '<button id="gen">Generate questions</button>'}

        <p class="muted" style="margin-top:8px;font-size:0.85rem">
          Questions can be reviewed and edited by interviewers.
        </p>
      </div>
    </div>

    <div class="card${submitted ? ' locked' : ''}">
      <h3>Interview evaluation rubric</h3>

      ${(rubric.categories || []).map((category, index) => `
        <div class="rubric">
          <span>${esc(category.category_name || category.name)}</span>
          <span class="dots">
            ${[1, 2, 3, 4, 5].map(score => `
              <label>
                <input
                  type="radio"
                  name="r${index}"
                  value="${score}"
                  ${scoreFor(category) === score ? 'checked' : ''}
                  ${submitted ? 'disabled' : ''}
                >
                <span>${score}</span>
              </label>
            `).join('')}
          </span>
        </div>
      `).join('') || '<p class="muted">No rubric categories available.</p>'}

      ${submitted ? '' : '<button id="score" style="margin-top:12px">Save evaluation</button>'}
    </div>

    <div class="card${submitted ? ' locked' : ''}">
      <h3>Interview notes and recommendation</h3>

      <textarea
        id="notes"
        rows="4"
        placeholder="Record interview observations…"
        ${submitted ? 'disabled' : ''}
      >${esc(notesText)}</textarea>

      ${submitted ? '' : `
        <button class="alt" id="saveNotes">Save notes</button>

        <div style="margin:14px 0 8px">
          ${['Strong Hire', 'Do Not Hire'].map(option => `
            <label class="inline">
              <input
                type="radio"
                name="rec"
                value="${option}"
                ${savedRecommendation === option ? 'checked' : ''}
              >
              ${option}
            </label>
          `).join('')}
        </div>

        <div class="actions">
          <button class="alt" id="saveRec">Save recommendation</button>
          <button id="submit">Submit feedback</button>
        </div>
      `}
    </div>
  `);

  // Once feedback is in, leave the controls disabled and stop wiring handlers.
  if (submitted) return;

  on('#gen', () => api(base + '/question-pack', 'POST'), 'Questions generated');

  on('#editQ', () =>
    api(base + '/question-pack', 'PUT', {
      questions: $$('[data-q]').map(textarea => ({
        question_id: textarea.dataset.q,
        question_text: textarea.value,
      })),
    })
  );

  $$('[data-asked]').forEach(checkbox => {
    checkbox.onchange = async () => {
      try {
        await api(
          `${base}/question-pack/questions/${checkbox.dataset.asked}/asked`,
          'PATCH',
          { is_asked: checkbox.checked }
        );
        toast('Updated', 'success');
      } catch (error) {
        toast(error.message, 'error');
        checkbox.checked = !checkbox.checked;
      }
    };
  });

  on('#score', () => {
    const scores = (rubric.categories || []).map((category, index) => ({
      category_id: category.category_id || category.id,
      score: Number($(`[name=r${index}]:checked`)?.value),
    }));

    if (scores.some(item => !item.score)) {
      throw new Error('Score every category before saving.');
    }

    const path = savedEvaluation
      ? base + '/rubric/evaluations/me'
      : base + '/rubric/evaluations';
    const method = savedEvaluation ? 'PUT' : 'POST';

    return api(path, method, { scores });
  });

  on('#saveNotes', () => {
    const alreadySaved = !!(
      notesResult?.notes?.id ||
      notesResult?.notes?.notes_text ||
      notesResult?.notes_text ||
      (typeof notesResult?.notes === 'string' && notesResult.notes)
    );
    return api(base + '/notes', alreadySaved ? 'PUT' : 'POST', {
      notes: $('#notes').value,
    });
  });

  on('#saveRec', () => {
    const selected = $('[name=rec]:checked');
    if (!selected) throw new Error('Choose a recommendation.');

    return api(
      base + '/recommendation',
      savedRecommendation ? 'PUT' : 'POST',
      { recommendation: selected.value }
    );
  });

  on('#submit', async () => {
    await api(base + '/feedback/submit', 'POST', { confirm_submission: true });
    location.hash = 'home';
    toast('Feedback sent to the Hiring Manager', 'success');
    return false;
  });
}

async function inboxPage() {
  const data = await api('/manager/feedback/inbox');
  const items = data.notifications || data.feedback || [];

  page(`
    <div class="page-header"><h2>Feedback to review</h2></div>

    ${items.length
      ? items.map(item => `
        <div class="card">
          <a href="#review/${item.submission_id || item.id}">
            <b>${esc(candidateLabel(item))}</b>
          </a>
          <span class="muted"> · ${esc(item.role_title || '')}</span>
        </div>
      `).join('')
      : '<div class="card empty">No feedback yet.</div>'}
  `);
}

async function reviewPage(submissionId) {
  const { feedback } = await api('/manager/feedback/' + submissionId);
  const candidateId = feedback.candidate_id;

  const [evidence, decision] = await Promise.all([
    maybe(`/manager/candidates/${candidateId}/evidence`),
    maybe(`/manager/candidates/${candidateId}/decision`),
  ]);

  const hasDecision = !!(decision.decision || decision.status);

  page(`
    <a class="back-link" href="#home">← Inbox</a>

    <div class="page-header">
      <h2>Candidate review</h2>
      ${feedback.role_id
        ? `<a href="#compare/${feedback.role_id}">Compare top three candidates</a>`
        : ''}
    </div>

    <div class="card">
      <h3>Feedback and AI summary</h3>
      ${show(feedback)}
      <div class="actions">
        <button class="alt" id="raw">View raw notes</button>
        <button class="alt" id="regen">Regenerate summary</button>
      </div>
      <div id="rawbox" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h3>CV evidence</h3>
      ${show(evidence)}
      <button class="alt" id="cv" ${evidence.identity_hidden ? 'disabled title="Original CV unavailable while anonymised"' : ''}>Download CV</button>
    </div>

    <div class="card">
      <h3>Decision</h3>
      ${hasDecision
        ? show(decision.decision || decision)
        : `
          <label for="reason">
            Rejection / decision reason
            <span class="req" id="reasonReq" style="display:none">*</span>
            <span class="optional" id="reasonOpt">(required when rejecting)</span>
          </label>
          <textarea
            id="reason"
            rows="2"
            placeholder="Provide a reason, especially when rejecting…"
          ></textarea>
          <div class="actions">
            <button data-d="approve">Approve offer</button>
            <button class="danger" data-d="reject">Reject</button>
          </div>
        `}
    </div>
  `);

  $('#cv').onclick = () => openFile(`/manager/candidates/${candidateId}/cv`);

  on('#raw', async () => {
    const raw = await api(`/manager/feedback/${submissionId}/raw-notes`);
    $('#rawbox').innerHTML = show(raw);
    return false;
  });

  on(
    '#regen',
    () => api(`/manager/feedback/${submissionId}/summary/regenerate`, 'POST'),
    'Summary regenerated'
  );

  if (hasDecision) return;

  // Hint that reason is mandatory for reject, optional for approve.
  const reasonField = $('#reason');
  const requiredMark = $('#reasonReq');
  const optionalHint = $('#reasonOpt');

  $$('[data-d]').forEach(button => {
    button.addEventListener('mouseenter', () => {
      if (button.dataset.d === 'reject') {
        requiredMark.style.display = 'inline';
        optionalHint.textContent = '(required for rejection)';
      } else {
        requiredMark.style.display = 'none';
        optionalHint.textContent = '(optional for approval)';
      }
    });
  });

  on('[data-d]', async button => {
    const decisionType = button.dataset.d;
    const reason = (reasonField.value || '').trim();

    if (decisionType === 'reject' && !reason) {
      throw new Error('A reason is required when rejecting a candidate.');
    }

    await api(`/manager/candidates/${candidateId}/decision`, 'POST', {
      decision: decisionType,
      reason: reason || null,
    });

    return decisionType === 'approve' ? 'Offer approved' : 'Candidate rejected';
  });
}

async function comparePage(roleId) {
  const data = await api(`/manager/roles/${roleId}/candidate-comparison`);
  const candidates = data.candidates || [];

  page(`
    <a class="back-link" href="#home">← Inbox</a>

    <div class="page-header">
      <h2>${esc(data.role_title || 'Role')}: top candidates</h2>
    </div>

    <div class="grid">
      ${candidates.length
        ? candidates.map(candidate => `
          <div class="card">
            <h3>${esc(candidateLabel(candidate))}</h3>
            ${show(candidate)}
          </div>
        `).join('')
        : '<div class="card empty">No candidates to compare yet.</div>'}
    </div>
  `);
}
