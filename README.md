# HireLens Frontend

Professional single-page frontend for the HireLens hiring copilot. Talks to the U29 FastAPI backend, covers the Sprint 1 user stories, and matches the Interview Workspace visual language.

## Run

**Backend** (from `fixed_backend/backend/`):

```bash
pip install fastapi uvicorn pyjwt python-dotenv python-multipart pypdf python-docx openai
export HR_PASSWORD='…'
export INTERVIEWER_PASSWORD='…'
export MANAGER_PASSWORD='…'
export JWT_SECRET='a-random-secret-at-least-32-characters-long'
uvicorn U29APP:app --reload --port 8000
```

**Frontend** (this folder):

```bash
python -m http.server 3000
```

Open http://localhost:3000  
CORS allows `http://localhost:3000`, `http://127.0.0.1:3000` and `http://127.0.0.1:5500`.

Default accounts (email **or** username both work):

- HR: `hr@example.com`
- Interviewer: `interviewer@example.com`
- Manager: `manager@example.com`

## Layout

| File | Responsibility |
|------|----------------|
| `index.html` | Shell + script tags |
| `style.css` | Design system (brand purple, cards, rubric dots, badges) |
| `api.js` | Fetch wrapper, toast, HTML helpers, stage/skill chips |
| `app.js` | Login, apply, track, hash router |
| `hr.js` | Roles, rankings + filters, candidate profile, salary |
| `interview.js` | Interviewer workspace, manager inbox / review / compare |
| `track-application/` | Deep-link redirect for email tracking tokens |

## QA fixes included

- Login accepts username **or** email
- Rankings refresh after CV upload
- Stage change requires a reason for Offer / Rejected
- Manager reject requires a reason (approve is optional)
- Score range + skill filters on the ranking table
- Manual-review flag banner on candidate profile
- Invitation messaging separates system accept vs email delivery
- Submitted interview feedback locks all controls

## Final targeted QA corrections

- Distinct anonymous candidate references in rankings, profiles and staff views.
- Reliable score filter validation (including zero) and awaited refreshes.
- Retain individual CV upload outcomes after refreshing rankings; report failures accurately.
- Distinguish accepted applications from rejected CV uploads and tracking-email failures; show retention notice.
- Generate button appears when an interview question pack has not been created.
- Do not present no-gap verification questions as missing competencies.
- Navigate to the interview dashboard after submitting locked feedback.
- Interpret nested invitation/retry status instead of claiming an email was sent on any HTTP 200.
- Prevent repeated clicks while a request is pending; protect original CV download while anonymised.

The HTML/CSS, file structure and existing API contracts remain intact. JavaScript syntax and isolated
logic checks passed. Live backend API workflows were verified with synthetic CVs; full browser-based
integration and real SMTP/OpenAI service testing remain to be completed.

## Notes

Code is written to be readable and maintainable: clear function names, short comments only where intent is not obvious, consistent patterns for forms and API actions. It is not a framework SPA — plain ES modules-style scripts keep the surface small and easy to follow.
