HireLens backend: U1APP.py to U29APP.py — targeted QA corrections

Setup (Python 3.12 recommended; Python 3.13 also used for the release checks):
    python -m pip install fastapi uvicorn pyjwt python-dotenv python-multipart pypdf python-docx openai pytest httpx
    Set HR_PASSWORD, INTERVIEWER_PASSWORD and MANAGER_PASSWORD (no built-in passwords).
    Set JWT_SECRET to a random value of at least 32 characters.
    Set CV_RETENTION_DAYS to your approved retention period to enable candidate self-submission.
    Optional HR_USERNAME, INTERVIEWER_USERNAME and MANAGER_USERNAME configure username aliases.
    Staff email defaults: hr@example.com, interviewer@example.com, manager@example.com.
    Set DATABASE_PATH to a separate SQLite file for QA.

Run (from fixed_backend/backend):
    python -m uvicorn U29APP:app --host 127.0.0.1 --port 8000
    Swagger: http://127.0.0.1:8000/docs

Test (from fixed_backend):
    python -m pytest test_all_stories.py -v --tb=short --junitxml=QA_Final_Results.xml
    All 100 tests passed in the release verification environment.
    Use a new test database and re-upload old CVs to verify the revised parser.

Original cumulative structure retained: 29 files, original routes and API contracts.
U29APP.py is the complete integrated application. Earlier story versions remain cumulative.

Targeted fixes:
- Consistent project experience extraction and employer/title order across applicable story files.
- Coordinated negated skill lists; unchanged existing proficiency/scoring policy.
- Separate CV section headings; qualification display and masking of identifying education text.
- Friendlier corrupt-PDF errors and null candidate ID on failed processing.
- Correct source offsets for repeated CV evidence lines.
- Prevent a retry from resetting an in-flight invitation delivery.
- Interview dashboard uses persisted outbox scheduling details.
- Unchanged questions keep their audit timestamps; duplicate question edit IDs rejected.
- Explicit local frontend origin at 127.0.0.1:3000, in addition to previous origins.

The existing 80/20 scoring weights, routes, response fields, database schema and features are preserved.
Email and external AI were disabled for local verification. Real SMTP delivery, live OpenAI extraction,
full browser UI testing and all possible CV layouts/edge cases still require validation. The existing
policy treating some beginner-only claims as insufficient evidence is unchanged. Duplicate CV handling
is unchanged pending an agreed acceptance criterion. This is a tested candidate release, not a guarantee
that every possible defect or user-story acceptance criterion has been resolved.
