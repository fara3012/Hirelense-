"""Run: python -m pytest test_all_stories.py   (checks every backend/U<n>APP.py)"""
import importlib, io, os, re, sys, tempfile
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parent / "backend"))
os.environ.update(HR_PASSWORD="pw-hr-123456", INTERVIEWER_PASSWORD="pw-int-123456", MANAGER_PASSWORD="pw-man-123456",
                  OPENAI_API_KEY="", SMTP_HOST="", CV_RETENTION_DAYS="30")
from docx import Document
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

def cv():
    d = Document()
    for line in ["Nimal Perera", "nimal@example.com", "Skills", "Python", "I have no experience with Java."]:
        d.add_paragraph(line)
    b = io.BytesIO(); d.save(b); return b.getvalue()

@pytest.mark.parametrize("n", range(1, 30))
def test_story(n):
    os.environ["DATABASE_PATH"] = str(Path(tempfile.mkdtemp()) / "t.db")
    m = importlib.import_module(f"U{n}APP")
    routes = {(x, r.path) for r in m.app.routes if isinstance(r, APIRoute) for x in r.methods}
    with TestClient(m.app) as c:
        r = c.post("/auth/login", json={"password": "SuperSecret99"})
        assert r.status_code == 422 and "SuperSecret99" not in r.text
        tokens = {}
        for who, pw in (("hr", "pw-hr-123456"), ("interviewer", "pw-int-123456"), ("manager", "pw-man-123456")):
            r = c.post("/auth/login", json={"email": f"{who}@example.com", "password": pw})
            tokens[who] = {"Authorization": "Bearer " + r.json().get("access_token", "none")}
        hr, iv, mg = tokens["hr"], tokens["interviewer"], tokens["manager"]
        ids = {}
        def call(method, path, headers=hr, ok=(200, 201, 202), **kw):
            if (method, path) not in routes:
                return None
            r = c.request(method, path.format(**ids), headers=headers, **kw)
            assert r.status_code in ok, (n, method, path, r.status_code, r.text)
            return r
        r = call("POST", "/roles", json={"title": "Dev", "job_description": "We need a Python engineer for services.",
                 "competencies": [{"name": x, "type": "must_have"} for x in ("Python", "Java")]})
        ids["role_id"] = r.json()["id"]
        up = call("POST", "/roles/{role_id}/cvs", files=[("files", ("a.docx", cv()))])
        if up:
            assert up.json()["successful"] == 1, up.text
            ids["candidate_id"] = up.json()["files"][0]["candidate_id"]
            profile = call("GET", "/candidates/{candidate_id}")
            if profile:
                assert profile.json()["skills"] == ["Python"]
            call("GET", "/roles/{role_id}/candidates"); call("GET", "/roles/{role_id}/cv-uploads")
            call("GET", "/candidates/{candidate_id}/cv", ok=(200, 403))
            r = call("GET", "/roles/{role_id}/rankings/{candidate_id}")
            if r:
                assert r.json()["score"] == 50
            for stage in ("Screening", "Interview"):
                call("PATCH", "/applications/{candidate_id}/stage", json={"stage": stage})
            call("POST", "/applications/{candidate_id}/interviewer-assignment", json={"interviewer_email": "interviewer@example.com"})
            base = "/interviewer/candidates/{candidate_id}"
            call("GET", "/interviewer/dashboard", iv); call("GET", base, iv)
            call("POST", base + "/question-pack", iv)
            r = call("GET", base + "/rubric", iv)
            if r:
                call("POST", base + "/rubric/evaluations", iv, json={"scores": [{"category_id": x["id"], "score": 4} for x in r.json()["categories"]]})
            call("POST", base + "/notes", iv, json={"notes": "Strong Python."})
            call("POST", base + "/recommendation", iv, json={"recommendation": "Strong Hire"})
            r = call("POST", base + "/feedback/submit", iv, json={})
            if r:
                ids["submission_id"] = r.json()["submission"]["id"]
                call("GET", "/manager/feedback/inbox", mg); call("GET", "/manager/feedback/{submission_id}", mg)
                call("GET", "/manager/roles/{role_id}/candidate-comparison", mg)
                call("GET", "/manager/candidates/{candidate_id}/evidence", mg)
                call("POST", "/manager/candidates/{candidate_id}/decision", mg, json={"decision": "approve"})
            elif ("PATCH", "/applications/{candidate_id}/stage") in routes:
                call("PATCH", "/applications/{candidate_id}/shortlist", json={"shortlisted": True})
                call("PATCH", "/applications/{candidate_id}/stage", json={"stage": "Offer", "reason": "ok"})
        # no endpoint may crash, whatever it is given
        fill = {k: ids.get(k, "missing") for k in ("role_id", "candidate_id", "submission_id")}
        for method, path in sorted(routes):
            url = path.format(**fill) if not re.search(r"\{(token|competency_id|question_id)\}", path) else re.sub(r"\{\w+\}", "x", path)
            for headers in tokens.values():
                r = c.request(method, url, headers=headers)
                assert r.status_code < 500 or r.status_code in (502, 503), (n, method, url, r.text)


# --- QA regression tests: negated skills, unusual CV headings, identity protection ---------------
def _docx(lines):
    d = Document()
    for line in lines:
        d.add_paragraph(line)
    b = io.BytesIO(); d.save(b); return b.getvalue()


def _latest(n=29):
    os.environ["DATABASE_PATH"] = str(Path(tempfile.mkdtemp()) / "qa.db")
    return importlib.import_module(f"U{n}APP")


@pytest.mark.parametrize("text,claimed", [
    ("I am not familiar with Java", False), ("Currently studying Java", False), ("Java | No experience", False),
    ("I haven\u2019t used Java", False), ("Skills I lack\nJava", False), ("I have no experience\nin Java", False),
    ("Aspiring Java developer", False), ("Java", True), ("I have no gaps in Java", True),
    ("No experience with Python, but strong in Java", True), ("Built zero-downtime Java services", True),
    ("JavaScript", False),
    # Additional cases that were previously only partly covered
    ("Limited exposure to Java", False), ("Java - beginner only", False), ("My Java is weak", False),
    ("Java knowledge is limited", False), ("Java? Not really", False), ("Skills to improve: Java", False),
    ("Avoid Java; prefer Python", False), ("Barely any Java", False), ("I wish I knew Java", False),
])
def test_negated_skills(text, claimed):
    assert bool(_latest()._positive_skill_lines("Java", text)[0]) is claimed


@pytest.mark.parametrize("work,study", [("Where I've Worked", "My Studies"), ("=== Experience ===", "2) Education"),
    ("E X P E R I E N C E", "Schooling"), ("My Own Odyssey", "Chapter One")])
def test_unusual_headings(work, study):
    job, degree = "Software Engineer at Acme Corp 2020 - 2023", "BSc Computer Science, University of Colombo"
    p = _latest()._local_cv_extraction("\n".join(["Nimal Perera", "Skills", "Python", work, job, study, degree]))
    assert p["experience"] == [job] and p["education"] == [degree]


def test_identity_stays_hidden_including_after_rejection():
    m = _latest()
    lines = ["KASUN CHAMARA PERERA", "kasun.perera@example.com", "Skills", "Python", "Experience",
             "Kasun built Python tools at Lyceum while studying, Perera team lead", "Education",
             "BSc Computer Science, Lyceum", "Nationality: Sri Lankan"]
    with TestClient(m.app) as c:
        def token(who, pw):
            r = c.post("/auth/login", json={"email": f"{who}@example.com", "password": pw})
            return {"Authorization": "Bearer " + r.json()["access_token"]}
        hr = token("hr", "pw-hr-123456")
        role = c.post("/roles", headers=hr, json={"title": "Dev", "job_description": "We need a Python engineer.",
                      "competencies": [{"name": "Python", "type": "must_have"}]}).json()["id"]
        up = c.post(f"/roles/{role}/cvs", headers=hr, files=[("files", ("Kasun_Perera_CV.docx", _docx(lines)))])
        cid = up.json()["files"][0]["candidate_id"]
        r = c.patch(f"/applications/{cid}/stage", headers=hr,
                    json={"stage": "Rejected", "reason": "Kasun did not meet the bar"})
        assert r.status_code == 200
        seen = r.text
        for path in (f"/candidates/{cid}", f"/candidates/{cid}/profile-view", f"/roles/{role}/candidates",
                     f"/roles/{role}/applications", f"/roles/{role}/cv-uploads", f"/roles/{role}/rankings",
                     f"/roles/{role}/candidates/{cid}/evidence-snippets", f"/applications/{cid}/history",
                     f"/hr/candidates/{cid}/rejection-email", f"/hr/candidates/{cid}/notification-history"):
            r = c.get(path, headers=hr)
            assert r.status_code == 200, (path, r.text)
            seen += r.text
        assert c.get(f"/candidates/{cid}/cv", headers=hr).status_code == 403
        for secret in ("kasun", "chamara", "perera", "lyceum", "sri lankan"):
            assert secret not in seen.lower(), secret



def test_identity_name_in_experience_and_filename():
    """Candidate name embedded in experience lines and the uploaded filename must stay hidden while anonymised."""
    import sys
    for k in list(sys.modules):
        if k.startswith("U") and k.endswith("APP"):
            del sys.modules[k]
    m = _latest()
    lines = ["KASUN CHAMARA PERERA", "kasun.perera@example.com", "Skills", "Python", "Experience",
             "Kasun Perera led Python microservices delivery at Lyceum Campus 2021-2024",
             "Education", "BSc Computer Science, University of Moratuwa"]
    with TestClient(m.app) as c:
        def token(who, pw):
            r = c.post("/auth/login", json={"email": f"{who}@example.com", "password": pw})
            return {"Authorization": "Bearer " + r.json()["access_token"]}
        hr = token("hr", "pw-hr-123456")
        role = c.post("/roles", headers=hr, json={"title": "Dev", "job_description": "We need a Python engineer for backend services.",
                      "competencies": [{"name": "Python", "type": "must_have"}]}).json()["id"]
        up = c.post(f"/roles/{role}/cvs", headers=hr, files=[("files", ("Kasun_Perera_Resume.docx", _docx(lines)))])
        assert up.status_code in (200, 201, 202), up.text
        cid = up.json()["files"][0]["candidate_id"]
        seen = ""
        for path in (f"/candidates/{cid}", f"/candidates/{cid}/profile-view",
                     f"/roles/{role}/candidates", f"/roles/{role}/rankings",
                     f"/roles/{role}/candidates/{cid}/evidence-snippets"):
            r = c.get(path, headers=hr)
            assert r.status_code == 200, (path, r.text)
            seen += r.text
        for secret in ("kasun", "chamara", "perera", "lyceum", "moratuwa"):
            assert secret not in seen.lower(), secret


# --- BUG-011 / RT-004 regression: project experience extraction -----------------

def test_project_experience_section_extracted():
    """PROJECT EXPERIENCE heading must populate experience, not leave it empty."""
    m = _latest()
    text = "\n".join([
        "ALEX PERERA",
        "candidate@example.invalid",
        "TECHNICAL SKILLS",
        "Python",
        "JavaScript",
        "SQL",
        "EDUCATION",
        "Diploma in Computing",
        "Example Institute",
        "2024-2026",
        "PROJECT EXPERIENCE",
        "Practice Project",
        "Completed practice projects using Python, JavaScript, SQL, Git, Docker, AWS.",
        "Documented project activities and reviewed completed work.",
        "SOFT SKILLS",
        "Communication",
        "CAREER OBJECTIVE",
        "Seeking a Software Engineer opportunity.",
    ])
    p = m._local_cv_extraction(text)
    assert p["experience"], "experience must not be empty for Project Experience section"
    assert any("Practice Project" in x or "practice projects" in x.lower() for x in p["experience"])
    assert p["education"] and any("Diploma" in x for x in p["education"])
    assert "Python" in p["skills"]
    # Do not invent employers for personal projects
    assert not any("Practice Project" == e for e in p.get("employers", []))


def test_academic_and_personal_projects_headings():
    m = _latest()
    for heading in ("Academic Projects", "Personal Projects", "Projects", "Internship Experience"):
        text = f"Nimal Perera\nnimal@example.com\nSkills\nPython\n{heading}\nCapstone Project\nBuilt a Python API.\nEducation\nBSc Computer Science"
        p = m._local_cv_extraction(text)
        assert p["experience"], heading
        assert any("Capstone" in x or "Python API" in x for x in p["experience"])


def test_employer_first_and_title_first_formats():
    m = _latest()
    text = "\n".join([
        "Nimal Perera", "nimal@example.com", "Skills", "Python",
        "Work Experience",
        "Acme Corp — Software Engineer",
        "Software Engineer — Beta Ltd",
        "Software Engineer at Gamma Inc 2020-2022",
        "Education", "BSc Computer Science",
    ])
    p = m._local_cv_extraction(text)
    assert p["experience"]
    assert [(x["organisation"], x["job_title"], x["duration"]) for x in p["experience_details"]] == [
        ("Acme Corp", "Software Engineer", None),
        ("Beta Ltd", "Software Engineer", None),
        ("Gamma Inc", "Software Engineer", "2020-2022"),
    ]


def test_education_skills_not_swallowed_by_experience():
    m = _latest()
    text = "\n".join([
        "Nimal Perera", "nimal@example.com",
        "TECHNICAL SKILLS", "Python", "SQL",
        "EDUCATION", "Diploma in Computing", "Example Institute",
        "PROJECT EXPERIENCE", "Practice Project", "Completed Python work.",
        "SOFT SKILLS", "Teamwork",
        "CAREER OBJECTIVE", "Seeking a role.",
    ])
    p = m._local_cv_extraction(text)
    assert any("Diploma" in x for x in p["education"])
    assert "Python" in p["skills"]
    assert p["experience"]
    # Soft skills / objective must not appear as education or experience employers
    assert not any("Seeking" in x for x in p["education"])
    assert not any(e for e in p.get("employers", []) if "Teamwork" in e or "Seeking" in e)


def test_missing_experience_flag_cleared_when_present():
    m = _latest()
    text = "Nimal Perera\nnimal@example.com\nSkills\nPython\nProject Experience\nPractice Project\nBuilt tools.\nEducation\nBSc"
    p = m._local_cv_extraction(text)
    assert p["experience"]
    # candidate_response uses non-empty experience list to clear the flag;
    # unit-check the extraction side here.
    assert isinstance(p["experience"], list) and len(p["experience"]) > 0


def test_project_experience_anonymisation_safe():
    """Newly extracted project lines must not leak identity under anonymised view."""
    import sys
    for k in list(sys.modules):
        if k.startswith("U") and k.endswith("APP"):
            del sys.modules[k]
    m = _latest()
    lines = [
        "ALEX PERERA", "candidate@example.invalid",
        "TECHNICAL SKILLS", "Python",
        "EDUCATION", "Diploma in Computing", "Example Institute",
        "PROJECT EXPERIENCE", "Practice Project",
        "Completed practice projects using Python, JavaScript, SQL, Git, Docker, AWS.",
        "SOFT SKILLS", "Communication",
    ]
    with TestClient(m.app) as c:
        def token(who, pw):
            r = c.post("/auth/login", json={"email": f"{who}@example.com", "password": pw})
            return {"Authorization": "Bearer " + r.json()["access_token"]}
        hr = token("hr", "pw-hr-123456")
        role = c.post("/roles", headers=hr, json={
            "title": "Software Engineer",
            "job_description": "Python JavaScript SQL Git Docker AWS engineer.",
            "competencies": [{"name": x, "type": "must_have"} for x in
                             ("Python", "JavaScript", "SQL", "Git", "Docker", "AWS")],
        }).json()["id"]
        up = c.post(f"/roles/{role}/cvs", headers=hr, files=[("files", ("Alex_Perera_CV.docx", _docx(lines)))])
        assert up.status_code in (200, 201, 202), up.text
        cid = up.json()["files"][0]["candidate_id"]
        r = c.get(f"/candidates/{cid}", headers=hr)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body.get("experience"), "experience should be extracted"
        assert "missing_required_fields" in body
        assert "experience" not in body.get("missing_required_fields", [])
        # Anonymised identity fields
        text_blob = r.text.lower()
        for secret in ("alex", "perera", "candidate@example.invalid"):
            assert secret not in text_blob, secret


# Targeted release regression checks, including the previously under-asserted fields.
@pytest.mark.parametrize("text,expected", [
    ("Python, SQL and Docker are not skills I possess.", (False, False, False)),
    ("Python, SQL, and Docker are not skills I possess.", (False, False, False)),
    ("Python, SQL and Docker have never been used by me.", (False, False, False)),
    ("Python, SQL and Docker are skills I possess.", (True, True, True)),
    ("No experience with Python, but proficient in SQL.", (False, True, False)),
])
def test_coordinated_skill_negation(text, expected):
    m = _latest()
    assert tuple(bool(m._positive_skill_lines(skill, text)[0]) for skill in ("Python", "SQL", "Docker")) == expected


@pytest.mark.parametrize("version", range(2, 30))
def test_project_and_employer_parser_consistency(version):
    m = _latest(version)
    p = m._local_cv_extraction("Nimal Perera\nnimal@example.com\nEducation\nDiploma in Computing\nExample Institute\n2024-2026\nProject Experience\nInventory Dashboard\nBuilt a Python API.\nWork Experience\nAcme Corp — Software Engineer\nSoftware Engineer — Beta Ltd\nSoft Skills\nCommunication")
    assert "Inventory Dashboard" in p["experience"]
    assert "Communication" not in p["experience"]
    assert "Built a Python API." in p["experience"]
    assert "Diploma in Computing" in p["education"]
    assert p["employers"] == ["Acme Corp", "Beta Ltd"]
    by_desc = {x["description"]: x for x in p["experience_details"]}
    assert by_desc["Inventory Dashboard"]["organisation"] is None
    assert by_desc["Acme Corp — Software Engineer"]["job_title"] == "Software Engineer"
    assert by_desc["Software Engineer — Beta Ltd"]["organisation"] == "Beta Ltd"


def test_masked_education_single_qualification():
    m = _latest()
    assert m._mask_education(["Diploma in Computing", "Example Institute", "2024–2026"]) == [
        {"qualification_details": "Diploma in Computing", "institution": "[Institution hidden]"}
    ]


def test_repeated_evidence_lines_have_distinct_offsets():
    m = _latest()
    text = "Python\r\nSQL\r\nPython\r\n"
    competencies = [{"competency_id": "python", "competency": "Python", "type": "must_have",
                     "present": True, "evidence": {"text": "Python"}}]
    segments = m._cv_evidence_segments(text, competencies)
    assert [x["start_offset"] for x in segments] == [0, 13]
    assert all(text[x["start_offset"]:x["end_offset"]] == x["excerpt"] for x in segments)


def test_corrupt_pdf_friendly_error():
    m = _latest()
    with pytest.raises(ValueError, match="PDF file is damaged or invalid"):
        m._extract_pdf_text(b"%PDF-1.4\nnot a readable PDF")


def test_masked_qualification_redacts_name():
    m = _latest()
    profile = {"candidate_id": "synthetic-id", "full_name": "Nimal Perera", "email": "nimal@example.invalid",
               "education": ["Diploma in Computing Nimal Perera", "Example Institute", "2024-2026"],
               "skills": ["Python"], "experience": [], "field_evidence": {}}
    result = m._us5_profile_response(profile, {"current_stage": "Applied"}, force_anonymous=True)
    assert result["identity_hidden"]
    assert "Nimal" not in str(result) and "Perera" not in str(result)
    assert "Diploma in Computing" in str(result["education"])


def test_invitation_outbox_schedule_and_question_edit_audit(monkeypatch, tmp_path):
    m = _latest()
    monkeypatch.setattr(m, "DB_PATH", tmp_path / "qa.db")
    monkeypatch.setattr(m, "CV_UPLOAD_DIR", tmp_path / "uploads")
    m.CV_UPLOAD_DIR.mkdir()
    # Exercise only the local failure path. No actual mail service is contacted.
    def unavailable(*args, **kwargs):
        raise RuntimeError("QA SMTP unavailable")
    monkeypatch.setattr(m, "_send_email_via_smtp", unavailable)
    with TestClient(m.app) as c:
        def auth(email, password):
            r = c.post("/auth/login", json={"email": email, "password": password})
            assert r.status_code == 200, r.text
            return {"Authorization": "Bearer " + r.json()["access_token"]}
        hr = auth("hr@example.com", "pw-hr-123456")
        iv = auth("interviewer@example.com", "pw-int-123456")
        role = c.post("/roles", headers=hr, json={"title": "Dev", "job_description": "We need a Python engineer for services.",
            "competencies": [{"name": "Python", "type": "must_have"}, {"name": "Java", "type": "must_have"}]})
        assert role.status_code == 201, role.text
        rid = role.json()["id"]
        up = c.post(f"/roles/{rid}/cvs", headers=hr, files={"files": ("qa.docx", cv())})
        assert up.status_code == 202 and up.json()["successful"] == 1, up.text
        cid = up.json()["files"][0]["candidate_id"]
        for stage in ("Screening", "Interview"):
            assert c.patch(f"/applications/{cid}/stage", headers=hr, json={"stage": stage}).status_code == 200
        assert c.post(f"/applications/{cid}/interviewer-assignment", headers=hr,
                      json={"interviewer_email": "interviewer@example.com"}).status_code == 201
        invite = c.post(f"/hr/candidates/{cid}/interview-invitation", headers=hr,
                        json={"interview_date": "2026-12-23", "interview_time": "10:00", "meeting_link": "https://example.invalid/qa", "send_email": True})
        assert invite.status_code == 200 and invite.json()["interview_invitation"]["status"] == "failed", invite.text
        dash = c.get("/interviewer/dashboard", headers=iv).json()["candidates"][0]
        assert (dash["interview_date"], dash["interview_time"], dash["meeting_link"]) == ("2026-12-23", "10:00", "https://example.invalid/qa")
        # A retry must not reset an outbox event currently claimed for sending.
        with m.database() as db:
            db.execute("UPDATE candidate_interview_invitation_outbox SET status='sending' WHERE candidate_id=?", (cid,))
        retry = c.post(f"/hr/candidates/{cid}/interview-invitation/retry", headers=hr)
        assert retry.status_code == 200 and retry.json()["interview_invitation"]["status"] == "in_progress", retry.text
        base = f"/interviewer/candidates/{cid}/question-pack"
        pack = c.post(base, headers=iv).json()["pack"]
        questions = pack["questions"]
        req = [{"question_id": q["id"], "question_text": q["question_text"]} for q in questions]
        req[0]["question_text"] = "Can you describe a recent technical project and the result?"
        edited = c.put(base, headers=iv, json={"questions": req})
        assert edited.status_code == 200, edited.text
        new = edited.json()["pack"]["questions"]
        assert new[0]["question_text"] == req[0]["question_text"] and new[0]["edited_at"] is not None
        assert all(x["edited_at"] == y["edited_at"] for x, y in zip(questions[1:], new[1:]))
