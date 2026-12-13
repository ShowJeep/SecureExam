"""SecureExam web app. Run:  python app.py   then open http://127.0.0.1:5000
Each route below belongs to one task of the project."""
from functools import wraps
from flask import Flask, render_template, request, redirect, session, send_file, flash
import io
from services import users, papers, attacker

app = Flask(__name__)
app.secret_key = "change-this-secret"          # needed for login sessions
HOME = {"Teacher": "/teacher", "Exam Controller": "/controller",
        "Test Controller": "/controller", "Attacker": "/attacker"}


def login_required(*roles):
    """Only let the listed roles see a page."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if session.get("role") not in roles:
                return redirect("/login")
            return view(*args, **kwargs)
        return wrapper
    return decorator


# ------------------------------------------------ Account pages (Task 1)
@app.route("/")
def index():
    return redirect(HOME.get(session.get("role"), "/login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    steps = None
    if request.method == "POST":
        ok, steps = users.register(request.form["name"].strip(), request.form["role"], request.form["password"])
        if not ok:
            flash(steps[0][0])
            steps = None
    return render_template("register.html", roles=users.ROLES, steps=steps)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form["name"].strip()
        role = users.login(name, request.form["password"])
        if role:
            session["name"], session["role"] = name, role
            return redirect(HOME[role])
        flash("Wrong name or password")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ------------------------------------------------ Teacher upload (Task 2)
@app.route("/teacher", methods=["GET", "POST"])
@login_required("Teacher")
def teacher():
    steps = None
    if request.method == "POST":
        file = request.files["paper"]
        if file and file.filename:
            _, steps = papers.upload_paper(session["name"], request.form["controller"], file.filename, file.read())
        else:
            flash("Please choose a file")
    controllers = users.users_with_role("Exam Controller", "Test Controller")
    return render_template("teacher.html", controllers=controllers, steps=steps)


# ------------------------------------------------ Controller open + verify (Task 3)
@app.route("/controller")
@login_required("Exam Controller", "Test Controller")
def controller():
    rows = []
    for p in papers.papers_for(session["name"]):
        status, _, _ = papers.open_paper(p, session["name"])
        rows.append({"id": p["id"], "filename": p["filename"], "teacher": p["teacher"], "status": status})
    return render_template("controller.html", rows=rows)


@app.route("/controller/open/<paper_id>")
@login_required("Exam Controller", "Test Controller")
def open_paper(paper_id):
    paper = papers.get_paper(paper_id)
    if not paper or paper["controller"] != session["name"]:
        return redirect("/controller")
    status, steps, data = papers.open_paper(paper, session["name"])
    text = None
    if data is not None:
        try:
            text = data.decode("utf-8")[:3000]
        except UnicodeDecodeError:
            text = "(binary file - use the Download button)"
    return render_template("open.html", paper=paper, status=status, steps=steps, text=text)


@app.route("/controller/download/<paper_id>")
@login_required("Exam Controller", "Test Controller")
def download(paper_id):
    paper = papers.get_paper(paper_id)
    if not paper or paper["controller"] != session["name"]:
        return redirect("/controller")
    status, _, data = papers.open_paper(paper, session["name"])
    if status != "Verified":                      # Tampered papers are never opened
        return redirect("/controller")
    return send_file(io.BytesIO(data), as_attachment=True, download_name=paper["filename"])


# ------------------------------------------------ Attacker (Task 4)
@app.route("/attacker", methods=["GET", "POST"])
@login_required("Attacker")
def attacker_page():
    all_users = users.get_users()
    all_papers = [papers.get_paper(p.stem) for p in papers.PAPERS.glob("*.json")]
    messages = []
    for p in sorted(all_papers, key=lambda p: p["id"]):
        pub = all_users[p["controller"]]["rsa_public"]
        messages.append({"id": p["id"], "filename": p["filename"], "controller": p["controller"],
                         "bits": pub["n"].bit_length(), "enc_paper": p["enc_paper"][:24] + "...",
                         "enc_key": hex(p["enc_key"][0])[:24] + "...", "e": pub["e"]})
    steps = result = target = None
    if request.method == "POST":
        paper = papers.get_paper(request.form["paper_id"])
        pub = all_users[paper["controller"]]["rsa_public"]
        limit = int(request.form.get("time_limit", 60))
        broken, steps, data = attacker.break_message(attacker.intercept(paper, pub), limit)
        result = "Broken" if broken else "Secure"
        target = paper["controller"]
        if data is not None:
            steps.append(("Recovered paper", data.decode("utf-8", "replace")[:1000]))
    return render_template("attacker.html", messages=messages, steps=steps, result=result, target=target)


if __name__ == "__main__":
    app.run(debug=False, threaded=True)
