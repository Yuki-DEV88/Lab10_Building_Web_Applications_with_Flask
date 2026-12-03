# Role-Based Student Management System

Flask web app with role-based access control.

| Role   | Can do                                   |
|--------|------------------------------------------|
| admin  | view the list, **add** and **delete** students |
| viewer | view the list only (read-only)           |

## Run it

```bash
python -m venv venv
venv\Scripts\activate            # Windows   (macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

On the first run the app creates the database (`instance/students.db`) and demo data:

| Role   | Email               | Password       |
|--------|---------------------|----------------|
| admin  | admin@example.com   | Admin@12345    |
| viewer | viewer@example.com  | Viewer@12345   |

Change or delete these accounts before using the app for anything real.
Set a real secret key first: `set SECRET_KEY=some-long-random-string` (Windows) or `export SECRET_KEY=...`.

## How roles work

* `User.role` is a column in the database (`admin` or `viewer`, default `viewer`).
* Self-registration always creates a **viewer**, so nobody can make themselves admin from the form.
* Create an admin with the command line: `flask --app app create-user`
  or change the `role` column of a user in the database.
* Every route is protected with `@login_required`. Add and delete routes also use `@admin_required`,
  which flashes a permission warning and redirects non-admins back to the dashboard.
* `dashboard.html` shows the Add form and Delete buttons only when `current_user.role == 'admin'`.
* All forms use CSRF tokens (Flask-WTF) and passwords are stored hashed.

## Profile page (display name + picture)

* Open **Edit profile** from the dashboard (or click your name in the top bar).
* The display name (2 to 50 characters) and an optional picture (`.jpg`, `.jpeg`, `.png`, max 2 MB) are saved to the user's row in the database.
* Uploads are checked three ways: file extension, MIME type, and the real file signature (first bytes of the file).
* The filename goes through `werkzeug.utils.secure_filename`, then gets a user id and a random part so two uploads never overwrite each other.
* Files are saved in `static/uploads/`. Replacing a picture deletes the old file.
* The profile is always loaded with `current_user.id`, never with an id from the URL or the form, so users can only edit their own profile.
* The dashboard shows the picture with
  `<img src="{{ url_for('static', filename='uploads/' + user.image_filename) }}">`
  (users without a picture get a letter placeholder).

## Already have a database from an earlier version?

On start-up the app adds the new `display_name` and `image_filename` columns automatically.
If the `role` column is missing (very first version), delete `instance/students.db` so it is recreated.

## Project layout

```
student_rbac/
  app.py
  requirements.txt
  static/style.css
  static/uploads/          (profile pictures are saved here)
  templates/  base.html  login.html  register.html  dashboard.html  profile.html
```
