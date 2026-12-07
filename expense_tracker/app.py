from flask import Flask, render_template, request, redirect
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from flask_mail import Mail, Message
from werkzeug.utils import secure_filename
import random, os
from datetime import datetime, timedelta, date

from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).resolve().parent / ".env")

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv(
    'DATABASE_URI', 'sqlite:///expenses.db'
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# YEAR injection for footer
@app.context_processor
def inject_year():
    return {'current_year': datetime.now().year}

# Email SMTP
# Email SMTP
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.environ['MAIL_USERNAME']
app.config['MAIL_PASSWORD'] = os.environ['MAIL_PASSWORD']

# Flask secret key
app.config['SECRET_KEY'] = os.environ['SECRET_KEY']

db = SQLAlchemy(app)
mail = Mail(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

UPLOAD_FOLDER = str(Path(__file__).resolve().parent / "static" / "profile")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


# ==================== USER LOADER ====================
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ==================== MODELS ====================
from flask_login import UserMixin

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    profile_image = db.Column(db.String(200), default=None)
    gender = db.Column(db.String(20), default=None)
    occupation = db.Column(db.String(100), default=None)
    expected_expense = db.Column(db.Float, default=0)
    last_login = db.Column(db.String(30), default=None)


class Expense(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    amount = db.Column(db.Float, nullable=False)
    category = db.Column(db.String(50), nullable=False)
    date = db.Column(db.String(20), nullable=False)
    description = db.Column(db.String(200))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))


# ==================== REGISTER OTP ====================
pending_otps = {}


@app.route('/register-process')
def register_process():
    return render_template('register_process.html', login_page=True)


@app.route('/send-otp', methods=['POST'])
def send_otp():
    email = request.form.get('email')
    if User.query.filter_by(email=email).first():
        return "This email is already registered!", 400

    otp = random.randint(100000, 999999)
    pending_otps[email] = otp

    msg = Message("Your OTP", sender=app.config['MAIL_USERNAME'], recipients=[email])
    msg.body = f"Your OTP is {otp}"
    mail.send(msg)

    return render_template('register_process.html', show_otp=True, email=email, login_page=True)


@app.route('/verify-otp', methods=['POST'])
def verify_otp():
    email = request.form.get('email')
    otp = request.form.get('otp')

    if str(pending_otps.get(email)) == otp:
        return render_template('register_process.html', show_register=True, email=email, login_page=True)

    return "Invalid OTP!", 400


@app.route('/complete-registration', methods=['POST'])
def complete_registration():
    email = request.form['email']
    name = request.form['name']
    password_raw = request.form['password']

    password = generate_password_hash(password_raw)
    new_user = User(name=name, email=email, password=password)
    db.session.add(new_user)
    db.session.commit()

    pending_otps.pop(email, None)
    return redirect('/login')
# ==================== ADMIN PANEL ====================
@app.route('/admin-panel')
@login_required
def admin_panel():

    if not current_user.is_admin:
        return render_template("access_denied.html"), 403

    users = User.query.all()
    expenses = Expense.query.all()

    user_data = []
    for u in users:
        total = sum(e.amount for e in expenses if e.user_id == u.id)
        user_data.append({
            "id": u.id,
            "name": u.name,
            "email": u.email,
            "gender": u.gender or "Not set",
            "occupation": u.occupation or "Not set",
            "expected_expense": u.expected_expense,
            "last_login": u.last_login,
            "total_expense": total,
            "is_admin": u.is_admin,
            "password_hash": u.password  # only HASH is visible
        })

    return render_template("admin_panel.html", users=user_data)

# ==================== ADMIN ACTIONS ====================

# Delete user
@app.route('/admin/delete-user/<int:user_id>', methods=['POST'])
@login_required
def admin_delete_user(user_id):
    if not current_user.is_admin:
        return "Forbidden", 403

    if user_id == current_user.id:
        return "You cannot delete yourself!", 400

    user = User.query.get(user_id)
    if not user:
        return "User not found", 404

    Expense.query.filter_by(user_id=user.id).delete()
    db.session.delete(user)
    db.session.commit()
    return redirect('/admin-panel')

# Toggle Admin
@app.route('/admin/toggle-admin/<int:user_id>', methods=['POST'])
@login_required
def admin_toggle_admin(user_id):
    if not current_user.is_admin:
        return "Forbidden", 403

    if user_id == current_user.id:
        return "Cannot remove your own admin access!", 400

    user = User.query.get(user_id)
    if not user:
        return "User not found", 404

    user.is_admin = not user.is_admin
    db.session.commit()
    return redirect('/admin-panel')

# Set Temporary Password
@app.route('/admin/set-temp-password/<int:user_id>', methods=['POST'])
@login_required
def admin_set_temp_password(user_id):
    if not current_user.is_admin:
        return "Forbidden", 403

    user = User.query.get(user_id)
    if not user:
        return "User not found", 404

    # Create temporary password
    temp_pass = ''.join(str(random.randint(0,9)) for _ in range(6))
    hashed = generate_password_hash(temp_pass)
    user.password = hashed
    db.session.commit()

    # Email the temp password to user
    msg = Message(
        "Your Temporary Password",
        sender=app.config['MAIL_USERNAME'],
        recipients=[user.email]
    )
    msg.body = f"Hello {user.name},\nYour temporary password is: {temp_pass}\nPlease change it after login."
    mail.send(msg)

    return redirect('/admin-panel')

#===================== ADMIN DASHBOARD ==================
@app.route('/admin_dashboard')
@login_required
def admin_dashboard():

    if not current_user.is_admin:
        return redirect('/')

    # ---- TOTAL USERS ----
    total_users = User.query.count()

    # ---- TOTAL EXPENSES ----
    total_expenses = db.session.query(db.func.sum(Expense.amount)).scalar() or 0

    # ---- ACTIVE USERS (Last 7 Days) ----
    week_ago = datetime.now() - timedelta(days=7)
    active_users = User.query.filter(User.last_login >= week_ago.strftime("%Y-%m-%d %H:%M:%S")).count()

    # ---- HIGHEST SPENDING USER ----
    user_spending = db.session.query(
        Expense.user_id,
        db.func.sum(Expense.amount).label('total')
    ).group_by(Expense.user_id).order_by(db.desc('total')).first()

    if user_spending:
        highest_user_obj = User.query.get(user_spending.user_id)
        highest_user = {
            "name": highest_user_obj.name,
            "amount": round(user_spending.total, 2)
        }
    else:
        highest_user = {"name": "None", "amount": 0}

    # ---- NEW USERS TODAY / MONTH ----
    today = date.today().strftime("%Y-%m-%d")
    new_users_today = User.query.filter(User.last_login.like(f"{today}%")).count()

    month = datetime.now().strftime("%Y-%m")
    new_users_month = User.query.filter(User.last_login.like(f"{month}%")).count()

    # ---- LINE CHART (last 30 days spending trend) ----
    trend_labels = []
    trend_values = []

    for i in range(30):
        d = date.today() - timedelta(days=i)
        d_str = d.strftime("%Y-%m-%d")

        total = db.session.query(db.func.sum(Expense.amount)) \
            .filter(Expense.date == d_str).scalar() or 0

        trend_labels.insert(0, d.strftime("%d %b"))
        trend_values.insert(0, float(total))

    # ---- RETURN TEMPLATE ----
    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_expenses=round(total_expenses, 2),
        active_users=active_users,
        highest_user=highest_user,
        new_users_today=new_users_today,
        new_users_month=new_users_month,
        trend_labels=trend_labels,
        trend_values=trend_values
    )

# ==================== FORGOT PASSWORD ====================
forgot_otps = {}

@app.route('/login')
def login_page():
    show_forgot = request.args.get('forgot')

    # convert to proper boolean
    show_forgot = True if show_forgot else False

    return render_template(
        'login.html',
        login_page=True,
        show_forgot=show_forgot,
        show_forgot_otp=False,
        show_forgot_reset=False,
        email=""
    )

@app.route('/forgot-send-otp', methods=['POST'])
def forgot_send_otp():
    email = request.form['email']
    user = User.query.filter_by(email=email).first()

    if not user:
        return "Email not found!", 400

    otp = random.randint(100000, 999999)
    forgot_otps[email] = otp

    # --- EMAIL SENDING (with safety) ---
    try:
        msg = Message(
            "Password Reset OTP",
            sender=app.config['MAIL_USERNAME'],
            recipients=[email]
        )
        msg.body = f"Your OTP is {otp}"
        mail.send(msg)
        print("OTP email sent to", email)
    except Exception as e:
        # This prevents your app from crashing if Gmail has an issue
        print("MAIL ERROR while sending OTP:", e)
        # For development, still continue to OTP screen

    return render_template(
        'login.html',
        login_page=True,
        email=email,
        show_forgot=False,
        show_forgot_otp=True,
        show_forgot_reset=False
    )

@app.route('/forgot-verify-otp', methods=['POST'])
def forgot_verify_otp():
    email = request.form['email']
    otp = request.form['otp']

    saved = forgot_otps.get(email)

    if saved is None:
        return "OTP not found or expired!", 400

    if str(saved) != otp:
        return "Invalid OTP!", 400

    # OTP correct → show reset password form
    return render_template(
        'login.html',
        login_page=True,
        email=email,
        show_forgot=False,
        show_forgot_otp=False,
        show_forgot_reset=True
    )

@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    new_password = generate_password_hash(request.form['password'])

    user = User.query.filter_by(email=email).first()
    if not user:
        return "User not found!", 400

    user.password = new_password
    db.session.commit()

    forgot_otps.pop(email, None)

    return redirect('/login')

# ==================== LOGIN ====================
@app.route('/login', methods=['GET', 'POST'])
def login():
    error_msg = None

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        user = User.query.filter_by(email=email).first()

        if not user or not check_password_hash(user.password, password):
            error_msg = "Invalid email or password!"
            return render_template('login.html', login_page=True, error_msg=error_msg)

        # Assign admin rights to specific email
        if user.email == os.environ['ADMIN_EMAIL']:
            user.is_admin = True
        else:
            user.is_admin = False
        db.session.commit()

        # Save last login
        user.last_login = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        db.session.commit()

        login_user(user)
        return redirect('/')

    return render_template('login.html', login_page=True)


# ==================== LOGOUT ====================
@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect('/login')


# ==================== PROFILE ====================
@app.route('/profile')
@login_required
def profile():
    edit = request.args.get("edit") == "true"
    return render_template("profile.html", user=current_user, edit=edit)


@app.route('/upload-photo', methods=['POST'])
@login_required
def upload_photo():
    if "photo" not in request.files:
        return redirect('/profile')

    photo = request.files["photo"]
    if photo.filename == "":
        return redirect('/profile')

    filename = secure_filename(photo.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    photo.save(filepath)

    current_user.profile_image = filename
    db.session.commit()

    return redirect('/profile')


@app.route('/change-password', methods=['POST'])
@login_required
def change_password():
    new_password = generate_password_hash(request.form['password'])
    current_user.password = new_password
    db.session.commit()
    return redirect('/profile')


@app.route('/update-profile', methods=['POST'])
@login_required
def update_profile():
    current_user.name = request.form['name']
    current_user.gender = request.form['gender']
    current_user.occupation = request.form['occupation']
    current_user.expected_expense = float(request.form['expected_expense'] or 0)

    db.session.commit()
    return redirect('/profile')


# ==================== DASHBOARD ====================
@app.route('/')
@login_required
def home():

    period = request.args.get('filter', 'monthly')
    today = date.today()

    if period == 'daily':
        start = today
    elif period == 'weekly':
        start = today - timedelta(days=6)
    elif period == 'monthly':
        start = today.replace(day=1)
    elif period == 'yearly':
        start = today.replace(month=1, day=1)
    else:
        start = today.replace(day=1)

    start_str = start.strftime("%Y-%m-%d")
    end_str = today.strftime("%Y-%m-%d")

    expenses = Expense.query.filter(
        Expense.user_id == current_user.id,
        Expense.date >= start_str,
        Expense.date <= end_str
    ).order_by(Expense.date.desc()).all()

    total_spent = sum(e.amount for e in expenses)
    count = len(expenses)

    categories = {}
    for e in expenses:
        categories[e.category] = categories.get(e.category, 0) + e.amount

    labels = list(categories.keys())
    values = list(categories.values())

    monthly_expected = float(current_user.expected_expense or 0)
    if period == 'daily':
        expected_for_period = monthly_expected / 30
    elif period == 'weekly':
        expected_for_period = monthly_expected / 4
    elif period == 'monthly':
        expected_for_period = monthly_expected
    elif period == 'yearly':
        expected_for_period = monthly_expected * 12
    else:
        expected_for_period = monthly_expected

    progress_pct = 0
    if expected_for_period > 0:
        progress_pct = (total_spent / expected_for_period) * 100
    progress_pct_display = min(progress_pct, 100)

    progress_status = 'bg-success'
    if progress_pct >= 100:
        progress_status = 'bg-danger'
    elif progress_pct >= 75:
        progress_status = 'bg-warning'

    recent = expenses[:5]

    return render_template(
        'home.html',
        period=period,
        total_spent=total_spent,
        count=count,
        categories=categories,
        labels=labels,
        values=values,
        progress_pct=round(progress_pct_display, 1),
        expected_for_period=expected_for_period,
        progress_status=progress_status,
        recent=recent
    )


# ==================== EXPENSE CRUD ====================
@app.route('/expenses')
@login_required
def expenses():
    all_expenses = Expense.query.filter_by(user_id=current_user.id).all()
    return render_template('expenses.html', expenses=all_expenses)


@app.route('/add-expense', methods=['GET', 'POST'])
@login_required
def add_expense():
    if request.method == 'POST':
        amount = float(request.form['amount'])
        category = request.form['category']
        date_val = request.form['date']
        description = request.form['description']

        new_expense = Expense(
            amount=amount,
            category=category,
            date=date_val,
            description=description,
            user_id=current_user.id
        )

        db.session.add(new_expense)
        db.session.commit()

        current_month = datetime.now().strftime("%Y-%m")
        monthly_expenses = Expense.query.filter(
            Expense.user_id == current_user.id,
            Expense.date.like(f"{current_month}%")
        ).all()

        total_this_month = sum(e.amount for e in monthly_expenses)

        if current_user.expected_expense and total_this_month > current_user.expected_expense:
            msg = Message(
                "Expense Limit Exceeded!",
                sender=app.config['MAIL_USERNAME'],
                recipients=[current_user.email]
            )
            msg.body = (
                f"Hi {current_user.name},\n\n"
                f"You have crossed your monthly expense limit.\n"
                f"Limit: ₹{current_user.expected_expense}\n"
                f"Current: ₹{total_this_month}\n\n"
                "Please manage your spending."
            )
            mail.send(msg)

        return redirect('/expenses')

    return render_template('add_expense.html')


@app.route('/edit-expense/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_expense(id):
    expense = Expense.query.filter_by(id=id, user_id=current_user.id).first()
    if not expense:
        return "Unauthorized"

    if request.method == 'POST':
        expense.amount = request.form['amount']
        expense.category = request.form['category']
        expense.date = request.form['date']
        expense.description = request.form['description']
        db.session.commit()
        return redirect('/expenses')

    return render_template('edit_expense.html', expense=expense)


@app.route('/delete-expense/<int:id>')
@login_required
def delete_expense(id):
    expense = Expense.query.filter_by(id=id, user_id=current_user.id).first()
    if expense:
        db.session.delete(expense)
        db.session.commit()
    return redirect('/expenses')


# ==================== START APP ====================
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=False)
