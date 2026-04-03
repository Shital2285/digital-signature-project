from flask import Flask, render_template, request, redirect, session, send_file, jsonify, render_template_string
import sqlite3, os, datetime, hashlib, io
from PIL import Image, ImageDraw, ImageFont
from PyPDF2 import PdfReader, PdfWriter
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
import docx

from werkzeug.security import generate_password_hash, check_password_hash

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.exceptions import InvalidSignature

app = Flask(__name__)
app.secret_key = "secret123"

UPLOAD_FOLDER = "uploads"
SIGNATURE_FOLDER = "signatures"
PUBLIC_KEY_FOLDER = "public_keys"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(SIGNATURE_FOLDER, exist_ok=True)
os.makedirs(PUBLIC_KEY_FOLDER, exist_ok=True)

def add_visible_signature(input_image_path, output_image_path, username, status='signed', sig_id=None, timestamp=None):
    try:
        # Open the image
        img = Image.open(input_image_path).convert("RGBA")
        width, height = img.size
        
        # Create an overlay for the signature
        overlay = Image.new("RGBA", img.size, (255, 255, 255, 0))
        draw = ImageDraw.Draw(overlay)
        
        # Set dimensions for the signature box
        box_width = 380
        box_height = 160
        margin = 40
        
        # Position in bottom right
        x = width - box_width - margin
        y = height - box_height - margin
        
        # Load fonts
        try:
            font_bold = ImageFont.truetype("arialbd.ttf", 22)
            font_regular = ImageFont.truetype("arial.ttf", 16)
            font_small = ImageFont.truetype("arial.ttf", 14)
        except:
            font_bold = ImageFont.load_default()
            font_regular = ImageFont.load_default()
            font_small = ImageFont.load_default()
            
        green_color = (34, 139, 34, 255) # Forest Green
        
        logo_size = 60
        text_x = x + 10 # Default text X if no logo
        
        # 1. Draw the Circular Logo and "Signature Valid" only if status is 'verified'
        if status == 'verified':
            logo_x = x + 10
            logo_y = y + 10
            
            # Draw circular arrows (Simplified representation as a circle for now)
            draw.ellipse([logo_x, logo_y, logo_x + logo_size, logo_y + logo_size], outline=green_color, width=4)
            
            # Draw the Checkmark inside the circle
            tick_x = logo_x + 15
            tick_y = logo_y + 15
            draw.line([tick_x + 5, tick_y + 15, tick_x + 15, tick_y + 25], fill=green_color, width=5)
            draw.line([tick_x + 15, tick_y + 25, tick_x + 35, tick_y + 5], fill=green_color, width=5)
            
            draw.text((logo_x + logo_size + 15, y + 15), "Signature valid", fill=green_color, font=font_bold)
            text_x = logo_x + logo_size + 15
            y_offset = 45
        else:
            y_offset = 15

        # 2. Shared Text Content (Restored for verified documents)
        if status == 'verified':
            if not sig_id:
                import random
                sig_id = f"DS2026{random.randint(1000, 9999)}"
            
            if not timestamp:
                timestamp = datetime.datetime.now()
            elif isinstance(timestamp, str):
                try:
                    timestamp = datetime.datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S.%f")
                except:
                    timestamp = datetime.datetime.now()
                
            date_str = timestamp.strftime("%d %B %Y")

            draw.text((text_x, y + y_offset), "Digitally Signed by Authority", fill=(0, 0, 0, 255), font=font_bold)
            draw.text((text_x, y + y_offset + 30), f"Signature ID: {sig_id}", fill=(0, 0, 0, 255), font=font_regular)
            draw.text((text_x, y + y_offset + 55), f"Date: {date_str}", fill=(0, 0, 0, 255), font=font_regular)
        
        # Combine and save
        combined = Image.alpha_composite(img, overlay)
        combined.convert("RGB").save(output_image_path)
        return sig_id, timestamp
    except Exception as e:
        print(f"Visible signature error: {e}")
        return None, None

# ================= DATABASE (only `registration` + `login`) =================
def get_db():
    conn = sqlite3.connect("database.db")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _table_names(conn):
    c = conn.cursor()
    return {
        r[0]
        for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")
        if not r[0].startswith("sqlite_")
    }


def _ensure_registration_password_hash_column(conn):
    c = conn.cursor()
    cols = [row[1] for row in c.execute("PRAGMA table_info(registration)").fetchall()]
    if "password_hash" in cols:
        return
    c.execute("ALTER TABLE registration ADD COLUMN password_hash TEXT")
    if "login" in _table_names(conn):
        c.execute(
            """UPDATE registration SET password_hash = (
                   SELECT l.password_hash FROM login l WHERE l.user_id = registration.id
               )
               WHERE id IN (SELECT user_id FROM login)"""
        )
    conn.commit()


def _ensure_login_table(conn):
    """Create `login` or rename legacy `login_data` → `login`."""
    c = conn.cursor()
    tables = _table_names(conn)
    if "login_data" in tables and "login" not in tables:
        c.execute("ALTER TABLE login_data RENAME TO login")
        tables = _table_names(conn)
    if "login" not in tables:
        c.execute(
            """CREATE TABLE login(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            FOREIGN KEY (user_id) REFERENCES registration(id)
        )"""
        )


def _ensure_login_username_column(conn):
    """Ensure `login.username` exists and is filled from registration."""
    c = conn.cursor()
    cols = [row[1] for row in c.execute("PRAGMA table_info(login)").fetchall()]
    if "username" not in cols:
        c.execute("ALTER TABLE login ADD COLUMN username TEXT")
    c.execute(
        """UPDATE login
           SET username = (
               SELECT r.username FROM registration r WHERE r.id = login.user_id
           )
           WHERE username IS NULL OR username = ''"""
    )
    # Create unique index after backfill to enforce one username per login row.
    c.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_login_username_unique ON login(username)"
    )


def _migrate_legacy_users_table(conn):
    """Old `users` → `registration` + `login`, then drop `users`."""
    if "users" not in _table_names(conn):
        return
    c = conn.cursor()
    cols = [row[1] for row in c.execute("PRAGMA table_info(users)").fetchall()]
    pwd_col = "password_hash" if "password_hash" in cols else "password"
    if pwd_col not in cols:
        return

    rows = c.execute(
        f"SELECT name, username, contact, {pwd_col}, role FROM users ORDER BY id"
    ).fetchall()

    for name, username, contact, password_hash, role in rows:
        registered_at = str(datetime.datetime.now())
        c.execute(
            """INSERT INTO registration (name, username, contact, registered_at, password_hash)
               VALUES (?,?,?,?,?)""",
            (name, username, contact, registered_at, password_hash),
        )
        user_id = c.lastrowid
        c.execute(
            """INSERT INTO login (user_id, username, password_hash, role)
               VALUES (?,?,?,?)""",
            (user_id, username, password_hash, role or "user"),
        )

    c.execute("DROP TABLE users")
    conn.commit()


def _drop_removed_tables(conn):
    """Remove old auxiliary tables so only registration + login remain."""
    c = conn.cursor()
    for name in ("login_logs", "history"):
        c.execute(f"DROP TABLE IF EXISTS {name}")


def _migrate_digital_signature_details_table(conn):
    """Migrate the digital_signature_details table to remove unnecessary columns"""
    c = conn.cursor()
    
    # Check if table exists at all
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='digital_signature_details'")
    table_exists = c.fetchone() is not None
    
    if not table_exists:
        # Table doesn't exist, let the normal creation handle it
        return
    
    # Check if old table structure exists
    c.execute("PRAGMA table_info(digital_signature_details)")
    columns = [row[1] for row in c.fetchall()]
    
    # If old columns exist, recreate table
    if 'signing_date' in columns or 'verification_date' in columns or 'verification_result' in columns or 'created_at' in columns:
        print("Migrating digital_signature_details table...")
        
        # Backup existing data
        try:
            c.execute("SELECT * FROM digital_signature_details")
            existing_data = c.fetchall()
        except sqlite3.OperationalError:
            existing_data = []
        
        # Drop old table
        c.execute("DROP TABLE digital_signature_details")
        
        # Create new table with simplified structure
        c.execute(
            """CREATE TABLE digital_signature_details(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            document_name TEXT NOT NULL,
            signature_file TEXT NOT NULL,
            public_key_file TEXT NOT NULL,
            original_hash TEXT NOT NULL,
            signing_timestamp TEXT NOT NULL,
            verification_status TEXT DEFAULT 'PENDING',
            verification_timestamp TEXT,
            current_hash TEXT,
            FOREIGN KEY (username) REFERENCES registration(username)
        )"""
        )
        
        # Restore data (mapping old columns to new structure)
        if existing_data:
            for row in existing_data:
                # Map old data to new structure
                new_row = (
                    row[0],  # id
                    row[1],  # username
                    row[2],  # document_name
                    row[3],  # signature_file
                    row[4],  # public_key_file
                    row[5],  # original_hash
                    row[6],  # signing_timestamp
                    row[8] if len(row) > 8 else 'PENDING',  # verification_status
                    row[9] if len(row) > 9 else None,     # verification_timestamp
                    row[12] if len(row) > 12 else None,   # current_hash
                )
                
                try:
                    c.execute(
                        """INSERT INTO digital_signature_details 
                           (id, username, document_name, signature_file, public_key_file, original_hash, 
                            signing_timestamp, verification_status, verification_timestamp, current_hash)
                           VALUES (?,?,?,?,?,?,?,?,?,?)""",
                        new_row
                    )
                except sqlite3.IntegrityError:
                    # Skip if data can't be migrated
                    pass
        
        print(f"Migrated {len(existing_data)} records to new table structure")


def add_visible_signature_pdf(input_pdf_path, output_pdf_path, username, status='signed', sig_id=None, timestamp=None):
    try:
        if not sig_id:
            import random
            sig_id = f"DS2026{random.randint(1000, 9999)}"
        
        if not timestamp:
            timestamp = datetime.datetime.now()
        elif isinstance(timestamp, str):
            try:
                timestamp = datetime.datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S.%f")
            except:
                timestamp = datetime.datetime.now()
            
        date_str = timestamp.strftime("%d %B %Y")
        time_str = timestamp.strftime("%H:%M:%S")

        # Create overlay PDF in memory
        packet = io.BytesIO()
        can = canvas.Canvas(packet, pagesize=letter)
        
        # Position in bottom right
        # ReportLab coordinates: (0,0) is bottom left
        x = 350
        y = 50
        
        green_color = colors.darkgreen
        
        if status == 'verified':
            # Draw Logo Circle
            can.setStrokeColor(green_color)
            can.setLineWidth(2)
            can.circle(x + 20, y + 60, 20, stroke=1, fill=0)
            
            # Draw Checkmark
            can.setLineWidth(3)
            can.line(x + 12, y + 60, x + 20, y + 52)
            can.line(x + 20, y + 52, x + 30, y + 70)
            
            can.setFont("Helvetica-Bold", 12)
            can.setFillColor(green_color)
            can.drawString(x + 50, y + 65, "Signature valid")
            y_offset = 45
        else:
            y_offset = 65

        # 2. Shared Text Content (Restored for verified documents)
        if status == 'verified':
            can.setFont("Helvetica-Bold", 10)
            can.setFillColor(colors.black)
            can.drawString(x + 10, y + y_offset, "Digitally Signed by Authority")
            
            can.setFont("Helvetica", 9)
            can.drawString(x + 10, y + y_offset - 15, f"Signature ID: {sig_id}")
            can.drawString(x + 10, y + y_offset - 30, f"Date: {date_str}")
            
        can.save()
        packet.seek(0)
        
        # Merge overlay with original PDF
        new_pdf = PdfReader(packet)
        with open(input_pdf_path, "rb") as f:
            existing_pdf = PdfReader(f)
            output = PdfWriter()
            
            # Add overlay to the last page
            for i in range(len(existing_pdf.pages)):
                page = existing_pdf.pages[i]
                if i == len(existing_pdf.pages) - 1:
                    page.merge_page(new_pdf.pages[0])
                output.add_page(page)
            
            with open(output_pdf_path, "wb") as outputStream:
                output.write(outputStream)
            
        return sig_id, timestamp
    except Exception as e:
        print(f"PDF signature error: {e}")
        return None, None


def add_visible_signature_txt(input_txt_path, output_txt_path, username, status='signed', sig_id=None, timestamp=None):
    try:
        if status != 'verified':
            return sig_id, timestamp

        if not sig_id:
            import random
            sig_id = f"DS2026{random.randint(1000, 9999)}"
        
        if not timestamp:
            timestamp = datetime.datetime.now()
        elif isinstance(timestamp, str):
            try:
                timestamp = datetime.datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S.%f")
            except:
                timestamp = datetime.datetime.now()
            
        date_str = timestamp.strftime("%d %B %Y")
        time_str = timestamp.strftime("%H:%M:%S")

        with open(input_txt_path, 'r', encoding='utf-8') as f:
            content = f.read()

        stamp = f"\n\n{'-'*50}\n"
        stamp += "✓ Signature valid\n"
        stamp += "Digitally Signed by Authority\n"
        stamp += f"Signature ID: {sig_id}\n"
        stamp += f"Date: {date_str}\n"
        stamp += f"Time: {time_str} IST\n"
        stamp += f"{'-'*50}\n"

        with open(output_txt_path, 'w', encoding='utf-8') as f:
            f.write(content + stamp)
            
        return sig_id, timestamp
    except Exception as e:
        print(f"TXT signature error: {e}")
        return None, None


def add_visible_signature_docx(input_docx_path, output_docx_path, username, status='signed', sig_id=None, timestamp=None):
    try:
        if status != 'verified':
            return sig_id, timestamp

        if not sig_id:
            import random
            sig_id = f"DS2026{random.randint(1000, 9999)}"
        
        if not timestamp:
            timestamp = datetime.datetime.now()
        elif isinstance(timestamp, str):
            try:
                timestamp = datetime.datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S.%f")
            except:
                timestamp = datetime.datetime.now()
            
        date_str = timestamp.strftime("%d %B %Y")
        time_str = timestamp.strftime("%H:%M:%S")

        doc = docx.Document(input_docx_path)
        
        # Add a section for the signature
        doc.add_paragraph("\n" + "-"*50)
        p = doc.add_paragraph()
        run = p.add_run("✓ Signature valid")
        run.bold = True
        run.font.color.rgb = docx.shared.RGBColor(34, 139, 34) # Green
        
        p = doc.add_paragraph()
        run = p.add_run("Digitally Signed by Authority")
        run.bold = True
        
        doc.add_paragraph(f"Signature ID: {sig_id}")
        doc.add_paragraph(f"Date: {date_str}")
        doc.add_paragraph(f"Time: {time_str} IST")
        doc.add_paragraph("-"*50)

        doc.save(output_docx_path)
        return sig_id, timestamp
    except Exception as e:
        print(f"DOCX signature error: {e}")
        return None, None


def _ensure_sig_id_column(conn):
    c = conn.cursor()
    c.execute("PRAGMA table_info(digital_signature_details)")
    columns = [row[1] for row in c.fetchall()]
    if "sig_id" not in columns:
        try:
            c.execute("ALTER TABLE digital_signature_details ADD COLUMN sig_id TEXT")
        except sqlite3.OperationalError:
            pass


def init_db():
    conn = get_db()
    c = conn.cursor()

    c.execute(
        """CREATE TABLE IF NOT EXISTS registration(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        username TEXT NOT NULL UNIQUE,
        contact TEXT,
        registered_at TEXT,
        password_hash TEXT NOT NULL
    )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS signatures(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        document_name TEXT NOT NULL,
        signature_file TEXT NOT NULL,
        public_key_file TEXT NOT NULL,
        document_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS digital_signature_details(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        document_name TEXT NOT NULL,
        signature_file TEXT NOT NULL,
        public_key_file TEXT NOT NULL,
        original_hash TEXT NOT NULL,
        signing_timestamp TEXT NOT NULL,
        sig_id TEXT,
        verification_status TEXT DEFAULT 'PENDING',
        verification_timestamp TEXT,
        current_hash TEXT,
        FOREIGN KEY (username) REFERENCES registration(username)
    )"""
    )

    c.execute(
        """CREATE TABLE IF NOT EXISTS history_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        document_name TEXT NOT NULL,
        document_status TEXT NOT NULL,
        logged_at TEXT NOT NULL
    )"""
    )

    _ensure_registration_password_hash_column(conn)
    _ensure_login_table(conn)
    _migrate_legacy_users_table(conn)
    _ensure_login_username_column(conn)
    _ensure_sig_id_column(conn)
    _drop_removed_tables(conn)
    _migrate_digital_signature_details_table(conn)

    conn.commit()
    conn.close()


init_db()


# ================= REGISTER =================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"]
        username = request.form["username"]
        contact = request.form["contact"]
        # Using standard SHA-256 to get exactly 64 characters
        password_hash = hashlib.sha256(request.form["password"].encode()).hexdigest()

        conn = get_db()
        c = conn.cursor()

        try:
            conn.execute("BEGIN")
            registered_at = str(datetime.datetime.now())
            c.execute(
                """INSERT INTO registration (name, username, contact, registered_at, password_hash)
                   VALUES (?,?,?,?,?)""",
                (name, username, contact, registered_at, password_hash),
            )
            user_id = c.lastrowid
            c.execute(
                """INSERT INTO login (user_id, username, password_hash, role)
                   VALUES (?,?,?,?)""",
                (user_id, username, password_hash, "user"),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            conn.close()
            return "Username already exists!"

        conn.close()
        return redirect("/login")

    return render_template("register.html")


# ================= LOGIN =================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()
        c = conn.cursor()

        c.execute(
            """SELECT l.password_hash, l.role
               FROM login l
               WHERE l.username = ?""",
            (username,),
        )
        row = c.fetchone()
        conn.close()

        stored_hash = row[0] if row else None
        role = row[1] if row else None

        # Compare using SHA-256 (64 characters)
        if row and stored_hash and stored_hash == hashlib.sha256(password.encode()).hexdigest():
            session["user"] = username
            session["role"] = role
            return redirect("/")
        else:
            return "Invalid credentials"

    return render_template("login.html")


# ================= LOGOUT =================
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/home")


# ================= HOME =================
@app.route("/")
def index():
    if "user" not in session:
        return render_template("home.html")

    return render_template(
        "index.html",
        username=session["user"],
        role=session["role"],
    )


# ================= PUBLIC HOME =================
@app.route("/home")
def home():
    return render_template("home.html")


# ================= SIGN =================
@app.route("/sign", methods=["POST"])
def sign():
    print("=== SIGNING FUNCTION CALLED ===")
    if "user" not in session:
        print("User not in session, redirecting to login")
        return redirect("/login")

    try:
        print("Starting signing process...")
        current_time = datetime.datetime.now()
        file = request.files["document"]
        if file.filename == "":
            print("No file selected")
            return render_template(
                "index.html",
                username=session["user"],
                role=session["role"],
                signature_result={
                    "error": "Please select a file to sign"
                },
            )
        
        print(f"File selected: {file.filename}")
        filepath = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(filepath)

        # Read file data
        data = open(filepath, "rb").read()
        
        if len(data) == 0:
            print("File is empty")
            return render_template(
                "index.html",
                username=session["user"],
                role=session["role"],
                signature_result={
                    "error": "Selected file is empty"
                },
            )
        
        # Step 1: Calculate hash of the document
        document_hash = hashlib.sha256(data).digest()
        print(f"Document hash (hex): {hashlib.sha256(data).hexdigest()}")
        
        # Generate metadata for the signature
        import random
        sig_id = f"DS2026{random.randint(1000, 9999)}"
        timestamp = datetime.datetime.now()
        
        print("=== STARTING KEY GENERATION ===")
        # Generate RSA key pair for this user if not exists
        user_key_path = os.path.join("keys", f"{session['user']}_private.pem")
        user_pub_key_path = os.path.join("public_keys", f"{session['user']}_public.pem")
        
        os.makedirs("keys", exist_ok=True)
        os.makedirs("public_keys", exist_ok=True)
        
        print(f"Keys folder exists: {os.path.exists('keys')}")
        print(f"Public keys folder exists: {os.path.exists('public_keys')}")
        print(f"User key path: {user_key_path}")
        print(f"User public key path: {user_pub_key_path}")
        
        if os.path.exists(user_key_path):
            # Load existing private key
            with open(user_key_path, "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), password=None)
            public_key = private_key.public_key()
            
            # Ensure the public key file exists (for consistency)
            if not os.path.exists(user_pub_key_path):
                with open(user_pub_key_path, "wb") as f:
                    f.write(public_key.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    ))
                print(f"Created missing public key file: {user_pub_key_path}")
            else:
                print(f"Public key file already exists: {user_pub_key_path}")
        else:
            # Generate new key pair
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            public_key = private_key.public_key()
            
            # Save keys for future use
            with open(user_key_path, "wb") as f:
                f.write(private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))
            print(f"Saved private key to: {user_key_path}")
            
            with open(user_pub_key_path, "wb") as f:
                f.write(public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                ))
            print(f"Saved public key to: {user_pub_key_path}")
        
        # Step 2: Encrypt the document with private key (this is the digital signature)
        signature = private_key.sign(
            data,  # Pass the raw data directly
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        
        # Save signature and store in database
        # Make signature filename unique by including username and timestamp
        unique_sig_filename = f"{session['user']}_{int(timestamp.timestamp())}_{file.filename}.sig"
        sig_file = os.path.join(SIGNATURE_FOLDER, unique_sig_filename)
        open(sig_file, "wb").write(signature)
        
        # Store signature info in database
        conn = get_db()
        c = conn.cursor()
        
        # Insert into digital_signature_details table
        c.execute(
            """INSERT INTO digital_signature_details 
               (username, document_name, signature_file, public_key_file, original_hash, 
                signing_timestamp, sig_id)
               VALUES (?,?,?,?,?,?,?)""",
            (session["user"], file.filename, unique_sig_filename, 
             os.path.basename(user_pub_key_path), hashlib.sha256(data).hexdigest(),
             str(timestamp), sig_id),
        )
        
        # Also keep the old signatures table for compatibility
        c.execute(
            """INSERT INTO signatures (username, document_name, signature_file, public_key_file, document_hash, created_at)
               VALUES (?,?,?,?,?,?)""",
            (session["user"], file.filename, unique_sig_filename, 
             os.path.basename(user_pub_key_path), hashlib.sha256(data).hexdigest(), 
             str(timestamp)),
        )
        conn.commit()
        conn.close()

        return render_template(
            "index.html",
            username=session["user"],
            role=session["role"],
            signature_result={
                "filename": file.filename,
                "timestamp": str(timestamp),
                "signature_file": os.path.basename(sig_file),
                "public_key_file": os.path.basename(user_pub_key_path),
                "document_hash": hashlib.sha256(data).hexdigest(),
                "sig_id": sig_id
            },
        )
        
    except Exception as e:
        print(f"Error in signing: {str(e)}")
        return render_template(
            "index.html",
            username=session["user"],
            role=session["role"],
            signature_result={
                "error": f"Signing failed: {str(e)}"
            },
        )


# ================= VERIFY =================
@app.route("/verify", methods=["POST"])
def verify():
    if "user" not in session:
        return redirect("/login")

    file = request.files["file"]
    
    if file.filename == "":
        return render_template(
            "index.html",
            username=session["user"],
            role=session["role"],
            verification_result={
                "filename": "No file selected",
                "timestamp": str(datetime.datetime.now()),
                "status": "ERROR",
                "authenticity": "Please select a document to verify",
            },
        )

    try:
        # Read document data
        data = file.read()
        
        # Step 1: Calculate hash of the uploaded document
        current_hash = hashlib.sha256(data).hexdigest()
        print(f"Current document hash: {current_hash}")
        
        # Step 2: Look for signature in database
        conn = get_db()
        c = conn.cursor()
        
        # Smart Lookup: Handle 'signed_' and 'verified_' prefixes
        search_filename = file.filename
        if search_filename.startswith("signed_"):
            search_filename = search_filename[7:]
        elif search_filename.startswith("verified_"):
            search_filename = search_filename[9:]
            
        print(f"Searching for signature associated with: {search_filename}")

        # Find signature for this document in the new table first
        # We order by timestamp DESC to get the most recent signature for this file name
        c.execute(
            """SELECT signature_file, public_key_file, original_hash, document_name, username 
               FROM digital_signature_details WHERE (document_name = ? OR document_name = ?)
               ORDER BY signing_timestamp DESC LIMIT 1""",
            (file.filename, search_filename),
        )
        signature_record = c.fetchone()
        
        # If not found in new table, try the old table for compatibility
        if not signature_record:
            c.execute(
                """SELECT signature_file, public_key_file, document_hash, document_name, username 
                   FROM signatures WHERE (document_name = ? OR document_name = ?)
                   ORDER BY created_at DESC LIMIT 1""",
                (file.filename, search_filename),
            )
            signature_record = c.fetchone()
        
        conn.close()
        
        if not signature_record:
            return render_template(
                "index.html",
                username=session["user"],
                role=session["role"],
                verification_result={
                    "filename": file.filename,
                    "timestamp": str(datetime.datetime.now()),
                    "status": "ERROR",
                    "authenticity": "No signature found for this document in the system.",
                },
            )
        
        sig_filename, pub_key_filename, original_hash, db_document_name, signer_username = signature_record
        original_hash = str(original_hash).strip().lower() # Normalize to lowercase
        current_hash = current_hash.lower() # Normalize current hash too
        
        # Step 3: Load signature and public key
        sig_file_path = os.path.join(SIGNATURE_FOLDER, sig_filename)
        
        # Use the public key of the person who SIGNED the document
        user_pub_key_path = os.path.join(PUBLIC_KEY_FOLDER, f"{signer_username}_public.pem")
        generic_pub_key_path = os.path.join(PUBLIC_KEY_FOLDER, pub_key_filename)
        
        # Always try the user-specific path first since that's where signing saves it
        if os.path.exists(user_pub_key_path):
            pub_key_file_path = user_pub_key_path
            print(f"Found user-specific public key: {user_pub_key_path}")
        elif os.path.exists(generic_pub_key_path):
            pub_key_file_path = generic_pub_key_path
            print(f"Found generic public key: {generic_pub_key_path}")
        else:
            pub_key_file_path = user_pub_key_path  # Will show error if not found
            print(f"Public key not found, trying: {pub_key_file_path}")
        
        print(f"Looking for signature file: {sig_file_path}")
        print(f"Looking for public key file: {pub_key_file_path}")
        print(f"Signature file exists: {os.path.exists(sig_file_path)}")
        print(f"Public key file exists: {os.path.exists(pub_key_file_path)}")
        
        if not os.path.exists(sig_file_path) or not os.path.exists(pub_key_file_path):
            return render_template(
                "index.html",
                username=session["user"],
                role=session["role"],
                verification_result={
                    "filename": file.filename,
                    "timestamp": str(datetime.datetime.now()),
                    "status": "ERROR",
                    "authenticity": f"Signature or public key files are missing. Looking for: {sig_filename}, {pub_key_filename}",
                },
            )
        
        with open(sig_file_path, "rb") as f:
            signature = f.read()
        
        with open(pub_key_file_path, "rb") as f:
            public_key_data = f.read()
        
        try:
            public_key = serialization.load_pem_public_key(public_key_data)
        except Exception as e:
            return render_template(
                "index.html",
                username=session["user"],
                role=session["role"],
                verification_result={
                    "filename": file.filename,
                    "timestamp": str(datetime.datetime.now()),
                    "status": "ERROR",
                    "authenticity": f"Invalid public key format: {str(e)}",
                },
            )
        
        # Step 4: Verify the signature
        status = "INVALID"
        verification_message = "The signature is invalid or the document has been tampered with."
        is_already_verified = False
        
        try:
            # Check if the document is already a verified version
            if file.filename.startswith("verified_"):
                is_already_verified = True

            # Strict Integrity Check:
            if current_hash == original_hash:
                try:
                    # Document is unmodified, perform standard RSA verification
                    public_key.verify(
                        signature,
                        data,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
                    status = "VALID"
                    verification_message = "The document is authentic and has not been modified."
                except InvalidSignature:
                    status = "INVALID"
                    verification_message = "Cryptographic verification failed. The signature is invalid for this document."
            else:
                # Document has been modified (Hash mismatch)
                # Check if it's a system-stamped file where a hash change is expected
                if file.filename.startswith("signed_") or file.filename.startswith("verified_"):
                    try:
                        # For stamped files, we verify the signature against the original hash
                        public_key.verify(
                            signature,
                            bytes.fromhex(original_hash),
                            padding.PSS(
                                mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH,
                            ),
                            utils.Prehashed(hashes.SHA256()),
                        )
                        status = "VALID"
                        if is_already_verified:
                            verification_message = "This document is already verified. Cryptographic integrity confirmed."
                        else:
                            verification_message = "The document is authentic (Visual Stamp detected). Cryptographic integrity verified against original signature."
                    except InvalidSignature:
                        status = "INVALID"
                        verification_message = "Verification failed. Even against the original hash, the signature is invalid."
                else:
                    # Regular document that was modified - INVALIDate to maintain integrity
                    status = "INVALID"
                    verification_message = "Verification Failed: The document has been modified since it was signed. Hash mismatch detected."
        except Exception as e:
            status = "ERROR"
            verification_message = f"Verification error: {str(e)}"

    except Exception as e:
        return render_template(
            "index.html",
            username=session["user"],
            role=session["role"],
            verification_result={
                "filename": file.filename,
                "timestamp": str(datetime.datetime.now()),
                "status": "ERROR",
                "authenticity": f"File processing error: {str(e)}",
            },
        )

    # Log verification attempt and update digital_signature_details
    conn = get_db()
    c = conn.cursor()
    current_time = datetime.datetime.now()
    
    # Update digital_signature_details table with verification results
    c.execute(
        """UPDATE digital_signature_details 
           SET verification_status = ?, verification_timestamp = ?, current_hash = ?
           WHERE (document_name = ? OR document_name = ?) AND username = ?""",
        (status, str(current_time), current_hash, file.filename, db_document_name, signer_username),
    )
    
    # Also log in history_log for compatibility
    c.execute(
        """INSERT INTO history_log (username, document_name, document_status, logged_at)
           VALUES (?,?,?,?)""",
        (session["user"], file.filename, status, str(current_time)),
    )
    conn.commit()
    conn.close()

    # If valid, generate the VERIFIED document with the logo
    verified_doc_name = None
    if status == "VALID" and not is_already_verified:
        conn = get_db()
        c = conn.cursor()
        # Try to find the metadata using the document name
        c.execute("SELECT sig_id, signing_timestamp FROM digital_signature_details WHERE (document_name = ? OR document_name = ?) AND username = ? ORDER BY id DESC", (file.filename, db_document_name, signer_username))
        row = c.fetchone()
        conn.close()
        
        sig_id = row[0] if row else "DS2026-UNKNOWN"
        signing_timestamp = row[1] if row else str(datetime.datetime.now())
        
        ext = os.path.splitext(file.filename)[1].lower()
        if ext in ['.png', '.jpg', '.jpeg']:
            verified_doc_name = "verified_" + file.filename
            verified_filepath = os.path.join(UPLOAD_FOLDER, verified_doc_name)
            
            # Re-save the current data to a temporary file to stamp it
            temp_path = os.path.join(UPLOAD_FOLDER, "temp_" + file.filename)
            with open(temp_path, "wb") as f:
                f.write(data)
            
            # Call with status='verified' to add logo and details
            add_visible_signature(temp_path, verified_filepath, session["user"], status='verified', sig_id=sig_id, timestamp=signing_timestamp)
            
            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except Exception as e:
                print(f"Error removing temp image: {e}")
        elif ext == '.pdf':
            verified_doc_name = "verified_" + file.filename
            verified_filepath = os.path.join(UPLOAD_FOLDER, verified_doc_name)
            
            # Re-save to temp
            temp_path = os.path.join(UPLOAD_FOLDER, "temp_" + file.filename)
            with open(temp_path, "wb") as f:
                f.write(data)
            
            add_visible_signature_pdf(temp_path, verified_filepath, session["user"], status='verified', sig_id=sig_id, timestamp=signing_timestamp)
            
            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except Exception as e:
                print(f"Error removing temp pdf: {e}")
        elif ext == '.txt':
            verified_doc_name = "verified_" + file.filename
            verified_filepath = os.path.join(UPLOAD_FOLDER, verified_doc_name)
            
            temp_path = os.path.join(UPLOAD_FOLDER, "temp_" + file.filename)
            with open(temp_path, "wb") as f:
                f.write(data)
            
            add_visible_signature_txt(temp_path, verified_filepath, session["user"], status='verified', sig_id=sig_id, timestamp=signing_timestamp)
            
            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except Exception as e:
                print(f"Error removing temp txt: {e}")
        elif ext == '.docx':
            verified_doc_name = "verified_" + file.filename
            verified_filepath = os.path.join(UPLOAD_FOLDER, verified_doc_name)
            
            temp_path = os.path.join(UPLOAD_FOLDER, "temp_" + file.filename)
            with open(temp_path, "wb") as f:
                f.write(data)
            
            add_visible_signature_docx(temp_path, verified_filepath, session["user"], status='verified', sig_id=sig_id, timestamp=signing_timestamp)
            
            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except Exception as e:
                print(f"Error removing temp docx: {e}")

    return render_template(
        "index.html",
        username=session["user"],
        role=session["role"],
        verification_result={
            "is_valid": status == "VALID",
            "is_already_verified": is_already_verified,
            "filename": file.filename,
            "verified_filename": verified_doc_name,
            "timestamp": str(datetime.datetime.now()),
            "status": status,
            "authenticity": verification_message,
            "current_hash": current_hash,
            "original_hash": original_hash,
        },
    )


# ================= DIGITAL SIGNATURE DETAILS =================
@app.route("/signature-details")
def signature_details():
    if "user" not in session:
        return redirect("/login")
    
    conn = get_db()
    c = conn.cursor()
    
    if session["role"] == "admin":
        # Admin can see all signature details
        c.execute(
            """SELECT id, username, document_name, signature_file, public_key_file, 
                      original_hash, signing_timestamp, verification_status,
                      verification_timestamp, current_hash
               FROM digital_signature_details 
               ORDER BY signing_timestamp DESC"""
        )
    else:
        # Regular users can only see their own signature details
        c.execute(
            """SELECT id, username, document_name, signature_file, public_key_file, 
                      original_hash, signing_timestamp, verification_status,
                      verification_timestamp, current_hash
               FROM digital_signature_details 
               WHERE username = ? 
               ORDER BY signing_timestamp DESC""",
            (session["user"],),
        )
    
    signature_details = c.fetchall()
    conn.close()
    
    return render_template("signature_details.html", 
                         signature_details=signature_details,
                         is_admin=session["role"] == "admin")


# ================= DOWNLOAD =================
@app.route("/download_signature/<filename>")
def download_signature(filename):
    return send_file(os.path.join(SIGNATURE_FOLDER, filename), as_attachment=True)


@app.route("/download_public_key/<filename>")
def download_public_key(filename):
    return send_file(os.path.join(PUBLIC_KEY_FOLDER, filename), as_attachment=True)


@app.route("/download_signed_doc/<filename>")
def download_signed_doc(filename):
    return send_file(os.path.join(UPLOAD_FOLDER, filename), as_attachment=True)


# ================= ADMIN =================
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username == "admin" and password == "admin123":
            session["admin_logged_in"] = True
            return redirect("/admin")
        else:
            return render_template("admin_login.html", error="Invalid admin credentials")

    return render_template("admin_login.html")

@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_logged_in", None)
    return redirect("/admin/login")

@app.route("/admin")
def admin():
    if not session.get("admin_logged_in"):
        return redirect("/admin/login")

    conn = get_db()
    c = conn.cursor()

    # Table 1: Registration (All columns including hash)
    registration_data = c.execute(
        "SELECT id, name, username, contact, registered_at, password_hash FROM registration ORDER BY id DESC"
    ).fetchall()

    # Table 2: Login (All columns)
    login_data = c.execute(
        "SELECT id, user_id, username, password_hash, role FROM login ORDER BY id DESC"
    ).fetchall()

    # Table 3: History Log (All columns)
    history_logs = c.execute(
        "SELECT id, username, document_name, document_status, logged_at FROM history_log ORDER BY id DESC"
    ).fetchall()

    conn.close()

    return render_template(
        "admin.html", 
        registration_data=registration_data, 
        login_data=login_data, 
        history_logs=history_logs
    )


# ================= RUN =================
if __name__ == "__main__":
    app.run(debug=True)
