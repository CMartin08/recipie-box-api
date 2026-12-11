"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import sqlite3, os

from flask import Flask, g, jsonify, request

from werkzeug.security import generate_password_hash, check_password_hash

from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
import jwt

load_dotenv()
JWT_SECRET = os.getenv("JWT_SECRET")

DATABASE = "recipes.db"

app = Flask(__name__)

def hash_password(plain_password: str) -> str:
    return generate_password_hash(plain_password, method="pbkdf2:sha256")


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    return check_password_hash(stored_hash, candidate_password)

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
def create_recipe():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authorization header with Bearer token required"}), 401

    token = auth_header.split(" ", 1)[1]
        
    # 1) verify the token
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "token expired, please log in again"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    user_id = int(claims.get("sub"))  # 👈 make sure this is an int
    
    # 2) read and validate body
    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400
    
    # 3) DB work
    db = get_db()
    try:
        cur = db.execute(
            # 👇 add owner_id column
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                user_id,  # 👈 stamp owner here
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
        
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    return jsonify(recipe_to_dict(row)), 201

@app.put("/recipes/<int:recipe_id>")
def update_recipe(recipe_id):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authorization header with Bearer token required"}), 401

    token = auth_header.split(" ", 1)[1]

    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid or expired token"}), 401

    user_id = int(claims.get("sub"))
    role = claims.get("role")

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "JSON body required"}), 400

    db = get_db()

    # 1) Load recipe and check ownership
    cur = db.execute("SELECT owner_id FROM recipes WHERE id = ?", (recipe_id,))
    row = cur.fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    owner_id = row["owner_id"]  # or row[0], depending on your row_factory

    if owner_id != user_id and role != "admin":
        return jsonify({"error": "forbidden: you do not own this recipe"}), 403

    # 2) Perform the update
    try:
        db.execute(
            """
            UPDATE recipes
            SET title = COALESCE(?, title), 
                ingredients = COALESCE(?, ingredients),
                instructions = COALESCE(?, instructions),
                is_public = COALESCE(?, is_public)
            WHERE id = ?
            """,
            (
                data.get("title"),
                data.get("ingredients"),
                data.get("instructions"),
                1 if data.get("is_public") is True else 0 if data.get("is_public") is False else None,
                recipe_id,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409

    row = db.execute("SELECT * FROM recipes WHERE id = ?", (recipe_id,)).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    return jsonify(recipe_to_dict(row)), 200

@app.post("/register")
def register():
    data = request.get_json(silent=True)

    # 1. must have a JSON body
    if not data:
        return jsonify({"error": "JSON body with username and password is required"}), 400

    username = data.get("username")
    password = data.get("password")

    # 2. both fields must be non-empty strings
    if (
        not isinstance(username, str) or not username.strip()
        or not isinstance(password, str) or not password.strip()
    ):
        return jsonify({"error": "username and password are required"}), 400

    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, hash_password(password)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        # we'll tune this to 409 in the next step
        return jsonify({"error": "username already exists"}), 409

    return jsonify({"username": username}), 201


@app.post("/login")
def login():
    data = request.get_json()

    username = data.get("username") if data else None
    password = data.get("password") if data else None

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    # 1) get a database connection
    db = get_db()

    # 2) look up the user by username (parameterized!)
    user = db.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    # generic failure if user not found
    if user is None:
        return jsonify({"error": "Invalid credentials"}), 401

    # verify the password against stored hash
    if not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    # success: return authenticated identity
    user_id = user["id"]
    role = user["role"]

    payload = {
        "sub": str(user_id), #make sure user_id is the DB id
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=1)
    }

    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
    return jsonify({"token": token}), 200


@app.patch("/recipes/<int:recipe_id>")
def partial_update_recipe(recipe_id):
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400
    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400
    values.append(recipe_id)
    db = get_db()
    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
def delete_recipe(recipe_id):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authorization header with Bearer token required"}), 401

    token = auth_header.split(" ", 1)[1]

    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid or expired token"}), 401

    user_id = int(claims.get("sub"))
    role = claims.get("role")

    db = get_db()

    # 1) Load the recipe first
    cur = db.execute("SELECT owner_id FROM recipes WHERE id = ?", (recipe_id,))
    row = cur.fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    owner_id = row["owner_id"]  # or row[0], depending on your row_factory

    # 2) Check ownership
    if owner_id != user_id and role !="admin":
        return jsonify({"error": "forbidden: you do not own this recipe"}), 403

    # 3) Only now delete
    cur = db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    return "", 204

if __name__ == "__main__":
    # Temporary test of hashing utilities
    test_password = "secret123"
    stored_hash = hash_password(test_password)
    print("Test stored hash:", stored_hash)
    print("Correct password check:", verify_password(stored_hash, "secret123"))
    print("Wrong password check:", verify_password(stored_hash, "secret124"))

    app.run(debug=True)
