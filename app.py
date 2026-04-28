import os
import secrets
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBasic, HTTPBasicCredentials, HTTPBearer
from passlib.context import CryptContext
from pydantic import BaseModel, Field


BASE_DIR = Path(__file__).resolve().parent
basic_security = HTTPBasic(auto_error=False)
bearer_security = HTTPBearer(auto_error=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
rate_limit_state: dict[str, list[datetime]] = defaultdict(list)


class UserBase(BaseModel):
    username: str = Field(..., min_length=1)


class UserCreate(UserBase):
    password: str = Field(..., min_length=1)
    role: str = Field(default="user")


class UserInDB(UserBase):
    hashed_password: str
    role: str


class TodoCreate(BaseModel):
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)


class TodoUpdate(TodoCreate):
    completed: bool


class TodoOut(TodoCreate):
    id: int
    completed: bool


@dataclass
class Settings:
    mode: str
    docs_user: str
    docs_password: str
    jwt_secret: str
    jwt_exp_minutes: int
    database_path: Path


def load_settings() -> Settings:
    mode = os.getenv("MODE", "DEV").upper()
    if mode not in {"DEV", "PROD"}:
        raise RuntimeError("MODE must be either DEV or PROD")

    database_path = Path(os.getenv("DATABASE_PATH", BASE_DIR / "app.db"))
    return Settings(
        mode=mode,
        docs_user=os.getenv("DOCS_USER", "valid_user"),
        docs_password=os.getenv("DOCS_PASSWORD", "valid_password"),
        jwt_secret=os.getenv("JWT_SECRET", "change-me"),
        jwt_exp_minutes=int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30")),
        database_path=database_path,
    )


def get_db_connection(settings: Settings) -> sqlite3.Connection:
    connection = sqlite3.connect(settings.database_path)
    connection.row_factory = sqlite3.Row
    return connection


def init_db(settings: Settings) -> None:
    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    with get_db_connection(settings) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS todos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        connection.commit()


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def fetch_user_by_username(connection: sqlite3.Connection, username: str) -> UserInDB | None:
    rows = connection.execute("SELECT username, password, role FROM users").fetchall()
    for row in rows:
        if secrets.compare_digest(row["username"], username):
            return UserInDB(
                username=row["username"],
                hashed_password=row["password"],
                role=row["role"],
            )
    return None


def create_access_token(settings: Settings, username: str, role: str) -> str:
    expire_at = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_exp_minutes)
    payload = {"sub": username, "role": role, "exp": expire_at}
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_token(settings: Settings, token: str) -> dict:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="Token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc


def make_rate_limiter(key: str, limit: int, seconds: int) -> Callable[[Request], None]:
    def dependency(request: Request) -> None:
        now = datetime.now(timezone.utc)
        bucket = rate_limit_state[f"{key}:{request.client.host if request.client else 'unknown'}"]
        window_start = now - timedelta(seconds=seconds)
        bucket[:] = [entry for entry in bucket if entry > window_start]
        if len(bucket) >= limit:
            raise HTTPException(status_code=429, detail="Too many requests")
        bucket.append(now)

    return dependency


def create_app() -> FastAPI:
    settings = load_settings()
    init_db(settings)

    app = FastAPI(
        title="Control Work #3 API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings

    def docs_unauthorized() -> HTTPException:
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Basic"},
        )

    def get_settings() -> Settings:
        return app.state.settings

    def auth_user(
        credentials: HTTPBasicCredentials | None = Depends(basic_security),
        current_settings: Settings = Depends(get_settings),
    ) -> UserInDB:
        if credentials is None:
            raise docs_unauthorized()

        with get_db_connection(current_settings) as connection:
            user = fetch_user_by_username(connection, credentials.username)

        if user is None or not verify_password(credentials.password, user.hashed_password):
            raise docs_unauthorized()

        return user

    def auth_docs_user(
        credentials: HTTPBasicCredentials | None = Depends(basic_security),
        current_settings: Settings = Depends(get_settings),
    ) -> str:
        if credentials is None:
            raise docs_unauthorized()

        username_ok = secrets.compare_digest(credentials.username, current_settings.docs_user)
        password_ok = secrets.compare_digest(credentials.password, current_settings.docs_password)
        if not (username_ok and password_ok):
            raise docs_unauthorized()
        return credentials.username

    def get_current_jwt_user(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_security),
        current_settings: Settings = Depends(get_settings),
    ) -> UserInDB:
        if credentials is None:
            raise HTTPException(status_code=401, detail="Missing bearer token")

        payload = decode_access_token(current_settings, credentials.credentials)
        username = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid token payload")

        with get_db_connection(current_settings) as connection:
            user = fetch_user_by_username(connection, username)

        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        return user

    def require_roles(*allowed_roles: str) -> Callable[[UserInDB], UserInDB]:
        def dependency(current_user: UserInDB = Depends(get_current_jwt_user)) -> UserInDB:
            if current_user.role not in allowed_roles:
                raise HTTPException(status_code=403, detail="Forbidden for this role")
            return current_user

        return dependency

    if settings.mode == "DEV":
        @app.get("/openapi.json", include_in_schema=False)
        def openapi_endpoint(_: str = Depends(auth_docs_user)) -> JSONResponse:
            return JSONResponse(app.openapi())

        @app.get("/docs", include_in_schema=False)
        def docs_endpoint(_: str = Depends(auth_docs_user)) -> Response:
            return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} docs")

    @app.post("/register", status_code=201, dependencies=[Depends(make_rate_limiter("register", 1, 60))])
    def register_user(payload: UserCreate, current_settings: Settings = Depends(get_settings)) -> dict:
        role = payload.role.lower()
        if role not in {"admin", "user", "guest"}:
            raise HTTPException(status_code=400, detail="Role must be admin, user, or guest")

        with get_db_connection(current_settings) as connection:
            existing_user = fetch_user_by_username(connection, payload.username)
            if existing_user is not None:
                raise HTTPException(status_code=409, detail="User already exists")

            connection.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (payload.username, hash_password(payload.password), role),
            )
            connection.commit()

        return {"message": "New user created"}

    @app.get("/login")
    def login_basic(current_user: UserInDB = Depends(auth_user)) -> dict:
        return {
            "message": f"Welcome, {current_user.username}!",
            "secret": "You got my secret, welcome",
        }

    @app.post("/login", dependencies=[Depends(make_rate_limiter("jwt-login", 5, 60))])
    def login_jwt(payload: UserCreate, current_settings: Settings = Depends(get_settings)) -> dict:
        with get_db_connection(current_settings) as connection:
            user = fetch_user_by_username(connection, payload.username)

        if user is None:
            raise HTTPException(status_code=404, detail="User not found")

        if not verify_password(payload.password, user.hashed_password):
            raise HTTPException(status_code=401, detail="Authorization failed")

        token = create_access_token(current_settings, user.username, user.role)
        return {"access_token": token, "token_type": "bearer"}

    @app.get("/protected_resource")
    def protected_resource(_: UserInDB = Depends(require_roles("admin", "user"))) -> dict:
        return {"message": "Access granted"}

    @app.get("/admin/dashboard")
    def admin_dashboard(_: UserInDB = Depends(require_roles("admin"))) -> dict:
        return {"message": "Admin access granted"}

    @app.get("/user/dashboard")
    def user_dashboard(_: UserInDB = Depends(require_roles("admin", "user"))) -> dict:
        return {"message": "User access granted"}

    @app.get("/guest/welcome")
    def guest_dashboard(_: UserInDB = Depends(require_roles("admin", "user", "guest"))) -> dict:
        return {"message": "Guest access granted"}

    @app.post("/todos", response_model=TodoOut, status_code=201)
    def create_todo(payload: TodoCreate, current_settings: Settings = Depends(get_settings)) -> TodoOut:
        with get_db_connection(current_settings) as connection:
            cursor = connection.execute(
                "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
                (payload.title, payload.description, 0),
            )
            connection.commit()
            todo_id = cursor.lastrowid

            row = connection.execute(
                "SELECT id, title, description, completed FROM todos WHERE id = ?",
                (todo_id,),
            ).fetchone()

        return TodoOut(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            completed=bool(row["completed"]),
        )

    @app.get("/todos/{todo_id}", response_model=TodoOut)
    def read_todo(todo_id: int, current_settings: Settings = Depends(get_settings)) -> TodoOut:
        with get_db_connection(current_settings) as connection:
            row = connection.execute(
                "SELECT id, title, description, completed FROM todos WHERE id = ?",
                (todo_id,),
            ).fetchone()

        if row is None:
            raise HTTPException(status_code=404, detail="Todo not found")

        return TodoOut(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            completed=bool(row["completed"]),
        )

    @app.put("/todos/{todo_id}", response_model=TodoOut)
    def update_todo(todo_id: int, payload: TodoUpdate, current_settings: Settings = Depends(get_settings)) -> TodoOut:
        with get_db_connection(current_settings) as connection:
            existing = connection.execute("SELECT id FROM todos WHERE id = ?", (todo_id,)).fetchone()
            if existing is None:
                raise HTTPException(status_code=404, detail="Todo not found")

            connection.execute(
                "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
                (payload.title, payload.description, int(payload.completed), todo_id),
            )
            connection.commit()
            row = connection.execute(
                "SELECT id, title, description, completed FROM todos WHERE id = ?",
                (todo_id,),
            ).fetchone()

        return TodoOut(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            completed=bool(row["completed"]),
        )

    @app.delete("/todos/{todo_id}")
    def delete_todo(todo_id: int, current_settings: Settings = Depends(get_settings)) -> dict:
        with get_db_connection(current_settings) as connection:
            cursor = connection.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
            connection.commit()

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Todo not found")

        return {"message": "Todo deleted successfully"}

    return app


app = create_app()
