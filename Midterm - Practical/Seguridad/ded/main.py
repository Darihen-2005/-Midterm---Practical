import os
import bcrypt
import hashlib
from fastapi import FastAPI, HTTPException
from sqlmodel import SQLModel, Field, create_engine, Session, select
from dotenv import load_dotenv

load_dotenv()
PEPPER = os.getenv("SECRET_PEPPER", "ClaveSegura2026") 
class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    password: str 

sqlite_url = "sqlite:///database.db"
engine = create_engine(sqlite_url, connect_args={"check_same_thread": False})

app = FastAPI()

@app.on_event("startup")
def on_startup():
    SQLModel.metadata.create_all(engine)

def get_password_hash(password: str) -> str:

    sha256_hash = hashlib.sha256((password + PEPPER).encode('utf-8')).hexdigest()
    
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(sha256_hash.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    sha256_hash = hashlib.sha256((plain_password + PEPPER).encode('utf-8')).hexdigest()
    return bcrypt.checkpw(sha256_hash.encode('utf-8'), hashed_password.encode('utf-8'))

@app.post("/register")
def register(user_data: User):
    with Session(engine) as session:
        statement = select(User).where(User.username == user_data.username)
        if session.exec(statement).first():
            raise HTTPException(status_code=400, detail="El usuario ya existe")
        
        hashed_pw = get_password_hash(user_data.password)
        new_user = User(username=user_data.username, password=hashed_pw)
        
        session.add(new_user)
        session.commit()
        return {"status": "success", "message": "Usuario creado correctamente"}

@app.post("/login")
def login(user_data: User):
    with Session(engine) as session:
        statement = select(User).where(User.username == user_data.username)
        user_db = session.exec(statement).first()
        
        if not user_db or not verify_password(user_data.password, user_db.password):
            raise HTTPException(status_code=401, detail="Credenciales incorrectas")
        
        return {"status": "success", "message": f"Bienvenido {user_db.username}"}