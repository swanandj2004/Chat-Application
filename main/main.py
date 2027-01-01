from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import text 
from main.database.database import get_db, session, engine 
from pwdlib import PasswordHash 
from main.request.register import register
import smtplib
import os 
from pathlib import Path
from dotenv import load_dotenv
from email.message import EmailMessage
from main.request.login import login
from main.request.update import update  
import random

app = FastAPI()
password_hash = PasswordHash.recommended()

load_dotenv(Path(__file__).resolve().with_name(".env"))


@app.get("/home")
def homePage():
    return "Welcome to We-Chat, experience a fast and secure messaging"


@app.post("/user/register")
def register(user: register, db: session = Depends(get_db)):
    check_username_query = text("SELECT username FROM users WHERE username=:username") 
    username = db.execute(check_username_query, {"username": user.username}).first()
    if username is not None:
        raise HTTPException(status_code=409, detail="A user with this username already exists, please select a different username.")
    check_email_query = text("SELECT email FROM users WHERE email=:email")
    email = db.execute(check_email_query, {"email": user.email}).first()
    if email is not None:
        raise HTTPException(status_code=409, detail="A user with this email already exists, please select a different email.")
    password = password_hash.hash(user.password)
    insert_query = text("INSERT INTO users (username, email, password) VALUES (:username, :email, :password)")
    db.execute(insert_query, {"username": user.username, "email": user.email, "password": password})
    db.commit()
    message = EmailMessage()
    message["Subject"] = "User Registration"
    message["From"] = os.environ["SMTP_FROM"]
    message["To"] = user.email
    message.set_content("Your account is created successfully! Hope you'll continue with We-Chat ahead!")
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ["SMTP_PORT"])) as smtp:
        smtp.starttls()
        smtp.login(os.environ["SMTP_USERNAME"], os.environ["SMTP_PASSWORD"])
        smtp.send_message(message)
    return {"status": "success", "message": "account created"}

@app.post("/user/login") 
def login(user: login, db: session = Depends(get_db)):
    check_username_query = text("SELECT username FROM users WHERE username=:username")
    username = db.execute(check_username_query, {"username": user.username}).scalar()
    if username is None:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    retrieve_password_query = text("SELECT password FROM users WHERE username=:username")
    existing_password = db.execute(retrieve_password_query, {"username": user.username}).scalar()
    if existing_password is None or not password_hash.verify( user.password, existing_password):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    retrieve_email_query = text("SELECT email FROM users WHERE username=:username")
    email = db.execute(retrieve_email_query, {"username": username}).scalar()
    login_code = random.randint(0, 999999)
    message = EmailMessage()
    message['Subject'] = "Login Request"
    message['From'] = os.environ['SMTP_FROM']
    message['To'] = email
    message.set_content("Your one-time user verification code is: {login_code}")
    with smtplib.SMTP(os.environ['SMTP_HOST'], int(os.environ["SMTP_PORT"])) as smtp:
        smtp.starttls()
        smtp.login(os.environ["SMTP_USERNAME"], os.environ["SMTP_PASSWORD"])
        smtp.send_message(message)
    verificationCode = user.verificationCode
    if verificationCode != login_code:
        raise HTTPException(status_code=404, detail="user verification failed")
    return {"status": "success", "message": "login successful"}

@app.put("/user/update/{id}")
def updateUserDetails(user: update, db: session = Depends(get_db)):
    pass 