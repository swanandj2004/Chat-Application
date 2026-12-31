from sqlalchemy import Integer, String, Column, ForeignKey, Date
from sqlalchemy.orm import declarative_base 

Base = declarative_base()

class user(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String, unique=True, nullable=False) 
    email = Column(String, unique= True, nullable=False)
    password = Column(String, nullable=False) 