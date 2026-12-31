from pydantic import BaseModel 

class register(BaseModel):
    username: str 
    email: str 
    password: str 