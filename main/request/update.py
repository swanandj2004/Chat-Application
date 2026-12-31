from pydantic import BaseModel

class update(BaseModel):    
    username: str 
    email: str 
    password: str