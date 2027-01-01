from pydantic import BaseModel

class updateEmail(BaseModel):
    email: str 
    verificationCode: int