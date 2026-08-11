from pydantic import BaseModel, Field
from typing import Optional

class ScanURLRequest(BaseModel):
    url: str = Field(..., description="The raw URL string to evaluate for phishing indicators.")

class ScanEmailRequest(BaseModel):
    email: str = Field(..., description="The raw email text body to analyze with NLP.")

class ScanCombinedRequest(BaseModel):
    url: Optional[str] = Field(None, description="An optional URL to analyze.")
    email: Optional[str] = Field(None, description="An optional raw email text body to analyze.")
