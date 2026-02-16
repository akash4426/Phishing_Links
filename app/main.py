from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware  # 1. Import this
from pydantic import BaseModel
import joblib
import pandas as pd
import os
from app.features import extract_model_features, extract_extra_features

app = FastAPI()

# 2. Enable CORS so your extension can talk to this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"], 
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str

artifacts = {}

@app.on_event("startup")
def load_artifacts():
    try:
        artifacts["model"] = joblib.load("models/phishing_model.pkl")
        artifacts["scaler"] = joblib.load("models/scaler.pkl")
        artifacts["features"] = joblib.load("models/features1.pkl")
        print("✅ Models loaded successfully.")
    except Exception as e:
        print(f"❌ Error loading models: {e}")

@app.get("/")
def home():
    return {"message": "Phishing Detection API is running!"}

@app.post("/predict")
def predict(request: URLRequest):
    if "model" not in artifacts:
        raise HTTPException(status_code=500, detail="Models not loaded")

    try:
        model_features = extract_model_features(request.url)
        extra_features = extract_extra_features(request.url)

        input_df = pd.DataFrame([model_features])
        input_df = input_df.reindex(columns=artifacts["features"], fill_value=0)
        
        input_scaled = artifacts["scaler"].transform(input_df)
        
        phishing_proba = artifacts["model"].predict_proba(input_scaled)[0][1]

        # Logic for UI colors (Safe, Suspicious, Phishing)
        status = "Safe" # Matching your UI request
        if phishing_proba > 0.7 or extra_features['suspicious_tld'] == 1:
            status = "Malicious"
            phishing_proba = max(phishing_proba, 1.0)
        elif phishing_proba > 0.4:
            status = "Suspicious"

        return {
            "url": request.url,
            "status": status,
            "confidence": float(phishing_proba)
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))