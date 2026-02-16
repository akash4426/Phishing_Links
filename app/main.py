from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import joblib
import pandas as pd
import os
from app.features import extract_model_features, extract_extra_features

app = FastAPI()

# Input format for the API
class URLRequest(BaseModel):
    url: str

# Global dictionary to hold loaded models
artifacts = {}

@app.on_event("startup")
def load_artifacts():
    try:
        # Load models from the 'models' directory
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
        # 1. Extract Features
        model_features = extract_model_features(request.url)
        extra_features = extract_extra_features(request.url)

        # 2. Prepare DataFrame
        input_df = pd.DataFrame([model_features])
        # Ensure columns match training data
        input_df = input_df.reindex(columns=artifacts["features"], fill_value=0)
        
        # 3. Scale Data
        input_scaled = artifacts["scaler"].transform(input_df)
        
        # 4. Predict
        phishing_proba = artifacts["model"].predict_proba(input_scaled)[0][1]

        # 5. Apply Logic
        status = "Legitimate"
        if phishing_proba > 0.7:
            status = "Phishing"
        elif phishing_proba > 0.4:
            status = "Suspicious"
            
        # Specific Rules override
        if extra_features['suspicious_tld'] == 1:
            status = "Phishing"
            phishing_proba = 1.0

        return {
            "url": request.url,
            "status": status,
            "confidence": float(phishing_proba)
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))