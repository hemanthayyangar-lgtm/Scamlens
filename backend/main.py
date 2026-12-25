
import os
import io
import re
import ipaddress
import sqlite3
import json
import logging
import pytesseract
import httpx
from dotenv import load_dotenv

from datetime import datetime, timezone
from urllib.parse import urlsplit, quote
from typing import List

from PIL import (
    Image,
    ImageEnhance,
    ImageFilter,
    ImageOps,
    UnidentifiedImageError,
)
from fastapi import FastAPI, HTTPException, UploadFile, File, Query, Header, Depends
from pydantic import BaseModel, Field


# ==========================================
# LOGGING
# ==========================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


# ==========================================
# PATHS AND CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)

load_dotenv(os.path.join(PROJECT_ROOT, ".env"))

SUPABASE_URL = os.getenv("VITE_SUPABASE_URL")
SUPABASE_KEY = os.getenv("VITE_SUPABASE_PUBLISHABLE_KEY")


def get_current_user(
    authorization: str = Header(..., alias="Authorization")
):
    if not SUPABASE_URL or not SUPABASE_KEY:
        raise HTTPException(
            status_code=500,
            detail="Supabase configuration is missing."
        )

    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token."
        )

    access_token = authorization.split(" ", 1)[1].strip()

    if not access_token:
        raise HTTPException(
            status_code=401,
            detail="Authentication token is missing."
        )

    try:
        response = httpx.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={
                "apikey": SUPABASE_KEY,
                "Authorization": f"Bearer {access_token}",
            },
            timeout=10.0,
        )

        if response.status_code != 200:
            raise HTTPException(
                status_code=401,
                detail="Your session is invalid or expired."
            )

        user = response.json()

        if not user.get("id"):
            raise HTTPException(
                status_code=401,
                detail="Unable to identify visitor."
            )

        return {
            "user_id": user["id"],
            "access_token": access_token,
        }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Unable to verify visitor authentication."
        )


def supabase_request(method: str, endpoint: str, user: dict, **kwargs):
    if not SUPABASE_URL or not SUPABASE_KEY:
        raise HTTPException(
            status_code=500,
            detail="Supabase configuration is missing."
        )

    headers = {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {user['access_token']}",
        "Content-Type": "application/json",
    }

    extra_headers = kwargs.pop("extra_headers", {})
    headers.update(extra_headers)

    try:
        response = httpx.request(
            method,
            f"{SUPABASE_URL}/rest/v1/{endpoint}",
            headers=headers,
            timeout=20.0,
            **kwargs,
        )

        if response.status_code >= 400:
            logging.error(
                "Supabase request failed: %s %s",
                response.status_code,
                response.text[:500],
            )

            raise HTTPException(
                status_code=502,
                detail="Unable to access scan history."
            )

        return response

    except httpx.RequestError:
        logging.exception("Supabase connection failed")

        raise HTTPException(
            status_code=503,
            detail="Unable to connect to scan history database."
        )


DATABASE_PATH = os.path.join(BASE_DIR, "scamlens.db")

TESSDATA_DIR = os.path.join(BASE_DIR, "tessdata")

pytesseract.pytesseract.tesseract_cmd = os.getenv(
    "TESSERACT_CMD",
    r"C:\Program Files\Tesseract-OCR\tesseract.exe"
)

OCR_LANGUAGES = "eng+tel+hin"

MAX_IMAGE_SIZE = 8 * 1024 * 1024


# ==========================================
# SQLITE DATABASE
# ==========================================

def get_db_connection():

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    connection = get_db_connection()

    try:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                summary TEXT NOT NULL,
                evidence TEXT NOT NULL,
                recommendations TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
                # Safely migrate existing databases without deleting old records.
        columns = [
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(scan_history)"
            ).fetchall()
        ]

        if "user_id" not in columns:
            connection.execute(
                "ALTER TABLE scan_history ADD COLUMN user_id TEXT"
            )

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_history_user_created
            ON scan_history(user_id, created_at)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scan_history_created_at
            ON scan_history(created_at)
        """)

        connection.commit()

    finally:

        connection.close()



def save_scan_history(scan_type: str, result: dict, user: dict):
    """
    Save analysis results to Supabase.
    Original messages, URLs, uploaded images and OCR text
    are deliberately not stored.
    """

    payload = {
        "user_id": user["user_id"],
        "scan_type": scan_type,
        "score": result["score"],
        "risk_level": result["risk_level"],
        "summary": result["summary"],
        "evidence": result.get("evidence", []),
        "recommendations": result.get("recommendations", []),
    }

    supabase_request(
        "POST",
        "scan_history",
        user,
        params={"select": "id"},
        json=payload,
    )


def format_history_record(record):
    evidence = record.get("evidence", [])
    recommendations = record.get("recommendations", [])

    if isinstance(evidence, str):
        evidence = json.loads(evidence)

    if isinstance(recommendations, str):
        recommendations = json.loads(recommendations)

    return {
        "id": record["id"],
        "scan_type": record["scan_type"],
        "score": record["score"],
        "risk_level": record["risk_level"],
        "summary": record["summary"],
        "evidence": evidence,
        "recommendations": recommendations,
        "created_at": record["created_at"]
    }


# ==========================================
# FASTAPI APPLICATION
# ==========================================

app = FastAPI(
    title="ScamLens API",
    description=(
        "Multilingual scam, phishing, fake job and "
        "impersonation message analysis."
    ),
    version="1.5.0"
)

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
        "http://localhost:5176",
        "http://127.0.0.1:5176",
        "https://hemanthayyangar-lgtm.github.io",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup_event():

    if os.getenv("VERCEL") != "1":
        initialize_database()
        logging.info("ScamLens local database initialized.")
    else:
        logging.info("Using Supabase for scan history.")


# ==========================================
# REQUEST AND RESPONSE MODELS
# ==========================================

class ImageScanRequest(BaseModel):
    storage_path: str
    filename: str
    content_type: str

class MessageRequest(BaseModel):

    message: str = Field(
        min_length=1,
        max_length=10000
    )


class URLRequest(BaseModel):

    url: str = Field(
        min_length=1,
        max_length=2048
    )

class QRTextRequest(BaseModel):
    content: str = Field(
        min_length=1,
        max_length=10000
    )


class Evidence(BaseModel):

    indicator: str
    explanation: str
    points: int


class MessageAnalysis(BaseModel):

    success: bool
    score: int
    risk_level: str
    summary: str
    evidence: List[Evidence]
    recommendations: List[str]
    detected_urls: List[str]


# ==========================================
# MULTILINGUAL MESSAGE SCANNER RULES
# ==========================================

RULES = [

    {
        "name": "Sensitive information request",
        "points": 25,
        "explanation": (
            "The message appears to request an OTP, password, "
            "PIN, CVV or other sensitive information. "
            "Legitimate organisations should not ask you to share "
            "these confidential details."
        ),
        "patterns": [
            r"\botp\b",
            r"\bone time password\b",
            r"\bshare your password\b",
            r"\benter your password\b",
            r"\bcard pin\b",
            r"\bupi pin\b",
            r"\bcvv\b",
            r"\bverification code\b",
            r"\bshare your pin\b",
            r"\bshare the code\b",
            r"ఓటీపీ",
            r"పాస్‌వర్డ్",
            r"పాస్వర్డ్",
            r"పిన్",
            r"సివివి",
            r"ధృవీకరణ కోడ్",
            r"కోడ్ పంప",
            r"మీ ఓటీపీ",
            r"पासवर्ड",
            r"ओटीपी",
            r"पिन",
            r"सीवीवी",
            r"सत्यापन कोड",
            r"कोड साझा",
            r"ओटीपी भेज",
        ],
    },

    {
        "name": "Urgency or threat",
        "points": 15,
        "explanation": (
            "The message uses urgency, warnings or threats "
            "to pressure the recipient into acting quickly."
        ),
        "patterns": [
            r"\bimmediately\b",
            r"\bact now\b",
            r"\bwithin \d+ hours?\b",
            r"\baccount will be blocked\b",
            r"\baccount will be(?:\s+\w+){0,2}\s+blocked\b",
            r"\baccount suspended\b",
            r"\bfinal warning\b",
            r"\burgent\b",
            r"\bexpire today\b",
            r"\blast chance\b",
            r"\blegal action\b",
            r"\bpolice will arrest\b",
            r"\bservice will be disconnected\b",
            r"వెంటనే",
            r"తక్షణమే",
            r"ఖాతా బ్లాక్",
            r"ఖాతా నిలిపివేయ",
            r"చివరి హెచ్చరిక",
            r"పోలీసులు అరెస్టు",
            r"సేవ నిలిపివేయ",
            r"तुरंत",
            r"खाता बंद",
            r"खाता ब्लॉक",
            r"अंतिम चेतावनी",
            r"पुलिस गिरफ्तार",
            r"कानूनी कार्रवाई",
            r"सेवा बंद",
        ],
    },

    {
        "name": "Money or advance payment request",
        "points": 20,
        "explanation": (
            "The message appears to request money, a transfer, "
            "a deposit or an advance payment. Unexpected payment "
            "requests should be independently verified."
        ),
        "patterns": [
            r"\bsend money\b",
            r"\bpay now\b",
            r"\badvance payment\b",
            r"\bprocessing fee\b",
            r"\bregistration fee\b",
            r"\btransfer money\b",
            r"\bpay a fee\b",
            r"\bsecurity deposit\b",
            r"\btraining fee\b",
            r"\bjoining fee\b",
            r"\bapplication fee\b",
            r"\bpayment required\b",
            r"\bdeposit money\b",
            r"డబ్బులు పంప",
            r"డబ్బులు చెల్లించ",
            r"ముందస్తు చెల్లింపు",
            r"ప్రాసెసింగ్ ఫీజు",
            r"నమోదు ఫీజు",
            r"సెక్యూరిటీ డిపాజిట్",
            r"జాయినింగ్ ఫీజు",
            r"శిక్షణ ఫీజు",
            r"పేమెంట్ చేయ",
            r"పంపండి",
            r"చెల్లించండి",
            r"पैसे भेज",
            r"पैसे जमा",
            r"अग्रिम भुगतान",
            r"प्रोसेसिंग फीस",
            r"रजिस्ट्रेशन फीस",
            r"सिक्योरिटी डिपॉजिट",
            r"जॉइनिंग फीस",
            r"ट्रेनिंग फीस",
            r"भुगतान करें",
        ],
    },

    {
        "name": "Suspicious job offer",
        "points": 20,
        "explanation": (
            "The message contains recruitment or income claims "
            "that may be associated with fake job offers."
        ),
        "patterns": [
            r"\bwork from home\b",
            r"\bno experience required\b",
            r"\bearn \d+",
            r"\bguaranteed income\b",
            r"\bjob offer\b",
            r"\bpart[- ]time job\b",
            r"\bselection confirmed\b",
            r"\bjoining fee\b",
            r"\bjob vacancy\b",
            r"\bwork online\b",
            r"\btyping job\b",
            r"\bdata entry job\b",
            r"\bearn money daily\b",
            r"\bdaily income\b",
            r"\bno interview\b",
            r"\bwithout interview\b",
            r"\bselected without interview\b",
            r"\bhigh salary\b",
            r"\binstant job\b",
            r"ఉద్యోగం",
            r"ఉద్యోగ అవకాశం",
            r"ఇంట్లో పని",
            r"నెల జీతం",
            r"రోజువారీ ఆదాయం",
            r"రోజుకు సంపాదించ",
            r"అనుభవం అవసరం లేదు",
            r"ఇంటర్వ్యూ లేకుండా",
            r"అధిక జీతం",
            r"డేటా ఎంట్రీ",
            r"ఉద్యోగ ఖాళీ",
            r"నెలకు సంపాదించ",
            r"రోజుకు",
            r"నెలకు",
            r"నౌकरी",
            r"नौकरी",
            r"घर बैठे",
            r"काम का अवसर",
            r"गारंटीड कमाई",
            r"जॉइनिंग फीस",
            r"बिना इंटरव्यू",
            r"बिना अनुभव",
            r"ज्यादा सैलरी",
            r"रोजाना कमाई",
            r"डाटा एंट्री",
            r"नौकरी का ऑफर",
        ],
    },

    {
        "name": "Recruitment fee or deposit warning",
        "points": 20,
        "explanation": (
            "The message connects a job or recruitment opportunity "
            "with an upfront fee, security deposit or payment. "
            "Verify the employer through independently obtained "
            "official contact details."
        ),
        "patterns": [
            r"\bpay.*(?:job|recruitment|joining|selection|interview)\b",
            r"\b(?:job|recruitment|joining|selection).*fee\b",
            r"\b(?:job|work).*security deposit\b",
            r"\bpay.*training fee\b",
            r"\bregistration.*job\b",
            r"\bjob.*registration fee\b",
            r"\binterview fee\b",
            r"\bappointment fee\b",
            r"ఉద్యోగం.*ఫీజు",
            r"ఉద్యోగ.*డబ్బులు",
            r"నియామక.*రుసుము",
            r"ఉద్యోగం.*డిపాజిట్",
            r"ఇంటర్వ్యూ.*ఫీజు",
            r"నమోదు.*ఉద్యోగం",
            r"ఉద్యోగం.*రిజిస్ట్రేషన్ ఫీజు",
            r"ఉద్యోగం పొందడానికి.*ఫీజు",
            r"नौकरी.*फीस",
            r"नौकरी.*पैसे",
            r"भर्ती.*शुल्क",
            r"जॉब.*डिपॉजिट",
            r"इंटरव्यू.*फीस",
            r"नौकरी.*रजिस्ट्रेशन",
        ],
    },

    {
        "name": "Unrealistic salary or guaranteed selection",
        "points": 15,
        "explanation": (
            "The message may promise unusually high income, "
            "guaranteed selection or employment without a normal "
            "recruitment process. These claims deserve verification."
        ),
        "patterns": [
            r"\bguaranteed selection\b",
            r"\b100% job guarantee\b",
            r"\bno interview required\b",
            r"\bearn \d+\s*(?:per day|daily|a day)\b",
            r"\bearn \d+\s*(?:per month|monthly|a month)\b",
            r"\bget rich quickly\b",
            r"\beasy money\b",
            r"\binstant earning\b",
            r"\bhigh salary.*no experience\b",
            r"\bselected immediately\b",
            r"ఖచ్చితమైన ఉద్యోగం",
            r"ఉద్యోగ హామీ",
            r"ఇంటర్వ్యూ అవసరం లేదు",
            r"రోజుకు.*సంపాదించ",
            r"నెలకు.*సంపాదించ",
            r"తక్షణ ఎంపిక",
            r"రోజుకు \d+",
            r"నెలకు \d+",
            r"गारंटीड नौकरी",
            r"पक्की नौकरी",
            r"बिना इंटरव्यू नौकरी",
            r"रोज.*कमाएं",
            r"महीने.*कमाएं",
            r"तुरंत चयन",
        ],
    },

    {
        "name": "Impersonation indicators",
        "points": 15,
        "explanation": (
            "The sender appears to claim to represent a bank, "
            "government department, police authority or service "
            "provider. Verify the sender independently."
        ),
        "patterns": [
            r"\bwe are from your bank\b",
            r"\bbank official\b",
            r"\bbank employee\b",
            r"\bcustomer care\b",
            r"\bgovernment officer\b",
            r"\baccount verification team\b",
            r"\bpolice department\b",
            r"\bincome tax department\b",
            r"\bgovernment department\b",
            r"\brbi official\b",
            r"\btelecom department\b",
            r"\bdelivery department\b",
            r"\bwe are calling from\b",
            r"\bwe represent your bank\b",
            r"బ్యాంక్ అధికారి",
            r"బ్యాంకు సిబ్బంది",
            r"కస్టమర్ కేర్",
            r"ప్రభుత్వ అధికారి",
            r"పోలీస్ శాఖ",
            r"బ్యాంకు నుండి",
            r"ఆదాయపు పన్ను శాఖ",
            r"ప్రభుత్వ శాఖ",
            r"బ్యాంకు ప్రతినిధి",
            r"बैंक अधिकारी",
            r"बैंक कर्मचारी",
            r"कस्टमर केयर",
            r"सरकारी अधिकारी",
            r"पुलिस विभाग",
            r"आयकर विभाग",
            r"सरकारी विभाग",
            r"बैंक प्रतिनिधि",
            r"बैंक से बोल रहे हैं",
        ],
    },

    {
        "name": "Suspicious KYC or account verification",
        "points": 20,
        "explanation": (
            "The message mentions KYC or account verification "
            "in a way that may be used to trick users into sharing "
            "sensitive information or visiting fake websites."
        ),
"patterns": [
    r"\bkyc update\b",
    r"\bcomplete your kyc\b",
    r"\bupdate your kyc\b",
    r"\bupdate your kyc details\b",
    r"\bkyc details\b",
    r"\bupdate.*kyc\b",
            r"\bverify your bank account\b",
            r"\baccount reactivation\b",
            r"\bupdate your bank details\b",
            r"\bpan card verification\b",
            r"\baadhaar verification\b",
            r"\baccount will be blocked.*kyc\b",
            r"కేవైసీ",
            r"కెవైసి",
            r"ఖాతా ధృవీకరణ",
            r"బ్యాంక్ ఖాతా నవీకరించ",
            r"ఆధార్ ధృవీకరణ",
            r"పాన్ కార్డ్ ధృవీకరణ",
            r"केवाईसी",
            r"केवायसी",
            r"खाता सत्यापन",
            r"बैंक खाता अपडेट",
            r"आधार सत्यापन",
            r"पैन कार्ड सत्यापन",
        ],
    },

    {
        "name": "Remote access or screen sharing request",
        "points": 25,
        "explanation": (
            "The message may ask the recipient to install remote "
            "access software, share their screen or allow someone "
            "to control their device."
        ),
        "patterns": [
            r"\binstall anydesk\b",
            r"\binstall teamviewer\b",
            r"\bdownload anydesk\b",
            r"\bdownload teamviewer\b",
            r"\bremote access\b",
            r"\bshare your screen\b",
            r"\bscreen sharing\b",
            r"\bgive me access to your phone\b",
            r"\ballow remote control\b",
            r"\binstall remote support\b",
            r"అనిడెస్క్",
            r"టీమ్ వ్యూయర్",
            r"స్క్రీన్ షేర్",
            r"స్క్రీన్ పంచుకో",
            r"రిమోట్ యాక్సెస్",
            r"ఫోన్ యాక్సెస్ ఇవ్వ",
            r"एनीडेस्क",
            r"टीमव्यूअर",
            r"स्क्रीन शेयर",
            r"रिमोट एक्सेस",
            r"फोन का एक्सेस दें",
            r"स्क्रीन साझा करें",
        ],
    },

    {
        "name": "Unexpected prize or lottery claim",
        "points": 15,
        "explanation": (
            "The message claims that the recipient has won a prize, "
            "lottery or reward unexpectedly. Such claims can be used "
            "to request fees or personal information."
        ),
        "patterns": [
            r"\byou have won\b",
            r"\byou are a winner\b",
            r"\bcongratulations.*prize\b",
            r"\blottery winner\b",
            r"\bclaim your reward\b",
            r"\bclaim your prize\b",
            r"\bfree gift\b",
            r"\blucky draw winner\b",
            r"బహుమతి గెలుచ",
            r"మీరు విజేత",
            r"లాటరీ గెలుచ",
            r"బహుమతి పొంద",
            r"ఉచిత బహుమతి",
            r"లక్కీ డ్రా",
            r"आपने इनाम जीता",
            r"आप विजेता हैं",
            r"लॉटरी जीती",
            r"इनाम प्राप्त",
            r"मुफ्त उपहार",
            r"लकी ड्रॉ",
        ],
    },

]


# ==========================================
# URL SCANNER CONFIGURATION
# ==========================================

URL_PATTERN = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\[\]{}\"']+"
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
}

URL_SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "banking",
    "password",
    "signin",
    "confirm",
    "wallet",
    "payment",
]

TRUSTED_SCHEMES = {"http", "https"}


# ==========================================
# COMMON RISK CLASSIFICATION
# ==========================================

def classify_risk(score: int):

    if score >= 70:
        return (
            "High",
            "Multiple suspicious indicators were found. "
            "Treat this message or URL with extreme caution."
        )

    if score >= 40:
        return (
            "Medium",
            "Several warning signs were found. "
            "Verify the sender and claims independently."
        )

    if score >= 15:
        return (
            "Low",
            "A possible warning sign was found. "
            "Be careful and verify the information."
        )

    return (
        "Low",
        "No strong warning signs were detected by the current rules. "
        "This does not prove the message or website is safe."
    )


# ==========================================
# URL ANALYSIS FUNCTION
# ==========================================

def analyze_url(url: str):

    evidence = []
    score = 0

    raw_url = url.strip()

    if not raw_url:
        raise ValueError("URL cannot be empty.")

    if any(char.isspace() for char in raw_url):
        raise ValueError("URL must not contain spaces.")

    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    try:
        parsed = urlsplit(raw_url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        parsed.port

    except ValueError:
        raise ValueError("Please enter a valid URL.")

    if scheme not in TRUSTED_SCHEMES:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not hostname:
        raise ValueError("Please enter a valid URL with a domain name.")

    hostname = hostname.lower().rstrip(".")

    if scheme == "http":

        score += 10

        evidence.append({
            "indicator": "Unencrypted HTTP connection",
            "explanation": (
                "This URL uses HTTP instead of HTTPS. "
                "Data sent over the connection may not be encrypted."
            ),
            "points": 10,
        })

    if hostname in SHORTENER_DOMAINS:

        score += 20

        evidence.append({
            "indicator": "URL shortener detected",
            "explanation": (
                "A shortened URL hides its final destination. "
                "Verify the destination independently."
            ),
            "points": 20,
        })

    try:
        ipaddress.ip_address(hostname)
        is_ip = True

    except ValueError:
        is_ip = False

    if is_ip:

        score += 20

        evidence.append({
            "indicator": "IP-address URL",
            "explanation": (
                "The URL uses an IP address instead of "
                "a normal domain name."
            ),
            "points": 20,
        })

    if "xn--" in hostname:

        score += 20

        evidence.append({
            "indicator": "Encoded domain name",
            "explanation": (
                "The domain contains an internationalized "
                "encoded label that deserves closer inspection."
            ),
            "points": 20,
        })

    if "@" in parsed.netloc:

        score += 25

        evidence.append({
            "indicator": "Misleading URL structure",
            "explanation": (
                "The URL contains an @ symbol in its authority "
                "section, which can make the displayed address misleading."
            ),
            "points": 25,
        })

    matching_keywords = [
        keyword
        for keyword in URL_SUSPICIOUS_KEYWORDS
        if keyword in parsed.path.lower()
    ]

    if matching_keywords:

        score += 10

        evidence.append({
            "indicator": "Sensitive-action keywords in URL path",
            "explanation": (
                "The URL path contains words commonly used in login, "
                "verification or payment-related pages: "
                + ", ".join(matching_keywords)
            ),
            "points": 10,
        })

    score = min(score, 100)

    risk_level, summary = classify_risk(score)

    recommendations = [
        "Do not enter passwords, OTPs, banking PINs or personal information on unverified websites.",
        "Check the domain name carefully before visiting.",
        "Use the organisation's official website or app instead of an unexpected link.",
        "HTTPS alone does not prove that a website is trustworthy.",
    ]

    if scheme == "http":

        recommendations.append(
            "Prefer the official HTTPS website. Avoid entering sensitive information on HTTP pages."
        )

    if not evidence:

        evidence.append({
            "indicator": "No matching suspicious rule",
            "explanation": (
                "The current rules did not identify a known suspicious URL "
                "pattern. New or sophisticated phishing links may still be missed."
            ),
            "points": 0,
        })

    return {
        "success": True,
        "url": raw_url,
        "score": score,
        "risk_level": risk_level,
        "summary": summary,
        "evidence": evidence,
        "recommendations": recommendations,
    }


# ==========================================
# MESSAGE URL EXTRACTION
# ==========================================

def extract_urls(message: str) -> List[str]:

    matches = URL_PATTERN.findall(message)

    cleaned_urls = [
        url.rstrip(".,!?;:)")
        for url in matches
    ]

    return list(dict.fromkeys(cleaned_urls))


# ==========================================
# INSPECT URLS INSIDE MESSAGES
# ==========================================

def inspect_urls(urls: List[str], evidence: list) -> int:

    points = 0

    for url in urls:

        raw_url = url.strip()

        if raw_url.lower().startswith("www."):
            raw_url = "https://" + raw_url

        try:
            parsed = urlsplit(raw_url)

            domain = parsed.hostname

            if not domain:
                continue

            domain = domain.lower().rstrip(".")

        except ValueError:
            continue

        if domain in SHORTENER_DOMAINS:

            points += 20

            evidence.append({
                "indicator": "URL shortener detected",
                "explanation": (
                    "A shortened URL hides the final destination. "
                    "Verify it independently before visiting."
                ),
                "points": 20,
            })

        else:

            try:
                ipaddress.ip_address(domain)
                is_ip = True

            except ValueError:
                is_ip = False

            if is_ip:

                points += 20

                evidence.append({
                    "indicator": "IP-address URL",
                    "explanation": (
                        "The link uses an IP address instead of "
                        "a normal domain name."
                    ),
                    "points": 20,
                })

            elif "xn--" in domain:

                points += 20

                evidence.append({
                    "indicator": "Encoded domain name",
                    "explanation": (
                        "The domain contains an encoded internationalized "
                        "label that deserves closer inspection."
                    ),
                    "points": 20,
                })

        if "@" in parsed.netloc:

            points += 25

            evidence.append({
                "indicator": "Misleading URL structure",
                "explanation": (
                    "The URL contains an @ symbol in its authority section."
                ),
                "points": 25,
            })

    if urls:

        evidence.append({
            "indicator": "Link included",
            "explanation": (
                "The message contains a web link. "
                "Its destination has not been opened or verified."
            ),
            "points": 0,
        })

    return points


# ==========================================
# MESSAGE ANALYSIS ENGINE
# ==========================================


def is_safety_awareness_message(message: str):
    """
    Identify clear warnings that tell users not to share
    sensitive information.
    """

    warning_patterns = [
        # English
        r"\bnever share\b",
        r"\bdo not share\b",
        r"\bdon't share\b",
        r"\bdont share\b",
        r"\bnever disclose\b",
        r"\bdo not disclose\b",
        r"\bavoid sharing\b",

        # Telugu
        r"పంచుకోకండి",
        r"పంచుకోవద్దు",
        r"ఇవ్వకండి",
        r"పంపకండి",

        # Hindi
        r"कभी साझा न करें",
        r"साझा न करें",
        r"शेयर न करें",
        r"मत साझा करें",
        r"मत शेयर करें",
        r"न भेजें",
        r"मत भेजें",
    ]

    return any(
        re.search(pattern, message, re.IGNORECASE)
        for pattern in warning_patterns
    )


def analyze_message_text(message: str):

    evidence = []
    score = 0

    for rule in RULES:


        matched = any(
            re.search(
                pattern,
                message,
                re.IGNORECASE
            )
            for pattern in rule["patterns"]
        )

        if (
            rule["name"] == "Sensitive information request"
            and is_safety_awareness_message(message)
        ):
            matched = False


        if matched:

            score += rule["points"]

            evidence.append({
                "indicator": rule["name"],
                "explanation": rule["explanation"],
                "points": rule["points"],
            })

    detected_urls = extract_urls(message)

    score += inspect_urls(
        detected_urls,
        evidence
    )

    score = min(score, 100)

    risk_level, summary = classify_risk(score)

    recommendations = [
        "Never share OTPs, passwords, UPI PINs or card details.",
        "Verify unexpected requests using independently obtained official contact details.",
        "Do not pay advance fees for unexpected job offers or prizes.",
        "Do not install remote-access applications at the request of an unknown caller.",
        "Do not trust a message only because it uses an organisation's name or logo.",
    ]

    if detected_urls:

        recommendations.append(
            "Do not open unexpected links directly. Check the domain independently."
        )

    if any(
        item["indicator"] in [
            "Suspicious job offer",
            "Recruitment fee or deposit warning"
        ]
        for item in evidence
    ):

        recommendations.append(
            "Verify job vacancies through the employer's official careers website. "
            "Be cautious of recruitment fees and security deposits."
        )

    if any(
        item["indicator"] in [
            "Impersonation indicators",
            "Suspicious KYC or account verification"
        ]
        for item in evidence
    ):

        recommendations.append(
            "Contact the bank or organisation through its official website, "
            "app or verified phone number."
        )

    if not evidence:

        evidence.append({
            "indicator": "No matching rule found",
            "explanation": (
                "The current rule set did not identify a known warning "
                "pattern. New or sophisticated scams may still be missed."
            ),
            "points": 0,
        })

    return {
        "success": True,
        "score": score,
        "risk_level": risk_level,
        "summary": summary,
        "evidence": evidence,
        "recommendations": recommendations,
        "detected_urls": detected_urls,
    }


# ==========================================
# HOME AND HEALTH ENDPOINTS
# ==========================================

@app.get("/")
def home():

    return {
        "message": "ScamLens API is running",
        "status": "active",
        "version": "1.5.0",
    }


@app.get("/health")
def health():

    return {
        "status": "healthy",
        "version": "1.5.0",
    }


# ==========================================
# MESSAGE SCANNER ENDPOINT
# ==========================================

@app.post(
    "/api/scan/message",
    response_model=MessageAnalysis
)
def scan_message(
    request: MessageRequest,
    user: dict = Depends(get_current_user)
):

    message = request.message.strip()

    if not message:

        raise HTTPException(
            status_code=400,
            detail="Please enter a message to analyze."
        )

    result = analyze_message_text(message)

    try:

        save_scan_history("message", result, user)

    except sqlite3.Error:

        logging.exception("Message history saving failed")

        raise HTTPException(
            status_code=500,
            detail="Scan completed, but history could not be saved."
        )

    return result


# ==========================================
# URL SCANNER ENDPOINT
# ==========================================

@app.post("/api/scan/url")
def scan_url(
    request: URLRequest,
    user: dict = Depends(get_current_user),
    scan_type: str = Header(default="url", alias="X-Scan-Type")
):
    try:
        result = analyze_url(request.url)

        if scan_type not in ("url", "qr"):
            raise HTTPException(
                status_code=400,
                detail="Invalid scan type."
            )

        save_scan_history(scan_type, result, user)

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except sqlite3.Error:
        logging.exception("URL history saving failed")
        raise HTTPException(
            status_code=500,
            detail="URL analysis completed, but history could not be saved."
        )

@app.post("/api/scan/qr-text")
def scan_qr_text(
    request: QRTextRequest,
    user: dict = Depends(get_current_user)
):
    result = {
        "score": 0,
        "risk_level": "Not Assessed",
        "summary": (
            "The QR code contains non-URL content. "
            "Its safety has not been assessed."
        ),
        "evidence": [],
        "recommendations": [
            "Do not share passwords, OTPs or banking PINs.",
            "Verify unexpected payment instructions independently.",
            "Do not follow unverified payment or login instructions."
        ]
    }

    try:
        save_scan_history("qr", result, user)

    except sqlite3.Error:
        logging.exception("QR history saving failed")

        raise HTTPException(
            status_code=500,
            detail="QR history could not be saved."
        )

    return {
        "success": True,
        **result
    }


# ==========================================
# OCR HELPER
# ==========================================



def perform_ocr(image):
    """
    Multilingual OCR with preprocessing, language-aware scoring,
    and improved text selection.
    """

    if not os.path.isfile(
        pytesseract.pytesseract.tesseract_cmd
    ):
        raise RuntimeError("Tesseract executable was not found.")

    if not os.path.isdir(TESSDATA_DIR):
        raise RuntimeError(
            f"Tessdata directory not found: {TESSDATA_DIR}"
        )

    for language in ["eng", "tel", "hin"]:
        language_file = os.path.join(
            TESSDATA_DIR,
            f"{language}.traineddata"
        )

        if not os.path.isfile(language_file):
            raise RuntimeError(
                f"Missing OCR language file: {language_file}"
            )

    # Prepare the image.
    processed = ImageOps.grayscale(image)

    width, height = processed.size

    if width < 1800:
        scale = min(3, 1800 / max(width, 1))
        processed = processed.resize(
            (int(width * scale), int(height * scale)),
            Image.Resampling.LANCZOS
        )

    processed = ImageOps.autocontrast(processed)
    processed = ImageEnhance.Contrast(processed).enhance(1.5)
    processed = ImageEnhance.Sharpness(processed).enhance(1.5)

    thresholded = processed.point(
        lambda pixel: 255 if pixel > 170 else 0
    )

    image_versions = [
        processed,
        thresholded,
        ImageOps.autocontrast(ImageOps.grayscale(image)).resize(
            processed.size,
            Image.Resampling.LANCZOS
        )
    ]

    language_options = [
        "eng",
        "tel",
        "hin",
        "eng+tel+hin"
    ]

    best_text = ""
    best_score = -1

    for candidate_image in image_versions:
        for language in language_options:
            for page_mode in [6, 11]:

                config = (
                    f'--tessdata-dir {TESSDATA_DIR} '
                    f'--oem 1 --psm {page_mode}'
                )

                try:
                    data = pytesseract.image_to_data(
                        candidate_image,
                        lang=language,
                        config=config,
                        output_type=pytesseract.Output.DICT,
                        timeout=60
                    )

                    lines = {}
                    confidences = []
                    words = []

                    for i, word in enumerate(data["text"]):
                        word = word.strip()

                        try:
                            confidence = float(data["conf"][i])
                        except (TypeError, ValueError):
                            continue

                        if not word or confidence < 0:
                            continue

                        line_key = (
                            data["block_num"][i],
                            data["par_num"][i],
                            data["line_num"][i]
                        )

                        lines.setdefault(line_key, []).append(word)
                        words.append(word)
                        confidences.append(confidence)

                    if not words:
                        continue

                    text = "\n".join(
                        " ".join(line_words)
                        for line_words in lines.values()
                    ).strip()

                    if not text:
                        continue

                    # Measure recognized language script.
                    letters = [
                        char for char in text
                        if char.isalpha()
                    ]

                    if not letters:
                        continue

                    latin = sum(
                        "\u0041" <= char <= "\u007a"
                        for char in letters
                    )

                    telugu = sum(
                        "\u0c00" <= char <= "\u0c7f"
                        for char in letters
                    )

                    devanagari = sum(
                        "\u0900" <= char <= "\u097f"
                        for char in letters
                    )

                    total_letters = len(letters)

                    if language == "eng":
                        script_ratio = latin / total_letters
                    elif language == "tel":
                        script_ratio = telugu / total_letters
                    elif language == "hin":
                        script_ratio = devanagari / total_letters
                    else:
                        script_ratio = (
                            latin + telugu + devanagari
                        ) / total_letters

                    average_confidence = (
                        sum(confidences) / len(confidences)
                    )

                    # Reward confidence and language consistency.
                    score = (
                        average_confidence * 0.7
                        + script_ratio * 40
                        + min(len(words), 30) * 0.3
                    )

                    if score > best_score:
                        best_score = score
                        best_text = text

                except Exception:
                    logging.exception(
                        "OCR attempt failed for language %s",
                        language
                    )

    if not best_text.strip():
        raise RuntimeError(
            "Unable to extract readable text from this image."
        )

    logging.info(
        "OCR completed. Selected result with score %.2f",
        best_score
    )

    return best_text


# ==========================================
# IMAGE SCANNER WITH MULTILINGUAL OCR
# ==========================================

@app.post("/api/scan/image")
async def scan_image(
    request: ImageScanRequest,
    user: dict = Depends(get_current_user)
):
        # Validate the requested image details.
    if not request.content_type.startswith("image/"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a valid image file."
        )

    # Ensure the storage path belongs to the current visitor.
    path_parts = request.storage_path.split("/")

    if (
        len(path_parts) != 2
        or path_parts[0] != user["user_id"]
        or not path_parts[1]
    ):
        raise HTTPException(
            status_code=403,
            detail="You cannot access this image."
        )

    # Download the image directly from private Supabase Storage.
    storage_url = (
        f"{SUPABASE_URL.rstrip('/')}"
        f"/storage/v1/object/scan-temp/"
        f"{quote(request.storage_path, safe='/')}"
    )

    storage_headers = {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {user['access_token']}",
    }

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            try:
                storage_response = await client.get(
                    storage_url,
                    headers=storage_headers,
                )

                if storage_response.status_code != 200:
                    logging.error(
                        "Supabase image download failed: HTTP %s",
                        storage_response.status_code,
                    )
                    raise HTTPException(
                        status_code=400,
                        detail="Unable to retrieve the uploaded image."
                    )

                image_data = storage_response.content

            finally:
                # Delete the temporary image after downloading it.
                try:
                    delete_response = await client.delete(
                        storage_url,
                        headers=storage_headers,
                    )

                    if delete_response.status_code not in (200, 204):
                        logging.error(
                            "Temporary image deletion failed: HTTP %s",
                            delete_response.status_code,
                        )

                except Exception:
                    logging.exception(
                        "Temporary image cleanup failed"
                    )

    except HTTPException:
        raise

    except Exception:
        logging.exception("Supabase image download failed")
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve the uploaded image."
        )

    if len(image_data) > MAX_IMAGE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Image size must not exceed 8 MB."
        )

    if not image_data:
        raise HTTPException(
            status_code=400,
            detail="The uploaded image is empty."
        )

    # Validate image.
    try:
        image = Image.open(io.BytesIO(image_data))
        image.verify()

        image = Image.open(
            io.BytesIO(image_data)
        ).convert("RGB")

    except UnidentifiedImageError:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is not a valid image."
        )

    except Exception:
        logging.exception("Image validation failed")
        raise HTTPException(
            status_code=400,
            detail="Unable to read this image."
        )

    # Perform OCR

    try:

        extracted_text = perform_ocr(image)

    except Exception as error:

        logging.exception("Image OCR processing failed")

        raise HTTPException(
            status_code=500,
            detail={
                "message": "OCR processing failed.",
                "reason": str(error)
            }
        )

    if not extracted_text:

        raise HTTPException(
            status_code=422,
            detail=(
                "No readable text was found in this image. "
                "Please upload an image containing clear text."
            )
        )

    # Analyze extracted text

    try:

        analysis = analyze_message_text(extracted_text)

    except Exception as error:

        logging.exception("Extracted text analysis failed")

        raise HTTPException(
            status_code=500,
            detail="Image text analysis failed."
        )

    # Save analysis only.
    # Do not save the uploaded image or extracted text.

    try:

        save_scan_history("image", analysis, user)

    except sqlite3.Error:

        logging.exception("Image history saving failed")

        raise HTTPException(
            status_code=500,
            detail=(
                "Image analysis completed, "
                "but history could not be saved."
            )
        )

    return {
        "success": True,
        "filename": request.filename,
        "extracted_text": extracted_text,
        "analysis": analysis
    }


# ==========================================
# SCAN HISTORY ENDPOINT
# ==========================================

@app.get("/api/history")
def get_scan_history(
    user: dict = Depends(get_current_user),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0)
):
    response = supabase_request(
        "GET",
        "scan_history",
        user,
        params={
            "select": "*",
            "order": "id.desc"
        },
        extra_headers={
            "Prefer": "count=exact",
            "Range": f"{offset}-{offset + limit - 1}"
        }
    )

    records = response.json()
    content_range = response.headers.get("content-range", "*/0")
    total_text = content_range.rsplit("/", 1)[-1]
    total = int(total_text) if total_text != "*" else len(records)

    return {
        "success": True,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [format_history_record(record) for record in records]
    }


@app.get("/api/history/{scan_id}")
def get_scan_history_details(
    scan_id: int,
    user: dict = Depends(get_current_user)
):
    response = supabase_request(
        "GET",
        "scan_history",
        user,
        params={
            "select": "*",
            "id": f"eq.{scan_id}",
            "limit": 1
        }
    )

    records = response.json()

    if not records:
        raise HTTPException(
            status_code=404,
            detail="Scan history record not found."
        )

    return {
        "success": True,
        "item": format_history_record(records[0])
    }


@app.delete("/api/history/{scan_id}")
def delete_scan_history(
    scan_id: int,
    user: dict = Depends(get_current_user)
):
    response = supabase_request(
        "DELETE",
        "scan_history",
        user,
        params={
            "id": f"eq.{scan_id}",
            "select": "id"
        },
        extra_headers={
            "Prefer": "return=representation"
        }
    )

    deleted_records = response.json()

    if not deleted_records:
        raise HTTPException(
            status_code=404,
            detail="Scan history record not found."
        )

    return {
        "success": True,
        "message": "Scan history deleted successfully.",
        "deleted_id": scan_id
    }
