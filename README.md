# ScamLens
### Multilingual Scam Detection & QR Code Security Platform

ScamLens is a cybersecurity platform that helps users identify potential digital scams by analysing suspicious messages, URLs, QR codes, and images. It provides risk assessments, detected evidence, and actionable safety recommendations.

## Key Features

- **Message Analysis:** Detects suspicious language, urgency, financial requests, impersonation, and potential scam patterns.
- **URL Analysis:** Examines links for potential phishing indicators and suspicious patterns.
- **QR Code Analysis:** Extracts QR content and helps users inspect destinations before visiting them.
- **Image Analysis:** Uses OCR to extract and analyse text from images in English, Hindi, and Telugu.
- **Scan History:** Maintains user-specific records of previous scan results.

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React, Vite, JavaScript |
| Backend | Python, FastAPI |
| Database & Authentication | Supabase |
| OCR | Tesseract OCR |
| QR Processing | jsQR |
| Deployment | Vercel, GitHub Pages |

## Live Demo

- **Vercel:** https://scamlens-rosy.vercel.app/
- **GitHub Pages:** https://hemanthayyangar-lgtm.github.io/Scamlens/

## Security & Privacy

- Anonymous authentication for user-specific scan history.
- Designed to store scan analysis records rather than original submitted content.
- QR destinations are not opened automatically.
- Provides risk assessments as guidance, not guaranteed fraud detection.

## Project Objective

To improve digital safety awareness by making multilingual scam identification more accessible, understandable, and practical.

---

**ScamLens — Think Before You Click. Stay Protected.**
