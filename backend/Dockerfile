
FROM python:3.12-slim

# Install Tesseract OCR and required system library
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend code and OCR language files
COPY . .

# Configure Linux Tesseract
ENV TESSERACT_CMD=/usr/bin/tesseract
ENV TESSDATA_PREFIX=/app/tessdata

# Container port
EXPOSE 80

# Start FastAPI
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-80}"]
