import { supabase } from "./lib/supabase";
import { uploadTemporaryImage } from "./lib/storageUpload";
import { getOrCreateAnonymousUser } from "./lib/anonymousAuth";
import { useState, useRef, useEffect } from "react";
import jsQR from "jsqr";
import axios from "axios";
import {
  ShieldCheck,
  LayoutDashboard,
  MessageSquareText,
  Globe,
  QrCode,
  Image,
  History,
  Settings,
  ChevronRight,
  ArrowUpRight,
  ShieldAlert,
  ScanLine,
  LockKeyhole,
  Activity,
  Upload,
  Menu,
  X,
  Languages,
  Zap,
  CircleHelp,
  Trash2,
  RefreshCw,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import "./App.css";

// Backend configuration
const API_URL = import.meta.env.VITE_API_URL ?? "";

const MAX_IMAGE_SIZE = 8 * 1024 * 1024;

const navigation = [
  { name: "Dashboard", icon: LayoutDashboard },
  { name: "Message Scanner", icon: MessageSquareText },
  { name: "URL Scanner", icon: Globe },
  { name: "QR Scanner", icon: QrCode },
  { name: "Image Scanner", icon: Image },
  { name: "Scan History", icon: History },
];

const scannerCards = [
  {
    name: "Message Scanner",
    description:
      "Detect phishing messages, fake job offers and suspicious text.",
    icon: MessageSquareText,
    color: "blue",
  },
  {
    name: "URL Scanner",
    description: "Check suspicious links for phishing and unsafe indicators.",
    icon: Globe,
    color: "purple",
  },
  {
    name: "QR Scanner",
    description: "Decode QR codes and inspect their embedded destinations.",
    icon: QrCode,
    color: "green",
  },
  {
    name: "Image Scanner",
    description: "Inspect screenshots and images for possible scam evidence.",
    icon: Image,
    color: "orange",
  },
];

const pageDetails = {
  "Message Scanner": {
    title: "Message Scanner",
    subtitle: "Analyze suspicious messages and identify possible scams.",
    description:
      "Paste the message you received. ScamLens will examine suspicious words, phishing patterns, urgency, and impersonation indicators.",
    placeholder: "Paste your suspicious message here...",
    button: "Analyze Message",
    icon: MessageSquareText,
  },
  "URL Scanner": {
    title: "URL Scanner",
    subtitle: "Inspect suspicious links before you open them.",
    description:
      "Enter a website URL to check for suspicious URL patterns and possible phishing indicators.",
    placeholder: "https://example.com",
    button: "Analyze URL",
    icon: Globe,
  },
  "QR Scanner": {
    title: "QR Code Scanner",
    subtitle: "Check QR codes before visiting their destinations.",
    description:
      "Scan with your camera or upload a QR code image. ScamLens will decode its contents and inspect embedded URLs without opening them.",
    button: "Analyze QR Code",
    icon: QrCode,
  },
  "Image Scanner": {
    title: "Image Scanner",
    subtitle: "Inspect screenshots for possible scam evidence.",
    description:
      "Upload a screenshot of a suspicious message, job offer, payment request, or conversation. ScamLens will extract its text and analyze possible scam indicators.",
    placeholder: "Select an image",
    button: "Analyze Image",
    icon: Image,
  },
};

// Normalize a URL without opening it.
function normalizeUrl(value) {
  const trimmed = value.trim();

  if (/^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }

  return `https://${trimmed}`;
}

// Check whether decoded QR content looks like a web address.
function isWebAddress(value) {
  try {
    const normalized = normalizeUrl(value);
    const parsed = new URL(normalized);

    return (
      ["http:", "https:"].includes(parsed.protocol) &&
      parsed.hostname.includes(".")
    );
  } catch {
    return false;
  }
}

// Risk display helpers.
// Missing risk information must never be presented as Low Risk.
function getRiskInfo(result) {
  const rawRisk = result?.risk_level;

  if (typeof rawRisk !== "string" || !rawRisk.trim()) {
    return {
      label: "Unknown",
      className: "unknown",
    };
  }

  const label = rawRisk.trim();

  return {
    label,
    className: label.toLowerCase().replace(/\s+/g, "-"),
  };
}

function getErrorMessage(error, fallback) {
  const detail = error?.response?.data?.detail;

  if (typeof detail === "string") {
    return detail;
  }

  if (Array.isArray(detail)) {
    return detail.map((item) => item.msg || "Invalid input").join(", ");
  }

  if (!error?.response) {
    return "Unable to connect to the backend. Check that ScamLens is running and that CORS is configured.";
  }

  return fallback;
}

function App() {
  // Supabase visitor authentication
  const [authToken, setAuthToken] = useState(null);
  const [authUserId, setAuthUserId] = useState(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState("");

  useEffect(() => {
    let active = true;

    const initializeAuth = async () => {
      try {
        await getOrCreateAnonymousUser();

        const {
          data: { session },
          error,
        } = await supabase.auth.getSession();

        if (error) throw error;
        if (!session) {
          throw new Error("Unable to establish a visitor session.");
        }

        if (active) {
          setAuthToken(session.access_token);
          setAuthUserId(session.user.id);
          setAuthReady(true);
        }
      } catch (error) {
        console.error("Supabase authentication failed:", error);

        if (active) {
          setAuthError("Unable to establish a secure visitor session.");
          setAuthReady(true);
        }
      }
    };

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      if (active) {
        setAuthToken(session?.access_token ?? null);
        setAuthUserId(session?.user?.id ?? null);
      }
    });

    initializeAuth();

    return () => {
      active = false;
      subscription.unsubscribe();
    };
  }, []);

  const userHeaders = authToken ? { Authorization: `Bearer ${authToken}` } : {};

  const [activePage, setActivePage] = useState("Dashboard");
  const [message, setMessage] = useState("");
  const [url, setUrl] = useState("");
  const [selectedFile, setSelectedFile] = useState(null);

  const [notice, setNotice] = useState("");
  const [mobileMenu, setMobileMenu] = useState(false);

  const [loading, setLoading] = useState(false);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [extractedText, setExtractedText] = useState("");

  // QR scanner states
  const [cameraActive, setCameraActive] = useState(false);
  const [decodedQr, setDecodedQr] = useState("");
  const [qrLoading, setQrLoading] = useState(false);
  const [qrError, setQrError] = useState("");

  // Scan history states
  const [historyItems, setHistoryItems] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [expandedHistoryId, setExpandedHistoryId] = useState(null);
  const [deletingHistoryId, setDeletingHistoryId] = useState(null);
  const [historyRefreshKey, setHistoryRefreshKey] = useState(0);

  const videoRef = useRef(null);
  const canvasRef = useRef(null);
  const cameraStreamRef = useRef(null);
  const animationFrameRef = useRef(null);

  // Release camera resources.
  const stopCamera = () => {
    if (cameraStreamRef.current) {
      cameraStreamRef.current.getTracks().forEach((track) => {
        track.stop();
      });

      cameraStreamRef.current = null;
    }

    if (animationFrameRef.current !== null) {
      cancelAnimationFrame(animationFrameRef.current);
      animationFrameRef.current = null;
    }

    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }

    setCameraActive(false);
  };

  // Stop camera when component is removed.
  useEffect(() => {
    return () => {
      if (cameraStreamRef.current) {
        cameraStreamRef.current.getTracks().forEach((track) => {
          track.stop();
        });
      }

      if (animationFrameRef.current !== null) {
        cancelAnimationFrame(animationFrameRef.current);
      }
    };
  }, []);

  // Analyze decoded QR content.
  const processDecodedQr = async (content) => {
    if (!authReady || !authToken) {
      setQrError(
        authError || "Connecting securely. Please try again in a moment.",
      );
      return;
    }

    const qrContent = content.trim();

    if (!qrContent) {
      setQrError("The QR code does not contain readable content.");
      return;
    }

    setDecodedQr(qrContent);
    setQrError("");
    setNotice("");
    setAnalysisResult(null);

    if (!isWebAddress(qrContent)) {
      try {
        setQrLoading(true);

        const response = await axios.post(
          `${API_URL}/api/scan/qr-text`,
          {
            content: qrContent,
          },
          {
            headers: userHeaders,
          },
        );

        setAnalysisResult({
          ...response.data,
          detected_urls: [],
        });
      } catch (error) {
        console.error("QR text history saving failed:", error);

        setQrError(
          getErrorMessage(
            error,
            "QR content was decoded, but could not be saved.",
          ),
        );
      } finally {
        setQrLoading(false);
      }

      return;
    }

    try {
      setQrLoading(true);

      const normalized = normalizeUrl(qrContent);

      const response = await axios.post(
        `${API_URL}/api/scan/url`,
        {
          url: normalized,
        },
        {
          headers: {
            ...userHeaders,
            "X-Scan-Type": "qr",
          },
        },
      );

      setAnalysisResult({
        ...response.data,
        detected_urls: response.data.detected_urls?.length
          ? response.data.detected_urls
          : [normalized],
      });
    } catch (error) {
      console.error("QR URL analysis failed:", error);

      setQrError(
        getErrorMessage(
          error,
          "QR decoded, but its URL could not be analyzed.",
        ),
      );
    } finally {
      setQrLoading(false);
    }
  };

  // Start live camera.
  const startCamera = async () => {
    try {
      setQrError("");
      setNotice("");
      setDecodedQr("");
      setAnalysisResult(null);

      if (!navigator.mediaDevices?.getUserMedia) {
        setQrError(
          "Camera access is unavailable. Use localhost or a secure HTTPS connection.",
        );
        return;
      }

      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
        audio: false,
      });

      cameraStreamRef.current = stream;

      if (!videoRef.current) {
        stream.getTracks().forEach((track) => track.stop());
        cameraStreamRef.current = null;
        setQrError("Camera preview is unavailable.");
        return;
      }

      videoRef.current.srcObject = stream;
      await videoRef.current.play();

      setCameraActive(true);
    } catch (error) {
      console.error("Camera error:", error);

      setQrError(
        error.name === "NotAllowedError"
          ? "Camera permission was denied. Allow camera access in your browser."
          : "Unable to start the camera. Check your camera connection and permissions.",
      );

      stopCamera();
    }
  };

  // Decode QR code from uploaded image.
  const handleQrImageUpload = (file) => {
    if (!file) return;

    setQrError("");
    setDecodedQr("");
    setAnalysisResult(null);
    setNotice("");

    if (!file.type.startsWith("image/")) {
      setQrError("Please select a valid image file.");
      return;
    }

    if (file.size > MAX_IMAGE_SIZE) {
      setQrError("Image size must not exceed 8 MB.");
      return;
    }

    setQrLoading(true);

    const image = new window.Image();
    const objectUrl = URL.createObjectURL(file);

    image.onload = async () => {
      try {
        const canvas = canvasRef.current;

        if (!canvas) {
          throw new Error("QR scanning canvas is unavailable.");
        }

        const context = canvas.getContext("2d", {
          willReadFrequently: true,
        });

        canvas.width = image.naturalWidth;
        canvas.height = image.naturalHeight;

        context.drawImage(image, 0, 0, canvas.width, canvas.height);

        const imageData = context.getImageData(
          0,
          0,
          canvas.width,
          canvas.height,
        );

        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: "attemptBoth",
        });

        if (code) {
          await processDecodedQr(code.data);
        } else {
          setQrError(
            "No QR code detected. Try uploading a clearer QR code image.",
          );
        }
      } catch (error) {
        console.error("QR image decoding failed:", error);
        setQrError("Unable to decode this image.");
      } finally {
        URL.revokeObjectURL(objectUrl);
        setQrLoading(false);
      }
    };

    image.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      setQrLoading(false);
      setQrError("Unable to read the selected image.");
    };

    image.src = objectUrl;
  };

  // Automatically scan camera frames.
  useEffect(() => {
    if (!cameraActive) return undefined;

    let stopped = false;

    const scanFrame = () => {
      if (stopped) return;

      const video = videoRef.current;
      const canvas = canvasRef.current;

      if (
        video &&
        canvas &&
        video.readyState === video.HAVE_ENOUGH_DATA &&
        video.videoWidth > 0
      ) {
        const context = canvas.getContext("2d", {
          willReadFrequently: true,
        });

        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;

        context.drawImage(video, 0, 0, canvas.width, canvas.height);

        const imageData = context.getImageData(
          0,
          0,
          canvas.width,
          canvas.height,
        );

        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: "attemptBoth",
        });

        if (code) {
          stopped = true;
          stopCamera();
          processDecodedQr(code.data);
          return;
        }
      }

      animationFrameRef.current = requestAnimationFrame(scanFrame);
    };

    animationFrameRef.current = requestAnimationFrame(scanFrame);

    return () => {
      stopped = true;

      if (animationFrameRef.current !== null) {
        cancelAnimationFrame(animationFrameRef.current);
        animationFrameRef.current = null;
      }
    };
  }, [cameraActive]);

  // Load scan history from Supabase-backed API.
  useEffect(() => {
    if (activePage !== "Scan History" || !authReady || !authToken) {
      return undefined;
    }

    let cancelled = false;

    const loadHistory = async () => {
      setHistoryLoading(true);
      setHistoryError("");

      try {
        const response = await axios.get(`${API_URL}/api/history`, {
          params: { limit: 50, offset: 0 },
          headers: userHeaders,
        });

        if (cancelled) return;

        const items = Array.isArray(response.data.items)
          ? response.data.items
          : [];

        setHistoryItems(items);
        setHistoryTotal(Number(response.data.total) || 0);
      } catch (error) {
        console.error("Backend history unavailable:", error);

        if (!cancelled) {
          setHistoryItems([]);
          setHistoryTotal(0);
          setHistoryError(
            getErrorMessage(error, "Unable to load your scan history."),
          );
        }
      } finally {
        if (!cancelled) setHistoryLoading(false);
      }
    };

    loadHistory();

    return () => {
      cancelled = true;
    };
  }, [activePage, historyRefreshKey, authReady, authToken]);

  // Delete history record.
  const handleDeleteHistory = async (scanId) => {
    const confirmed = window.confirm(
      "Are you sure you want to delete this scan record?",
    );

    if (!confirmed) return;

    if (!authToken) {
      setHistoryError("Your secure session is not ready. Please try again.");
      return;
    }

    try {
      setDeletingHistoryId(scanId);
      setHistoryError("");

      await axios.delete(`${API_URL}/api/history/${scanId}`, {
        headers: userHeaders,
      });

      const updatedItems = historyItems.filter((item) => item.id !== scanId);

      setHistoryItems(updatedItems);
      setHistoryTotal((total) => Math.max(0, total - 1));

      if (expandedHistoryId === scanId) {
        setExpandedHistoryId(null);
      }
    } catch (error) {
      console.error("History deletion failed:", error);

      setHistoryError(
        getErrorMessage(error, "Unable to delete this history record."),
      );
    } finally {
      setDeletingHistoryId(null);
    }
  };

  // Refresh history.
  const refreshHistory = () => {
    setHistoryRefreshKey((previous) => previous + 1);
  };

  // Navigation.
  const navigate = (page) => {
    stopCamera();

    setActivePage(page);
    setNotice("");
    setSelectedFile(null);
    setAnalysisResult(null);
    setExtractedText("");
    setMobileMenu(false);
    setDecodedQr("");
    setQrError("");
    setQrLoading(false);
    setHistoryError("");
  };

  // Message, URL and image analysis.
  const handleAnalyze = async (event) => {
    event.preventDefault();

    if (!authReady || !authToken) {
      setNotice(
        authError || "Connecting securely. Please try again in a moment.",
      );
      return;
    }

    setNotice("");
    setAnalysisResult(null);
    setExtractedText("");

    // MESSAGE SCANNER
    if (activePage === "Message Scanner") {
      if (!message.trim()) {
        setNotice("Please enter a message before analysis.");
        return;
      }

      try {
        setLoading(true);

        const response = await axios.post(
          `${API_URL}/api/scan/message`,
          {
            message: message.trim(),
          },
          {
            headers: userHeaders,
          },
        );

        setAnalysisResult(response.data);
      } catch (error) {
        console.error("Message analysis failed:", error);

        setNotice(
          getErrorMessage(
            error,
            "Unable to analyze this message. Please try again.",
          ),
        );
      } finally {
        setLoading(false);
      }

      return;
    }

    // URL SCANNER
    if (activePage === "URL Scanner") {
      if (!url.trim()) {
        setNotice("Please enter a URL before analysis.");
        return;
      }

      const normalized = normalizeUrl(url);

      try {
        const parsed = new URL(normalized);

        if (!["http:", "https:"].includes(parsed.protocol)) {
          setNotice("Please enter a valid HTTP or HTTPS URL.");
          return;
        }

        setLoading(true);

        const response = await axios.post(
          `${API_URL}/api/scan/url`,
          {
            url: normalized,
          },
          {
            headers: userHeaders,
          },
        );

        setAnalysisResult(response.data);
      } catch (error) {
        console.error("URL analysis failed:", error);

        setNotice(
          getErrorMessage(
            error,
            "Unable to analyze this URL. Check the URL format.",
          ),
        );
      } finally {
        setLoading(false);
      }

      return;
    }

    // IMAGE SCANNER WITH OCR
    if (activePage === "Image Scanner") {
      if (!selectedFile) {
        setNotice("Please select an image file first.");
        return;
      }

      if (!selectedFile.type.startsWith("image/")) {
        setNotice("Please select a valid image file.");
        return;
      }

      if (selectedFile.size > MAX_IMAGE_SIZE) {
        setNotice("Image size must not exceed 8 MB.");
        return;
      }

      if (!authReady || !authToken || !authUserId) {
        setNotice(
          "Your secure visitor session is not ready. Please try again.",
        );
        return;
      }

      let objectPath = null;

      try {
        setLoading(true);

        // Upload the image directly to private Supabase Storage.
        objectPath = await uploadTemporaryImage(
          selectedFile,
          authUserId,
          authToken,
        );

        // Send only the storage reference to the backend.
        const response = await axios.post(
          `${API_URL}/api/scan/image`,
          {
            storage_path: objectPath,
            filename: selectedFile.name,
            content_type: selectedFile.type,
          },
          {
            headers: userHeaders,
          },
        );

        setExtractedText(response.data.extracted_text || "");
        setAnalysisResult(response.data.analysis || null);

        if (!response.data.analysis) {
          setNotice(
            "Text extraction completed, but the backend did not return an analysis result.",
          );
        }
      } catch (error) {
        console.error("Image OCR analysis failed:", error);

        setNotice(
          getErrorMessage(
            error,
            "Unable to analyze the image. Check the backend connection and OCR configuration.",
          ),
        );
      } finally {
        // Always attempt to remove the temporary image.
        if (objectPath) {
          try {
            const { error: cleanupError } = await supabase.storage
              .from("scan-temp")
              .remove([objectPath]);

            if (cleanupError) {
              console.warn("Temporary image cleanup failed:", cleanupError);
            }
          } catch (cleanupError) {
            console.error(
              "Unexpected temporary image cleanup error:",
              cleanupError,
            );
          }
        }

        // Always stop the loading state.
        setLoading(false);
      }
    }
  };

  // Display analysis results.
  const renderAnalysisResult = () => {
    if (!analysisResult) return null;

    const risk = getRiskInfo(analysisResult);

    const evidence = Array.isArray(analysisResult.evidence)
      ? analysisResult.evidence
      : [];

    const detectedUrls = Array.isArray(analysisResult.detected_urls)
      ? analysisResult.detected_urls
      : [];

    const recommendations = Array.isArray(analysisResult.recommendations)
      ? analysisResult.recommendations
      : [];

    return (
      <div className="analysis-result">
        <div className="result-header">
          <div>
            <div className="eyebrow">SCAN COMPLETE</div>
            <h2>Analysis Report</h2>
          </div>

          <div className={`risk-badge ${risk.className}`}>
            {risk.label === "Unknown" ? "Not Assessed" : `${risk.label} Risk`}
          </div>
        </div>

        {activePage === "Image Scanner" && extractedText && (
          <div className="result-section extracted-text-section">
            <h3>
              <Image size={18} />
              Extracted Text (OCR)
            </h3>

            <div className="extracted-text-content">{extractedText}</div>
          </div>
        )}

        <div className="risk-score-section">
          <div className="risk-score">
            <strong>{analysisResult.score ?? "—"}</strong>
            <span>{analysisResult.score == null ? "" : "/ 100"}</span>
          </div>

          <div className="risk-score-info">
            <strong>Risk Assessment</strong>
            <p>
              {analysisResult.summary ||
                "Analysis completed. Review the evidence and recommendations below."}
            </p>
          </div>
        </div>

        <div className="result-section">
          <h3>
            <ShieldAlert size={18} />
            Detected Evidence ({evidence.length})
          </h3>

          {evidence.length > 0 ? (
            evidence.map((item, index) => (
              <div className="evidence-item" key={index}>
                <div>
                  <strong>{item.indicator || "Suspicious indicator"}</strong>

                  <p>
                    {item.explanation || "No additional explanation available."}
                  </p>
                </div>

                <span>+{item.points ?? 0}</span>
              </div>
            ))
          ) : (
            <p>No specific evidence indicators were returned.</p>
          )}
        </div>

        {detectedUrls.length > 0 && (
          <div className="result-section">
            <h3>Detected Links</h3>

            {detectedUrls.map((link, index) => (
              <p className="detected-link" key={index}>
                {link}
              </p>
            ))}
          </div>
        )}

        <div className="result-section">
          <h3>
            <LockKeyhole size={18} />
            Safety Recommendations
          </h3>

          {recommendations.length > 0 ? (
            <ul className="recommendation-list">
              {recommendations.map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          ) : (
            <p>No recommendations were returned.</p>
          )}
        </div>

        <p className="result-disclaimer">
          This result is based on the current detection engine. It is an initial
          assessment, not a guarantee that a message or website is fraudulent or
          safe. An unassessed result does not mean safe.
        </p>
      </div>
    );
  };

  // Dashboard.
  const renderDashboard = () => (
    <>
      <div className="welcome-section">
        <div>
          <div className="eyebrow">SECURITY OVERVIEW</div>
          <h1>Welcome to ScamLens</h1>
          <p>Your intelligent defence against digital scams.</p>
        </div>

        <div className="date-label">
          <Activity size={16} />
          Protection workspace
        </div>
      </div>

      <div className="hero-panel">
        <div className="hero-content">
          <div className="hero-tag">
            <ShieldCheck size={15} />
            MULTILINGUAL SCAM DEFENCE
          </div>

          <h2>
            Think before you
            <br />
            click. Stay protected.
          </h2>

          <p>
            Analyze suspicious messages, links, QR codes and screenshots with
            one privacy-aware security workspace.
          </p>

          <button
            className="primary-button"
            onClick={() => navigate("Message Scanner")}
          >
            Start Scanning <ArrowUpRight size={17} />
          </button>
        </div>

        <div className="hero-art">
          <div className="orbit orbit-one"></div>
          <div className="orbit orbit-two"></div>

          <div className="shield-glow">
            <ShieldCheck size={82} strokeWidth={1.3} />
          </div>

          <div className="floating-lock">
            <LockKeyhole size={19} />
          </div>

          <div className="floating-scan">
            <ScanLine size={20} />
          </div>
        </div>
      </div>

      <div className="section-heading">
        <div>
          <h2>Security workspace</h2>
          <p>Choose what you want to inspect.</p>
        </div>

        <span className="section-count">04 TOOLS</span>
      </div>

      <div className="scanner-grid">
        {scannerCards.map((card) => {
          const Icon = card.icon;

          return (
            <button
              className="scanner-card"
              key={card.name}
              onClick={() => navigate(card.name)}
            >
              <div className={`scanner-icon ${card.color}`}>
                <Icon size={22} />
              </div>

              <div className="scanner-card-text">
                <h3>{card.name}</h3>
                <p>{card.description}</p>
              </div>

              <ChevronRight className="card-arrow" size={19} />
            </button>
          );
        })}
      </div>

      <div className="bottom-grid">
        <div className="info-panel">
          <div className="panel-title">
            <div className="small-icon">
              <Languages size={19} />
            </div>
            <h3>Multilingual protection</h3>
          </div>

          <p>
            Designed to help identify suspicious content across different
            languages, including regional-language scam messages.
          </p>
        </div>

        <div className="info-panel">
          <div className="panel-title">
            <div className="small-icon">
              <LockKeyhole size={19} />
            </div>
            <h3>Privacy comes first</h3>
          </div>

          <p>
            ScamLens is being developed with privacy-aware processing. Submitted
            content should be handled securely.
          </p>
        </div>
      </div>

      <div className="development-note">
        <div className="development-icon">
          <Zap size={18} />
        </div>

        <div>
          <strong>Development status</strong>
          <p>
            Dashboard and scanners are available. Scan history is securely
            stored in the cloud.
          </p>
        </div>
      </div>
    </>
  );

  // Scanner pages.
  const renderScanner = () => {
    const details = pageDetails[activePage];
    const Icon = details.icon;
    const isFileScanner = activePage === "Image Scanner";

    return (
      <div className="scanner-page">
        <div className="page-heading">
          <div className="eyebrow">SCAMLENS SECURITY TOOLS</div>
          <h1>{details.title}</h1>
          <p>{details.subtitle}</p>
        </div>

        <div className="scanner-workspace">
          <div className="workspace-heading">
            <div className="workspace-icon">
              <Icon size={23} />
            </div>

            <div>
              <h2>{details.title}</h2>
              <p>Submit content for security analysis</p>
            </div>
          </div>

          <form onSubmit={handleAnalyze}>
            {activePage === "QR Scanner" ? (
              <div className="qr-scanner-panel">
                <p className="field-description">{details.description}</p>

                <div className="qr-camera-actions">
                  <button
                    type="button"
                    className="primary-button"
                    onClick={startCamera}
                    disabled={cameraActive || qrLoading}
                  >
                    Start Camera
                  </button>

                  <button
                    type="button"
                    className="secondary-button"
                    onClick={stopCamera}
                    disabled={!cameraActive}
                  >
                    Stop Camera
                  </button>
                </div>

                <video
                  ref={videoRef}
                  className="qr-camera-preview"
                  autoPlay
                  playsInline
                  muted
                  style={{
                    display: cameraActive ? "block" : "none",
                  }}
                />

                <canvas ref={canvasRef} style={{ display: "none" }} />

                <div className="qr-upload-section">
                  <label className="field-label">
                    Or upload a QR code image
                  </label>

                  <label className="upload-area">
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={(event) => {
                        const file = event.target.files?.[0] || null;

                        setSelectedFile(file);

                        if (file) {
                          stopCamera();
                          handleQrImageUpload(file);
                        }

                        event.target.value = "";
                      }}
                    />

                    <div className="upload-icon">
                      <Upload size={27} />
                    </div>

                    <strong>
                      {selectedFile
                        ? selectedFile.name
                        : "Click to upload a QR code"}
                    </strong>

                    <span>PNG, JPG or JPEG image files</span>
                    <span className="upload-limit">
                      Maximum image size: 8 MB
                    </span>
                  </label>
                </div>

                {qrLoading && (
                  <div className="notice-message">
                    <ScanLine size={17} />
                    <span>
                      Decoding QR code and checking its destination...
                    </span>
                  </div>
                )}

                {qrError && (
                  <div className="notice-message">
                    <CircleHelp size={17} />
                    <span>{qrError}</span>
                  </div>
                )}

                {decodedQr && (
                  <div className="result-section">
                    <h3>Decoded QR Content</h3>

                    <p className="detected-link">{decodedQr}</p>

                    <p className="field-description">
                      This content has been decoded, not opened.
                    </p>
                  </div>
                )}
              </div>
            ) : (
              <>
                <label className="field-label">
                  {isFileScanner ? "Choose an image" : "Your input"}
                </label>

                <p className="field-description">{details.description}</p>

                {isFileScanner ? (
                  <label className="upload-area">
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={(event) => {
                        const file = event.target.files?.[0] || null;

                        setSelectedFile(file);
                        setNotice("");
                        setAnalysisResult(null);
                        setExtractedText("");

                        event.target.value = "";
                      }}
                    />

                    <div className="upload-icon">
                      <Upload size={27} />
                    </div>

                    <strong>
                      {selectedFile
                        ? selectedFile.name
                        : "Click to upload an image"}
                    </strong>

                    <span>PNG, JPG or JPEG image files</span>

                    <span className="upload-limit">
                      Maximum image size: 8 MB
                    </span>
                  </label>
                ) : activePage === "Message Scanner" ? (
                  <textarea
                    className="scanner-input message-input"
                    value={message}
                    onChange={(event) => {
                      setMessage(event.target.value);
                      setNotice("");
                      setAnalysisResult(null);
                    }}
                    placeholder={details.placeholder}
                    rows={9}
                  />
                ) : (
                  <input
                    className="scanner-input"
                    type="text"
                    value={url}
                    onChange={(event) => {
                      setUrl(event.target.value);
                      setNotice("");
                      setAnalysisResult(null);
                    }}
                    placeholder={details.placeholder}
                  />
                )}
              </>
            )}

            {notice && (
              <div className="notice-message">
                <CircleHelp size={17} />
                <span>{notice}</span>
              </div>
            )}

            {activePage !== "QR Scanner" && (
              <button
                className="primary-button analyze-button"
                type="submit"
                disabled={loading}
              >
                <ScanLine size={18} />

                {loading
                  ? activePage === "URL Scanner"
                    ? "Analyzing URL..."
                    : activePage === "Image Scanner"
                      ? "Extracting Text & Analyzing..."
                      : "Analyzing Message..."
                  : details.button}
              </button>
            )}
          </form>

          {renderAnalysisResult()}
        </div>

        <div className="privacy-reminder">
          <LockKeyhole size={19} />

          <div>
            <strong>Safety reminder</strong>
            <p>
              Never share passwords, OTPs, banking PINs or other sensitive
              personal information while testing.
            </p>
          </div>
        </div>
      </div>
    );
  };

  // Scan History page.
  const renderHistory = () => (
    <div className="scanner-page">
      <div className="page-heading">
        <div className="eyebrow">SCAMLENS SECURITY RECORDS</div>
        <h1>Scan History</h1>
        <p>Review your previous security scans and their analysis results.</p>
      </div>

      <div className="history-toolbar">
        <div className="history-total">
          <History size={19} />
          <span>
            <strong>{historyTotal}</strong> saved scans
          </span>
        </div>

        <button
          className="secondary-button history-refresh"
          onClick={refreshHistory}
          disabled={historyLoading}
        >
          <RefreshCw
            size={16}
            className={historyLoading ? "refresh-spinning" : ""}
          />
          Refresh
        </button>
      </div>

      {historyError && (
        <div className="notice-message">
          <CircleHelp size={17} />
          <span>{historyError}</span>
        </div>
      )}

      {historyLoading ? (
        <div className="empty-state">
          <RefreshCw size={32} className="refresh-spinning" />
          <h2>Loading scan history...</h2>
          <p>Retrieving saved records from the ScamLens database.</p>
        </div>
      ) : historyItems.length === 0 ? (
        <div className="empty-state">
          <History size={38} />
          <h2>No scan history yet</h2>
          <p>
            Completed scans will appear here after they are saved by the
            backend.
          </p>

          <button
            className="secondary-button"
            onClick={() => navigate("Dashboard")}
          >
            Back to Dashboard
          </button>
        </div>
      ) : (
        <div className="history-list">
          {historyItems.map((item) => {
            const risk = getRiskInfo(item);
            const isExpanded = expandedHistoryId === item.id;

            const scanType = item.scan_type
              ? item.scan_type.charAt(0).toUpperCase() + item.scan_type.slice(1)
              : "Security";

            const formattedDate = item.created_at
              ? new Date(item.created_at).toLocaleString()
              : "Date unavailable";

            return (
              <div className="history-card" key={item.id}>
                <div className="history-card-main">
                  <div className="history-card-info">
                    <div className="history-card-title">
                      <span className="history-type-icon">
                        {item.scan_type === "url" ? (
                          <Globe size={19} />
                        ) : item.scan_type === "image" ? (
                          <Image size={19} />
                        ) : item.scan_type === "qr" ? (
                          <QrCode size={19} />
                        ) : (
                          <MessageSquareText size={19} />
                        )}
                      </span>

                      <div>
                        <h3>{scanType} Scan</h3>
                        <p>{formattedDate}</p>
                      </div>
                    </div>

                    <p className="history-summary">
                      {item.summary || "Analysis completed."}
                    </p>
                  </div>

                  <div className="history-card-meta">
                    <div className={`risk-badge ${risk.className}`}>
                      {risk.label === "Unknown"
                        ? "Not Assessed"
                        : `${risk.label} Risk`}
                    </div>

                    <div className="history-score">
                      <strong>{item.score ?? "—"}</strong>
                      <span>{item.score == null ? "" : "/100"}</span>
                    </div>
                  </div>
                </div>

                <div className="history-card-actions">
                  <button
                    className="secondary-button history-detail-button"
                    onClick={() =>
                      setExpandedHistoryId(isExpanded ? null : item.id)
                    }
                  >
                    {isExpanded ? (
                      <>
                        Hide Details <ChevronUp size={16} />
                      </>
                    ) : (
                      <>
                        View Details <ChevronDown size={16} />
                      </>
                    )}
                  </button>

                  <button
                    className="history-delete-button"
                    onClick={() => handleDeleteHistory(item.id)}
                    disabled={deletingHistoryId === item.id}
                    aria-label={`Delete scan ${item.id}`}
                  >
                    <Trash2 size={16} />
                    {deletingHistoryId === item.id ? "Deleting..." : "Delete"}
                  </button>
                </div>

                {isExpanded && (
                  <div className="history-details">
                    <div className="result-section">
                      <h3>
                        <ShieldAlert size={18} />
                        Detected Evidence (
                        {Array.isArray(item.evidence)
                          ? item.evidence.length
                          : 0}
                        )
                      </h3>

                      {Array.isArray(item.evidence) &&
                      item.evidence.length > 0 ? (
                        item.evidence.map((evidence, index) => (
                          <div className="evidence-item" key={index}>
                            <div>
                              <strong>
                                {evidence.indicator || "Suspicious indicator"}
                              </strong>

                              <p>
                                {evidence.explanation ||
                                  "No additional explanation available."}
                              </p>
                            </div>

                            <span>+{evidence.points ?? 0}</span>
                          </div>
                        ))
                      ) : (
                        <p>No specific evidence indicators were recorded.</p>
                      )}
                    </div>

                    <div className="result-section">
                      <h3>
                        <LockKeyhole size={18} />
                        Safety Recommendations
                      </h3>

                      {Array.isArray(item.recommendations) &&
                      item.recommendations.length > 0 ? (
                        <ul className="recommendation-list">
                          {item.recommendations.map((recommendation, index) => (
                            <li key={index}>{recommendation}</li>
                          ))}
                        </ul>
                      ) : (
                        <p>No recommendations were recorded.</p>
                      )}
                    </div>

                    <p className="result-disclaimer">
                      This is a stored analysis result from the ScamLens
                      detection engine. It is not a guarantee that content is
                      fraudulent or safe.
                    </p>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );

  // Settings placeholder.
  const renderOtherPage = () => (
    <div className="scanner-page">
      <div className="page-heading">
        <div className="eyebrow">SCAMLENS WORKSPACE</div>
        <h1>{activePage}</h1>
        <p>Manage your ScamLens application preferences.</p>
      </div>

      <div className="empty-state">
        <Settings size={38} />
        <h2>Settings are coming soon</h2>
        <p>
          Application settings will be available in a future development stage.
        </p>

        <button
          className="secondary-button"
          onClick={() => navigate("Dashboard")}
        >
          Back to Dashboard
        </button>
      </div>
    </div>
  );

  // Main application.
  return (
    <div className="app-shell">
      {mobileMenu && (
        <button
          className="mobile-overlay"
          aria-label="Close navigation"
          onClick={() => setMobileMenu(false)}
        />
      )}

      <aside className={`sidebar ${mobileMenu ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={25} />
          </div>

          <div>
            <h2>
              Scam<span>Lens</span>
            </h2>
            <p>SCAM DEFENCE PLATFORM</p>
          </div>

          <button
            className="mobile-close"
            onClick={() => setMobileMenu(false)}
            aria-label="Close menu"
          >
            <X size={20} />
          </button>
        </div>

        <div className="nav-label">MENU</div>

        <nav className="navigation">
          {navigation.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.name}
                className={`nav-item ${
                  activePage === item.name ? "active" : ""
                }`}
                onClick={() => navigate(item.name)}
              >
                <Icon size={19} />
                <span>{item.name}</span>

                {activePage === item.name && <span className="active-dot" />}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-security">
            <div className="security-icon">
              <ShieldCheck size={20} />
            </div>

            <strong>Stay alert. Stay safe.</strong>
            <p>Think twice before trusting unknown links and messages.</p>
          </div>

          <button
            className={`nav-item ${activePage === "Settings" ? "active" : ""}`}
            onClick={() => navigate("Settings")}
          >
            <Settings size={19} />
            <span>Settings</span>
          </button>

          <div className="sidebar-footer">SCAMLENS · SECURITY WORKSPACE</div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu-button"
              onClick={() => setMobileMenu(true)}
              aria-label="Open navigation"
            >
              <Menu size={22} />
            </button>

            <div className="breadcrumb">
              <span>Workspace</span>
              <ChevronRight size={15} />
              <strong>{activePage}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className="system-status">
              <span className="status-dot" />
              Interface active
            </div>

            <div className="topbar-shield">
              <ShieldCheck size={19} />
            </div>
          </div>
        </header>

        <div className="page-content">
          {activePage === "Dashboard"
            ? renderDashboard()
            : pageDetails[activePage]
              ? renderScanner()
              : activePage === "Scan History"
                ? renderHistory()
                : renderOtherPage()}
        </div>

        <footer className="main-footer">
          <span>© 2026 ScamLens</span>
          <span>Multilingual Scam and QR Code Defence</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
