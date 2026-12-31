# ============================================================
# SAFETRACE AI - ADVANCED REPUTATION INTELLIGENCE ENGINE
# Version 5.0
# Threat Intelligence | VirusTotal | Phishing | Risk Analysis
# ============================================================

import os
import re
import json
import ipaddress
import logging

from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse, unquote
from typing import Any, Dict, List, Optional, Set
from difflib import SequenceMatcher

try:
    from .virustotal_client import scan_url
except ImportError:
    from security.url_analyzer.virustotal_client import scan_url


# ============================================================
# CONFIGURATION
# ============================================================

VERSION = "5.0"

MAX_URL_LENGTH = 4096
DEFAULT_FEED_PATH = "security/url_analyzer/threat_feeds"

LOGGER = logging.getLogger("SAFETRACE.REPUTATION")

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work",
    "tk", "ml", "ga", "cf", "gq", "rest", "buzz"
}

PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify",
    "verification", "secure", "account",
    "password", "credential", "wallet",
    "payment", "update", "confirm", "otp",
    "support", "authenticate", "recover",
    "reset", "billing", "authorize",
    "webscr", "checkout", "unlock"
}

HIGH_RISK_KEYWORDS = {
    "credential", "password", "otp",
    "authenticate", "verify-account",
    "secure-login", "account-recovery",
    "wallet-connect", "password-reset"
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "rebrand.ly"
}

URL_PATTERN = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9+.-]*://"
)

CONTROL_CHAR_PATTERN = re.compile(
    r"[\x00-\x1f\x7f]"
)

HEX_PATTERN = re.compile(r"^[0-9a-f]+$", re.I)

BASE64_PATTERN = re.compile(
    r"^[A-Za-z0-9+/]{20,}={0,2}$"
)


# ============================================================
# URL NORMALIZATION
# ============================================================

def normalize_url(url: str) -> str:

    if not isinstance(url, str):
        return ""

    url = url.strip()

    if not url:
        return ""

    if not URL_PATTERN.match(url):
        url = "https://" + url

    return url


def extract_hostname(url: str) -> str:

    try:
        return (
            urlparse(normalize_url(url))
            .hostname or ""
        ).lower().rstrip(".")

    except Exception:
        return ""


def extract_domain_labels(hostname: str) -> List[str]:

    if not hostname:
        return []

    return hostname.lower().split(".")


def extract_tld(hostname: str) -> str:

    labels = extract_domain_labels(hostname)

    if len(labels) < 2:
        return ""

    return labels[-1]


def is_ip_address(hostname: str) -> bool:

    try:
        ipaddress.ip_address(hostname)
        return True

    except ValueError:
        return False


def normalize_hostname(hostname: str) -> str:

    hostname = (hostname or "").strip().lower().rstrip(".")

    try:
        return hostname.encode("idna").decode("ascii")

    except UnicodeError:
        return hostname


def normalize_domain_indicator(value: str) -> str:

    if not isinstance(value, str):
        return ""

    value = value.strip().lower()

    if not value:
        return ""

    if "://" in value:
        value = extract_hostname(value)

    value = value.split("/")[0]
    value = value.split(":")[0]

    return normalize_hostname(value)


def canonicalize_url(url: str) -> str:

    url = normalize_url(url)

    try:
        parsed = urlparse(url)

        hostname = normalize_hostname(
            parsed.hostname or ""
        )

        if not hostname:
            return ""

        scheme = parsed.scheme.lower()

        try:
            port = parsed.port
        except ValueError:
            return ""

        if port and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            netloc = f"{hostname}:{port}"
        else:
            netloc = hostname

        path = parsed.path or "/"

        return urlunparse((
            scheme,
            netloc,
            path,
            parsed.params,
            parsed.query,
            ""
        ))

    except Exception:
        return ""


# ============================================================
# VALIDATION
# ============================================================

def validate_url(url: str) -> Dict[str, Any]:

    errors = []

    if not isinstance(url, str):
        return {
            "valid": False,
            "errors": ["URL must be a string"]
        }

    if not url.strip():
        errors.append("Empty URL")

    if len(url) > MAX_URL_LENGTH:
        errors.append("URL exceeds maximum length")

    if CONTROL_CHAR_PATTERN.search(url):
        errors.append("URL contains control characters")

    normalized = normalize_url(url)

    try:
        parsed = urlparse(normalized)

        if parsed.scheme.lower() not in ("http", "https"):
            errors.append("Unsupported URL scheme")

        if not parsed.hostname:
            errors.append("Missing hostname")

        try:
            port = parsed.port

            if port is not None and not (
                1 <= port <= 65535
            ):
                errors.append("Invalid port")

        except ValueError:
            errors.append("Invalid port")

    except Exception:
        errors.append("Malformed URL")

    return {
        "valid": not errors,
        "errors": errors
    }


# ============================================================
# LOCAL THREAT INTELLIGENCE
# ============================================================

def load_local_threat_feed(
    feed_path: str = DEFAULT_FEED_PATH
) -> Dict[str, Any]:

    result = {
        "loaded": False,
        "domains": [],
        "urls": [],
        "error": None,
        "source": feed_path,
        "files_loaded": 0
    }

    if not os.path.exists(feed_path):
        result["error"] = "Threat feed file not found"
        return result

    try:

        domains: Set[str] = set()
        urls: Set[str] = set()

        if os.path.isfile(feed_path):
            files = [feed_path]

        elif os.path.isdir(feed_path):

            files = sorted(
                os.path.join(feed_path, filename)
                for filename in os.listdir(feed_path)
                if filename.lower().endswith(
                    (".json", ".txt")
                )
            )

        else:
            result["error"] = "Invalid feed path"
            return result

        for file_path in files:

            if not os.path.isfile(file_path):
                continue

            extension = os.path.splitext(
                file_path
            )[1].lower()

            try:

                if extension == ".json":

                    with open(
                        file_path,
                        "r",
                        encoding="utf-8"
                    ) as file:

                        data = json.load(file)

                    if isinstance(data, dict):

                        domain_items = data.get("domains", [])
                        url_items = data.get("urls", [])
                        indicator_items = data.get("indicators", [])

                        for item in domain_items:
                            domain = normalize_domain_indicator(item)

                            if domain:
                                domains.add(domain)

                        for item in url_items:
                            normalized = canonicalize_url(item)

                            if normalized:
                                urls.add(normalized)

                        for item in indicator_items:

                            if not isinstance(item, str):
                                continue

                            if "://" in item:
                                normalized = canonicalize_url(item)

                                if normalized:
                                    urls.add(normalized)

                            else:
                                domain = normalize_domain_indicator(item)

                                if domain:
                                    domains.add(domain)

                    elif isinstance(data, list):

                        for item in data:

                            if not isinstance(item, str):
                                continue

                            if "://" in item:
                                normalized = canonicalize_url(item)

                                if normalized:
                                    urls.add(normalized)

                            else:
                                domain = normalize_domain_indicator(item)

                                if domain:
                                    domains.add(domain)

                elif extension == ".txt":

                    with open(
                        file_path,
                        "r",
                        encoding="utf-8"
                    ) as file:

                        for line in file:

                            item = line.strip()

                            if not item or item.startswith("#"):
                                continue

                            if "://" in item:
                                normalized = canonicalize_url(item)

                                if normalized:
                                    urls.add(normalized)

                            else:
                                domain = normalize_domain_indicator(item)

                                if domain:
                                    domains.add(domain)

                result["files_loaded"] += 1

            except (
                OSError,
                json.JSONDecodeError,
                UnicodeDecodeError
            ) as error:

                LOGGER.warning(
                    "Threat feed error in %s: %s",
                    file_path,
                    error
                )

        result["domains"] = sorted(domains)
        result["urls"] = sorted(urls)

        result["loaded"] = bool(domains or urls)

        if not result["loaded"]:
            result["error"] = "No usable threat indicators"

        return result

    except Exception as error:

        LOGGER.exception("Threat feed loading failed")

        result["error"] = str(error)

        return result


# ============================================================
# THREAT INDICATOR MATCHING
# ============================================================

def match_domain_indicator(
    hostname: str,
    indicators: Set[str]
) -> Optional[str]:

    hostname = normalize_domain_indicator(hostname)

    if not hostname:
        return None

    for indicator in indicators:

        indicator = normalize_domain_indicator(indicator)

        if not indicator:
            continue

        if hostname == indicator:
            return indicator

        if hostname.endswith("." + indicator):
            return indicator

    return None


def match_url_indicator(
    normalized_url: str,
    indicators: Set[str]
) -> Optional[str]:

    target = canonicalize_url(normalized_url)

    if not target:
        return None

    for indicator in indicators:

        candidate = canonicalize_url(indicator)

        if not candidate:
            continue

        # Exact URL match
        if target.lower() == candidate.lower():
            return indicator

        # Exact path prefix with URL boundary.
        # Avoids matching evil.example when feed contains evil.example.com.
        if target.lower().startswith(candidate.lower()):

            if candidate.endswith("/"):
                return indicator

            if len(target) == len(candidate):
                return indicator

            next_char = target[len(candidate)]

            if next_char in ("?", "#", "/"):
                return indicator

    return None


# ============================================================
# THREAT FEED ANALYSIS
# ============================================================

def analyze_feed_matches(
    url: str,
    hostname: str,
    feed_data: Dict[str, Any]
) -> Dict[str, Any]:

    domains = set(feed_data.get("domains", []))
    urls = set(feed_data.get("urls", []))

    matched_domain = match_domain_indicator(
        hostname,
        domains
    )

    matched_url = match_url_indicator(
        url,
        urls
    )

    indicators = []
    findings = []
    evidence = []

    if matched_domain:

        indicators.append("known_threat_domain_match")

        findings.append({
            "type": "KNOWN_THREAT_DOMAIN",
            "severity": "HIGH",
            "description": (
                "Domain matched a local threat-intelligence feed."
            ),
            "source": "Local Threat Intelligence"
        })

        evidence.append({
            "indicator": "known_threat_domain_match",
            "matched_domain": matched_domain
        })

    if matched_url:

        indicators.append("known_threat_url_match")

        findings.append({
            "type": "KNOWN_THREAT_URL",
            "severity": "CRITICAL",
            "description": (
                "URL matched a known threat-intelligence indicator."
            ),
            "source": "Local Threat Intelligence"
        })

        evidence.append({
            "indicator": "known_threat_url_match",
            "matched_url": matched_url
        })

    return {
        "feed_loaded": feed_data.get("loaded", False),
        "domain_match": bool(matched_domain),
        "url_match": bool(matched_url),
        "matched_domain": matched_domain,
        "matched_url": matched_url,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# TLD REPUTATION ANALYSIS
# ============================================================

def analyze_tld_reputation(
    hostname: str
) -> Dict[str, Any]:

    tld = extract_tld(hostname)

    indicators = []
    findings = []
    evidence = []

    if tld in SUSPICIOUS_TLDS:

        indicators.append("uncommon_or_abused_tld_signal")

        findings.append({
            "type": "SUSPICIOUS_TLD_SIGNAL",
            "severity": "INFO",
            "description": (
                "TLD appears in a heuristic watchlist. "
                "TLD alone does not establish maliciousness."
            )
        })

        evidence.append({
            "indicator": "suspicious_tld",
            "tld": tld
        })

    return {
        "tld": tld,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# PHISHING KEYWORD ANALYSIS
# ============================================================

def analyze_phishing_keywords(
    hostname: str
) -> Dict[str, Any]:

    labels = extract_domain_labels(hostname)

    matched_keywords = set()
    high_risk_matches = set()

    for label in labels:

        tokens = re.split(
            r"[-_.\d]+",
            label
        )

        for keyword in PHISHING_KEYWORDS:

            # Exact token matching avoids broad substring matches.
            if keyword in tokens:
                matched_keywords.add(keyword)

        for keyword in HIGH_RISK_KEYWORDS:

            if keyword in tokens:
                high_risk_matches.add(keyword)

    matched_keywords = sorted(matched_keywords)
    high_risk_matches = sorted(high_risk_matches)

    indicators = []
    findings = []
    evidence = []

    if matched_keywords:

        indicators.append("phishing_related_keywords")

        findings.append({
            "type": "PHISHING_RELATED_KEYWORDS",
            "severity": "INFO",
            "description": (
                "Domain contains account-related keywords. "
                "These words alone do not prove phishing."
            )
        })

        evidence.append({
            "indicator": "phishing_related_keywords",
            "matched_keywords": matched_keywords
        })

    if high_risk_matches:

        indicators.append("high_risk_account_keywords")

        findings.append({
            "type": "HIGH_RISK_ACCOUNT_KEYWORDS",
            "severity": "LOW",
            "description": (
                "Domain contains sensitive authentication-related terms."
            )
        })

        evidence.append({
            "indicator": "high_risk_account_keywords",
            "matched_keywords": high_risk_matches
        })

    return {
        "matched_keywords": matched_keywords,
        "high_risk_matches": high_risk_matches,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# IP ADDRESS REPUTATION
# ============================================================

def analyze_ip_reputation(
    hostname: str
) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    if not is_ip_address(hostname):

        return {
            "is_ip_host": False,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    try:

        address = ipaddress.ip_address(hostname)

        indicators.append("ip_address_host")

        findings.append({
            "type": "IP_ADDRESS_HOST",
            "severity": "INFO",
            "description": (
                "URL uses an IP address instead of a domain name. "
                "This can be legitimate but deserves contextual review."
            )
        })

        evidence.append({
            "indicator": "ip_address_host",
            "ip_address": hostname,
            "is_private": address.is_private,
            "is_global": address.is_global
        })

    except ValueError:
        pass

    return {
        "is_ip_host": True,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# PUNYCODE / IDN ANALYSIS
# ============================================================

def analyze_punycode(
    hostname: str
) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    if "xn--" in hostname.lower():

        indicators.append("punycode_domain")

        findings.append({
            "type": "PUNYCODE_DOMAIN",
            "severity": "LOW",
            "description": (
                "Internationalized domain encoding detected. "
                "Punycode is not automatically malicious."
            )
        })

        try:

            decoded = hostname.encode(
                "ascii"
            ).decode("idna")

        except UnicodeError:
            decoded = None

        evidence.append({
            "indicator": "punycode_domain",
            "hostname": hostname,
            "decoded_hostname": decoded
        })

    return {
        "punycode_detected": bool(indicators),
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# URL OBFUSCATION ANALYSIS
# ============================================================

def analyze_url_obfuscation(
    url: str
) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    parsed = urlparse(url)

    raw_url = url.lower()

    decoded_url = unquote(url)

    if decoded_url != url and unquote(decoded_url) != decoded_url:

        indicators.append("multiple_url_encoding")

        findings.append({
            "type": "MULTIPLE_URL_ENCODING",
            "severity": "LOW",
            "description": (
                "Multiple URL decoding layers may indicate obfuscation."
            )
        })

        evidence.append({
            "indicator": "multiple_url_encoding"
        })

    if re.search(r"%[0-9a-f]{2}", raw_url):

        indicators.append("percent_encoded_characters")

        evidence.append({
            "indicator": "percent_encoded_characters"
        })

    if "@" in parsed.netloc:

        indicators.append("userinfo_in_url")

        findings.append({
            "type": "URL_USERINFO_PRESENT",
            "severity": "MEDIUM",
            "description": (
                "URL contains user information before the hostname."
            )
        })

        evidence.append({
            "indicator": "userinfo_in_url"
        })

    if re.search(r"\\x[0-9a-f]{2}", raw_url):

        indicators.append("escaped_hex_pattern")

        evidence.append({
            "indicator": "escaped_hex_pattern"
        })

    return {
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# SHORTENER ANALYSIS
# ============================================================

def analyze_shortener(
    hostname: str
) -> Dict[str, Any]:

    matched = None

    for domain in SHORTENER_DOMAINS:

        if (
            hostname == domain
            or hostname.endswith("." + domain)
        ):
            matched = domain
            break

    indicators = []
    findings = []
    evidence = []

    if matched:

        indicators.append("known_url_shortener")

        findings.append({
            "type": "URL_SHORTENER",
            "severity": "INFO",
            "description": (
                "URL uses a known shortening service. "
                "Destination should be inspected."
            )
        })

        evidence.append({
            "indicator": "known_url_shortener",
            "shortener": matched
        })

    return {
        "shortener_detected": bool(matched),
        "shortener": matched,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# VIRUSTOTAL NORMALIZATION
# ============================================================

def safe_count(value: Any) -> int:

    try:
        return max(0, int(value))

    except (TypeError, ValueError, OverflowError):
        return 0


def analyze_virustotal(
    vt_result: Dict[str, Any]
) -> Dict[str, Any]:

    findings = []
    indicators = []
    evidence = []

    stats = vt_result.get("statistics", {})

    if not isinstance(stats, dict):
        stats = {}

    available = (
        vt_result.get("success") is True
        and vt_result.get("status") == "completed"
        and vt_result.get("available") is True
    )

    malicious = safe_count(stats.get("malicious"))
    suspicious = safe_count(stats.get("suspicious"))
    harmless = safe_count(stats.get("harmless"))
    undetected = safe_count(stats.get("undetected"))

    total = malicious + suspicious + harmless + undetected

    if not available:

        return {
            "available": False,
            "statistics": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total": total
            },
            "detection_ratio": 0,
            "risk_score": None,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    if total == 0:

        available = False

    detection_ratio = (
        (malicious + suspicious) / total
        if total else 0
    )

    # Conservative reputation scoring.
    # Harmless and undetected engines do not prove safety.

    risk_score = min(
        100,
        round(
            malicious * 12
            + suspicious * 5
            + detection_ratio * 20
        )
    )

    if malicious > 0:

        severity = (
            "HIGH" if malicious >= 6
            else "MEDIUM" if malicious >= 3
            else "LOW"
        )

        indicators.append(
            "virustotal_malicious_detections"
        )

        findings.append({
            "type": "VIRUSTOTAL_MALICIOUS_DETECTIONS",
            "severity": severity,
            "description": (
                f"VirusTotal reported {malicious} "
                "malicious engine detections."
            ),
            "source": "VirusTotal",
            "detection_count": malicious
        })

        evidence.append({
            "indicator": "virustotal_malicious_detections",
            "malicious": malicious,
            "source": "VirusTotal"
        })

    if suspicious > 0:

        indicators.append(
            "virustotal_suspicious_detections"
        )

        findings.append({
            "type": "VIRUSTOTAL_SUSPICIOUS_DETECTIONS",
            "severity": (
                "MEDIUM" if suspicious >= 3 else "LOW"
            ),
            "description": (
                f"VirusTotal reported {suspicious} "
                "suspicious engine detections."
            ),
            "source": "VirusTotal",
            "detection_count": suspicious
        })

        evidence.append({
            "indicator": "virustotal_suspicious_detections",
            "suspicious": suspicious,
            "source": "VirusTotal"
        })

    return {
        "available": available,
        "statistics": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total": total
        },
        "detection_ratio": round(detection_ratio, 4),
        "risk_score": risk_score if available else None,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# ============================================================
# REPUTATION RISK ENGINE
# ============================================================

def calculate_reputation_risk(
    modules: Dict[str, Any]
) -> Dict[str, Any]:

    score = 0
    reasons = []
    critical = False

    weights = {
        "known_threat_domain_match": 85,
        "known_threat_url_match": 100,
        "virustotal_malicious_detections": 0,
        "virustotal_suspicious_detections": 0,
        "punycode_domain": 8,
        "ip_address_host": 5,
        "userinfo_in_url": 15,
        "phishing_related_keywords": 4,
        "high_risk_account_keywords": 6,
        "uncommon_or_abused_tld_signal": 2,
        "known_url_shortener": 2,
        "multiple_url_encoding": 8,
        "percent_encoded_characters": 2
    }

    detected = set()

    for module_name, module in modules.items():

        if not isinstance(module, dict):
            continue

        for indicator in module.get("indicators", []):

            if indicator in detected:
                continue

            detected.add(indicator)

            weight = weights.get(indicator, 0)

            if weight:
                score += weight

                reasons.append({
                    "indicator": indicator,
                    "weight": weight,
                    "source": module_name
                })

    # Threat intelligence is stronger than weak heuristics.
    if "known_threat_url_match" in detected:
        critical = True

    elif "known_threat_domain_match" in detected:
        score = max(score, 85)

    vt = modules.get("virustotal", {})

    if isinstance(vt, dict) and vt.get("available"):

        vt_score = vt.get("risk_score")

        if isinstance(vt_score, int):
            score = max(
                score,
                min(100, vt_score)
            )

    score = min(100, max(0, score))

    if critical or score >= 85:
        level = "CRITICAL"

    elif score >= 60:
        level = "HIGH"

    elif score >= 35:
        level = "MEDIUM"

    elif score >= 10:
        level = "LOW"

    else:
        level = "SAFE"

    return {
        "risk_score": score,
        "risk_level": level,
        "critical_detected": critical,
        "unique_indicators": len(detected),
        "reasons": reasons
    }


# ============================================================
# MAIN REPUTATION ANALYZER
# ============================================================

def _sanitize_output(value):
    """Convert nested output into JSON-safe Python values."""
    import json
    from datetime import date, datetime
    from pathlib import Path as FilePath

    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, dict):
        return {
            str(key): _sanitize_output(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set)):
        return [_sanitize_output(item) for item in value]

    if isinstance(value, (datetime, date)):
        return value.isoformat()

    if isinstance(value, FilePath):
        return str(value)

    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return str(value)


def _unique(items):
    """
    Remove duplicate values while preserving their original order.
    Supports strings, dictionaries, lists and other JSON-like values.
    """
    import json

    if not isinstance(items, (list, tuple)):
        return []

    result = []
    seen = set()

    for item in items:
        try:
            key = json.dumps(
                item,
                sort_keys=True,
                ensure_ascii=False,
                default=str,
            )
        except (TypeError, ValueError):
            key = repr(item)

        if key not in seen:
            seen.add(key)
            result.append(item)

    return result


def analyze_url_reputation(
    url: str,
    feed_path: str = DEFAULT_FEED_PATH
) -> Dict[str, Any]:

    result = {
        "success": False,
        "version": VERSION,
        "url": url,
        "normalized_url": None,
        "hostname": None,
        "reputation_data_available": False,
        "threat_match": False,
        "external_threat_match": False,
        "pattern_count": 0,
        "risk_score": 0,
        "risk_level": "SAFE",
        "indicators": [],
        "findings": [],
        "evidence": [],
        "modules": {},
        "feed_status": {},
        "virustotal": {},
        "analysis_note": (
            "Advanced local threat intelligence, "
            "heuristic analysis and VirusTotal intelligence."
        )
    }

    validation = validate_url(url)

    if not validation["valid"]:

        result["error"] = "Invalid URL"
        result["validation_errors"] = validation["errors"]

        return result

    normalized_url = canonicalize_url(url)

    if not normalized_url:

        result["error"] = "URL normalization failed"
        return result

    hostname = extract_hostname(normalized_url)

    if not hostname:

        result["error"] = "Unable to extract hostname"
        return result

    try:

        result["normalized_url"] = normalized_url
        result["hostname"] = hostname

        # ----------------------------------------------------
        # Load threat feeds
        # ----------------------------------------------------

        feed_data = load_local_threat_feed(feed_path)

        # ----------------------------------------------------
        # Local intelligence modules
        # ----------------------------------------------------

        modules = {

            "threat_feed_matches": analyze_feed_matches(
                normalized_url,
                hostname,
                feed_data
            ),

            "tld_reputation": analyze_tld_reputation(
                hostname
            ),

            "phishing_keywords": analyze_phishing_keywords(
                hostname
            ),

            "ip_reputation": analyze_ip_reputation(
                hostname
            ),

            "punycode_analysis": analyze_punycode(
                hostname
            ),

            "url_obfuscation": analyze_url_obfuscation(
                normalized_url
            ),

            "url_shortener": analyze_shortener(
                hostname
            )
        }

        # ----------------------------------------------------
        # VirusTotal intelligence
        # ----------------------------------------------------

        # VirusTotal runs through the independent background
        # submission/polling workflow in the API layer.
        # Do not block TRACEON's primary reputation analysis.
        vt_result = {
            "success": True,
            "provider": "VirusTotal",
            "status": "deferred",
            "available": False,
            "message": (
                "VirusTotal analysis is handled independently "
                "by the background submission and polling workflow."
            ),
            "statistics": {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
            },
        }

        modules["virustotal"] = {
            **vt_result,
            **analyze_virustotal(vt_result)
        }

        # ----------------------------------------------------
        # Aggregate findings
        # ----------------------------------------------------

        all_indicators = []
        all_findings = []
        all_evidence = []

        for module in modules.values():

            if not isinstance(module, dict):
                continue

            all_indicators.extend(
                module.get("indicators", [])
            )

            all_findings.extend(
                module.get("findings", [])
            )

            all_evidence.extend(
                module.get("evidence", [])
            )

        result["indicators"] = list(
            dict.fromkeys(all_indicators)
        )

        # Deduplicate findings
        unique_findings = []
        seen = set()

        for finding in all_findings:

            if not isinstance(finding, dict):
                continue

            key = (
                finding.get("type"),
                finding.get("source"),
                finding.get("detection_count")
            )

            if key not in seen:

                seen.add(key)
                unique_findings.append(finding)

        result["findings"] = unique_findings
        result["evidence"] = all_evidence

        # ----------------------------------------------------
        # Reputation risk
        # ----------------------------------------------------

        risk = calculate_reputation_risk(modules)

        result["risk_score"] = risk["risk_score"]
        result["risk_level"] = risk["risk_level"]
        result["risk_diagnostics"] = risk

        # ----------------------------------------------------
        # Threat status
        # ----------------------------------------------------

        feed_module = modules["threat_feed_matches"]

        result["threat_match"] = (
            feed_module.get("domain_match", False)
            or feed_module.get("url_match", False)
        )

        vt_module = modules["virustotal"]

        vt_stats = vt_module.get("statistics", {})

        result["external_threat_match"] = (
            safe_count(vt_stats.get("malicious")) > 0
            or safe_count(vt_stats.get("suspicious")) > 0
        )

        result["pattern_count"] = len(
            result["indicators"]
        )

        result["modules"] = modules
        result["virustotal"] = vt_module

        result["feed_status"] = {
            "loaded": feed_data.get("loaded", False),
            "files_loaded": feed_data.get("files_loaded", 0),
            "domain_indicators": len(
                feed_data.get("domains", [])
            ),
            "url_indicators": len(
                feed_data.get("urls", [])
            ),
            "error": feed_data.get("error")
        }

        result["reputation_data_available"] = (
            feed_data.get("loaded", False)
            or vt_module.get("available", False)
        )

        result["success"] = True

        return result

    except Exception as error:

        LOGGER.exception(
            "Reputation analysis failed"
        )

        result["error"] = str(error)

        return result


# ============================================================
# BATCH REPUTATION ANALYSIS
# ============================================================

def analyze_multiple_reputations(
    urls: List[str],
    feed_path: str = DEFAULT_FEED_PATH
) -> Dict[str, Any]:

    if not isinstance(urls, list):

        return {
            "success": False,
            "error": "Input must be a list of URLs",
            "results": []
        }

    results = []

    for url in urls:

        try:

            results.append(
                analyze_url_reputation(
                    url,
                    feed_path
                )
            )

        except Exception as error:

            results.append({
                "success": False,
                "url": url,
                "error": str(error)
            })

    matched_count = sum(
        1
        for item in results
        if item.get("threat_match")
        or item.get("external_threat_match")
    )

    return {
        "success": True,
        "version": VERSION,
        "total_urls": len(urls),
        "analyzed_urls": len(results),
        "threat_matches": matched_count,
        "no_threat_matches": len(results) - matched_count,
        "results": results
    }


# ============================================================
# TRACEON AI - URLHAUS + GOOGLE SAFE BROWSING INTEGRATION
# External Threat Intelligence Layer
# ============================================================

import os as _ti_os
import json as _ti_json
import time as _ti_time
import urllib.parse as _ti_parse
import urllib.request as _ti_request
import urllib.error as _ti_error
from concurrent.futures import ThreadPoolExecutor as _TIExecutor
from threading import RLock as _TILock


# Preserve existing local reputation implementation.
_traceon_local_reputation = analyze_url_reputation

_TI_URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
_TI_GOOGLE_ENDPOINT = (
    "https://safebrowsing.googleapis.com/v4/"
    "threatMatches:find"
)

_TI_TIMEOUT = 3
_TI_CACHE_TTL = 120
_TI_CACHE = {}
_TI_LOCK = _TILock()


def _ti_cache_get(key):
    with _TI_LOCK:
        item = _TI_CACHE.get(key)

        if not item:
            return None

        if item["expires"] < _ti_time.time():
            _TI_CACHE.pop(key, None)
            return None

        return dict(item["data"])


def _ti_cache_set(key, data):
    with _TI_LOCK:
        _TI_CACHE[key] = {
            "expires": _ti_time.time() + _TI_CACHE_TTL,
            "data": dict(data),
        }


def _ti_http_post(url, data, headers=None):
    body = _ti_json.dumps(data).encode("utf-8")

    request = _ti_request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "TRACEON-AI/1.0",
            **(headers or {}),
        },
        method="POST",
    )

    with _ti_request.urlopen(
        request,
        timeout=_TI_TIMEOUT,
    ) as response:
        return _ti_json.loads(
            response.read(2 * 1024 * 1024).decode("utf-8")
        )


def _ti_urlhaus_check(url):
    api_key = _ti_os.getenv("URLHAUS_AUTH_KEY", "").strip()

    if not api_key:
        return {
            "provider": "URLhaus",
            "available": False,
            "status": "not_configured",
            "threat_match": False,
            "indicators": [],
            "findings": [],
        }

    cache_key = "urlhaus:" + url
    cached = _ti_cache_get(cache_key)

    if cached is not None:
        cached["cache_hit"] = True
        return cached

    try:
        body = _ti_parse.urlencode({
            "url": url,
        }).encode("utf-8")

        request = _ti_request.Request(
            _TI_URLHAUS_ENDPOINT,
            data=body,
            headers={
                "Auth-Key": api_key,
                "User-Agent": "TRACEON-AI/1.0",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )

        import ssl
        import certifi

        ssl_context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with _ti_request.urlopen(
            request,
            timeout=_TI_TIMEOUT,
            context=ssl_context,
        ) as response:
            payload = _ti_json.loads(
                response.read(1024 * 1024).decode("utf-8")
            )

        query_status = payload.get("query_status", "unknown")

        matched = query_status == "ok"

        result = {
            "provider": "URLhaus",
            "available": True,
            "status": (
                "threat_found"
                if matched
                else "no_match"
                if query_status == "no_results"
                else "provider_response"
            ),
            "query_status": query_status,
            "threat_match": matched,
            "threat": payload.get("threat") if matched else None,
            "url_status": payload.get("url_status") if matched else None,
            "date_added": payload.get("date_added") if matched else None,
            "tags": payload.get("tags", []) if matched else [],
            "indicators": (
                ["urlhaus_malware_url_match"]
                if matched else []
            ),
            "findings": (
                [{
                    "type": "URLHAUS_MALWARE_URL_MATCH",
                    "severity": "HIGH",
                    "description": (
                        "URLhaus reports this URL as a known "
                        "malware-distribution URL."
                    ),
                    "source": "URLhaus",
                }]
                if matched else []
            ),
        }

        if query_status in {"ok", "no_results"}:
            _ti_cache_set(cache_key, result)

        return result

    except _ti_error.HTTPError as exc:
        return {
            "provider": "URLhaus",
            "available": False,
            "status": "http_error",
            "http_status": exc.code,
            "threat_match": False,
            "indicators": [],
            "findings": [],
        }

    except Exception as exc:
        LOGGER.warning(
            "URLhaus lookup failed | Error: %s | Details: %s",
            type(exc).__name__,
            str(exc)[:250],
        )
        return {
            "provider": "URLhaus",
            "available": False,
            "status": "unavailable",
            "threat_match": False,
            "indicators": [],
            "findings": [],
        }


def _ti_google_safe_browsing_check(url):
    api_key = _ti_os.getenv(
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "",
    ).strip()

    if not api_key:
        return {
            "provider": "Google Safe Browsing",
            "available": False,
            "status": "not_configured",
            "threat_match": False,
            "indicators": [],
            "findings": [],
        }

    cache_key = "google_safe_browsing:" + url
    cached = _ti_cache_get(cache_key)

    if cached is not None:
        cached["cache_hit"] = True
        return cached

    endpoint = (
        _TI_GOOGLE_ENDPOINT
        + "?key="
        + _ti_parse.quote(api_key, safe="")
    )

    request_body = {
        "client": {
            "clientId": "traceon-ai",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": [
                "ANY_PLATFORM",
            ],
            "threatEntryTypes": [
                "URL",
            ],
            "threatEntries": [
                {"url": url},
            ],
        },
    }

    try:
        payload = _ti_http_post(
            endpoint,
            request_body,
        )

        matches = payload.get("matches", [])
        matched = bool(matches)

        threat_types = sorted({
            str(item.get("threatType", "UNKNOWN"))
            for item in matches
            if isinstance(item, dict)
        })

        result = {
            "provider": "Google Safe Browsing",
            "available": True,
            "status": (
                "threat_found"
                if matched
                else "no_match"
            ),
            "threat_match": matched,
            "threat_types": threat_types,
            "match_count": len(matches),
            "indicators": (
                ["google_safe_browsing_match"]
                if matched else []
            ),
            "findings": (
                [{
                    "type": "GOOGLE_SAFE_BROWSING_MATCH",
                    "severity": "HIGH",
                    "description": (
                        "Google Safe Browsing reports this URL "
                        "as matching an unsafe web resource list."
                    ),
                    "source": "Google Safe Browsing",
                    "threat_types": threat_types,
                }]
                if matched else []
            ),
        }

        _ti_cache_set(cache_key, result)
        return result

    except _ti_error.HTTPError as exc:
        return {
            "provider": "Google Safe Browsing",
            "available": False,
            "status": "http_error",
            "http_status": exc.code,
            "threat_match": False,
            "indicators": [],
            "findings": [],
        }

    except Exception:
        LOGGER.warning("Google Safe Browsing lookup failed")
        return {
            "provider": "Google Safe Browsing",
            "available": False,
            "status": "unavailable",
            "threat_match": False,
            "indicators": [],
            "findings": [],
        }


def analyze_url_reputation(
    url: str,
    feed_path: str = DEFAULT_FEED_PATH,
) -> Dict[str, Any]:
    """
    Local TRACEON analysis + optional URLhaus and
    Google Safe Browsing enrichment.
    """

    # 1. Run existing local reputation engine.
    result = _traceon_local_reputation(
        url,
        feed_path,
    )

    if not isinstance(result, dict):
        return result

    if not result.get("success"):
        return result

    normalized_url = result.get("normalized_url")

    if not normalized_url:
        return result

    # Use the unredacted normalized URL only for provider lookup.
    # The returned result will not expose it.
    try:
        lookup_url = normalize_url(url)
    except Exception:
        return result

    # 2. Run both providers concurrently.
    with _TIExecutor(max_workers=2) as executor:
        urlhaus_future = executor.submit(
            _ti_urlhaus_check,
            lookup_url,
        )

        google_future = executor.submit(
            _ti_google_safe_browsing_check,
            lookup_url,
        )

        urlhaus = urlhaus_future.result()
        google = google_future.result()

    # 3. Add provider results without overwriting local modules.
    modules = result.get("modules")

    if not isinstance(modules, dict):
        modules = {}

    modules["urlhaus"] = urlhaus
    modules["google_safe_browsing"] = google

    result["modules"] = modules

    # 4. Correlate provider findings.
    external_matches = [
        provider
        for provider in (urlhaus, google)
        if provider.get("threat_match") is True
    ]

    external_findings = []

    for provider in (urlhaus, google):
        external_findings.extend(
            provider.get("findings", [])
        )

    result["external_intelligence"] = {
        "mode": "HYBRID",
        "providers": {
            "urlhaus": {
                "available": urlhaus.get("available"),
                "status": urlhaus.get("status"),
                "threat_match": urlhaus.get("threat_match"),
            },
            "google_safe_browsing": {
                "available": google.get("available"),
                "status": google.get("status"),
                "threat_match": google.get("threat_match"),
            },
        },
        "providers_checked": sum(
            1
            for provider in (urlhaus, google)
            if provider.get("available")
        ),
        "confirmed_provider_matches": len(external_matches),
        "threat_match": bool(external_matches),
        "findings": external_findings,
    }

    # 5. Preserve local and external verdicts separately.
    result["external_threat_match"] = bool(external_matches)

    existing_findings = result.get("findings", [])

    if not isinstance(existing_findings, list):
        existing_findings = []

    result["findings"] = _unique(
        existing_findings + external_findings
    )

    existing_indicators = result.get("indicators", [])

    if not isinstance(existing_indicators, list):
        existing_indicators = []

    external_indicators = (
        urlhaus.get("indicators", [])
        + google.get("indicators", [])
    )

    result["indicators"] = _unique(
        existing_indicators + external_indicators
    )

    result["pattern_count"] = len(result["indicators"])

    # Central analyzer owns final risk scoring.
    # Preserve local reputation score and provider evidence.
    local_score = int(result.get("risk_score") or 0)
    final_score = local_score
    final_level = result.get("risk_level", "UNKNOWN")

    result["local_risk_score"] = local_score
    result["external_risk_score"] = 0
    result["risk_score"] = final_score
    result["risk_level"] = final_level

    if external_matches:
        result["confidence"] = "HIGH"

    result["risk_diagnostics"] = {
        **(
            result.get("risk_diagnostics", {})
            if isinstance(result.get("risk_diagnostics"), dict)
            else {}
        ),
        "local_risk_score": local_score,
        "external_provider_matches": len(external_matches),
        "external_provider_names": [
            item["provider"]
            for item in external_matches
        ],
        "final_risk_score": final_score,
        "final_risk_level": final_level,
        "external_api_influence": bool(external_matches),
    }

    result["analysis_note"] = (
        "TRACEON local analysis was supplemented by URLhaus "
        "and Google Safe Browsing. Provider matches are "
        "supporting threat-intelligence evidence."
    )

    return _sanitize_output(result)


# ============================================================
# END URLHAUS + GOOGLE SAFE BROWSING INTEGRATION
# ============================================================
