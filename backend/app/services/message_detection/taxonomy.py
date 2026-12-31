"""
TRACEON AI - ADVANCED SCAM INTELLIGENCE TAXONOMY

ADVANCED CAPABILITIES IMPLEMENTED IN THIS MODULE
1. India-focused scam taxonomy covering 10 major fraud families and their subtypes.
2. Multilingual indicator catalogue: English, Roman Hindi, Hinglish and Devanagari Hindi.
3. Social-engineering signal groups for urgency, threats, authority pressure, secrecy,
   credential theft, payment pressure, advance fees and remote-access manipulation.
4. Structured indicator metadata: category, priority, severity band and evidence type.
5. Context-aware signal catalogue: indicators are evidence candidates, not proof of fraud.
6. Unicode-safe normalization helpers for taxonomy lookup (original message must be preserved).
7. Cross-category duplicate detection, schema validation and taxonomy statistics.
8. Backward-compatible SCAM_TAXONOMY structure and existing public helper functions.

DESIGN LIMITATIONS
- Rule-based knowledge catalogue; no ML/LLM semantic classifier is claimed here.
- Indicator matches must be combined with context and independent evidence by the engine.
- This module does not determine final fraud probability or final risk score.
"""

from typing import Any


TAXONOMY_VERSION = "2.0.0"
TAXONOMY_REGION = "India"

SUPPORTED_LANGUAGE_GROUPS = [
    "English",
    "Roman Hindi",
    "Hinglish",
    "Devanagari Hindi",
]

VALID_PRIORITIES = {"P1", "P2", "P3", "P4"}


SCAM_TAXONOMY: dict[str, dict[str, Any]] = {

    # A. PRIZE, LOTTERY AND REWARD SCAMS
    "prize_lottery_reward": {
        "name": "Prize, Lottery and Reward Scams",
        "description": "Fraudulent prize, lottery, cashback and reward claims.",
        "priority": "P1",
        "subtypes": [
            "kbc_lottery",
            "fake_amazon_flipkart_reward",
            "whatsapp_lucky_draw",
            "fake_mobile_number_winner",
            "fake_government_lottery",
            "foreign_lottery_inheritance",
            "fake_cashback_gift_card",
            "fake_refund_reward",
            "fake_brand_ambassador_offer",
        ],
        "indicators": [
            "winner selected",
            "lucky draw",
            "prize claim",
            "claim your prize",
            "kbc lottery winner",
            "lottery winner",
            "lottery prize",
            "claim officer",
            "reward release",
            "processing fee",
            "tax payment",
            "cash prize",
            "you have won",
            "you are a winner",
            "you won a prize",
            "claim your reward",
            "claim your reward immediately",
            "congratulations you won",
            "lottery ka inaam",
            "inaam jeet gaye",
            "inaam claim karo",
            "paise jeetne ka mauka",
            "aap winner hain",
            "आप लॉटरी जीत गए",
            "आप विजेता चुने गए हैं",
            "इनाम का दावा करें",
            "प्रोसेसिंग फीस",
            "you have been selected as a winner",
            "claim your cashback",
            "claim your reward now",
            "pay processing charges to receive",
            "reward claim karne ke liye",
            "inaam pane ke liye fee",
            "इनाम पाने के लिए शुल्क जमा करें",
        ],
    },

    # B. EMPLOYMENT AND INCOME SCAMS
    "employment_income": {
        "name": "Employment and Income Scams",
        "description": "Fake jobs, task schemes and fraudulent earning opportunities.",
        "priority": "P1",
        "subtypes": [
            "fake_job_offer",
            "work_from_home_scam",
            "telegram_whatsapp_task_scam",
            "youtube_like_subscribe_scam",
            "review_rating_task_scam",
            "prepaid_task_recharge_scam",
            "fake_internship_placement",
            "registration_joining_fee",
            "fake_recruitment_agency",
            "overseas_job_visa_scam",
            "fake_data_entry_job",
        ],
        "indicators": [
            "guaranteed income",
            "daily earning",
            "joining fee",
            "security deposit",
            "recharge to unlock task",
            "pay to withdraw",
            "work from home",
            "earn money daily",
            "telegram task",
            "whatsapp task",
            "like and subscribe",
            "registration fee",
            "job offer fee",
            "ghar baithe paise kamao",
            "daily income",
            "पहले पैसे जमा करें",
            "घर बैठे पैसे कमाएं",
            "नौकरी के लिए फीस जमा करें",
            "earn daily income",
            "earn money from home",
            "registration fee required",
            "pay registration fee",
            "pay joining fee",
            "pay security deposit to get job",
            "deposit money to start",
            "recharge account to earn",
            "complete tasks to earn money",
            "recharge your wallet to earn",
            "job ke liye registration fee",
            "paise jama karke job payein",
            "नौकरी पाने के लिए रजिस्ट्रेशन फीस",
        ],
    },

    # C. BANKING AND FINANCIAL SCAMS
    "banking_financial": {
        "name": "Banking and Financial Scams",
        "description": "Fraud involving banking credentials, loans and investments.",
        "priority": "P1",
        "subtypes": [
            "bank_kyc_update",
            "account_blocking_suspension",
            "fake_bank_customer_care",
            "otp_pin_cvv_theft",
            "credit_debit_card_fraud",
            "fake_loan_approval",
            "loan_processing_fee",
            "instant_loan_app_extortion",
            "credit_score_scam",
            "fake_insurance_policy",
            "fake_investment_stock_tips",
            "fake_stock_broker_trading_app",
            "cryptocurrency_forex_scam",
            "ponzi_guaranteed_return",
            "mule_bank_account_recruitment",
        ],
        "indicators": [
            "account freeze",
            "account frozen",
            "account will be blocked",
            "bank account will be blocked",
            "account blocked",
            "account suspension",
            "kyc expiry",
            "kyc verification",
            "complete kyc",
            "update your kyc",
            "verify your kyc",
            "bank verification",
            "otp verification",
            "share your otp",
            "enter your otp",
            "share your pin",
            "share your cvv",
            "guaranteed returns",
            "withdrawal blocked",
            "deposit to unlock",
            "rent your bank account",
            "prevent your account from being blocked",
            "share your otp now",
            "bank account band ho jayega",
            "kyc update karo",
            "kyc verify karo",
            "bank account block ho jayega",
            "otp bhejo",
            "otp share karo",
            "खाता बंद हो जाएगा",
            "बैंक खाता ब्लॉक हो जाएगा",
            "केवाईसी अपडेट करें",
            "केवाईसी सत्यापन करें",
            "ओटीपी साझा करें",
            "account has been suspended",
            "account is suspended",
            "account has been temporarily suspended",
            "banking services",
            "reactivate your account",
            "reactivate banking services",
            "call this number immediately",
            "account access restricted",
            "unusual activity detected",
            "internet banking password",
            "verify your banking password",
            "confirm your bank details",
            "account temporarily disabled",
            "your account will be suspended",
            "complete kyc immediately",
            "account turant block ho jayega",
            "apna kyc update karein",
            "बैंक खाता निलंबित कर दिया गया है",
            "तुरंत केवाईसी पूरी करें",
        ],
    },

    # D. UPI AND PAYMENT SCAMS
    "upi_payment": {
        "name": "UPI and Payment Scams",
        "description": "Fraud involving UPI, QR codes, refunds and payment requests.",
        "priority": "P1",
        "subtypes": [
            "fake_upi_collect_request",
            "qr_code_payment_scam",
            "fake_cashback_qr",
            "refund_request_scam",
            "fake_payment_screenshot",
            "wrong_payment_refund",
            "remote_access_payment_fraud",
            "fake_customer_support_helpline",
            "olx_marketplace_payment_scam",
            "screen_sharing_app_fraud",
        ],
        "indicators": [
            "scan to receive money",
            "scan qr to receive",
            "scan this qr code to receive",
            "scan this qr code to receive your cashback",
            "scan qr code to receive cashback",
            "scan this qr to receive cashback",
            "scan qr to get cashback",
            "enter upi pin for refund",
            "approve collect request",
            "upi collect request",
            "payment request",
            "receive cashback",
            "cashback qr",
            "refund processing fee",
            "payment screenshot",
            "install support app",
            "share screen",
            "send money immediately",
            "verify your upi account",
            "send money to verify",
            "upi pin enter karo",
            "refund ke liye pin",
            "paise receive karne ke liye scan",
            "qr scan karke paise lo",
            "payment approve karo",
            "पैसे प्राप्त करने के लिए स्कैन करें",
            "रिफंड के लिए यूपीआई पिन डालें",
            "यूपीआई कलेक्ट रिक्वेस्ट स्वीकार करें",
            "to receive your refund",
            "scan the qr code for refund",
            "scan qr code for refund",
            "enter your upi pin",
            "upi pin for refund",
            "scan this qr code and enter your upi pin",
            "upi pin daalo",
            "qr scan karo aur pin dalo",
            "refund pane ke liye",
            "refund receive karne ke liye pin",
            "paise receive karne ke liye upi pin",
            "cashback ke liye qr scan karo",
            "रिफंड पाने के लिए यूपीआई पिन डालें",
        ],
    },

    # E. GOVERNMENT AND AUTHORITY IMPERSONATION
    "government_authority": {
        "name": "Government and Authority Impersonation",
        "description": "Fraudsters impersonating government agencies and authorities.",
        "priority": "P2",
        "subtypes": [
            "digital_arrest",
            "fake_police_cbi_ed",
            "fake_trai_disconnection",
            "fake_rbi_officer",
            "fake_aadhaar_pan_update",
            "fake_government_subsidy",
            "lpg_subsidy_kyc",
            "fake_pension_scholarship",
            "fake_pm_scheme_benefit",
            "fake_traffic_challan",
            "fake_electricity_disconnection",
            "fake_tower_installation_offer",
        ],
        "indicators": [
            "arrest warrant",
            "digital arrest",
            "police verification",
            "illegal parcel",
            "sim blocked",
            "electricity disconnected",
            "subsidy release fee",
            "aadhaar misuse",
            "police case",
            "cbi investigation",
            "trai notice",
            "government subsidy",
            "digital arrest notice",
            "पुलिस गिरफ्तारी",
            "डिजिटल अरेस्ट",
            "बिजली कनेक्शन काट दिया जाएगा",
            "सरकारी सब्सिडी",
        ],
    },

    # F. COURIER AND LOGISTICS SCAMS
    "courier_logistics": {
        "name": "Courier and Logistics Scams",
        "description": "Fake parcel, delivery and customs-related fraud.",
        "priority": "P2",
        "subtypes": [
            "fake_fedex_dhl_parcel",
            "illegal_parcel_drug_allegation",
            "customs_clearance_fee",
            "fake_delivery_address_update",
            "fake_parcel_tracking_link",
            "delivery_agent_impersonation",
            "fake_echallan_apk_delivery",
        ],
        "indicators": [
            "parcel seized",
            "illegal package",
            "customs fee",
            "delivery failed",
            "update delivery address",
            "download challan apk",
            "parcel held",
            "customs clearance",
            "delivery pending",
            "courier verification",
            "पार्सल जब्त",
            "डिलीवरी असफल",
            "कस्टम फीस",
            "your parcel is on hold",
            "package on hold",
            "package held",
            "pay delivery fee",
            "pay a small delivery fee",
            "delivery charges pending",
            "parcel release fee",
            "parcel ke liye payment karo",
            "delivery ke liye fee jama karein",
            "डिलीवरी शुल्क जमा करें",
        ],
    },

    # G. SOCIAL MEDIA AND ACCOUNT SCAMS
    "social_media_account": {
        "name": "Social Media and Account Scams",
        "description": "Fraud involving social media identities and account access.",
        "priority": "P3",
        "subtypes": [
            "instagram_account_recovery",
            "facebook_account_suspension",
            "whatsapp_verification_code_theft",
            "whatsapp_account_rental",
            "fake_profile_impersonation",
            "fake_giveaway_influencer",
            "business_account_takeover",
            "ceo_boss_impersonation",
            "fake_social_media_support",
            "account_recovery_fee",
        ],
        "indicators": [
            "account suspended",
            "verification code",
            "account recovery fee",
            "rent your whatsapp",
            "urgent boss request",
            "account will be deleted",
            "instagram account blocked",
            "facebook account disabled",
            "whatsapp verification code",
            "share your verification code",
            "social media support",
            "अकाउंट बंद हो जाएगा",
            "वेरिफिकेशन कोड भेजें",
            "permanently disabled",
            "confirm your login credentials",
            "confirm your login credentials immediately",
            "verify login credentials",
            "your account will be permanently disabled",
            "account permanently disable ho jayega",
            "login details verify karo",
            "लॉगिन क्रेडेंशियल की पुष्टि करें",
        ],
    },

    # H. RELATIONSHIP AND PERSONAL SCAMS
    "relationship_personal": {
        "name": "Relationship and Personal Scams",
        "description": "Fraud involving emotional manipulation, romance and blackmail.",
        "priority": "P3",
        "subtypes": [
            "romance_dating_scam",
            "matrimonial_fraud",
            "fake_friendship_emotional_manipulation",
            "fake_emergency_money_request",
            "sextortion",
            "intimate_image_blackmail",
            "dating_app_cafe_extortion",
            "fake_video_call_blackmail",
        ],
        "indicators": [
            "emergency money",
            "send private photos",
            "pay or expose",
            "blackmail",
            "video call recording",
            "urgent personal help",
            "send money urgently",
            "private video",
            "photo viral",
            "पैसे तुरंत भेजो",
            "फोटो वायरल कर दूंगा",
            "ब्लैकमेल",
        ],
    },

    # I. TECHNOLOGY AND DEVICE SCAMS
    "technology_device": {
        "name": "Technology and Device Scams",
        "description": "Fraud involving malicious applications and remote device access.",
        "priority": "P4",
        "subtypes": [
            "malicious_apk_download",
            "fake_android_app_update",
            "screen_sharing_remote_access_malware",
            "fake_antivirus_technical_support",
            "sim_swap_fraud",
            "call_forwarding_activation_fraud",
            "malicious_ussd_code",
            "fake_browser_security_alert",
            "qr_phishing_quishing",
            "fake_rto_echallan_application",
        ],
        "indicators": [
            "install unknown apk",
            "enable accessibility",
            "remote access",
            "dial ussd code",
            "activate call forwarding",
            "scan suspicious qr",
            "download apk",
            "install this application",
            "disable play protect",
            "device infected",
            "unknown application",
            "अनजान एपीके इंस्टॉल करें",
            "ऐप डाउनलोड करें",
        ],
    },

    # J. ADVANCED AND EMERGING SCAMS
    "advanced_emerging": {
        "name": "Advanced and Emerging Scams",
        "description": "Emerging fraud involving AI, deepfakes and business impersonation.",
        "priority": "P4",
        "subtypes": [
            "ai_voice_cloning",
            "deepfake_video_impersonation",
            "fake_video_call_identity",
            "ai_generated_fake_support",
            "celebrity_investment_ad_scam",
            "deepfake_family_emergency",
            "fake_government_document",
            "synthetic_identity_document_fraud",
            "business_email_compromise",
            "invoice_payment_redirection",
            "fake_vendor_supplier_payment",
            "mule_account_social_media_recruitment",
        ],
        "indicators": [
            "urgent voice message",
            "family emergency payment",
            "celebrity guaranteed returns",
            "change bank account details",
            "new vendor payment account",
            "rent your bank account",
            "voice cloning",
            "deepfake video",
            "ai generated voice",
            "fake identity document",
            "invoice payment change",
            "bank details changed",
            "बैंक खाता विवरण बदलें",
            "परिवार में आपातकाल",
        ],
    },
}


# --------------------------------------------------
# ADVANCED SOCIAL-ENGINEERING SIGNAL CATALOGUE
# --------------------------------------------------
# These signals describe persuasion tactics. They are intentionally kept
# separate from scam-category indicators so the engine can combine evidence
# without treating a single common phrase as proof of fraud.

SOCIAL_ENGINEERING_SIGNALS: dict[str, dict[str, Any]] = {
    "urgency_time_pressure": {
        "description": "Artificial deadlines or pressure to act immediately.",
        "default_weight": 8,
        "indicators": [
            "act immediately", "within 10 minutes", "within 24 hours",
            "respond immediately", "urgent action required", "last chance",
            "limited time offer", "today only", "abhi turant", "jaldi karo",
            "turant action lo", "aaj hi last date", "तुरंत कार्रवाई करें",
            "अभी जवाब दें", "आज ही अंतिम मौका",
        ],
    },
    "threat_and_fear": {
        "description": "Threats of account closure, arrest, penalty or service loss.",
        "default_weight": 12,
        "indicators": [
            "account will be blocked", "account will be suspended",
            "legal action will be taken", "arrest warrant", "police will arrest you",
            "electricity will be disconnected", "sim will be deactivated",
            "bank account band ho jayega", "police case ho jayega",
            "connection kaat diya jayega", "खाता बंद कर दिया जाएगा",
            "गिरफ्तार कर लिया जाएगा", "कानूनी कार्रवाई की जाएगी",
        ],
    },
    "credential_and_secret_request": {
        "description": "Requests for OTP, PIN, CVV, password or authentication codes.",
        "default_weight": 20,
        "indicators": [
            "share your otp", "tell me your otp", "enter your otp",
            "share your upi pin", "enter your upi pin", "share your cvv",
            "send your password", "share your password", "verification code bhejo",
            "otp bhejo", "pin batao", "अपना ओटीपी साझा करें",
            "यूपीआई पिन बताएं", "पासवर्ड भेजें", "सीवीवी साझा करें",
        ],
    },
    "payment_and_advance_fee_pressure": {
        "description": "Requests to pay fees, deposits or transfers to unlock a benefit.",
        "default_weight": 12,
        "indicators": [
            "pay processing fee", "pay advance fee", "deposit to unlock",
            "pay to receive refund", "send money to verify", "recharge to withdraw",
            "pay registration fee", "security deposit required", "pehle payment karo",
            "paise jama karo", "refund ke liye payment", "शुल्क जमा करें",
            "पहले पैसे भेजें", "रिफंड पाने के लिए भुगतान करें",
        ],
    },
    "authority_and_brand_impersonation": {
        "description": "Claims of being a bank, government body, police or trusted brand.",
        "default_weight": 8,
        "indicators": [
            "rbi officer", "bank verification department", "police cyber cell",
            "cbi officer", "trai department", "customs department",
            "official customer care", "bank manager speaking", "सरकारी अधिकारी",
            "बैंक अधिकारी", "पुलिस विभाग से बोल रहे हैं",
        ],
    },
    "secrecy_and_isolation": {
        "description": "Instructions to hide the interaction or avoid independent verification.",
        "default_weight": 10,
        "indicators": [
            "do not tell anyone", "keep this confidential", "do not contact your bank",
            "do not disconnect the call", "stay on the video call",
            " kisi ko mat batana", "call mat kaatna", "किसी को मत बताना",
            "किसी से बात न करें", "कॉल डिस्कनेक्ट न करें",
        ],
    },
    "remote_access_and_device_control": {
        "description": "Requests to install remote-control or screen-sharing software.",
        "default_weight": 14,
        "indicators": [
            "install anydesk", "install teamviewer", "install remote access app",
            "share your screen", "enable accessibility permission",
            "download this apk", "screen share karo", "app install karo",
            "स्क्रीन शेयर करें", "रिमोट एक्सेस ऐप इंस्टॉल करें",
        ],
    },
    "too_good_to_be_true": {
        "description": "Unusually high or guaranteed rewards, returns or earnings.",
        "default_weight": 7,
        "indicators": [
            "guaranteed profit", "double your money", "guaranteed returns",
            "earn 5000 daily", "no risk high return", "free cash reward",
            "ghar baithe guaranteed income", "paise double", "बिना जोखिम अधिक मुनाफा",
            "गारंटीड कमाई", "पैसे दोगुने करें",
        ],
    },
}


# High-sensitivity evidence labels. These are metadata, not probabilities.
HIGH_SENSITIVITY_INDICATOR_TYPES = {
    "credential_theft": {"severity": "CRITICAL", "weight": 20},
    "upi_pin_or_otp_request": {"severity": "CRITICAL", "weight": 22},
    "remote_access_installation": {"severity": "HIGH", "weight": 14},
    "advance_fee_for_benefit": {"severity": "HIGH", "weight": 12},
    "threat_based_account_action": {"severity": "HIGH", "weight": 12},
}


def normalize_taxonomy_text(value: str) -> str:
    """Normalize lookup text without changing the original submitted message."""
    import re
    import unicodedata

    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value).casefold()
    value = value.replace("\u200b", "").replace("\ufeff", "")
    value = re.sub(r"\s+", " ", value)

    return value.strip()


def get_social_engineering_signals() -> dict[str, dict[str, Any]]:
    """Return the social-engineering signal catalogue."""
    return {
        key: {**value, "indicators": list(value["indicators"])}
        for key, value in SOCIAL_ENGINEERING_SIGNALS.items()
    }


def get_indicator_metadata() -> dict[str, dict[str, Any]]:
    """Build backward-compatible metadata for every category indicator."""
    result: dict[str, dict[str, Any]] = {}

    severity_by_priority = {
        "P1": "HIGH",
        "P2": "MEDIUM",
        "P3": "MEDIUM",
        "P4": "LOW",
    }

    for category_id, category in SCAM_TAXONOMY.items():
        for indicator in category.get("indicators", []):
            if isinstance(indicator, str):
                key = normalize_taxonomy_text(indicator)

                result.setdefault(key, {
                    "indicator": indicator,
                    "category_id": category_id,
                    "priority": category.get("priority", "P4"),
                    "severity": severity_by_priority.get(
                        category.get("priority"), "LOW"
                    ),
                    "evidence_type": "category_phrase_match",
                })

    return result


def find_indicator_matches(text: str) -> list[dict[str, str]]:
    """Find literal taxonomy phrases; this is a lookup helper, not a classifier."""
    import re

    normalized = normalize_taxonomy_text(text)

    if not normalized:
        return []

    matches: list[dict[str, str]] = []

    for category_id, category in SCAM_TAXONOMY.items():
        for indicator in category.get("indicators", []):
            phrase = normalize_taxonomy_text(indicator)

            if phrase and re.search(
                r"(?<!\w)" + re.escape(phrase) + r"(?!\w)",
                normalized,
            ):
                matches.append({
                    "category_id": category_id,
                    "indicator": indicator,
                })

    return matches
    # --------------------------------------------------
# 1. CATEGORY FUNCTIONS
# --------------------------------------------------

def get_all_categories() -> list[dict[str, Any]]:
    """Return all scam categories."""
    return [
        {
            "category_id": category_id,
            **category_data,
        }
        for category_id, category_data in SCAM_TAXONOMY.items()
    ]


def get_category(category_id: str) -> dict[str, Any] | None:
    """Return a category by its ID."""
    category = SCAM_TAXONOMY.get(category_id)

    if category is None:
        return None

    return {
        "category_id": category_id,
        **category,
    }


def get_all_subtypes() -> list[dict[str, str]]:
    """Return all category and subtype combinations."""
    result = []

    for category_id, category_data in SCAM_TAXONOMY.items():
        for subtype_id in category_data.get("subtypes", []):
            result.append({
                "category_id": category_id,
                "category_name": category_data["name"],
                "subtype_id": subtype_id,
            })

    return result


def find_subtype(subtype_id: str) -> dict[str, Any] | None:
    """Find a subtype and its parent category."""
    for category_id, category_data in SCAM_TAXONOMY.items():
        if subtype_id in category_data.get("subtypes", []):
            return {
                "category_id": category_id,
                "category_name": category_data["name"],
                "priority": category_data["priority"],
                "subtype_id": subtype_id,
            }

    return None


# --------------------------------------------------
# 2. TAXONOMY SUMMARY
# --------------------------------------------------

def get_taxonomy_summary() -> dict[str, Any]:
    """Return taxonomy statistics."""

    category_count = len(SCAM_TAXONOMY)

    subtype_count = sum(
        len(category.get("subtypes", []))
        for category in SCAM_TAXONOMY.values()
    )

    indicator_count = sum(
        len(category.get("indicators", []))
        for category in SCAM_TAXONOMY.values()
    )

    return {
        "taxonomy_version": TAXONOMY_VERSION,
        "region": TAXONOMY_REGION,
        "supported_language_groups": SUPPORTED_LANGUAGE_GROUPS,
        "category_count": category_count,
        "subtype_count": subtype_count,
        "indicator_count": indicator_count,
    }


# --------------------------------------------------
# 3. TAXONOMY VALIDATION
# --------------------------------------------------

def validate_taxonomy() -> dict[str, Any]:
    """
    Validate taxonomy structure and integrity.

    Note:
    Validation checks data structure.
    It does not measure scam detection accuracy.
    """

    errors = []
    warnings = []

    seen_subtypes = set()
    total_subtypes = 0
    total_indicators = 0

    if not isinstance(SCAM_TAXONOMY, dict):
        return {
            "valid": False,
            "category_count": 0,
            "subtype_count": 0,
            "unique_subtype_count": 0,
            "error_count": 1,
            "warning_count": 0,
            "errors": ["SCAM_TAXONOMY must be a dictionary."],
            "warnings": [],
        }

    if not SCAM_TAXONOMY:
        errors.append("SCAM_TAXONOMY is empty.")

    for category_id, category in SCAM_TAXONOMY.items():

        if not isinstance(category_id, str) or not category_id.strip():
            errors.append("Invalid category ID.")
            continue

        if not isinstance(category, dict):
            errors.append(
                f"{category_id}: category data must be a dictionary."
            )
            continue

        required_fields = [
            "name",
            "description",
            "priority",
            "subtypes",
            "indicators",
        ]

        for field in required_fields:
            if field not in category:
                errors.append(
                    f"{category_id}: missing required field '{field}'."
                )

        name = category.get("name")
        description = category.get("description")
        priority = category.get("priority")
        subtypes = category.get("subtypes")
        indicators = category.get("indicators")

        if not isinstance(name, str) or not name.strip():
            errors.append(f"{category_id}: invalid category name.")

        if not isinstance(description, str) or not description.strip():
            errors.append(
                f"{category_id}: invalid category description."
            )

        if priority not in VALID_PRIORITIES:
            errors.append(
                f"{category_id}: invalid priority '{priority}'."
            )

        if not isinstance(subtypes, list):
            errors.append(
                f"{category_id}: subtypes must be a list."
            )
        else:
            if not subtypes:
                warnings.append(
                    f"{category_id}: category has no subtypes."
                )

            for subtype_id in subtypes:
                total_subtypes += 1

                if not isinstance(subtype_id, str) or not subtype_id.strip():
                    errors.append(
                        f"{category_id}: invalid subtype ID."
                    )
                    continue

                if subtype_id in seen_subtypes:
                    errors.append(
                        f"Duplicate subtype ID: {subtype_id}"
                    )
                else:
                    seen_subtypes.add(subtype_id)

        if not isinstance(indicators, list):
            errors.append(
                f"{category_id}: indicators must be a list."
            )
        else:
            if not indicators:
                warnings.append(
                    f"{category_id}: category has no indicators."
                )

            for indicator in indicators:
                total_indicators += 1

                if not isinstance(indicator, str) or not indicator.strip():
                    errors.append(
                        f"{category_id}: invalid indicator."
                    )

            normalized_indicators = [
                indicator.strip().lower()
                for indicator in indicators
                if isinstance(indicator, str) and indicator.strip()
            ]

            if len(normalized_indicators) != len(
                set(normalized_indicators)
            ):
                warnings.append(
                    f"{category_id}: duplicate indicators found."
                )

    # Cross-category duplicates are allowed for real-world overlap,
    # but are surfaced so the engine can deduplicate evidence before scoring.
    indicator_categories: dict[str, set[str]] = {}

    for category_id, category in SCAM_TAXONOMY.items():
        category_indicators = (
            category.get("indicators", [])
            if isinstance(category, dict)
            else []
        )

        for indicator in category_indicators:
            if isinstance(indicator, str) and indicator.strip():
                normalized = normalize_taxonomy_text(indicator)

                indicator_categories.setdefault(
                    normalized, set()
                ).add(category_id)

    cross_category_duplicates = [
        phrase
        for phrase, category_ids in indicator_categories.items()
        if len(category_ids) > 1
    ]

    if cross_category_duplicates:
        warnings.append(
            f"{len(cross_category_duplicates)} indicator phrase(s) "
            "appear in multiple categories; deduplicate evidence before scoring."
        )

    for signal_id, signal in SOCIAL_ENGINEERING_SIGNALS.items():

        if (
            not isinstance(signal, dict)
            or not isinstance(signal.get("indicators"), list)
        ):
            errors.append(
                f"Invalid social-engineering signal group: {signal_id}"
            )
            continue

        if (
            not isinstance(signal.get("default_weight"), int)
            or not 0 <= signal["default_weight"] <= 30
        ):
            errors.append(
                f"{signal_id}: default_weight must be an integer from 0 to 30."
            )

    return {
        "valid": len(errors) == 0,
        "taxonomy_version": TAXONOMY_VERSION,
        "category_count": len(SCAM_TAXONOMY),
        "subtype_count": total_subtypes,
        "unique_subtype_count": len(seen_subtypes),
        "indicator_count": total_indicators,
        "social_engineering_signal_group_count": len(
            SOCIAL_ENGINEERING_SIGNALS
        ),
        "cross_category_duplicate_count": len(
            cross_category_duplicates
        ),
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
    }


# --------------------------------------------------
# 4. MODULE SELF-CHECK
# --------------------------------------------------

if __name__ == "__main__":
    import json

    print("\nTRACEON AI - ADVANCED TAXONOMY SUMMARY")
    print("=" * 50)

    print(json.dumps(
        get_taxonomy_summary(),
        indent=4,
        ensure_ascii=False,
    ))

    print("\nTAXONOMY VALIDATION")
    print("=" * 50)

    print(json.dumps(
        validate_taxonomy(),
        indent=4,
        ensure_ascii=False,
    ))