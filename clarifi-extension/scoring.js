// ClariFi shared scoring helpers.
// This file is written as a tiny UMD module so it can run in MV3, content scripts, and Node tests.

(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ClariFiScoring = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const TRUSTED_DOMAINS = [
    "google.com", "gmail.com", "youtube.com", "github.com", "apple.com", "icloud.com",
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "amazon.com", "wikipedia.org",
    "reddit.com", "x.com", "linkedin.com", "facebook.com", "instagram.com", "netflix.com",
    "spotify.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "irs.gov", "ssa.gov",
    "paypal.com", "usps.com", "slack.com", "commonapp.org", "espn.com", "mlb.com", "mlb.tv", "yahoo.com",
    "openai.com", "chatgpt.com", "coursera.org", "coursera.com", "collegeboard.org", "instructure.com",
    "canvaslms.com", "blackboard.com", "moodlecloud.com", "clever.com", "classlink.com", "powerschool.com",
    "hcpss.me", "hcpss.org",
  ];

  const TRACKING_DOMAINS = [
    "google.com", "googleadservices.com", "doubleclick.net", "mailchimp.com", "list-manage.com",
    "sendgrid.net", "hubspotlinks.com", "mandrillapp.com", "salesforce.com", "constantcontact.com",
  ];

  const SHORTENER_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rebrand.ly", "cutt.ly", "is.gd",
    "buff.ly", "lnkd.in", "tiny.cc", "shorturl.at", "rb.gy",
  ];

  const SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".loan", ".work", ".gq", ".ml", ".cf", ".tk", ".zip", ".mov"];
  const OFFICIAL_EXTENSION_MARKETPLACES = Object.freeze([
    { browser: "Chrome", hosts: ["chromewebstore.google.com"], pathPattern: /^\/detail\//i },
    { browser: "Edge", hosts: ["microsoftedge.microsoft.com"], pathPattern: /^\/addons\/detail\//i },
    { browser: "Firefox", hosts: ["addons.mozilla.org"], pathPattern: /^\/[a-z-]+\/firefox\/addon\//i },
  ]);

  const BRAND_TARGETS = [
    { brand: "Amazon", domains: ["amazon.com"], tokens: ["amazon", "prime", "aws"] },
    { brand: "Apple", domains: ["apple.com", "icloud.com"], tokens: ["apple", "icloud"] },
    { brand: "Microsoft", domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"], tokens: ["microsoft", "office", "outlook", "onedrive"] },
    { brand: "Google", domains: ["google.com", "gmail.com"], tokens: ["google", "gmail", "workspace"] },
    { brand: "PayPal", domains: ["paypal.com"], tokens: ["paypal"] },
    { brand: "Stripe", domains: ["stripe.com"], tokens: ["stripe"] },
    { brand: "Visa", domains: ["visa.com", "visaonline.com"], tokens: ["visa"] },
    { brand: "McAfee", domains: ["mcafee.com"], tokens: ["mcafee"] },
    { brand: "Chase", domains: ["chase.com"], tokens: ["chase"] },
    { brand: "Bank of America", domains: ["bankofamerica.com"], tokens: ["bankofamerica", "bofa"] },
    { brand: "Wells Fargo", domains: ["wellsfargo.com"], tokens: ["wellsfargo"] },
    { brand: "IRS", domains: ["irs.gov"], tokens: ["irs", "taxrefund", "tax refund"] },
    { brand: "SSA", domains: ["ssa.gov"], tokens: ["ssa", "social security"] },
    { brand: "USPS", domains: ["usps.com"], tokens: ["usps", "postal", "package"] },
    { brand: "Slack", domains: ["slack.com"], tokens: ["slack"] },
    { brand: "Common App", domains: ["commonapp.org"], tokens: ["common app", "commonapp"] },
    { brand: "Harvard", domains: ["harvard.edu"], tokens: ["harvard"] },
    { brand: "University of Maryland", domains: ["umd.edu"], tokens: ["umd", "maryland"] },
    { brand: "Penn State", domains: ["psu.edu", "pennstate.edu"], tokens: ["pennstate", "penn state", "psu"] },
  ];

  const PROTECTED_VISIBLE_DOMAINS = new Set(BRAND_TARGETS.flatMap((target) => target.domains));

  const URGENCY_PATTERNS = [
    /expires?\s+(in|within|soon|today|tonight|tomorrow|\d+)/i,
    /\d+:\d{2}\s*(remaining|left|to claim)?/i,
    /act\s+now/i,
    /limited\s+time/i,
    /only\s+\d+\s+left/i,
    /don'?t\s+miss/i,
    /last\s+chance/i,
    /hurry[!.]?/i,
    /urgent\s+(action|required)/i,
    /immediately/i,
  ];

  const BENIGN_URGENCY_PATTERNS = [
    /sale|discount|coupon|promo|clearance|inventory|tickets?|event|webinar|class|course|registration|register by|deadline|appointment|reservation|open house|application deadline|campus|college|university|scholarship/i,
  ];

  const SCAM_CONTEXT_PATTERNS = [
    /reward|prize|winner|claim|gift card|free iphone|verification|verify (your )?(account|identity)|account suspended|unauthorized login|password reset|security code|otp|one[-\s]?time code|payment|billing|card update|refund pending|bank|wire transfer|zelle|cash app|venmo|crypto|bitcoin|wallet|seed phrase|irs|tax|government|delivery failed|shipping fee|package fee/i,
  ];

  const SENSITIVE_FIELD_PATTERNS = [
    /password|passcode|security code|otp|one[-\s]?time code|social security|\bssn\b|credit card|card number|\bcvv\b|routing|bank account|\bpin\b|seed phrase|recovery phrase|wallet/i,
  ];

  const PRIVATE_SUFFIXES = ["github.io", "vercel.app", "netlify.app", "pages.dev", "web.app", "firebaseapp.com"];
  const KNOWN_AUTH_PROVIDER_DOMAINS = [
    "login.microsoftonline.com",
    "microsoftonline.com",
    "accounts.google.com",
    "okta.com",
    "instructure.com",
    "canvaslms.com",
    "clever.com",
    "classlink.com",
    "powerschool.com",
    "blackboard.com",
    "moodlecloud.com",
  ];
  const CENTRAL_AUTH_PROVIDER_HOSTS = new Set([
    "accounts.google.com",
    "login.microsoftonline.com",
  ]);
  const PUBLIC_PREVIEW_HOST_PATTERN = /^(?:localhost|127\.0\.0\.1)$|(?:^|\.)((?:vercel|netlify)\.app|pages\.dev|github\.io|web\.app|appspot\.com|firebaseapp\.com)$/i;
  const INSTITUTIONAL_LOGIN_CONTEXT_PATTERN = /\b(?:school|public school|district|college|university|student|students|faculty|staff|campus|library|portal|canvas|instructure|blackboard|moodle|clever|classlink|powerschool|sso|saml|cas|okta|parent|guardian|digital citizenship)\b/i;
  const ORDINARY_LOGIN_CONTEXT_PATTERN = /\b(?:username|email|password|forgot password|sign in|log in|login|account activation|student login|portal)\b/i;
  const DEV_PREVIEW_REAL_BRAND_PATTERN = /\b(?:microsoft|google|office|canvas|blackboard|powerschool|clever|classlink|okta|school|college|university|district)\b/i;
  const PAYMENT_COMBINATION_PATTERN = /payment|billing|card|fee|refund/i;
  const SENSITIVE_COMBINATION_PATTERN = /password|credential|security code|ssn|sensitive/i;
  const PRIMARY_RISK_PAYMENT_PATTERN = /card|bank|payment|cvv|routing|ssn|identity/i;
  const REDIRECT_PARAM_PATTERN = /^(url|u|target|redirect|redirect_uri|next|dest|destination|to|continue|return|return_url|returnurl)$/i;
  const COUNTRY_CODE_SECOND_LEVEL_SUFFIX_PATTERN = /^(co|com|org|net|ac|edu|gov)\.[a-z]{2}$/i;
  const TRUSTED_PUBLIC_SUFFIX_PATTERN = /\.(gov|mil)$/;
  const TRUSTED_PUBLIC_OR_EDU_SUFFIX_PATTERN = /\.(gov|mil|edu)$/;
  const INSTITUTIONAL_PUBLIC_SUFFIX_PATTERN = /\.(edu|gov|mil)$/;
  const EXPLICIT_SCHOOL_DISTRICT_DOMAINS = ["hcpss.me", "hcpss.org"];
  const INSTITUTIONAL_PROVIDER_DOMAINS = [
    "instructure.com",
    "canvaslms.com",
    "blackboard.com",
    "moodlecloud.com",
    "clever.com",
    "classlink.com",
    "powerschool.com",
    "login.microsoftonline.com",
    "accounts.google.com",
    "okta.com",
  ];
  const BRAND_LOOKALIKE_BAIT_WORDS = new Set([
    "login",
    "signin",
    "sign",
    "in",
    "account",
    "secure",
    "security",
    "verify",
    "verification",
    "update",
    "billing",
    "payment",
    "wallet",
    "delivery",
    "redelivery",
    "fee",
    "refund",
    "benefits",
    "support",
    "portal",
    "auth",
    "authentication",
    "service",
    "help",
    "official",
    "my",
    "id",
    "check",
  ]);
  const BRAND_LOOKALIKE_CONTEXT_PATTERN = /\b(?:login|log in|sign in|signin|account|secure|security|verify|verification|update|billing|payment|support|portal|auth|authentication|password|credential|identity|continue|service|official|id)\b/i;
  const GOOGLE_AD_CLICK_PATH_PATTERN = /^\/(?:pagead\/)?aclk\b/i;
  const LABEL_LETTER_PATTERN = /[a-z]/;
  const LABEL_DIGIT_PATTERN = /\d/;
  const LABEL_DIGIT_MATCH_PATTERN = /\d/g;
  const LABEL_TRANSITION_PATTERN = /(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])/g;
  const LONG_HEX_LABEL_PATTERN = /^[a-f0-9]{20,}$/i;
  const GOOGLE_SEARCH_HOST_PATTERN = /^(www\.)?google\.[a-z.]+$/i;
  const GMAIL_LIST_ROUTE_PATTERN = /#(inbox|category\/|search\/|sent|snoozed|starred|important|drafts|all|spam|trash)/;
  const GMAIL_LIST_DOM_PATTERN = /role=.?(main|grid|row).?|aria-label=.?(inbox|primary|promotions|updates|message list)|data-tooltip=.?(refresh|more)|compose/;
  const GMAIL_OPENED_MESSAGE_DOM_PATTERN = /aria-label=.?(message body|reply|forward)|\bshow original\b|data-message-id|role=.?listitem.?/;
  const GMAIL_MESSAGE_ACTION_PATTERN = /reply|forward|from:|to:|subject/;
  const WEBMAIL_HOST_PATTERN = /outlook\.live\.com|outlook\.office\.com|mail\.yahoo\.com|proton\.me|protonmail\.com/;
  const WEBMAIL_INBOX_PATTERN = /inbox|message list|primary|promotions|updates/;
  const LINKEDIN_HOST_PATTERN = /linkedin\.com$/;
  const LINKEDIN_DASHBOARD_PATTERN = /feed|jobs|learning|school|inbox|messaging|notifications|search/;
  const COURSERA_HOST_PATTERN = /coursera\.(org|com)$/;
  const COURSERA_DASHBOARD_PATTERN = /learn|course|program|dashboard|assignments|grades|week|module|lecture/;
  const OPENAI_DASHBOARD_HOST_PATTERN = /chatgpt\.com$|openai\.com$/;
  const OPENAI_DASHBOARD_PATTERN = /chat|gpts|library|projects|settings|history|conversation|docs|platform/;
  const SLACK_APP_PATH_PATTERN = /\/(?:client|archives|messages|threads|search|notifications|apps|workspace)\b/i;
  const PREDATORY_POPUP_PAGE_PATTERN = /vpn is suggested|download the vpn|your browsing.*download activity|may be not private|virus detected|malware detected|(?:your )?(?:windows|device|computer|system|browser) (?:is|has been) infected(?: with \d+ (?:virus|viruses|threats?))?|browser locked|download now to continue|required download|security scan required/;
  const SOCIAL_HOST_PATTERN = /reddit\.com$|discord\.com$/;
  const BROAD_SOCIAL_HOST_PATTERN = /facebook\.com|x\.com|twitter\.com|linkedin\.com|instagram\.com|threads\.net/;
  const SOCIAL_FEED_PATTERN = /feed|home|timeline|inbox|messages|notifications|search|thread|comments/;
  const DASHBOARD_CONTEXT_PATTERN = /\b(?:dashboard|admin|console|portal|inbox|notifications|activity|analytics)\b/;
  const DASHBOARD_DOM_PATTERN = /\b(?:table|list|row|filter|sort|settings|profile)\b|role=.?\b(?:grid|row|list|table)\b.?/;
  const ARTICLE_CONTEXT_PATTERN = /article|byline|published|newsletter|reporting|read more|story|wiki|help page|documentation|guide|people also ask|ai overview|search results|thread|forum/;
  const ARTICLE_RISK_TOPIC_PATTERN = /scam|fraud|phishing|crypto|irs|password|bank|security/;
  const NOTIFICATION_DISCUSSION_CONTEXT_PATTERN = /\b(?:search results?|people also ask|ai overview|related searches|article|blog|discussion|discussing|conversation|explains?|describes?|documentation|help page|guide|wiki|fandom|forum|thread|reddit|research|report|example|demo|demonstration|mockup|preview|awareness|training|warning|warning about|how to remove|what is|why am i seeing|learn how|security guide|scam|phishing|trap|malicious|attackers?|adware|unwanted programs?)\b/i;
  const NOTIFICATION_SAFE_INSTRUCTION_PATTERN = /\b(?:do not|don't|never|avoid|should not|shouldn't|real captcha checks do not|real captchas do not|press block|click block)\b.{0,80}\b(?:click|press|tap|select|choose|allow|enable|notifications?|permission)\b/i;
  const CHECKOUT_CONTEXT_PATTERN = /checkout|payment|card number|billing address|cvv|place order/;
  const LOGIN_CONTEXT_PATTERN = /sign in|login|log in|password|two-factor|verification code/;
  const LOGIN_PATH_PATTERN = /login|signin|account/;
  const DOWNLOAD_CONTEXT_PATTERN = /download|installer|software update|browser update/;
  const FORM_DOM_PATTERN = /<form/i;
  const FORM_CONTEXT_PATTERN = /submit|contact form|application form|registration form/;
  const SPARSE_PAGE_DOM_PATTERN = /\bsparse-page\b/;
  const BRAND_DISCUSSION_CONTEXT_PATTERN = /\b(article|blog|report|research|discussion|discusses|explains|guide|news|analysis|awareness|training|example|case study|warning about|learn about|how (?:a |the )?(?:scam|phishing|attack|attacker))\b/;
  const BRAND_CREDENTIAL_ACTION_PATTERN = /\b(sign in|log in|login|verify|confirm|authenticate|restore|unlock|update|submit|enter|provide|continue)\b.{0,80}\b(account|identity|password|credential|email|security code|verification code|otp|payment)\b|\b(account|identity|password|credential|security code|verification code|otp)\b.{0,80}\b(required|to continue|now|below|here|submit|enter|provide|verify)\b/;
  const LOOKALIKE_SUBSTITUTION_PATTERN = /0|1|3|5|rn|vv/;
  const PUNYCODE_HOST_PATTERN = /^xn--/i;
  const IPV4_HOST_PATTERN = /^(\d{1,3}\.){3}\d{1,3}$/;
  const SCAM_KEYWORD_URL_PATTERN = /claim|reward|prize|verify|billing|payment|card|wallet|refund|delivery|security|login|suspended/i;
  const EXPLICIT_URL_TEXT_PATTERN = /https?:\/\//i;
  const WWW_TEXT_PATTERN = /\bwww\./i;
  const LINK_DISCUSSION_CONTEXT_PATTERN = /\b(article|blog|report|research|discussion|discusses|explains|guide|analysis|awareness|training|warning about|case study|documentation|how scams work|how attackers|phishing prevention)\b/i;
  const LINK_DIRECT_ACTION_PATTERN = /\b(sign in|log in|login|enter|submit|provide|verify|confirm|update|pay|continue)\b.{0,70}\b(your|password|credential|account|identity|security code|otp|card|bank|fee)\b/i;
  const LINK_HIGH_RISK_ACTION_PATTERN = /account suspended|verify (?:your )?(?:account|identity)|payment (?:required|failed)|pay (?:a |the )?fee|billing update|refund pending|password|login|otp|security code|card number|bank account|seed phrase|\birs\b|tax refund|shipping fee|delivery failed/i;
  const LINK_STUDENT_OPPORTUNITY_PATTERN = /\b(scholarship|award|internship|job)\b/i;
  const LINK_STUDENT_RISK_ACTION_PATTERN = /\b(pay|fee|password|login|verify|bank|card|ssn|security code|otp)\b/i;
  const STREAMING_VISIBLE_ACTION_PATTERN = /\b(?:watch|play|stream)\b/i;
  const STREAMING_LOCAL_CONTEXT_PATTERN = /\b(?:stream(?:er|ing)?|channel|server|player|ads?|pop-?ups?|mirror|dazn)\b/i;
  const EDUCATIONAL_LIBRARY_STREAMING_CONTEXT_PATTERN = /\b(?:school|district|library|catalog|ebooks?|databases?|instructional apps?|canvas|clever|student|college|university|course|tutorial|lesson|classroom)\b/i;

  const PAGE_TEXT_EVIDENCE_CHECKS = [
    [/account suspended|verify immediately|unauthorized login|unusual sign.?in|security alert/i, "account-threat", "Account threat language", "The page uses account suspension, unauthorized login, or immediate verification language.", 24],
    [/refund pending|payment failed|billing update|card update|shipping fee|delivery failed|pay (a )?fee/i, "payment-pressure", "Payment or delivery fee pressure", "The page asks for billing, refund, card, or shipping-fee action.", 24],
    [/gift card|wire transfer|zelle|cash app|venmo|bitcoin|crypto|wallet|seed phrase|recovery phrase/i, "irreversible-payment", "Irreversible payment request", "The page asks for gift cards, wire transfer, crypto, wallet, seed phrase, or peer-to-peer payment.", 32],
    [/password|passcode|one[-\s]?time code|otp|security code|social security|\bssn\b|card number|\bcvv\b|routing number/i, "sensitive-data", "Sensitive data request", "The page requests credentials, security codes, identity data, or payment details.", 28],
    [/(?:virus|malware) detected|(?:windows|device|computer|system|browser) (?:is |has been )?infected(?: with \d+ (?:virus|viruses|threats?))?|infected with (?:a )?(?:virus|viruses|malware)|under (?:a )?(?:virus|malware|security) threat|compromised websites?|browser locked|security scan required|(?:microsoft|apple|chrome|mcafee|norton) (?:security|support|warning)/i, "scareware-popup", "Fake virus alert - pressure to call a phone number or install remote access software", "The popup imitates a security warning to push a scan, download, support call, or other action.", 38],
  ];

  const PREDATORY_POPUP_PATTERNS = {
    phone: /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]\d{4}/,
    remoteAccess: /remote access|remote desktop|anydesk|teamviewer|screen share|give us access|support session/i,
    paymentPressure: /gift card|wire transfer|bank transfer|crypto|bitcoin|payment app|zelle|cash app|venmo|refund fee/i,
    forcedAction: /download the vpn|download now|required download|update now|download .{0,28}(?:update|player|vpn|extension).{0,32}(?:continue|protect|secure)|install .{0,24}(?:extension|update|player|vpn)|run (?:a )?(?:quick|security|virus|malware) scan|scan (?:now|your (?:device|computer|pc))|remove (?:the )?(?:virus|malware|threats?)|clean (?:now|your (?:device|computer|pc))|call (?:now|support)|click allow|enable notifications|continue to (?:watch|browse|download|open)|unlock content|\bproceed\b|renew (?:now|your (?:subscription|protection))|activate protection|fix now|resolve now/i,
    securityClaim: /virus|viruses|malware|infected|under (?:a )?(?:virus|malware|security) threat|compromised websites?|security (?:warning|alert|scan|issue|vulnerability)|safety warning|browser locked|not private|unsafe|vpn|out of date|outdated|known vulnerabilities?/i,
  };
  const TRUSTED_VPN_PRODUCT_DOMAIN_PATTERN = /^(?:protonvpn\.com|nordvpn\.com|expressvpn\.com|surfshark\.com|mullvad\.net|mozilla\.org)$/i;
  const SECURITY_DOWNLOAD_SCARE_PATTERNS = [
    /\bvpn is suggested\b/i,
    /\byour (?:browsing|streaming|download) activity\b.{0,90}\b(?:not private|unsafe|unsecure|insecure|exposed)\b/i,
    /\b(?:may be not private|not private|unsafe|unsecure|insecure)\b/i,
    /\bbrowse the web securely\b/i,
    /\b(?:protect|secure) (?:this|your) (?:device|browser|activity|connection)\b/i,
    /\b(?:privacy|security) (?:risk|warning|notice|recommended|suggested)\b/i,
  ];
  const SECURITY_DOWNLOAD_CTA_PATTERN = /\b(?:download(?: now| the vpn)?|install(?: now)?|get protected|secure now|protect now|continue securely)\b/i;
  const SECURITY_DOWNLOAD_DISCUSSION_PATTERN = /\b(?:article|blog|review|comparison|best vpns?|guide|tutorial|documentation|explains?|discussion|pricing|features|privacy policy|terms|support|faq|learn more)\b/i;
  const SUPPORT_PHONE_CALL_TO_ACTION_PATTERN = /\b(?:call|contact support|contact (?:microsoft|apple|windows|browser|technical|tech) support|call (?:microsoft|apple|windows|browser|technical|tech)?\s*support|call now|call the number shown|support number below|toll[-\s]?free|helpline|speak to (?:an? )?agent|support number|do not close|don't close|immediate assistance|microsoft support|apple support|windows support|tech(?:nical)? support)\b/i;
  const SUPPORT_PHONE_SECURITY_SCARE_PATTERN = /\b(?:virus|viruses|malware|hacked|compromised|locked|blocked|windows defender|microsoft support|apple support|browser security alert|system alert|security alert|security warning|computer (?:has been )?(?:blocked|locked|infected)|device (?:has been )?(?:blocked|locked|infected))\b/i;
  const SUPPORT_PHONE_PRESSURE_PATTERN = /\b(?:call (?:before closing|to unlock|to remove|(?:microsoft|apple|windows|browser|technical|tech)?\s*support (?:now|immediately)|support immediately|the number shown|now|immediately)|contact (?:microsoft|apple|windows|browser|technical|tech)?\s*support immediately|support number below|do not close|don't close|do not restart|don't restart|do not shut down|don't shut down|unlock (?:your )?(?:computer|device|browser|system)|remove (?:the )?(?:virus|malware)|immediate assistance|required immediately|blocked until|locked until)\b/i;
  const RESUME_CONTACT_CONTEXT_PATTERN = /\b(?:resume|curriculum vitae|\bcv\b|education|experience|skills|linkedin|github|email|portfolio|contact|gpa|projects|honors|class of|certifications|activities|leadership|coursework|developer|engineer|student|founder|work experience)\b/i;

  const POPUP_TEXT_SIGNAL_TYPES = new Set(["notification-trap", "forced-download-ad", "scareware-popup"]);
  const VISUAL_VERIFICATION_PATTERN = /\b(?:not a robot|captcha|human check|human verification|suspicious traffic|ddos[-\s]?guard|botguard|verify (?:your|this) (?:browser|device|session)|checking your browser|security check)\b/i;
  const SUSPICIOUS_VERIFICATION_CONTEXT_PATTERN = /\b(?:not the robot|suspicious traffic|ddos[-\s]?guard|botguard|security check|verify (?:your|this) (?:browser|device|session)|prove (?:you are|you're) human)\b/i;
  const BENIGN_VERIFICATION_PROVIDER_PATTERN = /\b(?:recaptcha|hcaptcha|turnstile|cloudflare|select every square|select all images|privacy terms)\b/i;
  const DECISIVE_ACTION_TYPES = new Set(["notification-trap", "visual-verification", "sensitive-form", "brand-impersonation", "link-mismatch", "forced-download-ad", "scareware-popup", "support-phone", "remote-access", "popup-payment"]);
  const DECISIVE_POPUP_CORE_TYPES = new Set(["forced-download-ad", "scareware-popup", "support-phone", "remote-access", "popup-payment"]);
  const POPUP_ACTION_EVIDENCE_TYPES = new Set(["forced-popup-action", "support-phone", "remote-access", "popup-payment"]);
  const PAGE_INTERVENTION_TYPES = new Set(["notification-trap", "visual-verification", "forced-download-ad", "scareware-popup", "support-phone", "remote-access", "popup-payment"]);
  const HARD_RISK_SIGNAL_TYPES = new Set([
    "brand-impersonation",
    "link-mismatch",
    "form-action-mismatch",
    "insecure-form-action",
    "notification-trap",
    "visual-verification",
    "forced-download-ad",
    "scareware-popup",
    "support-phone",
    "remote-access",
    "popup-payment",
    "irreversible-payment",
    "unverified-extension-install",
  ]);
  const HARD_URL_SIGNAL_LABELS = new Set(["Punycode hostname", "IP-address host"]);
  const MEDIUM_UNCERTAINTY_SIGNAL_TYPES = new Set(["opaque-destination", "login-uncertainty"]);

  const SCAM_PATTERN_RULES = [
    [/click allow|enable notifications|not a robot|notification permission/, "notification permission trap"],
    [/vpn|download now|forced download|software download|download activity|not private/, "predatory download or VPN ad"],
    [/virus|malware|browser locked|call support|scareware/, "scareware support scam"],
    [/seed phrase|crypto|bitcoin|wallet|investment|guaranteed return|trading/, "investment or crypto fraud"],
    [/support|technician|call now|remote access|security alert/, "fake support scam"],
    [/package|delivery|postal|usps|shipping fee|missed shipment|tracking/, "delivery scam"],
    [/\birs\b|tax refund|tax payment|refund pending|government tax/, "government or tax scam"],
    [/password|login|sign.?in|verify account|account recovery|credential|security code|otp/, "phishing login"],
  ];

  const COMBINATION_RULES = [
    ["urgency", (signal) => signal.type === "urgency"],
    ["payment request", (signal) => signal.category === "payment" || signal.type === "payment-pressure" || signal.type === "popup-payment" || signal.type === "irreversible-payment"],
    ["sensitive data request", (signal) => signal.category === "sensitive" || signal.type === "sensitive-form" || signal.type === "sensitive-data"],
    ["brand impersonation", (signal) => signal.type === "brand-impersonation"],
    ["link mismatch", (signal) => signal.type === "link-mismatch"],
    ["suspicious URL", (signal) => isMeaningfulUrlRiskSignal(signal)],
  ];

  const KNOWN_BAD_SIGNAL_PATTERN = /known bad|blocklist|safe browsing|verified phishing|threat match|user-blocked site|malicious domain reputation/i;
  const PAYMENT_SIGNAL_PATTERN = /payment|billing|card|fee|refund|wire|zelle|cash app|venmo|crypto|wallet/i;
  const SENSITIVE_SIGNAL_PATTERN = /sensitive|credential|password|security code|ssn|card/i;
  const SENSITIVE_FORM_TEXT_PATTERN = /seed phrase|recovery phrase|wallet/;
  const OTP_FORM_TEXT_PATTERN = /\botp\b|one[-\s]?time[-\s]?(?:passcode|password|pin|code)|verification code|authentication code|security code/i;
  // A bare "security code" (no other OTP wording) is the standard label for a card's
  // CVV field. Only treat it as an OTP/2FA signal when it isn't sitting in obvious
  // card-payment context - otherwise every checkout form with a "Security code" field
  // (e.g. Common App's SmartPay, most Stripe-style card forms) gets misread as a
  // one-time-passcode request.
  const CARD_SECURITY_CODE_CONTEXT_PATTERN = /\bcvv2?\b|\bcvc2?\b|card number|credit card|debit card|expir(?:y|ation)(?: date)?|cardholder|billing (?:address|zip)|payment method|checkout|smartpay/i;
  const PAYMENT_FORM_TEXT_PATTERN = /card|cvv|routing|bank|ssn|social security/;
  const PASSWORD_FORM_TEXT_PATTERN = /password/;
  const FORM_STRONG_SCAM_CONTEXT_PATTERN = /account suspended|verify immediately|unauthorized login|security alert|locked today|avoid (?:account )?(?:lock|suspension)|wallet|seed phrase|recovery phrase/i;
  const FORM_PAYMENT_CONTEXT_PATTERN = /\b(?:payment|billing|card|checkout|order|pay|invoice|refund|bank)\b/i;
  const FORM_THREAT_OR_URGENCY_PATTERN = /\b(?:urgent|act now|immediately|today|expires?|suspended|suspension|locked|unauthorized|security warning|security alert|prevent loss|avoid)\b/i;
  const FORM_DECEPTIVE_CONTEXT_PATTERN = /\b(?:captcha|not a robot|browser update|download update|allow notifications?|enable notifications?)\b/i;
  const SENSITIVE_FORM_TYPE_LABELS = {
    seed: ["Crypto wallet recovery request", "The form asks for a seed phrase or wallet recovery phrase.", 42],
    otp: ["OTP/security code request", "The form asks for a one-time passcode or security code.", 34],
    payment: ["Payment or identity data request", "The form asks for payment, bank, or identity data.", 32],
    password: ["Password field", "The form asks for a password.", 18],
  };

  // Decides whether the local form text describes an actual one-time-passcode / 2FA
  // request rather than a card's CVV field. Explicit OTP wording (otp, "one-time
  // code", "verification code", ...) always counts. A lone "security code" only
  // counts when it is NOT accompanied by card/checkout context, since that phrase is
  // the standard CVV label on payment forms and should not, by itself, raise an OTP
  // flag - see scoreSensitiveAction's sensitive-form and paymentOnlySensitiveRequest logic.
  function isOtpRequest(text) {
    const value = String(text || "");
    if (!OTP_FORM_TEXT_PATTERN.test(value)) return false;
    const onlySignalIsBareSecurityCode = /security code/i.test(value) &&
      !/\botp\b|one[-\s]?time[-\s]?(?:passcode|password|pin|code)|verification code|authentication code/i.test(value);
    if (onlySignalIsBareSecurityCode && CARD_SECURITY_CODE_CONTEXT_PATTERN.test(value)) {
      return false;
    }
    return true;
  }

  const NOTIFICATION_PERMISSION_EVIDENCE = {
    guards: {
      negatedInstruction: /\b(?:do not|don't|never|avoid|should not|shouldn't)\b.{0,45}\b(?:click|press|tap|select|choose|allow|enable)\b/,
      discussionContext: NOTIFICATION_DISCUSSION_CONTEXT_PATTERN,
      benignNotificationContinuation: /\b(?:continue|proceed)\s+(?:with\s+)?(?:receiving\s+)?(?:team|workspace|channel|message|app)\s+(?:updates?|messages?|notifications?)\b/,
    },
    phrases: {
      allowAction: /\b(?:click|press|tap|select|choose)\s+["']?allow["']?\b/g,
      notificationPermission: /\b(?:allow|enable|turn on)\s+(?:browser\s+)?notifications?\b/g,
      fakeVerification: /\b(?:not a robot|captcha|human check|human verification|browser check|security verification|device verification|if you(?: are|'re)? human|prove(?:\s+(?:that\s+)?you(?: are|'re)?)?\s+(?:human|not a robot)|confirm(?:\s+that)?\s+you(?: are|'re)?\s+(?:human|not a robot)|verify\s+(?:your|this)\s+(?:browser|device|session))\b/g,
      gatedAction: /\b(?:continue|proceed|access|unlock|watch|view|download|show|open|stream|enter|visit|play|browse|read|use)(?:ing)?\b/g,
      contentGate: /\bproceed(?=\s*(?:[.!?]|$))|\bproceed\s+with\s+(?:the\s+|this\s+|your\s+)?(?:download|content|video|file|stream|access|verification)\b|\bcontinue\s+to\s+(?:the\s+|this\s+)?(?:site|page|video|download|stream|content)\b|\b(?:to\s+)?continue\s+(?:to\s+)?(?:watch(?:ing)?|view(?:ing)?|download(?:ing)?|open(?:ing)?|stream(?:ing)?|access(?:ing)?|unlock(?:ing)?|enter(?:ing)?|visit(?:ing)?|play(?:ing)?|brows(?:e|ing)|read(?:ing)?|us(?:e|ing))\b|\b(?:to\s+)?(?:access|unlock|watch|view|download|show|open|stream|enter|visit|play|browse|read|use)\s+(?:the\s+|this\s+|your\s+)?(?:content|page|site|video|file|download|stream|article|service|browser)\b/g,
    },
    rules: [
      {
        id: "allow-fake-verification",
        left: "allowAction",
        right: "fakeVerification",
        maxDistance: 90,
        severity: "High",
        weight: 38,
        label: "Fake verification - asks you to enable notifications to prove you are human",
        detail: "The page ties the browser Allow/notification permission to a fake CAPTCHA, human check, or content-access requirement.",
      },
      {
        id: "allow-content-gate",
        left: "allowAction",
        right: "gatedAction",
        maxDistance: 90,
        severity: "High",
        weight: 38,
        label: "Fake verification - asks you to enable notifications to prove you are human",
        detail: "The page ties the browser Allow/notification permission to a fake CAPTCHA, human check, or content-access requirement.",
      },
      {
        id: "notifications-fake-verification",
        left: "notificationPermission",
        right: "fakeVerification",
        maxDistance: 120,
        severity: "High",
        weight: 38,
        label: "Fake verification - asks you to enable notifications to prove you are human",
        detail: "The page ties the browser Allow/notification permission to a fake CAPTCHA, human check, or content-access requirement.",
      },
      {
        id: "notifications-content-gate",
        left: "notificationPermission",
        right: "contentGate",
        maxDistance: 90,
        rejectWhen: "benignNotificationContinuation",
        severity: "High",
        weight: 38,
        label: "Fake verification - asks you to enable notifications to prove you are human",
        detail: "The page ties the browser Allow/notification permission to a fake CAPTCHA, human check, or content-access requirement.",
      },
    ],
  };

  const FAKE_DOWNLOAD_EVIDENCE = {
    rules: [
      {
        id: "forced-software-download",
        pattern: /(?:download|install)(?: the)? (?:required )?(?:vpn|(?:browser )?extension|update|player|codec|browser update).{0,45}(?:continue|watch|open|access|secure|protect)|(?:download|install|update) (?:required|now).{0,35}(?:continue|secure|protect|seconds?)|(?:browser|video|player|chrome|opera|firefox|edge|safari) (?:for [a-z ]+ )?(?:is )?(?:out of date|outdated|obsolete|needs? an? update)|(?:outdated|vulnerable) (?:browser|version)/i,
        severity: "High",
        weight: 38,
        label: "Forced download gate - requires installing software to continue",
        detail: "The page makes installing software or an update a condition for continuing or staying safe.",
      },
      {
        id: "required-media-player",
        pattern: /\b(?:media|video)\s+player\s+(?:is\s+)?required\b.{0,100}\b(?:install|download)\b|\b(?:install|download)\s+(?:this\s+|the\s+|required\s+)?(?:media\s+|video\s+)?player\b.{0,60}\b(?:watch|stream|continue)\b/i,
        severity: "High",
        weight: 38,
        label: "Forced download gate - requires installing software to continue",
        detail: "The page requires installing a media player before video or streaming content can continue.",
      },
      {
        id: "misleading-sponsored-download-button",
        pattern: /\b(?:sponsored\s+)?advertisement\b.{0,180}\b(?:large\s+)?green\s+download\s+button\b.{0,120}\b(?:ignore|smaller\s+direct[- ]download|direct[- ]download\s+link)\b/i,
        severity: "High",
        weight: 38,
        label: "Forced download gate - requires installing software to continue",
        detail: "A sponsored area directs the user to a prominent download button while obscuring the direct download link.",
      },
      {
        id: "offer-completion-download-gate",
        pattern: /\b(?:your\s+)?download\s+will\s+start\s+after\s+(?:completing|finishing)\s+(?:this|an?|the)\s+(?:offer|survey|task)\b/i,
        severity: "High",
        weight: 38,
        label: "Forced download gate - requires installing software to continue",
        detail: "The page makes completing an offer, survey, or task a condition for starting the download.",
      },
    ],
  };

  const CORE_RISK_TYPES = new Set([
    "sensitive-form",
    "sensitive-data",
    "notification-trap",
    "visual-verification",
    "brand-impersonation",
    "link-mismatch",
    "forced-download-ad",
    "scareware-popup",
    "support-phone",
    "remote-access",
    "popup-payment",
    "irreversible-payment",
    "unverified-extension-install",
  ]);

  const INFORMATIONAL_SIGNAL_TYPES = new Set([
    "urgency",
    "account-threat",
    "payment-pressure",
    "invasive-overlay",
    "forced-popup-action",
    "weak-dismissal",
    "ad-redirect",
  ]);

  const INTERACTION_TYPES = new Set([
    "page_scan",
    "link_hover",
    "link_click",
    "form_submit",
    "sensitive_input",
    "notification_permission",
    "download",
    "install_extension",
    "popup_action",
  ]);

  function safeUrl(url) {
    try {
      return new URL(url);
    } catch (_) {
      return null;
    }
  }

  function extensionMarketplaceFor(url, { requireListing = false } = {}) {
    const parsed = safeUrl(url);
    if (!parsed || parsed.protocol !== "https:") return null;
    const marketplace = OFFICIAL_EXTENSION_MARKETPLACES.find((entry) => entry.hosts.includes(parsed.hostname.toLowerCase()));
    if (!marketplace || (requireListing && !marketplace.pathPattern.test(parsed.pathname))) return null;
    return marketplace;
  }

  function isOfficialExtensionMarketplaceUrl(url, options) {
    return Boolean(extensionMarketplaceFor(url, options));
  }

  function normalizeHost(urlOrHost) {
    const parsed = String(urlOrHost).includes("://") ? safeUrl(urlOrHost) : null;
    return (parsed ? parsed.hostname : String(urlOrHost)).replace(/^www\./, "").toLowerCase();
  }

  function getRegistrableDomain(urlOrHost) {
    const host = normalizeHost(urlOrHost);
    const parser = typeof globalThis !== "undefined" ? globalThis.tldts : null;
    if (parser?.getDomain) {
      return parser.getDomain(host, { allowPrivateDomains: true }) || host;
    }
    if (typeof require === "function") {
      try {
        const tldts = require("tldts");
        return tldts.getDomain(host, { allowPrivateDomains: true }) || host;
      } catch (_) {}
    }
    return getFallbackRegistrableDomain(host);
  }

  function getFallbackRegistrableDomain(host) {
    const normalizedHost = normalizeHost(host);
    for (const suffix of PRIVATE_SUFFIXES) {
      if (normalizedHost === suffix) return normalizedHost;
      if (normalizedHost.endsWith(`.${suffix}`)) {
        const parts = normalizedHost.split(".");
        const suffixParts = suffix.split(".");
        return parts.slice(-(suffixParts.length + 1)).join(".");
      }
    }
    const parts = normalizedHost.split(".").filter(Boolean);
    if (parts.length <= 2) return normalizedHost;
    const suffix2 = parts.slice(-2).join(".");
    const suffix3 = parts.slice(-3).join(".");
    if (COUNTRY_CODE_SECOND_LEVEL_SUFFIX_PATTERN.test(suffix2) && parts.length >= 3) return suffix3;
    return suffix2;
  }

  function isTrusted(url) {
    const host = normalizeHost(url);
    const registrable = getRegistrableDomain(host);
    if (TRUSTED_PUBLIC_SUFFIX_PATTERN.test(registrable)) return true;
    return TRUSTED_DOMAINS.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
  }

  function domainMatchesAny(host, registrable, domains) {
    return domains.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
  }

  function isInstitutionalDomain(urlOrHost) {
    const host = normalizeHost(urlOrHost);
    if (!host) return false;
    const registrable = getRegistrableDomain(host);
    if (INSTITUTIONAL_PUBLIC_SUFFIX_PATTERN.test(registrable)) return true;
    return domainMatchesAny(host, registrable, EXPLICIT_SCHOOL_DISTRICT_DOMAINS) ||
      domainMatchesAny(host, registrable, INSTITUTIONAL_PROVIDER_DOMAINS);
  }

  function isKnownAuthProvider(url) {
    const host = normalizeHost(url);
    if (!host) return false;
    return KNOWN_AUTH_PROVIDER_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`));
  }

  function domainLabelParts(host, registrable) {
    const labels = new Set();
    String(host || "").toLowerCase().split(".").forEach((part) => {
      if (part) labels.add(part);
    });
    const base = String(registrable || host || "").toLowerCase().split(".")[0] || "";
    if (base) labels.add(base);
    return [...labels];
  }

  function normalizeBrandLookalikeLabel(label) {
    const parts = String(label || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const filtered = parts.filter((part) => !BRAND_LOOKALIKE_BAIT_WORDS.has(part));
    const joined = filtered.length ? filtered.join("") : parts.join("");
    return joined.replace(/[^a-z0-9]/g, "");
  }

  function hasBrandLookalikeBait(host, text) {
    const hostWords = String(host || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    return hostWords.some((part) => BRAND_LOOKALIKE_BAIT_WORDS.has(part)) ||
      BRAND_LOOKALIKE_CONTEXT_PATTERN.test(text || "");
  }

  function textContainsBrandToken(text, token) {
    const normalizedText = String(text || "").toLowerCase();
    const normalizedToken = String(token || "").toLowerCase().trim();
    if (!normalizedText || !normalizedToken) return false;
    const escaped = normalizedToken.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`(^|[^a-z0-9])${escaped}(?=$|[^a-z0-9])`, "i").test(normalizedText);
  }

  function textContainsBrandActionProximity(text, token, radius = 160) {
    const normalizedText = String(text || "").toLowerCase().replace(/\s+/g, " ");
    const normalizedToken = String(token || "").toLowerCase().trim();
    if (!normalizedText || !normalizedToken) return false;
    const escaped = normalizedToken.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const tokenPattern = new RegExp(`(^|[^a-z0-9])${escaped}(?=$|[^a-z0-9])`, "ig");
    let match;
    while ((match = tokenPattern.exec(normalizedText))) {
      const tokenStart = match.index + match[1].length;
      const localWindow = normalizedText.slice(
        Math.max(0, tokenStart - radius),
        Math.min(normalizedText.length, tokenStart + normalizedToken.length + radius)
      );
      if (BRAND_CREDENTIAL_ACTION_PATTERN.test(localWindow) ||
          /\b(?:sign in|log in|login|support|verify|account|restore|unlock|update)\b/i.test(localWindow)) {
        return true;
      }
      if (tokenPattern.lastIndex === match.index) tokenPattern.lastIndex += 1;
    }
    return false;
  }

  function labelLooksLikeBrand(label, base) {
    if (!label || !base) return false;
    const normalized = label.replace(/[^a-z0-9]/g, "");
    if (!normalized) return false;
    const substituted = normalized.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/rn/g, "m").replace(/vv/g, "w");
    const substitutedAlt = normalized.replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e").replace(/5/g, "s").replace(/rn/g, "m").replace(/vv/g, "w");
    if (base.length <= 4) {
      return normalized === base ||
        substituted === base ||
        substitutedAlt === base;
    }
    if (normalized.length < base.length - 1) return false;
    return normalized.includes(base) ||
      levenshtein(normalized, base) <= 2 ||
      (LOOKALIKE_SUBSTITUTION_PATTERN.test(normalized) && (levenshtein(substituted, base) <= 2 || levenshtein(substitutedAlt, base) <= 2));
  }

  function isPublicPreviewHost(urlOrHost) {
    const host = normalizeHost(urlOrHost);
    return Boolean(host && PUBLIC_PREVIEW_HOST_PATTERN.test(host));
  }

  function isTrackingDomain(url) {
    const host = normalizeHost(url);
    const registrable = getRegistrableDomain(host);
    return TRACKING_DOMAINS.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
  }

  function isAdRedirectInfrastructure(url) {
    const parsed = safeUrl(url);
    if (!parsed) return false;
    const host = parsed.hostname.replace(/^www\./, "").toLowerCase();
    return (
      host === "googleadservices.com" ||
      host.endsWith(".googleadservices.com") ||
      host === "doubleclick.net" ||
      host.endsWith(".doubleclick.net") ||
      (host === "google.com" || host.endsWith(".google.com")) && GOOGLE_AD_CLICK_PATH_PATTERN.test(parsed.pathname)
    );
  }

  function getEmbeddedAdDestination(url) {
    const parsed = safeUrl(url);
    if (!parsed || !isAdRedirectInfrastructure(url)) return null;
    for (const key of ["adurl", "url", "target", "destination", "dest"]) {
      const value = parsed.searchParams.get(key);
      const destination = safeUrl(value || "");
      if (destination && ["http:", "https:"].includes(destination.protocol)) return destination.href;
    }
    return null;
  }

  function notificationPhrasePositions(text, pattern) {
    pattern.lastIndex = 0;
    const positions = [...text.matchAll(pattern)].map((match) => ({
      start: match.index || 0,
      end: (match.index || 0) + match[0].length,
    }));
    pattern.lastIndex = 0;
    return positions;
  }

  function notificationPhrasesAreNear(text, leftPattern, rightPattern, maxDistance) {
    const left = notificationPhrasePositions(text, leftPattern);
    const right = notificationPhrasePositions(text, rightPattern);
    return left.some((a) => right.some((b) =>
      Math.max(0, Math.max(a.start, b.start) - Math.min(a.end, b.end)) <= maxDistance
    ));
  }

  function isLikelyNotificationTrapDiscussionContext(text, pageType = "") {
    const normalized = String(text || "").toLowerCase().replace(/\s+/g, " ");
    if (!normalized) return false;
    if (isPassivePageType(pageType) && NOTIFICATION_DISCUSSION_CONTEXT_PATTERN.test(normalized)) return true;
    if (NOTIFICATION_SAFE_INSTRUCTION_PATTERN.test(normalized)) return true;
    return NOTIFICATION_DISCUSSION_CONTEXT_PATTERN.test(normalized) &&
      /\b(?:click|press|tap|select|choose)\s+["']?allow["']?|allow notifications?|notification permission|not a robot|captcha|human verification|browser check\b/i.test(normalized);
  }

  function matchNotificationPermissionEvidence(text, {
    overlayLike = false,
    sparsePage = false,
    actionControl = false,
    pageType = "",
    directControl = false,
  } = {}) {
    const normalized = String(text || "").toLowerCase().replace(/\s+/g, " ");
    const { guards, phrases, rules } = NOTIFICATION_PERMISSION_EVIDENCE;
    if (guards.negatedInstruction.test(normalized)) return null;
    const discussionContext = isLikelyNotificationTrapDiscussionContext(normalized, pageType);
    const actionableGate = directControl || (actionControl && !isPassivePageType(pageType)) || ((overlayLike || sparsePage) && actionControl);
    if (discussionContext && !actionableGate) return null;
    if (guards.discussionContext.test(normalized) && !overlayLike && !sparsePage && !actionControl) return null;

    return rules.find((rule) => {
      if (rule.rejectWhen && guards[rule.rejectWhen].test(normalized)) return false;
      return notificationPhrasesAreNear(
        normalized,
        phrases[rule.left],
        phrases[rule.right],
        rule.maxDistance
      );
    }) || null;
  }

  function hasNotificationPermissionTrap(text, context = {}) {
    return Boolean(matchNotificationPermissionEvidence(text, context));
  }

  function isTrustedVpnProductContext(url) {
    const host = normalizeHost(url || "");
    const registrable = getRegistrableDomain(host);
    return TRUSTED_VPN_PRODUCT_DOMAIN_PATTERN.test(host) ||
      TRUSTED_VPN_PRODUCT_DOMAIN_PATTERN.test(registrable || "");
  }

  function matchSecurityDownloadOverlayEvidence(text, {
    overlayLike = false,
    visualSurface = false,
    pageType = "",
    url = "",
  } = {}) {
    const normalized = String(text || "").replace(/\s+/g, " ");
    if (!normalized) return null;
    const actionableSurface = overlayLike || visualSurface || pageType === "predatory_popup";
    if (!actionableSurface) return null;
    if (isPassivePageType(pageType) || pageType === "news_article") return null;
    if (isTrustedVpnProductContext(url)) return null;
    if (SECURITY_DOWNLOAD_DISCUSSION_PATTERN.test(normalized) && !overlayLike && !visualSurface) return null;
    const scareHits = SECURITY_DOWNLOAD_SCARE_PATTERNS.filter((pattern) => pattern.test(normalized)).length;
    const hasDownloadIntent = SECURITY_DOWNLOAD_CTA_PATTERN.test(normalized);
    if (scareHits < 2 || !hasDownloadIntent) return null;
    const highRiskFile = /\.(?:exe|msi|dmg|pkg|apk|crx|zip)(?:[?#\s]|$)/i.test(normalized);
    const weight = highRiskFile || scareHits >= 3 ? 38 : 32;
    return {
      severity: highRiskFile || scareHits >= 3 ? "High" : "Medium",
      weight,
      label: "Suspicious VPN or security download prompt",
      detail: "The page shows an unsolicited security or privacy warning in a modal-style prompt and pushes a download or install action.",
    };
  }

  function matchFakeDownloadEvidence(text, context = {}) {
    const normalized = String(text || "").toLowerCase().replace(/\s+/g, " ");
    if (isTrustedVpnProductContext(context.url)) return null;
    return matchSecurityDownloadOverlayEvidence(text, context) ||
      FAKE_DOWNLOAD_EVIDENCE.rules.find((rule) => rule.pattern.test(normalized)) ||
      null;
  }

  function shouldEvaluatePermissionTrap({
    localText,
    pageType,
    overlayLike = false,
    sparsePage = false,
    actionControl = false,
    directControl = false,
  } = {}) {
    if (isPassivePageType(pageType) && !overlayLike) return false;
    if (!overlayLike && !sparsePage && !actionControl) return false;
    return hasNotificationPermissionTrap(localText || "", { overlayLike, sparsePage, actionControl, pageType, directControl });
  }

  function isRandomLookingDomain(host, registrable) {
    const normalizedHost = String(host || "").toLowerCase();
    const normalizedDomain = String(registrable || "").toLowerCase();
    if (TRUSTED_PUBLIC_OR_EDU_SUFFIX_PATTERN.test(normalizedDomain)) return false;

    const label = normalizedDomain.split(".")[0] || "";
    const hyphenCount = (label.match(/-/g) || []).length;
    const digitCount = (label.match(LABEL_DIGIT_MATCH_PATTERN) || []).length;
    const hasLetters = LABEL_LETTER_PATTERN.test(label);
    const hasDigits = LABEL_DIGIT_PATTERN.test(label);
    const transitions = (label.match(LABEL_TRANSITION_PATTERN) || []).length;
    const compact = label.replace(/-/g, "");

    if (hyphenCount >= 3) return true;
    if (digitCount >= 4 && hasLetters) return true;
    if (compact.length >= 18 && hasLetters && hasDigits && digitCount >= 2 && transitions >= 3) return true;
    if (LONG_HEX_LABEL_PATTERN.test(compact) && hasLetters && hasDigits) return true;
    return false;
  }

  function detectPageType({ url, title, text, dom } = {}) {
    const parsed = safeUrl(url || "");
    const host = parsed?.hostname.replace(/^www\./, "").toLowerCase() || "";
    const path = `${parsed?.pathname || ""}${parsed?.search || ""}${parsed?.hash || ""}`;
    const haystack = `${title || ""} ${text || ""}`.toLowerCase().slice(0, 12000);
    const domHint = `${dom || ""}`.toLowerCase();

    if (host === "google.com" && parsed?.pathname === "/search") return "search_results";
    if (GOOGLE_SEARCH_HOST_PATTERN.test(host) && parsed?.pathname === "/search") return "search_results";
    if (host === "mail.google.com") {
      const gmailListRoute = GMAIL_LIST_ROUTE_PATTERN.test(path);
      const gmailListDom = GMAIL_LIST_DOM_PATTERN.test(domHint);
      const openedMessageDom = GMAIL_OPENED_MESSAGE_DOM_PATTERN.test(domHint) && GMAIL_MESSAGE_ACTION_PATTERN.test(haystack);
      if ((gmailListRoute || gmailListDom) && !openedMessageDom) return "webmail_inbox";
      if (openedMessageDom) return "email_message";
      return "webmail_inbox";
    }
    if (WEBMAIL_HOST_PATTERN.test(host)) {
      if (WEBMAIL_INBOX_PATTERN.test(haystack)) return "webmail_inbox";
      return "email_message";
    }
    if (LINKEDIN_HOST_PATTERN.test(host) && LINKEDIN_DASHBOARD_PATTERN.test(`${path} ${haystack}`)) return "social_feed";
    if (COURSERA_HOST_PATTERN.test(host) && COURSERA_DASHBOARD_PATTERN.test(`${path} ${haystack}`)) return "dashboard";
    if (OPENAI_DASHBOARD_HOST_PATTERN.test(host) && OPENAI_DASHBOARD_PATTERN.test(`${path} ${haystack}`)) return "dashboard";
    if (
      (host === "slack.com" || host.endsWith(".slack.com")) &&
      (host === "app.slack.com" || SLACK_APP_PATH_PATTERN.test(path))
    ) return "dashboard";
    if (hasNotificationPermissionTrap(haystack)) return "permission_trap";
    if (PREDATORY_POPUP_PAGE_PATTERN.test(haystack)) return "predatory_popup";
    if (SOCIAL_HOST_PATTERN.test(host)) return "social_feed";
    if (BROAD_SOCIAL_HOST_PATTERN.test(host) && SOCIAL_FEED_PATTERN.test(`${path} ${haystack}`)) return "social_feed";
    if (isLikelyNotificationTrapDiscussionContext(haystack, "search_results") && /search|q=|people also ask|ai overview|related searches/.test(`${path} ${haystack}`)) return "search_results";
    if (isLikelyNotificationTrapDiscussionContext(haystack, "news_article") && ARTICLE_CONTEXT_PATTERN.test(`${haystack} ${domHint}`)) return "news_article";
    if (DASHBOARD_CONTEXT_PATTERN.test(`${path} ${haystack}`) && DASHBOARD_DOM_PATTERN.test(`${haystack} ${domHint}`)) return "dashboard";
    if (ARTICLE_CONTEXT_PATTERN.test(`${haystack} ${domHint}`) && ARTICLE_RISK_TOPIC_PATTERN.test(haystack)) return "news_article";
    if (CHECKOUT_CONTEXT_PATTERN.test(`${path} ${haystack}`)) return "checkout_payment";
    if (LOGIN_CONTEXT_PATTERN.test(haystack) || LOGIN_PATH_PATTERN.test(path)) return "login_page";
    if (DOWNLOAD_CONTEXT_PATTERN.test(`${path} ${haystack}`)) return "download_page";
    if (FORM_DOM_PATTERN.test(domHint) || FORM_CONTEXT_PATTERN.test(haystack)) return "form_page";
    if (SPARSE_PAGE_DOM_PATTERN.test(domHint)) return "unknown_sparse_page";
    return "generic_page";
  }

  function isShortenerDomain(url) {
    const registrable = getRegistrableDomain(url);
    return SHORTENER_DOMAINS.includes(registrable);
  }

  function isPassivePageType(pageType) {
    return ["search_results", "webmail_inbox", "social_feed", "dashboard", "news_article"].includes(pageType);
  }

  function levelFromScore(score, independentCount = 0, hasKnownBad = false) {
    if (hasKnownBad) return "High";
    if (score >= 60 && (hasKnownBad || independentCount >= 2)) return "High";
    if (score >= 25) return "Medium";
    return "Low";
  }

  function makeSignal(type, level, weight, label, detail, extra) {
    return {
      id: `${type}:${label}:${detail}`.toLowerCase().replace(/\s+/g, " ").slice(0, 180),
      type,
      risk: level,
      level,
      weight,
      label,
      detail,
      reason: detail,
      independent: extra?.independent !== false,
      source: extra?.source || "Heuristic",
      text: extra?.text || "",
      category: extra?.category || type,
      evidence: extra?.evidence || "",
      strength: extra?.strength || "",
    };
  }

  function directSignalText(signal) {
    return `${signal.type || ""} ${signal.category || ""} ${signal.source || ""} ${signal.strength || ""} ${signal.evidence || ""}`;
  }

  function isKnownBadSignal(signal) {
    return Boolean(signal &&
      KNOWN_BAD_SIGNAL_PATTERN.test(`${signal.source || ""} ${signal.label || ""}`) &&
      (signal.level === "High" || signal.risk === "High") &&
      Number(signal.weight ?? signal.score ?? 0) >= 35);
  }

  function isWeakKeywordUrlSignal(signal) {
    return Boolean(signal &&
      signal.type === "url" &&
      (signal.strength === "weak" || signal.category === "weak-context" || /keyword in url|service keyword/i.test(signal.label || "")));
  }

  function isWeakContextSignal(signal) {
    return Boolean(signal &&
      (isWeakKeywordUrlSignal(signal) ||
        signal.type === "interaction-context" ||
        signal.strength === "weak" ||
        (signal.independent === false && ["context", "weak-context"].includes(signal.category))));
  }

  function isMeaningfulUrlRiskSignal(signal) {
    return Boolean(signal &&
      signal.type === "url" &&
      !isWeakKeywordUrlSignal(signal) &&
      Number(signal.weight ?? signal.score ?? 0) >= 13);
  }

  function isHardRiskEvidenceSignal(signal) {
    if (!signal) return false;
    if (isKnownBadSignal(signal)) return true;
    const weight = Number(signal.weight ?? signal.score ?? 0);
    const confirmedLevel = signal.level === "Medium" || signal.level === "High" ||
      signal.risk === "Medium" || signal.risk === "High";
    if (HARD_RISK_SIGNAL_TYPES.has(signal.type) && !isWeakContextSignal(signal)) {
      return confirmedLevel && weight >= 12;
    }
    if (signal.type === "url" && HARD_URL_SIGNAL_LABELS.has(signal.label)) {
      return (signal.level === "High" || signal.risk === "High") && weight >= 25;
    }
    return false;
  }

  function isMediumUncertaintySignal(signal) {
    if (!signal || isWeakContextSignal(signal) || isHardRiskEvidenceSignal(signal)) return false;
    if (MEDIUM_UNCERTAINTY_SIGNAL_TYPES.has(signal.type)) return Number(signal.weight ?? signal.score ?? 0) >= 20;
    if (isMeaningfulUrlRiskSignal(signal)) return true;
    return false;
  }

  function hasHardRiskEvidence(resultOrSignals) {
    const signals = Array.isArray(resultOrSignals)
      ? resultOrSignals
      : (resultOrSignals?.signals || resultOrSignals?.evidence || []);
    return dedupeSignals(signals).some(isHardRiskEvidenceSignal);
  }

  function hasAllowedStackedUncertainty(resultOrSignals) {
    const signals = Array.isArray(resultOrSignals)
      ? resultOrSignals
      : (resultOrSignals?.signals || resultOrSignals?.evidence || []);
    const uncertaintyCategories = new Set(
      dedupeSignals(signals)
        .filter(isMediumUncertaintySignal)
        .map((signal) => signal.type === "url" ? signal.label : (signal.category || signal.label || signal.type))
    );
    return uncertaintyCategories.size >= 2;
  }

  function hasUserVisibleOpaqueAction(resultOrSignals) {
    const signals = Array.isArray(resultOrSignals)
      ? resultOrSignals
      : (resultOrSignals?.signals || resultOrSignals?.evidence || []);
    return dedupeSignals(signals).some((signal) =>
      signal.type === "opaque-destination" &&
      signal.category === "opaque-action" &&
      Number(signal.weight ?? signal.score ?? 0) >= 25
    );
  }

  function hasUserVisibleShortenerThreat(resultOrSignals) {
    const signals = dedupeSignals(Array.isArray(resultOrSignals)
      ? resultOrSignals
      : (resultOrSignals?.signals || resultOrSignals?.evidence || []));
    const hasShortener = signals.some((signal) => signal.type === "url" && signal.label === "Shortened link");
    const hasRiskyLocalContext = signals.some((signal) =>
      signal.type === "interaction-context" &&
      Number(signal.weight ?? signal.score ?? 0) >= 16
    );
    return hasShortener && hasRiskyLocalContext;
  }

  function hasUserVisibleUrlThreat(resultOrSignals) {
    const signals = dedupeSignals(Array.isArray(resultOrSignals)
      ? resultOrSignals
      : (resultOrSignals?.signals || resultOrSignals?.evidence || []));
    const hasMeaningfulUrlRisk = signals.some(isMeaningfulUrlRiskSignal);
    const hasRiskyLocalContext = signals.some((signal) =>
      signal.type === "interaction-context" &&
      Number(signal.weight ?? signal.score ?? 0) >= 16
    );
    return hasMeaningfulUrlRisk && hasRiskyLocalContext;
  }

  function hasUserVisibleSensitiveAction(resultOrSignals) {
    const signals = dedupeSignals(Array.isArray(resultOrSignals)
      ? resultOrSignals
      : (resultOrSignals?.signals || resultOrSignals?.evidence || []));
    const score = Array.isArray(resultOrSignals) ? 0 : Number(resultOrSignals?.score || 0);
    const hasSensitiveField = signals.some((signal) => signal.type === "sensitive-form");
    const hasHighSensitivityRequest = signals.some((signal) =>
      signal.type === "sensitive-form" &&
      signal.level === "High" &&
      Number(signal.weight ?? signal.score ?? 0) >= 30
    );
    const hasScamActionContext = signals.some((signal) =>
      signal.type === "action-context" &&
      Number(signal.weight ?? signal.score ?? 0) >= 20
    );
    return (hasSensitiveField && hasScamActionContext) || (hasHighSensitivityRequest && score >= 25);
  }

  function hasUserFacingRiskEvidence(resultOrSignals) {
    return hasHardRiskEvidence(resultOrSignals) ||
      hasAllowedStackedUncertainty(resultOrSignals) ||
      hasUserVisibleOpaqueAction(resultOrSignals) ||
      hasUserVisibleUrlThreat(resultOrSignals) ||
      hasUserVisibleShortenerThreat(resultOrSignals) ||
      hasUserVisibleSensitiveAction(resultOrSignals);
  }

  function levenshtein(a, b) {
    const matrix = Array.from({ length: b.length + 1 }, (_, index) => [index]);
    for (let index = 0; index <= a.length; index += 1) matrix[0][index] = index;
    for (let row = 1; row <= b.length; row += 1) {
      for (let col = 1; col <= a.length; col += 1) {
        matrix[row][col] = b[row - 1] === a[col - 1]
          ? matrix[row - 1][col - 1]
          : Math.min(matrix[row - 1][col - 1] + 1, matrix[row][col - 1] + 1, matrix[row - 1][col] + 1);
      }
    }
    return matrix[b.length][a.length];
  }

  function hasSensitiveFieldText(text) {
    return SENSITIVE_FIELD_PATTERNS.some((rx) => rx.test(text || ""));
  }

  function classifyUrgency(text, pageText) {
    const combined = `${text || ""} ${pageText || ""}`;
    if (!URGENCY_PATTERNS.some((rx) => rx.test(text || ""))) return null;
    const scamContext = SCAM_CONTEXT_PATTERNS.some((rx) => rx.test(combined));
    const sensitive = hasSensitiveFieldText(combined);
    const benign = BENIGN_URGENCY_PATTERNS.some((rx) => rx.test(combined));

    if (scamContext && sensitive) {
      return makeSignal(
        "urgency",
        "Low",
        4,
        "Urgency supports a sensitive request",
        "The timing pressure is supporting context; the sensitive action is what determines risk.",
        { category: "context", text, independent: false }
      );
    }

    if (scamContext) {
      return makeSignal(
        "urgency",
        "Low",
        3,
        "Urgency near a risky topic",
        "Timing pressure is informational unless it is tied to a risky click, form, payment, download, or permission request.",
        { category: "context", text, independent: false }
      );
    }

    if (benign) {
      return makeSignal(
        "urgency",
        "Low",
        4,
        "Benign deadline language",
        "This looks like normal sale, event, school, registration, appointment, or inventory timing.",
        { category: "urgency", text, independent: false }
      );
    }

    return makeSignal(
      "urgency",
      "Low",
      1,
      "Timing pressure",
      "Urgency alone is not treated as evidence of a scam.",
      { category: "context", text, independent: false }
    );
  }

  function detectBrandImpersonation(url, visibleText) {
    if (isKnownAuthProvider(url)) return [];
    const host = normalizeHost(url);
    const registrable = getRegistrableDomain(host);
    const compactHost = host.replace(/[^a-z0-9]/g, "");
    const text = String(visibleText || "").toLowerCase().replace(/\s+/g, " ");
    const matches = [];
    const discussionContext = BRAND_DISCUSSION_CONTEXT_PATTERN.test(text);

    BRAND_TARGETS.forEach((target) => {
      const official = target.domains.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
      if (official) return;
      const mentioned = target.tokens.some((token) => textContainsBrandToken(text, token));
      const brandLoginAction = target.tokens.some((token) => textContainsBrandActionProximity(text, token));
      const lookalike = target.domains.some((domain) => {
        const base = domain.split(".")[0].replace(/[^a-z0-9]/g, "");
        const registrableLabel = (registrable || host).split(".")[0].replace(/[^a-z0-9]/g, "");
        const candidates = [
          registrableLabel,
          compactHost.slice(0, Math.max(base.length + 2, base.length)),
          ...domainLabelParts(host, registrable).map(normalizeBrandLookalikeLabel),
        ].filter(Boolean);
        return candidates.some((candidate) => labelLooksLikeBrand(candidate, base));
      });
      const lookalikeWithBait = lookalike && hasBrandLookalikeBait(host, text);
      const suspiciousBrandHost = lookalike ||
        SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld)) ||
        isRandomLookingDomain(host, registrable) ||
        SCAM_KEYWORD_URL_PATTERN.test(host);
      if (discussionContext || (!mentioned && !lookalike)) return;
      if (!lookalikeWithBait && !brandLoginAction) return;
      if (!suspiciousBrandHost) return;
      matches.push({
        brand: target.brand,
        reason: lookalike ? "lookalike domain plus account or credential bait" : "brand identity claim plus credential action",
      });
    });

    return matches;
  }

  function analyzeUrl(url, visibleText) {
    const parsed = safeUrl(url);
    if (!parsed) return [];
    const host = parsed.hostname.toLowerCase();
    const registrable = getRegistrableDomain(host);
    const path = `${parsed.pathname}${parsed.search}`;
    const signals = [];
    const adRedirect = isAdRedirectInfrastructure(url);

    if (adRedirect) {
      signals.push(makeSignal(
        "ad-redirect",
        "Low",
        8,
        "Advertising redirect",
        "This is Google advertising redirect infrastructure. ClariFi evaluates the embedded or final destination separately.",
        { source: "Pre-click intent", category: "ad-redirect", independent: false }
      ));
      const embeddedDestination = getEmbeddedAdDestination(url);
      if (embeddedDestination) {
        return dedupeSignals([
          ...signals,
          ...analyzeUrl(embeddedDestination, visibleText),
        ]);
      }
      return signals;
    }

    if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
      signals.push(makeSignal("url", "Medium", 16, "High-risk TLD", `The .${host.split(".").pop()} TLD is often abused for disposable scam domains.`, { source: "URL heuristics" }));
    }

    if (SHORTENER_DOMAINS.includes(registrable)) {
      signals.push(makeSignal("url", "Medium", 14, "Shortened link", "Shortened URLs hide the final destination until after the click.", { source: "Pre-click intent" }));
    }

    if (PUNYCODE_HOST_PATTERN.test(host) || host.includes(".xn--")) {
      signals.push(makeSignal("url", "High", 28, "Punycode hostname", "The hostname uses punycode, which can hide lookalike characters.", { source: "URL heuristics" }));
    }

    if (IPV4_HOST_PATTERN.test(host)) {
      signals.push(makeSignal("url", "High", 26, "IP-address host", "The page is hosted directly on an IP address instead of a recognizable domain.", { source: "URL heuristics" }));
    }

    const redirectParams = [...parsed.searchParams.entries()].filter(([key]) => REDIRECT_PARAM_PATTERN.test(key));
    const externalRedirectParams = redirectParams.filter(([, value]) => {
      if (!value || value.startsWith("/") || value.startsWith("#")) return false;
      const destination = safeUrl(value);
      if (!destination) return false;
      return getRegistrableDomain(destination.hostname) !== registrable;
    });
    if (externalRedirectParams.length && !isTrackingDomain(url)) {
      signals.push(makeSignal("url", "Medium", 14, "Redirect parameter", "The URL contains a redirect-style parameter that can send users through another destination.", { source: "Pre-click intent" }));
    }

    if (isRandomLookingDomain(host, registrable)) {
      signals.push(makeSignal("url", "Medium", 15, "Random-looking domain", "The domain has excessive hyphens, numbers, or generated-looking text.", { source: "URL heuristics" }));
    }

    if (!isTrusted(url) && SCAM_KEYWORD_URL_PATTERN.test(`${host}${path}`)) {
      // Login/account/billing/security words are normal on legitimate services.
      // Store them only as weak context; they must not satisfy the user-warning gate.
      signals.push(makeSignal("url", "Low", 0, "Account or service keyword in URL", "Common login, account, payment, delivery, or security words appear in the URL. This is context only and is not evidence of risk by itself.", {
        source: "URL heuristics",
        category: "weak-context",
        independent: false,
        strength: "weak",
      }));
    }

    detectBrandImpersonation(url, visibleText).forEach((match) => {
      signals.push(makeSignal(
        "brand-impersonation",
        "High",
        30,
        `${match.brand} impersonation risk`,
        `This non-official domain combines ${match.brand} identity evidence with a login, credential, or account action (${match.reason}).`,
        { source: "Brand impersonation", category: "brand" }
      ));
    });

    return dedupeSignals(signals);
  }

  function analyzePageText(pageText, context = {}) {
    const text = pageText || "";
    const signals = [];
    PAGE_TEXT_EVIDENCE_CHECKS.forEach(([rx, type, label, detail, weight]) => {
      if (rx.test(text)) signals.push(makeSignal(type, weight >= 28 ? "High" : "Medium", weight, label, detail, { source: "Page text", category: type }));
    });
    const fakeDownloadEvidence = matchFakeDownloadEvidence(text, context);
    if (fakeDownloadEvidence) {
      signals.push(makeSignal(
        "forced-download-ad",
        fakeDownloadEvidence.severity,
        fakeDownloadEvidence.weight,
        fakeDownloadEvidence.label,
        fakeDownloadEvidence.detail,
        { source: "Page text", category: "forced-download-ad" }
      ));
    }
    const notificationEvidence = matchNotificationPermissionEvidence(text, context);
    if (notificationEvidence) {
      signals.push(makeSignal(
        "notification-trap",
        notificationEvidence.severity,
        notificationEvidence.weight,
        notificationEvidence.label,
        notificationEvidence.detail,
        { source: "Localized permission prompt", category: "notification-trap" }
      ));
    }

    return dedupeSignals(signals);
  }

  function analyzeAmbientText(pageText, pageType) {
    const textSignals = analyzePageText(pageText, { pageType });
    if (pageType === "permission_trap" || pageType === "predatory_popup") return textSignals;
    if (isPassivePageType(pageType)) {
      return textSignals.filter((signal) => signal.type === "notification-trap");
    }
    return textSignals.filter((signal) => signal.type === "notification-trap");
  }

  function localWindowsAroundMatches(text, pattern, radius = 220) {
    const source = String(text || "");
    if (!source) return [];
    const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
    const rx = new RegExp(pattern.source, flags);
    const windows = [];
    let match;
    while ((match = rx.exec(source)) !== null) {
      const start = Math.max(0, match.index - radius);
      const end = Math.min(source.length, match.index + match[0].length + radius);
      windows.push(source.slice(start, end));
      if (match.index === rx.lastIndex) rx.lastIndex += 1;
    }
    return windows;
  }

  function isLikelyResumeOrContactHeaderContext(textWindow) {
    const text = String(textWindow || "");
    if (!text) return false;
    const hasContactMarker = /\b(?:email|linkedin|github|portfolio|contact|education|experience|skills|projects|gpa|class of)\b/i.test(text);
    const hasPersonalContactShape = /@|\b(?:gmail|outlook|icloud|hotmail)\.com\b|\b[A-Z][a-z]+ [A-Z][a-z]+\b/.test(text);
    return RESUME_CONTACT_CONTEXT_PATTERN.test(text) && (hasContactMarker || hasPersonalContactShape);
  }

  function hasTechSupportScamPhoneContext(text) {
    const windows = localWindowsAroundMatches(text, PREDATORY_POPUP_PATTERNS.phone, 220);
    return windows.some((textWindow) => {
      const hasCallToActionNearby = SUPPORT_PHONE_CALL_TO_ACTION_PATTERN.test(textWindow);
      const hasSecurityScareNearby = SUPPORT_PHONE_SECURITY_SCARE_PATTERN.test(textWindow);
      const hasUrgencyOrLockoutNearby = SUPPORT_PHONE_PRESSURE_PATTERN.test(textWindow);
      if (isLikelyResumeOrContactHeaderContext(textWindow) && !(hasCallToActionNearby && hasSecurityScareNearby && hasUrgencyOrLockoutNearby)) return false;
      return hasCallToActionNearby && hasSecurityScareNearby && hasUrgencyOrLockoutNearby;
    });
  }

  function scorePermissionTrap({ localText, pageType, overlayLike = false, sparsePage = false, actionControl = false, directControl = false } = {}) {
    if (!shouldEvaluatePermissionTrap({ localText, pageType, overlayLike, sparsePage, actionControl, directControl })) {
      return scoreSignals([], { pageType, pageText: "" });
    }
    const signals = analyzePageText(localText || "", { overlayLike, sparsePage, actionControl, pageType, directControl }).filter((signal) => signal.type === "notification-trap");
    if (!signals.length) {
      return scoreSignals([], { pageType: pageType || "generic_page", pageText: localText || "" });
    }
    return scoreSignals(signals, { pageType: "permission_trap", pageText: localText || "" });
  }

  function scorePredatoryPopup({ localText, overlayLike, weakDismissal, pageType, visualSurface = false, url = "" } = {}) {
    const text = localText || "";
    if (isPassivePageType(pageType) && !overlayLike && !visualSurface) {
      return scoreSignals([], { pageType, pageText: text });
    }
    const signals = analyzePageText(text, { overlayLike, pageType, visualSurface, url }).filter((signal) => POPUP_TEXT_SIGNAL_TYPES.has(signal.type));
    const trustedVpnProduct = isTrustedVpnProductContext(url);
    const hasPhone = hasTechSupportScamPhoneContext(text);
    const hasRemoteAccess = PREDATORY_POPUP_PATTERNS.remoteAccess.test(text);
    const hasPaymentPressure = PREDATORY_POPUP_PATTERNS.paymentPressure.test(text);
    const hasForcedAction = !trustedVpnProduct && (
      signals.some((signal) => signal.type === "forced-download-ad") ||
      PREDATORY_POPUP_PATTERNS.forcedAction.test(text)
    );
    const hasSecurityClaim = PREDATORY_POPUP_PATTERNS.securityClaim.test(text);
    const hasImageOnlySecurityAction = visualSurface && overlayLike && hasForcedAction &&
      /\b(?:quick scan|security scan|scan now|scan|remove|clean|protect|virus|malware)\b/i.test(text);

    if (overlayLike && (hasSecurityClaim || hasForcedAction)) {
      signals.push(makeSignal(
        "invasive-overlay",
        "Low",
        0,
        "Blocking modal context",
        "A modal is blocking content. This is supporting context, not proof of a scam.",
        { source: "DOM overlay scan", category: "popup-structure", independent: false }
      ));
    }
    if (hasPhone) signals.push(makeSignal("support-phone", "High", 35, "Fake virus alert - pressure to call a phone number or install remote access software", "The phone number appears next to scare language, call-support instructions, and lockout pressure.", { source: "Popup behavior", category: "support-action" }));
    if (hasRemoteAccess) signals.push(makeSignal("remote-access", "High", 30, "Fake virus alert - pressure to call a phone number or install remote access software", "The popup asks the user to install or start remote-access software.", { source: "Popup behavior", category: "support-action" }));
    if (hasPaymentPressure) signals.push(makeSignal("popup-payment", "High", 35, "Irreversible payment pressure", "The popup connects a security or refund claim to an irreversible payment method.", { source: "Popup behavior", category: "payment" }));
    if (hasImageOnlySecurityAction && !signals.some((signal) => signal.type === "scareware-popup")) {
      signals.push(makeSignal(
        "scareware-popup",
        "High",
        38,
        "Image-heavy fake security prompt",
        "The page uses an image-heavy modal with a security-scan action, a common pattern for fake antivirus and scareware prompts.",
        { source: "Visual page scan", category: "scareware-popup" }
      ));
    }
    if (hasForcedAction) signals.push(makeSignal("forced-popup-action", "Low", 4, "Forced-action language", "The popup pressures the user to act. This only supports a warning when a core risky action is also present.", { source: "Popup behavior", category: "context", independent: false }));
    if (weakDismissal) signals.push(makeSignal("weak-dismissal", "Low", 0, "Weak dismissal", "The popup is difficult to dismiss. This is informational and does not determine risk.", { source: "Popup behavior", category: "context", independent: false }));
    if (!signals.length) return scoreSignals([], { pageType: pageType || "generic_page", pageText: localText || "" });
    const popupType = signals.some((signal) => signal.type === "notification-trap") ? "permission_trap" : "predatory_popup";
    return scoreSignals(signals, { pageType: popupType, pageText: localText || "" });
  }

  function scoreVisualVerificationTrap({
    localText,
    pageType,
    overlayLike = false,
    sparsePage = false,
    actionControl = false,
    visualSurface = false,
    url = "",
  } = {}) {
    const text = String(localText || "");
    if (!text || isPassivePageType(pageType)) return scoreSignals([], { pageType: pageType || "generic_page", pageText: text });
    if (!VISUAL_VERIFICATION_PATTERN.test(text)) return scoreSignals([], { pageType: pageType || "generic_page", pageText: text });
    if (isTrusted(url) && !sparsePage && !overlayLike) return scoreSignals([], { pageType: pageType || "generic_page", pageText: text });

    const suspiciousContext = SUSPICIOUS_VERIFICATION_CONTEXT_PATTERN.test(text);
    const suspiciousUrl = analyzeUrl(url, text).some((signal) => (signal.weight || 0) >= 13);
    const screenshotLikeGate = visualSurface && (actionControl || sparsePage || overlayLike) && !BENIGN_VERIFICATION_PROVIDER_PATTERN.test(text);
    if (!suspiciousContext && !suspiciousUrl && !screenshotLikeGate) {
      return scoreSignals([], { pageType: pageType || "generic_page", pageText: text });
    }

    const signal = makeSignal(
      "visual-verification",
      "High",
      40,
      "Suspicious visual verification gate",
      "The page presents a sparse or image-heavy anti-bot check that can hide a permission prompt, redirect, or fake verification flow.",
      { source: "Visual page scan", category: "verification" }
    );
    return scoreSignals([signal], { pageType: "permission_trap", pageText: text, url });
  }

  function visibleTextLooksLikeUrlClaim(text, visibleHost) {
    const normalized = String(text || "").trim();
    if (!normalized || !visibleHost) return false;
    const escaped = String(visibleHost).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (EXPLICIT_URL_TEXT_PATTERN.test(normalized) || WWW_TEXT_PATTERN.test(normalized)) return new RegExp(escaped, "i").test(normalized);
    return new RegExp(`^\\s*@?${escaped}(?:[/#?][^\\s]*)?\\s*$`, "i").test(normalized);
  }

  function analyzeLinkMismatch(href, visibleHost, options) {
    if (!href || !visibleHost) return null;
    const hrefDomain = getRegistrableDomain(href);
    const visibleDomain = getRegistrableDomain(visibleHost);
    const hrefHost = normalizeHost(href);
    const visible = normalizeHost(visibleHost);
    if (!hrefDomain || !visibleDomain) return null;
    if (hrefDomain === visibleDomain) return null;
    if (hrefHost.startsWith("m.") && hrefDomain === visibleDomain) return null;
    if (isTrackingDomain(href) && options?.sourceUrl && getRegistrableDomain(options.sourceUrl) === visibleDomain) return null;
    const sourceDomain = options?.sourceUrl ? getRegistrableDomain(options.sourceUrl) : "";
    const visibleClaimsTrustedBrand = BRAND_TARGETS.some((target) => target.domains.includes(visibleDomain));
    const explicitUrlClaim = visibleTextLooksLikeUrlClaim(options?.visibleText || "", visible);
    const protectedClaim = visibleClaimsTrustedBrand || PROTECTED_VISIBLE_DOMAINS.has(visibleDomain);

    if (sourceDomain && hrefDomain === sourceDomain && !protectedClaim && !explicitUrlClaim) return null;
    if (sourceDomain && hrefDomain === sourceDomain && !protectedClaim && visibleDomain !== hrefDomain) return null;
    if (!protectedClaim && !explicitUrlClaim) return null;

    return makeSignal(
      "link-mismatch",
      visibleClaimsTrustedBrand ? "High" : "Medium",
      visibleClaimsTrustedBrand ? 30 : 16,
      "Displayed destination mismatch",
      `Visible text shows ${visibleDomain}, but the link opens ${hrefDomain}.`,
      { source: "Pre-click intent", category: "link" }
    );
  }

  function dedupeSignals(signals) {
    const seen = new Map();
    signals.filter(Boolean).forEach((signal) => {
      const key = signal.id || `${signal.type}:${signal.label}:${String(signal.text || signal.detail).toLowerCase().slice(0, 80)}`;
      const existing = seen.get(key);
      if (!existing || (signal.weight || 0) > (existing.weight || 0)) seen.set(key, signal);
    });
    return [...seen.values()];
  }

  function classifyScamPattern(url, signals, pageText) {
    const directEvidence = `${url || ""} ${pageText || ""} ${signals.map((signal) => `${signal.type || ""} ${signal.category || ""} ${signal.source || ""} ${signal.strength || ""} ${signal.text || ""} ${signal.evidence || ""}`).join(" ")}`.toLowerCase();
    const hasSignal = (type) => signals.some((signal) => signal.type === type);
    const hasKnownBad = signals.some(isKnownBadSignal);
    const text = directEvidence;
    const patternMatch = SCAM_PATTERN_RULES.find(([pattern]) => pattern.test(text));
    if (patternMatch) return patternMatch[1];
    if (hasSignal("brand-impersonation")) return "brand impersonation";
    if (hasKnownBad) return "confirmed malicious destination";
    if (hasSignal("ad-redirect")) return "advertising redirect";
    if (hasSignal("link-mismatch")) return "suspicious outbound link";
    if (signals.some(isMeaningfulUrlRiskSignal)) return "suspicious destination";
    return signals.length ? "interaction caution" : "no clear scam pattern";
  }

  function summarizeCombinations(signals) {
    const labels = [];
    COMBINATION_RULES.forEach(([label, predicate]) => {
      if (signals.some(predicate)) labels.push(label);
    });
    return labels.length > 1 ? labels.join(" + ") : labels[0] || "no major combination";
  }

  function isCoreRiskSignal(signal) {
    return Boolean(signal && CORE_RISK_TYPES.has(signal.type));
  }

  function primaryRiskExplanation(resultOrSignals) {
    const result = Array.isArray(resultOrSignals) ? { signals: resultOrSignals } : (resultOrSignals || {});
    const signals = dedupeSignals(result.signals || result.evidence || []);
    const find = (...types) => signals.find((signal) => types.includes(signal.type));
    const knownBad = signals.find(isKnownBadSignal);
    let signal = find("unverified-extension-install");
    if (signal) return {
      category: "unverified_extension_install",
      title: result.level === "High" ? "Unverified Extension Install Destination" : "Check This Extension Install",
      what: signal.detail,
      why: signal.opaque
        ? "The page provides a live install action but does not expose a verifiable official-store destination."
        : "The install action leads outside the official browser extension marketplace.",
      action: "Open your browser's official extension marketplace directly and search for the extension there.",
    };
    signal = find("notification-trap");
    if (signal) return {
      category: "notification_permission",
      title: "Notification Permission Trap",
      what: "This page ties browser notification permission to a CAPTCHA, verification step, or content gate.",
      why: signal.detail,
      action: "Do not click Allow. Real CAPTCHA checks do not require notification permission.",
    };
    signal = find("visual-verification");
    if (signal) return {
      category: "visual_verification",
      title: "Suspicious Verification Gate",
      what: signal.detail,
      why: "Image-heavy fake CAPTCHA and anti-bot pages are often used to hide notification, redirect, or malware handoff steps.",
      action: "Do not complete the prompt unless you reached this page from a site you trust. Close the tab and navigate directly if unsure.",
    };
    signal = find("forced-download-ad", "scareware-popup", "support-phone", "remote-access");
    if (signal) return {
      category: "suspicious_download",
      title: signal.type === "scareware-popup" || signal.type === "support-phone" || signal.type === "remote-access"
        ? "Scareware or Fake Support Prompt"
        : "Suspicious Download Prompt",
      what: signal.detail,
      why: "The page is using a blocking or security-themed prompt to pressure an install, update, or support action.",
      action: "Do not install software or call support from this popup. Close the tab and visit the official site directly.",
    };
    signal = find("brand-impersonation", "link-mismatch");
    if (signal) return {
      category: "impersonation",
      title: signal.type === "link-mismatch" ? "Destination Does Not Match" : "Possible Brand Impersonation",
      what: signal.detail,
      why: "The claimed identity or displayed destination does not match where the action actually leads.",
      action: "Do not continue from this page. Open the official service from a trusted bookmark or a new tab.",
    };
    signal = find("login-uncertainty");
    if (signal) return {
      category: "login_caution",
      title: "Check This Login Page Before Continuing",
      what: signal.detail,
      why: "This page has a login form, but ClariFi could not fully verify the context.",
      action: "Check the domain and form destination before entering credentials.",
    };
    signal = find("sensitive-form", "sensitive-data");
    if (signal) return {
      category: "credential_theft",
      title: signal.category === "payment" || signal.type === "payment-pressure" || signal.type === "popup-payment" || signal.type === "irreversible-payment"
        ? "Sensitive Payment or Identity Request"
        : "Credential Request on an Unverified Page",
      what: signal.detail,
      why: "The page is requesting information that could expose an account, identity, or payment method.",
      action: "Do not submit the form until you verify the domain independently.",
    };
    signal = find("popup-payment", "irreversible-payment");
    if (signal) return {
      category: "payment_scam",
      title: "Suspicious Payment Request",
      what: signal.detail,
      why: "The requested payment method or pressure pattern may be difficult to reverse.",
      action: "Pause and verify the request through the organization’s official website or phone number.",
    };
    if (knownBad) return {
      category: "malicious_destination",
      title: "Known Dangerous Destination",
      what: knownBad.detail || "This destination matched a configured threat or blocklist source.",
      why: "An independent reputation source identified the destination as dangerous.",
      action: "Do not open the link. Navigate to the intended service independently.",
    };
    signal = signals.find((item) => (item.level === "Medium" || item.level === "High") && !isWeakContextSignal(item));
    return signal ? {
      category: "destination_caution",
      title: "Check This Destination",
      what: signal.detail,
      why: "The destination has an unusual property, but ClariFi does not have enough evidence to call it a scam.",
      action: "Verify the domain before continuing.",
    } : {
      category: "none",
      title: "No Risky Interaction Detected",
      what: "ClariFi found no important click, permission, download, form, or payment risk.",
      why: "",
      action: "",
    };
  }

  function scoreSignals(inputSignals, options) {
    const signals = dedupeSignals(inputSignals);
    const trusted = options?.trusted ?? (options?.url ? isTrusted(options.url) : false);
    const hasKnownBad = signals.some(isKnownBadSignal);
    const categories = new Set(signals.filter((signal) => signal.independent !== false && (signal.weight || signal.score || 0) >= 12).map((signal) => signal.category || signal.type));
    const coreSignals = signals.filter(isCoreRiskSignal);
    const coreCategories = new Set(coreSignals.filter((signal) => signal.independent !== false).map((signal) => signal.category || signal.type));
    let score = signals.reduce((sum, signal) => sum + (signal.weight ?? signal.score ?? 0), 0);
    const pageType = options?.pageType || "generic_page";

    const hasUrgency = signals.some((signal) => signal.type === "urgency" && (signal.weight || 0) >= 8);
    const hasSensitive = signals.some((signal) => signal.category === "sensitive" || signal.type === "sensitive-form" || signal.type === "sensitive-data");
    const hasPayment = signals.some((signal) => signal.category === "payment" || signal.type === "payment-pressure" || signal.type === "popup-payment" || signal.type === "irreversible-payment");
    const hasBrand = signals.some((signal) => signal.type === "brand-impersonation");
    const hasUrlRisk = signals.some(isMeaningfulUrlRiskSignal);
    const hasTrustedBrandMismatch = signals.some((signal) => signal.type === "link-mismatch" && signal.level === "High");
    const hasRiskyInteractionContext = signals.some((signal) => signal.type === "interaction-context" && (signal.weight || 0) >= 16);
    const hasFormActionMismatch = signals.some((signal) => signal.type === "form-action-mismatch");
    const hasOpaqueActionCaution = signals.some((signal) => signal.type === "opaque-destination" && (signal.weight || 0) >= 25);
    const hasConfirmedPermissionTrap = signals.some((signal) => signal.type === "notification-trap" && signal.level === "High");
    const hasVisualVerificationTrap = signals.some((signal) => signal.type === "visual-verification" && signal.level === "High");
    const hasTrustedReputation = signals.some((signal) =>
      signal.type === "domain-reputation" &&
      signal.reputation === "trusted" &&
      Number(signal.confidence || 0) >= 0.8
    );
    const hasDecisiveAction = signals.some((signal) =>
      signal.level === "High" &&
      DECISIVE_ACTION_TYPES.has(signal.type)
    );
    const hasHardEvidence = hasHardRiskEvidence(signals);

    if (hasUrgency && (hasSensitive || hasPayment || hasBrand)) score += 14;
    if (hasSensitive && (hasBrand || hasUrlRisk || !trusted)) score += 16;
    if (hasPayment && (hasUrlRisk || !trusted)) score += 12;
    if (trusted) score -= 22;
    if (hasKnownBad) score = Math.max(score, 90);
    if (hasTrustedBrandMismatch) score = Math.max(score, 70);
    if (hasBrand && hasRiskyInteractionContext) score = Math.max(score, 65);
    if (hasUrlRisk && hasRiskyInteractionContext) score = Math.max(score, 65);
    if (hasSensitive && hasFormActionMismatch && hasUrlRisk) score = Math.max(score, 65);
    if (isPassivePageType(pageType) && !hasKnownBad && !hasHardEvidence) score = Math.min(score, 24);
    if (hasConfirmedPermissionTrap) score = Math.max(score, 72);
    if (hasVisualVerificationTrap) score = Math.max(score, 72);
    const hasDecisivePopupCore = signals.some((signal) =>
      DECISIVE_POPUP_CORE_TYPES.has(signal.type)
    );
    const hasPopupActionEvidence = signals.some((signal) =>
      POPUP_ACTION_EVIDENCE_TYPES.has(signal.type)
    );
    if (pageType === "predatory_popup" && hasDecisivePopupCore && hasPopupActionEvidence) score = Math.max(score, 70);
    if (hasTrustedReputation && score < 40 && !hasKnownBad) score = Math.max(0, score - 10);
    if (isInstitutionalDomain(options?.url || "") && !hasKnownBad && !hasHardEvidence && !hasDecisiveAction) {
      score = Math.min(score, 12);
    }
    const hasDecisiveDestinationContext = hasUrlRisk && hasRiskyInteractionContext;
    const hasReputationSignal = signals.some(
      (signal) => signal.type === "domain-reputation" && signal.reputation !== undefined
    );
    if (!hasKnownBad && coreSignals.length === 0 && !hasDecisiveDestinationContext && !hasOpaqueActionCaution && !hasReputationSignal) score = Math.min(score, 24);
    if (trusted && !hasKnownBad && !hasDecisiveAction && coreCategories.size < 2) score = Math.min(score, 12);
    if (trusted && !hasKnownBad && hasDecisiveAction && coreCategories.size < 2 && !hasConfirmedPermissionTrap && !hasVisualVerificationTrap) score = Math.min(score, 59);

    const wouldShowWarning = hasUserFacingRiskEvidence({ signals, score });
    if (!wouldShowWarning && !hasKnownBad && score >= 60) score = 59;

    score = Math.max(0, Math.min(100, score));
    const level = hasConfirmedPermissionTrap || hasVisualVerificationTrap
      ? "High"
      : pageType === "permission_trap" || pageType === "predatory_popup"
      ? levelFromScore(score, Math.max(categories.size, 2), hasKnownBad)
        : isPassivePageType(pageType) && !hasKnownBad && !hasHardEvidence
        ? "Low"
        : levelFromScore(score, categories.size, hasKnownBad);
    const scamType = score < 25
      ? signals.some((signal) => signal.type === "ad-redirect") ? "advertising redirect" : "no clear scam pattern"
      : classifyScamPattern(options?.url || "", signals, options?.pageText || "");
    const result = {
      score,
      level,
      trusted,
      signals,
      combination: summarizeCombinations(signals),
      independentCount: categories.size,
      scamType,
      pageType,
      safeReason: score < 25 ? safeReasonForPageType(pageType) : "",
    };
    const normalizedResult = normalizeLowRiskPresentation(result, {
      url: options?.url || "",
      pageText: options?.pageText || "",
      pageType,
    });
    normalizedResult.primaryRisk = primaryRiskForPresentation(normalizedResult);
    return normalizedResult;
  }

  function safeReasonForPageType(pageType) {
    if (pageType === "search_results") return "Search results page: outbound links are checked individually.";
    if (pageType === "webmail_inbox") return "Webmail inbox: message previews are context only; opened links are checked individually.";
    if (pageType === "news_article") return "Article page: scam-related words are treated as discussion context.";
    if (pageType === "social_feed") return "Feed page: posts are context only; outbound links are checked individually.";
    if (pageType === "dashboard") return "Dashboard page: rows and widgets are context only; risky actions are checked individually.";
    if (pageType === "unknown_sparse_page") return "Sparse page: ClariFi is waiting for a risky action or a locally verified trap.";
    return "No risky interaction detected.";
  }

  function lowRiskScamType({ url = "", pageType = "", pageText = "", signals = [] } = {}) {
    const text = `${pageText || ""} ${signals.map((signal) => `${signal.type || ""} ${signal.label || ""}`).join(" ")}`;
    if (pageType === "checkout_payment" || FORM_PAYMENT_CONTEXT_PATTERN.test(text)) return "low-risk interaction";
    if ((isTrusted(url) || isInstitutionalDomain(url) || isKnownAuthProvider(url)) &&
      (pageType === "login_page" || ORDINARY_LOGIN_CONTEXT_PATTERN.test(text))) {
      return "normal login/account page";
    }
    return "no clear scam pattern";
  }

  function normalizeLowRiskPresentation(result, context = {}) {
    if (!result || result.level !== "Low" || result.score >= 25) return result;
    return {
      ...result,
      scamType: lowRiskScamType({
        url: context.url,
        pageType: context.pageType || result.pageType,
        pageText: context.pageText,
        signals: result.signals,
      }),
    };
  }

  function primaryRiskForPresentation(result) {
    if (!result) return primaryRiskExplanation(result);
    if (result.level === "Low" && result.score < 25) {
      return primaryRiskExplanation({ ...result, signals: [] });
    }
    return primaryRiskExplanation(result);
  }

  function scorePage({ url, pageText, domSignals, externalSignals, pageType, title, dom }) {
    const detectedPageType = pageType || detectPageType({ url, title, text: pageText, dom });
    const urlSignals = analyzeUrl(url, "");
    const textSignals = analyzeAmbientText(pageText, detectedPageType);
    const ambientDomSignals = isPassivePageType(detectedPageType) ? [] : (domSignals || []);
    const meaningfulSignals = [...ambientDomSignals, ...urlSignals, ...textSignals, ...(externalSignals || [])];
    return {
      ...scoreSignals(meaningfulSignals, { url, pageText, pageType: detectedPageType }),
      urlSignals,
      textSignals,
      pageType: detectedPageType,
    };
  }

  function scoreLink({ url, visibleText, visibleHost, sourceUrl, localContext, pageType, externalSignals }) {
    const mismatch = analyzeLinkMismatch(url, visibleHost, { sourceUrl, visibleText });
    const contextText = `${visibleText || ""} ${localContext || ""}`;
    const discussionContext = LINK_DISCUSSION_CONTEXT_PATTERN.test(contextText);
    const directActionRequest = LINK_DIRECT_ACTION_PATTERN.test(contextText);
    const ordinaryLoginContext = ORDINARY_LOGIN_CONTEXT_PATTERN.test(contextText) &&
      !/\b(?:urgent|suspended|verify|verification|payment|billing|security code|otp|one[-\s]?time|password|card|bank|fee|ssn|seed phrase)\b/i.test(contextText);
    const highRiskActionContext = LINK_HIGH_RISK_ACTION_PATTERN.test(contextText) && !ordinaryLoginContext;
    const studentOpportunityRisk = LINK_STUDENT_OPPORTUNITY_PATTERN.test(contextText) &&
      LINK_STUDENT_RISK_ACTION_PATTERN.test(contextText);
    const actionableRisk = (highRiskActionContext || studentOpportunityRisk) && (!discussionContext || directActionRequest);
    const educationalLibraryContext = EDUCATIONAL_LIBRARY_STREAMING_CONTEXT_PATTERN.test(contextText);
    const opaqueStreamingAction =
      !isTrusted(sourceUrl) &&
      !educationalLibraryContext &&
      STREAMING_VISIBLE_ACTION_PATTERN.test(visibleText || "") &&
      STREAMING_LOCAL_CONTEXT_PATTERN.test(localContext || "");
    const riskyLocalContext = actionableRisk
      ? [makeSignal("interaction-context", "Medium", 16, "Risky local link context", "The nearby text contains verification, payment, login, scholarship/job, delivery, tax, or sensitive-action language.", { source: "Local context", category: "context" })]
      : [];
    const opaqueActionSignals = opaqueStreamingAction
      ? [makeSignal(
          "opaque-destination",
          "Medium",
          28,
          "Streaming action may open ads or redirects",
          "This Watch action appears on an untrusted streaming index and may open a popup or redirect before the destination is clear.",
          { source: "Pre-click intent", category: "opaque-action" }
        )]
      : [];
    const signals = [
      ...analyzeUrl(url, contextText),
      ...(mismatch ? [mismatch] : []),
      ...riskyLocalContext,
      ...opaqueActionSignals,
      ...(externalSignals || []),
    ];
    let scored = scoreSignals(signals, { url, pageText: contextText, pageType: pageType || "generic_page" });
    if (mismatch && mismatch.level === "High" && scored.score >= 60) {
      scored = {
        ...scored,
        level: "High",
      };
      scored.primaryRisk = primaryRiskExplanation(scored);
    }
    return {
      ...scored,
      evidence: scored.signals,
      recommendation: scored.score >= 60
        ? "Do not open this link unless you can verify the destination independently."
        : scored.score >= 25
          ? "Check the destination before opening."
          : "No suspicious destination signals found.",
      safeReason: scored.score < 25 ? "Destination matches the visible context or has no major URL risk." : "",
    };
  }

  function scoreDestination(args) {
    return scoreLink(args);
  }

  function scoreSensitiveAction({ currentUrl, formActionUrl, formText, fieldTypes, pageType, externalSignals }) {
    const fields = Array.isArray(fieldTypes) ? fieldTypes.join(" ") : String(fieldTypes || "");
    const text = `${formText || ""} ${fields}`.toLowerCase();
    const signals = [];
    const actionUrl = safeUrl(formActionUrl || "");
    const currentParsed = safeUrl(currentUrl || "");
    const currentDomain = getRegistrableDomain(currentUrl);
    const actionDomain = actionUrl ? getRegistrableDomain(actionUrl.hostname) : "";
    const actionIsKnownAuthProvider = Boolean(actionUrl && isKnownAuthProvider(actionUrl.href));
    const currentIsKnownAuthProvider = isKnownAuthProvider(currentUrl);
    const currentIsPreviewHost = isPublicPreviewHost(currentUrl);
    const currentIsInstitutional = isInstitutionalDomain(currentUrl);
    const institutionalLoginContext = INSTITUTIONAL_LOGIN_CONTEXT_PATTERN.test(formText || "");
    const ordinaryLoginContext = ORDINARY_LOGIN_CONTEXT_PATTERN.test(formText || "") || PASSWORD_FORM_TEXT_PATTERN.test(text);
    const trustedFederatedAuthAction = actionIsKnownAuthProvider && (
      isTrusted(currentUrl) ||
      currentIsInstitutional ||
      currentIsKnownAuthProvider ||
      CENTRAL_AUTH_PROVIDER_HOSTS.has(normalizeHost(actionUrl.href))
    );
    const untrustedFederatedAuthAction = actionIsKnownAuthProvider && !trustedFederatedAuthAction;
    const formActionMismatch = Boolean(actionUrl && actionDomain && currentDomain && actionDomain !== currentDomain && !trustedFederatedAuthAction);
    const insecureFormAction = Boolean((actionUrl && actionUrl.protocol !== "https:") || (!actionUrl && currentParsed?.protocol !== "https:"));
    const unverifiedCredentialBrand = PASSWORD_FORM_TEXT_PATTERN.test(text) &&
      !isTrusted(currentUrl) &&
      !currentIsInstitutional &&
      !currentIsKnownAuthProvider &&
      !actionIsKnownAuthProvider
      ? BRAND_TARGETS.find((target) => {
          const brandClaimed = target.tokens.some((token) => textContainsBrandToken(formText || "", token));
          if (!brandClaimed) return false;
          const currentOfficial = domainMatchesAny(normalizeHost(currentUrl), currentDomain, target.domains);
          const actionHost = actionUrl ? normalizeHost(actionUrl.href) : "";
          const actionOfficial = actionUrl ? domainMatchesAny(actionHost, actionDomain, target.domains) : false;
          return !currentOfficial && !actionOfficial;
        })
      : null;
    const urlSignals = [
      ...analyzeUrl(currentUrl, formText),
      ...(actionUrl ? analyzeUrl(actionUrl.href, formText) : []),
    ];
    if (SENSITIVE_FORM_TEXT_PATTERN.test(text)) {
      const [label, detail, weight] = SENSITIVE_FORM_TYPE_LABELS.seed;
      signals.push(makeSignal("sensitive-form", "High", weight, label, detail, { category: "sensitive", source: "Sensitive action" }));
    } else if (isOtpRequest(text)) {
      const [label, detail, weight] = SENSITIVE_FORM_TYPE_LABELS.otp;
      signals.push(makeSignal("sensitive-form", "High", weight, label, detail, { category: "sensitive", source: "Sensitive action" }));
    } else if (PAYMENT_FORM_TEXT_PATTERN.test(text)) {
      const [label, detail, weight] = SENSITIVE_FORM_TYPE_LABELS.payment;
      signals.push(makeSignal("sensitive-form", "High", weight, label, detail, { category: "sensitive", source: "Sensitive action" }));
    } else if (PASSWORD_FORM_TEXT_PATTERN.test(text)) {
      const [label, detail, weight] = SENSITIVE_FORM_TYPE_LABELS.password;
      signals.push(makeSignal("sensitive-form", "Medium", weight, label, detail, { category: "sensitive", source: "Sensitive action" }));
    }
    if (unverifiedCredentialBrand) {
      signals.push(makeSignal(
        "brand-impersonation",
        "High",
        30,
        `${unverifiedCredentialBrand.brand} credential form on an unverified domain`,
        `This password form claims ${unverifiedCredentialBrand.brand} identity, but neither the page nor the form destination is an official ${unverifiedCredentialBrand.brand} or recognized authentication-provider domain.`,
        { source: "Sensitive action", category: "brand" }
      ));
    }

    const hasPaymentContext = FORM_PAYMENT_CONTEXT_PATTERN.test(formText || "");
    const hasThreatOrUrgency = FORM_THREAT_OR_URGENCY_PATTERN.test(formText || "");
    const hasUnusualSensitiveRequest = SENSITIVE_FORM_TEXT_PATTERN.test(text) || isOtpRequest(text);
    const hasDeceptiveContext = FORM_DECEPTIVE_CONTEXT_PATTERN.test(formText || "");
    const hasSuspiciousUrlSignal = urlSignals.some((signal) =>
      signal.type === "brand-impersonation" ||
      signal.level === "High" ||
      isMeaningfulUrlRiskSignal(signal)
    );
    const hasExternalKnownBad = (externalSignals || []).some(isKnownBadSignal);
    const hasBrandImpersonation = [...signals, ...urlSignals].some((signal) => signal.type === "brand-impersonation");
    const hasDevPreviewInstitutionBrand = currentIsPreviewHost && DEV_PREVIEW_REAL_BRAND_PATTERN.test(formText || "");
    const paymentHasAdditionalRisk = hasThreatOrUrgency ||
      formActionMismatch ||
      insecureFormAction ||
      hasSuspiciousUrlSignal ||
      hasBrandImpersonation ||
      hasUnusualSensitiveRequest ||
      hasDeceptiveContext;
    // Ordinary checkout/payment copy is not scam context by itself; it needs a second
    // suspicious condition such as urgency, destination mismatch, insecure action, or URL risk.
    const scamContext = FORM_STRONG_SCAM_CONTEXT_PATTERN.test(formText || "") ||
      (hasPaymentContext && paymentHasAdditionalRisk);
    if (scamContext) {
      signals.push(makeSignal("action-context", "Medium", 20, "Sensitive action with scam context", "The local form context contains verification, payment, delivery, account threat, or government language.", { category: "context", source: "Sensitive action" }));
    }

    if (formActionMismatch) {
      signals.push(makeSignal(
        "form-action-mismatch",
        untrustedFederatedAuthAction ? "Medium" : "High",
        untrustedFederatedAuthAction ? 14 : 30,
        untrustedFederatedAuthAction ? "Form submits to an unrelated authentication tenant" : "Form submits to another domain",
        untrustedFederatedAuthAction
          ? `The form sends sensitive information from ${currentDomain} to the unrelated authentication-provider tenant ${normalizeHost(actionUrl.href)}.`
          : `The form sends sensitive information to ${actionDomain}, which differs from the page domain ${currentDomain}.`,
        { category: "destination", source: "Sensitive action" }
      ));
    }
    if (insecureFormAction) {
      signals.push(makeSignal(
        "insecure-form-action",
        "Medium",
        18,
        "Sensitive form is not securely submitted",
        "The sensitive action does not use HTTPS.",
        { category: "destination", source: "Sensitive action" }
      ));
    }
    if (hasDevPreviewInstitutionBrand && !hasThreatOrUrgency && !formActionMismatch && !insecureFormAction && !hasBrandImpersonation) {
      signals.push(makeSignal(
        "login-uncertainty",
        "Medium",
        28,
        "Institution login on preview or development domain",
        "This login uses real institution or provider wording on a localhost, preview, or public hosting domain.",
        { category: "uncertain-login", source: "Sensitive action" }
      ));
    }
    if (
      institutionalLoginContext &&
      !currentIsInstitutional &&
      !currentIsKnownAuthProvider &&
      (hasThreatOrUrgency || hasSuspiciousUrlSignal)
    ) {
      signals.push(makeSignal(
        "login-uncertainty",
        "Medium",
        28,
        "School or institution login on unverified domain",
        "This page uses school, LMS, or student-portal wording on a suspicious or unverified domain.",
        { category: "uncertain-login", source: "Sensitive action" }
      ));
    }

    const scored = scoreSignals([...signals, ...urlSignals, ...(externalSignals || [])], {
      url: actionUrl?.href || currentUrl,
      pageText: formText,
      pageType: pageType || "form_page",
    });
    const paymentOnlySensitiveRequest = PAYMENT_FORM_TEXT_PATTERN.test(text) &&
      !SENSITIVE_FORM_TEXT_PATTERN.test(text) &&
      !isOtpRequest(text) &&
      !PASSWORD_FORM_TEXT_PATTERN.test(text);
    const directCredentialThreat = (PASSWORD_FORM_TEXT_PATTERN.test(text) || hasUnusualSensitiveRequest) &&
      scamContext &&
      (hasThreatOrUrgency || hasSuspiciousUrlSignal || formActionMismatch || insecureFormAction || hasExternalKnownBad);
    const directPaymentThreat = paymentOnlySensitiveRequest && scamContext;
    if (directCredentialThreat || directPaymentThreat) {
      scored.score = Math.max(scored.score, 65);
      scored.level = "High";
      scored.primaryRisk = primaryRiskExplanation(scored);
    }
    if (paymentOnlySensitiveRequest && !paymentHasAdditionalRisk && !scamContext && !hasExternalKnownBad) {
      scored.score = Math.min(scored.score, 12);
      scored.level = "Low";
      scored.safeReason = "Secure checkout or billing form with no threat, mismatch, or suspicious destination signals.";
    }
    const passwordOnlySensitiveRequest = PASSWORD_FORM_TEXT_PATTERN.test(text) &&
      !SENSITIVE_FORM_TEXT_PATTERN.test(text) &&
      !isOtpRequest(text) &&
      !PAYMENT_FORM_TEXT_PATTERN.test(text);
    if (passwordOnlySensitiveRequest && !paymentHasAdditionalRisk && !scamContext && !hasExternalKnownBad) {
      scored.score = Math.min(scored.score, 12);
      scored.level = "Low";
      scored.safeReason = "Ordinary account sign-in with no threat, mismatch, or suspicious destination signals.";
    }
    if (
      passwordOnlySensitiveRequest &&
      (institutionalLoginContext || ordinaryLoginContext || actionIsKnownAuthProvider || currentIsKnownAuthProvider) &&
      !hasDevPreviewInstitutionBrand &&
      !hasThreatOrUrgency &&
      !formActionMismatch &&
      !insecureFormAction &&
      !hasSuspiciousUrlSignal &&
      !hasBrandImpersonation &&
      !hasExternalKnownBad &&
      !scamContext
    ) {
      scored.score = Math.min(scored.score, 12);
      scored.level = "Low";
      scored.safeReason = "Login form detected. No obvious risk signals found.";
    }
    if (hasDevPreviewInstitutionBrand && scored.score < 60 && !hasThreatOrUrgency && !formActionMismatch && !insecureFormAction && !hasBrandImpersonation) {
      scored.score = Math.max(30, Math.min(scored.score, 40));
      scored.level = "Medium";
      scored.safeReason = "";
      scored.primaryRisk = primaryRiskExplanation(scored);
    }
    const trustedFormSurface = isTrusted(currentUrl) || currentIsKnownAuthProvider ||
      (TRUSTED_PUBLIC_OR_EDU_SUFFIX_PATTERN.test(currentDomain || "") && !currentIsPreviewHost);
    if (trustedFormSurface && !scamContext && !formActionMismatch && !insecureFormAction && !hasSuspiciousUrlSignal && !hasExternalKnownBad && scored.score < 60) {
      scored.score = Math.min(scored.score, 12);
      scored.level = "Low";
      scored.safeReason = "Trusted login or form page with no suspicious local context.";
    }
    if ((formActionMismatch && !actionIsKnownAuthProvider) || insecureFormAction || hasBrandImpersonation) {
      const seriousSignals = scored.signals.filter((signal) =>
        ["form-action-mismatch", "insecure-form-action", "brand-impersonation"].includes(signal.type)
      );
      if (seriousSignals.length && scored.score >= 50) scored.level = "High";
    }
    const normalizedScored = normalizeLowRiskPresentation(scored, {
      url: currentUrl,
      pageText: formText,
      pageType: pageType || "form_page",
    });
    normalizedScored.primaryRisk = primaryRiskForPresentation(normalizedScored);
    return {
      ...normalizedScored,
      evidence: normalizedScored.signals,
      recommendation: normalizedScored.score >= 60 ? "Do not submit this form until you verify the site independently." : "Check the site and form destination before submitting sensitive data.",
    };
  }

  function surfaceTrustFor({ url, pageType, signals } = {}) {
    if (isTrusted(url || "")) return "trusted";
    if (isPassivePageType(pageType)) return "passive";
    if (
      pageType === "unknown_sparse_page" ||
      (signals || []).some((signal) =>
        signal.level === "High" ||
        ["url", "brand-impersonation", "link-mismatch", "form-action-mismatch"].includes(signal.type)
      )
    ) return "untrusted";
    return "unknown";
  }

  function scoreExtensionInstallInteraction(input = {}) {
    const sourceUrl = input.sourceUrl || input.currentUrl || input.url || "";
    const destinationUrl = input.destinationUrl || "";
    const visibleText = String(input.visibleText || "");
    const localText = String(input.localText || "");
    const evidenceText = `${visibleText} ${localText}`.replace(/\s+/g, " ").trim();
    const installCta = /\b(?:add to (?:chrome|edge|firefox|opera|browser)|get (?:the )?(?:chrome|edge|firefox|browser )?extension|install (?:the |this )?(?:chrome|edge|firefox|browser )?extension)\b/i.test(visibleText);
    const extensionContext = /\b(?:browser|chrome|edge|firefox|opera)\s+extension\b|\bextension\s+(?:install|installation|store|permissions?)\b|\b(?:chrome web store|edge add-ons|firefox add-ons)\b/i.test(evidenceText);
    if (!installCta || !extensionContext) return scoreSignals([], { url: sourceUrl, pageType: input.pageType || "generic_page", pageText: localText });

    const sourceMarketplace = extensionMarketplaceFor(sourceUrl);
    const destinationMarketplace = extensionMarketplaceFor(destinationUrl, { requireListing: true });
    if (sourceMarketplace || destinationMarketplace) {
      const safe = scoreSignals([], { url: sourceUrl, pageType: input.pageType || "generic_page", pageText: localText });
      safe.safeReason = destinationMarketplace
        ? `The install action resolves directly to an official ${destinationMarketplace.browser} extension marketplace listing.`
        : "This interaction is on an official browser-extension marketplace.";
      return safe;
    }

    const parsedDestination = safeUrl(destinationUrl);
    const hasInspectableDestination = Boolean(parsedDestination && ["http:", "https:"].includes(parsedDestination.protocol));
    const coercive = /\b(?:required|must|only way|to continue|unlock|verify (?:you are|you're|your browser)|security (?:warning|check|protection)|virus|malware|unsafe|outdated|disable (?:your )?ad ?block)\b/i.test(evidenceText);
    const storePromise = /\b(?:redirect(?:ed)?|take you|continue)\b.{0,70}\b(?:chrome web store|edge add-ons|firefox add-ons)\b|\bchrome web store\b/i.test(evidenceText);
    const high = hasInspectableDestination || coercive;
    const detail = hasInspectableDestination
      ? `This extension-install control leads to ${parsedDestination.hostname}, not an official browser extension marketplace.`
      : "This extension installation is being initiated from an unverified page, and its destination could not be confirmed as an official browser store.";
    const signals = [makeSignal("unverified-extension-install", high ? "High" : "Medium", high ? 72 : 32,
      high ? "Unverified extension install destination" : "Unverified extension install prompt", detail,
      { source: "Install interaction", category: "extension-install", independent: true, destinationUrl, opaque: !hasInspectableDestination })];
    if (storePromise && hasInspectableDestination) signals.push(makeSignal("link-mismatch", "High", 16,
      "Browser store promise does not match destination", "The page promises an official browser store, but the install control points somewhere else.",
      { source: "Install interaction", category: "destination-mismatch", independent: false }));
    const result = scoreSignals(signals, { url: sourceUrl, pageType: input.pageType || "generic_page", pageText: localText });
    if (high) {
      result.level = "High";
      result.primaryRisk = primaryRiskExplanation(result);
    }
    return result;
  }

  function normalizeInteractionType(type) {
    const normalized = String(type || "page_scan").toLowerCase();
    return INTERACTION_TYPES.has(normalized) ? normalized : "page_scan";
  }

  function toInteractionRisk(type, input, result) {
    const interactionType = normalizeInteractionType(type);
    const signals = dedupeSignals(result?.signals || result?.evidence || []);
    const explanation = result?.primaryRisk || primaryRiskExplanation({ ...result, signals });
    const pageType = input?.pageType || result?.pageType || "generic_page";
    const url = input?.currentUrl || input?.sourceUrl || input?.url || "";
    const destinationUrl = input?.destinationUrl || input?.formActionUrl || (interactionType.startsWith("link_") || interactionType === "download" ? input?.url || "" : "");
    return {
      type: interactionType,
      pageType,
      surfaceTrust: surfaceTrustFor({ url, pageType, signals }),
      url,
      destinationUrl,
      localText: String(input?.localText || input?.formText || input?.pageText || "").slice(0, 2000),
      surroundingElements: Array.isArray(input?.surroundingElements) ? input.surroundingElements.slice(0, 12) : [],
      fields: Array.isArray(input?.fieldTypes) ? input.fieldTypes.slice(0, 24) : [],
      signals,
      score: Number(result?.score || 0),
      severity: result?.level || "Low",
      explanation,
    };
  }

  function scoreInteractionRisk(input = {}) {
    const type = normalizeInteractionType(input.type);
    let result;

    if (type === "install_extension") {
      result = scoreExtensionInstallInteraction(input);
    } else if (type === "link_hover" || type === "link_click" || type === "download") {
      result = scoreLink({
        url: input.destinationUrl || input.url,
        visibleText: input.visibleText,
        visibleHost: input.visibleHost,
        sourceUrl: input.sourceUrl,
        localContext: input.localText || input.localContext,
        pageType: input.pageType,
        externalSignals: input.externalSignals,
      });
    } else if (type === "form_submit" || type === "sensitive_input") {
      result = scoreSensitiveAction({
        currentUrl: input.currentUrl || input.url,
        formActionUrl: input.formActionUrl || input.destinationUrl,
        formText: input.localText || input.formText,
        fieldTypes: input.fieldTypes || input.fields,
        pageType: input.pageType,
        externalSignals: input.externalSignals,
      });
    } else if (type === "notification_permission") {
      result = scorePermissionTrap({
        localText: input.localText,
        pageType: input.pageType,
        overlayLike: input.overlayLike,
        sparsePage: input.sparsePage,
        actionControl: input.actionControl,
        directControl: input.directControl,
      });
    } else if (type === "popup_action") {
      result = scorePredatoryPopup({
        localText: input.localText,
        url: input.url,
        overlayLike: input.overlayLike,
        weakDismissal: input.weakDismissal,
        visualSurface: input.visualSurface,
        pageType: input.pageType,
      });
    } else {
      result = scorePage({
        url: input.url,
        pageText: input.localText || input.pageText,
        domSignals: input.domSignals,
        externalSignals: input.externalSignals,
        pageType: input.pageType,
        title: input.title,
        dom: input.dom,
      });
      const knownBadPage = (result.signals || []).some(isKnownBadSignal);
      if (result.level === "High" && !knownBadPage && !shouldIntervenePage(result)) {
        result = {
          ...result,
          score: Math.min(result.score, 59),
          level: "Medium",
        };
        result.primaryRisk = primaryRiskExplanation(result);
      }
    }

    const interactionRisk = toInteractionRisk(type, input, result);
    return {
      ...result,
      interactionRisk,
      interactionType: interactionRisk.type,
      surfaceTrust: interactionRisk.surfaceTrust,
      severity: interactionRisk.severity,
      explanation: interactionRisk.explanation,
    };
  }

  function shouldInterceptLink(result) {
    return shouldShowBlockingModal(result);
  }

  function shouldShowUserWarning(result) {
    if (!result) return false;
    const warningLevel = result.level === "High" || result.level === "Medium" || (result.score || 0) >= 25;
    if (!warningLevel) return false;
    return hasUserFacingRiskEvidence(result);
  }

  function shouldShowBlockingModal(result) {
    if (!result) return false;
    return (result.level === "High" || (result.score || 0) >= 60) && shouldShowUserWarning(result);
  }

  function shouldShowRiskIndicator(result) {
    return shouldShowUserWarning(result);
  }

  function shouldIntervenePage(result) {
    if (!result || result.level !== "High") return false;
    return (result.signals || []).some((signal) =>
      PAGE_INTERVENTION_TYPES.has(signal.type) && signal.level === "High"
    );
  }

  function shouldPreserveNativeClick({ button = 0, ctrlKey, metaKey, shiftKey, altKey } = {}) {
    // ClariFi reviews left and middle activation, including modifier-key navigation.
    // Context-menu/right-click behavior remains fully browser-native.
    return button > 1;
  }

  return {
    TRUSTED_DOMAINS,
    BRAND_TARGETS,
    makeSignal,
    normalizeHost,
    getRegistrableDomain,
    getFallbackRegistrableDomain,
    OFFICIAL_EXTENSION_MARKETPLACES,
    extensionMarketplaceFor,
    isOfficialExtensionMarketplaceUrl,
    isTrusted,
    isAdRedirectInfrastructure,
    isShortenerDomain,
    getEmbeddedAdDestination,
    isRandomLookingDomain,
    levelFromScore,
    detectPageType,
    isPassivePageType,
    classifyUrgency,
    hasSensitiveFieldText,
    hasNotificationPermissionTrap,
    shouldEvaluatePermissionTrap,
    analyzeUrl,
    analyzePageText,
    analyzeLinkMismatch,
    visibleTextLooksLikeUrlClaim,
    detectBrandImpersonation,
    dedupeSignals,
    scoreSignals,
    scorePage,
    scoreLink,
    scoreDestination,
    scoreSensitiveAction,
    scorePermissionTrap,
    scorePredatoryPopup,
    scoreExtensionInstallInteraction,
    hasTechSupportScamPhoneContext,
    isLikelyResumeOrContactHeaderContext,
    scoreVisualVerificationTrap,
    scoreInteractionRisk,
    surfaceTrustFor,
    toInteractionRisk,
    shouldInterceptLink,
    shouldShowRiskIndicator,
    shouldShowUserWarning,
    shouldShowBlockingModal,
    shouldIntervenePage,
    shouldPreserveNativeClick,
    CORE_RISK_TYPES,
    INFORMATIONAL_SIGNAL_TYPES,
    INTERACTION_TYPES,
    SHORTENER_DOMAINS,
    isCoreRiskSignal,
    isWeakContextSignal,
    isWeakKeywordUrlSignal,
    isMeaningfulUrlRiskSignal,
    hasHardRiskEvidence,
    hasAllowedStackedUncertainty,
    hasUserFacingRiskEvidence,
    primaryRiskExplanation,
  };
});
