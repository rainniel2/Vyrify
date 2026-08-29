const modeButtons = document.querySelectorAll(".mode-button");
const checkerForm = document.querySelector("#checkerForm");
const senderGroup = document.querySelector("#senderGroup");
const senderInput = document.querySelector("#senderInput");
const domainGroup = document.querySelector("#domainGroup");
const officialDomainInput = document.querySelector("#officialDomainInput");
const fileGroup = document.querySelector("#fileGroup");
const fileInput = document.querySelector("#fileInput");
const fileMeta = document.querySelector("#fileMeta");
const fileProgress = document.querySelector("#fileProgress");
const fileProgressFill = document.querySelector("#fileProgressFill");
const fileStatus = document.querySelector("#fileStatus");
const messageInput = document.querySelector("#messageInput");
const messageLabel = document.querySelector("#messageLabel");
const inputHint = document.querySelector("#inputHint");
const charCount = document.querySelector("#charCount");
const redactButton = document.querySelector("#redactButton");
const clearButton = document.querySelector("#clearButton");
const analyzeButton = document.querySelector("#analyzeButton");
const resultCard = document.querySelector("#resultCard");
const emptyState = document.querySelector("#emptyState");
const resultContent = document.querySelector("#resultContent");
const riskTitle = document.querySelector("#riskTitle");
const riskBadge = document.querySelector("#riskBadge");
const scoreFill = document.querySelector("#scoreFill");
const riskSummary = document.querySelector("#riskSummary");
const typeHeading = document.querySelector("#typeHeading");
const scamType = document.querySelector("#scamType");
const reasonList = document.querySelector("#reasonList");
const scoreBreakdown = document.querySelector("#scoreBreakdown");
const sensitiveList = document.querySelector("#sensitiveList");
const linkList = document.querySelector("#linkList");
const formChecklistBlock = document.querySelector("#formChecklistBlock");
const formChecklist = document.querySelector("#formChecklist");
const highlightBlock = document.querySelector("#highlightBlock");
const highlightText = document.querySelector("#highlightText");
const nextSteps = document.querySelector("#nextSteps");
const safeActionPanel = document.querySelector("#safeActionPanel");
const safeActionText = document.querySelector("#safeActionText");
const safeActionButton = document.querySelector("#safeActionButton");
const copyReportButton = document.querySelector("#copyReportButton");
const clearHistoryButton = document.querySelector("#clearHistoryButton");
const historyList = document.querySelector("#historyList");
const sampleButtons = document.querySelectorAll(".sample-button");

let selectedMode = "sms";
let selectedFile = null;
let lastReportText = "";

const suspiciousTlds = new Set([
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "loan",
    "work",
    "cam",
    "gq",
    "tk",
    "ml",
    "cf",
    "icu",
    "buzz",
    "monster",
    "rest"
]);

const shorteners = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "s.id",
    "shorturl.at",
    "forms.gle"
];

const brandDomains = {
    gcash: ["gcash.com"],
    maya: ["maya.ph", "paymaya.com"],
    bdo: ["bdo.com.ph"],
    bpi: ["bpi.com.ph"],
    metrobank: ["metrobank.com.ph"],
    unionbank: ["unionbankph.com", "unionbank.com.ph"],
    paypal: ["paypal.com"],
    google: [
        "google.com",
        "accounts.google.com",
        "docs.google.com"
    ],
    facebook: ["facebook.com", "meta.com"],
    netflix: ["netflix.com"],
    shopee: ["shopee.ph"],
    lazada: ["lazada.com.ph"],
    philhealth: ["philhealth.gov.ph"],
    sss: ["sss.gov.ph"]
};

const knownFormHosts = new Set([
    "docs.google.com",
    "forms.gle",
    "forms.office.com",
    "form.typeform.com",
    "jotform.com",
    "form.jotform.com",
    "airtable.com",
    "tally.so"
]);

const sensitiveRules = [
    {
        label: "OTP, PIN, or password",
        weight: 18,
        pattern:
            /\b(otp|one[-\s]?time password|verification code|security code|pin|password|passcode|recovery code|2fa)\b/i
    },
    {
        label: "Identity details",
        weight: 14,
        pattern:
            /\b(full name|birthdate|birthday|address|valid id|government id|national id|passport|driver'?s license|student id)\b/i
    },
    {
        label: "Bank or wallet details",
        weight: 16,
        pattern:
            /\b(bank account|card number|cvv|gcash|maya|paymaya|wallet|cash in|cashout|bank transfer)\b/i
    },
    {
        label: "Document upload request",
        weight: 12,
        pattern:
            /\b(upload|attach|submit).{0,24}\b(id|resume|cv|document|passport|photo|selfie|proof)\b/i
    }
];

const ruleSet = [
    {
        title: "Urgent pressure",
        weight: 14,
        pattern:
            /\b(urgent|immediately|right now|act now|verify now|final warning|last warning|last chance|limited time|expires?|within\s+\d+\s*(minutes?|hours?|days?)|today only)\b/i,
        detail: "The message pressures the user to act quickly."
    },
    {
        title: "Threat or fear language",
        weight: 15,
        pattern:
            /\b(suspended|locked|blocked|disabled|deactivated|penalty|legal action|arrest|case filed|terminated|permanent closure|unauthorized transaction)\b/i,
        detail:
            "Scammers often use fear to make people respond without thinking."
    },
    {
        title: "Password, PIN, or OTP request",
        weight: 26,
        pattern:
            /\b(otp|one[-\s]?time password|verification code|security code|pin|password|passcode|recovery code|2fa|two[-\s]?factor)\b/i,
        detail:
            "Legitimate services should not ask you to send OTP, PIN, or password by message."
    },
    {
        title: "Personal information request",
        weight: 18,
        pattern:
            /\b(full name|birthdate|birthday|address|valid id|government id|national id|passport|driver'?s license|bank account|card number|cvv|mother'?s maiden name)\b/i,
        detail:
            "The message appears to ask for private identity or account details."
    },
    {
        title: "Money or payment request",
        weight: 17,
        pattern:
            /\b(pay|payment|fee|charge|settle|deposit|cash in|cashout|bank transfer|gcash|paymaya|maya|crypto|bitcoin|wallet|loan|processing fee|shipping fee)\b/i,
        detail:
            "Unexpected payment requests are common in SMS and email scams."
    },
    {
        title: "Prize or reward bait",
        weight: 14,
        pattern:
            /\b(winner|won|prize|reward|bonus|free cash|free load|voucher|claim now|congratulations|selected|raffle|giveaway)\b/i,
        detail:
            "Scammers often promise rewards to make the user click a link."
    },
    {
        title: "Too-easy job offer",
        weight: 13,
        pattern:
            /\b(part[-\s]?time job|easy income|daily income|earn\s*(up to)?\s*[0-9,.]+|work from home|telegram task|like and earn|recruitment bonus)\b/i,
        detail:
            "Fake job offers often promise fast income with little information."
    },
    {
        title: "Click or login request",
        weight: 13,
        pattern:
            /\b(click|tap|open|visit|login|log in|sign in|verify|update|confirm|claim|activate|restore|fill up|register|sign up|apply)\b/i,
        detail:
            "The message is trying to push the user toward an action."
    },
    {
        title: "Reply request",
        weight: 8,
        pattern:
            /\b(reply yes|reply y|text yes|send yes|respond with|message us|contact this number)\b/i,
        detail:
            "Replying can confirm that your number or email is active."
    },
    {
        title: "Aggressive formatting",
        weight: 7,
        pattern: /([A-Z]{8,}|!!{2,}|\?\?{2,})/,
        detail:
            "Excessive capital letters or punctuation can be a pressure tactic."
    }
];

const scamPatterns = [
    {
        name: "Fake bank alert",
        keywords: [
            "bank",
            "account",
            "locked",
            "suspended",
            "unauthorized",
            "transaction",
            "bdo",
            "bpi",
            "metrobank",
            "unionbank"
        ],
        advice:
            "Open your banking app yourself or call the official bank hotline."
    },
    {
        name: "Fake delivery notice",
        keywords: [
            "parcel",
            "package",
            "delivery",
            "shipping fee",
            "address",
            "courier",
            "tracking"
        ],
        advice:
            "Check the order directly inside the official shopping or courier app."
    },
    {
        name: "Prize or reward scam",
        keywords: [
            "winner",
            "prize",
            "reward",
            "bonus",
            "voucher",
            "claim",
            "raffle",
            "free"
        ],
        advice:
            "Do not claim rewards from links you did not request or join."
    },
    {
        name: "Job offer scam",
        keywords: [
            "part-time",
            "part time",
            "daily income",
            "easy income",
            "telegram",
            "task",
            "work from home"
        ],
        advice:
            "Research the company and avoid any job asking for payment first."
    },
    {
        name: "OTP or password theft",
        keywords: [
            "otp",
            "pin",
            "password",
            "verification code",
            "security code",
            "recovery code"
        ],
        advice:
            "Never share OTP, PIN, password, or recovery codes with anyone."
    },
    {
        name: "Form or sign-up risk",
        keywords: [
            "form",
            "register",
            "sign up",
            "fill up",
            "application",
            "apply",
            "valid id",
            "birthdate",
            "address"
        ],
        advice:
            "Verify the real organization before filling up a form or uploading documents."
    },
    {
        name: "E-wallet scam",
        keywords: [
            "gcash",
            "maya",
            "paymaya",
            "wallet",
            "cash in",
            "cashout",
            "loan"
        ],
        advice:
            "Use the official wallet app and do not follow links from messages."
    }
];

const samples = {
    bank: {
        mode: "sms",
        sender: "GCash Alert",
        officialDomain: "gcash.com",
        message:
            "URGENT: Your GCash account will be suspended within 2 hours. Verify now at gcash-secure-login.xyz and enter your OTP."
    },

    formLink: {
        mode: "link",
        sender: "",
        officialDomain: "school.edu.ph",
        message:
            "https://docs.google.com/forms/d/e/1FAIpQLExample/formResponse"
    },

    normalLink: {
        mode: "link",
        sender: "",
        officialDomain: "gcash.com",
        message: "https://www.gcash.com/"
    }
};

function setMode(mode) {
    selectedMode = mode;

    modeButtons.forEach((button) => {
        const isActive = button.dataset.mode === mode;

        button.classList.toggle("active", isActive);
        button.setAttribute("aria-pressed", String(isActive));
    });

    const isLink = mode === "link";
    const isFile = mode === "file";

    senderGroup.classList.toggle("hidden", isLink || isFile);
    domainGroup.classList.toggle("hidden", !(isLink || isFile));
    fileGroup.classList.toggle("hidden", !isFile);

    senderInput.value =
        isLink || isFile ? "" : senderInput.value;

    typeHeading.textContent =
        isLink
            ? "Link judgment"
            : isFile
                ? "File judgment"
                : "Possible scam type";

    analyzeButton.textContent =
        isLink
            ? "Analyze link"
            : isFile
                ? "Analyze file"
                : "Analyze message";

    redactButton.textContent =
        isLink ? "Clean link" : "Hide personal info";

    if (mode === "email") {
        senderInput.placeholder =
            "Example: support@bank-alerts.com";

        messageLabel.textContent = "Email content";

        inputHint.textContent =
            "Paste the email body. Include links if there are any.";

        messageInput.placeholder =
            "Paste the suspicious email here...";
    } else if (mode === "link") {
        messageLabel.textContent = "Link to test";

        inputHint.textContent =
            "Paste one link, especially forms, sign-up pages, referrals, or application links.";

        messageInput.placeholder =
            "Example: https://example.com/register";
    } else if (mode === "file") {
        messageLabel.textContent = "Extracted or pasted text";

        inputHint.textContent =
            "Text from the file will appear here when possible. You can also paste visible screenshot text manually.";

        messageInput.placeholder =
            "Extracted text will appear here, or paste the visible text from the screenshot/file...";
    } else {
        senderInput.placeholder =
            "Example: GCash Alert or 0917 000 0000";

        messageLabel.textContent = "Message content";

        inputHint.textContent =
            "Paste the full suspicious SMS for a better result.";

        messageInput.placeholder =
            "Paste the suspicious SMS here...";
    }

    updateCharacterCount();
}

function escapeHtml(value) {
    return String(value).replace(
        /[&<>"']/g,
        (character) => {
            const map = {
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                "\"": "&quot;",
                "'": "&#039;"
            };

            return map[character];
        }
    );
}

function updateCharacterCount() {
    const count = messageInput.value.length;

    const unit =
        selectedMode === "link"
            ? "link characters"
            : count === 1
                ? "character"
                : "characters";

    charCount.textContent = `${count} ${unit}`;
}

function setBusy(isBusy, text = "") {
    analyzeButton.disabled = isBusy;
    clearButton.disabled = isBusy;
    analyzeButton.classList.toggle("is-loading", isBusy);

    const label =
        analyzeButton.querySelector(".btn-label");

    const defaultLabel =
        selectedMode === "link"
            ? "Analyze link"
            : selectedMode === "file"
                ? "Analyze file"
                : "Analyze message";

    if (label) {
        label.textContent =
            isBusy && text ? text : defaultLabel;
    } else if (isBusy && text) {
        analyzeButton.textContent = text;
    } else {
        analyzeButton.textContent = defaultLabel;
    }
}

function setFileProgress(percent, indeterminate = false) {
    if (percent === null) {
        fileProgress.classList.add("hidden");
        fileProgress.classList.remove("indeterminate");
        fileProgressFill.style.width = "0%";
        return;
    }

    fileProgress.classList.remove("hidden");
    fileProgress.classList.toggle("indeterminate", indeterminate);

    if (!indeterminate) {
        fileProgressFill.style.width = `${percent}%`;
    }
}

function setFileStatus(message) {
    fileStatus.textContent = message;
}

function redactPersonalInfo(text) {
    return text
        .replace(
            /https?:\/\/[^\s]+|www\.[^\s]+/gi,
            "[hidden link]"
        )
        .replace(
            /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
            "[hidden email]"
        )
        .replace(
            /(\+?\d[\d\s().-]{8,}\d)/g,
            "[hidden number]"
        )
        .replace(
            /\b\d{4,8}\b/g,
            "[hidden code]"
        );
}

function cleanLinkInput(text) {
    return text
        .trim()
        .replace(/[<>"'`]/g, "")
        .replace(/[),.;!?]+$/, "");
}

function getEvidence(text, pattern) {
    const match = text.match(pattern);
    return match ? match[0].trim() : "";
}

function createBreakdown() {
    return {
        Message: 0,
        Sensitive: 0,
        Link: 0,
        Form: 0,
        Sender: 0,
        File: 0
    };
}

function addBreakdown(breakdown, category, value) {
    if (!breakdown[category]) {
        breakdown[category] = 0;
    }

    breakdown[category] += value;
}

function mergeBreakdown(target, source) {
    Object.entries(source || {}).forEach(
        ([category, value]) => {
            addBreakdown(target, category, value);
        }
    );
}

function getBreakdownCategory(title) {
    if (/password|pin|otp|personal|money|payment/i.test(title)) {
        return "Sensitive";
    }

    if (/link|click|login|form|fill/i.test(title)) {
        return "Link";
    }

    return "Message";
}

function detectSensitiveInfo(text) {
    return sensitiveRules
        .map((rule) => {
            const match = text.match(rule.pattern);

            return match
                ? {
                    label: rule.label,
                    evidence: match[0],
                    weight: rule.weight
                }
                : null;
        })
        .filter(Boolean);
}

function normalizeOfficialDomain(value) {
    const cleanValue =
        cleanLinkInput(value || "").toLowerCase();

    if (!cleanValue) {
        return "";
    }

    try {
        const parsed = normalizeUrl(cleanValue);

        return parsed
            ? getRootDomain(parsed.hostname.toLowerCase())
            : cleanValue.replace(/^www\./, "");
    } catch (error) {
        return cleanValue
            .replace(/^https?:\/\//, "")
            .replace(/^www\./, "")
            .split("/")[0];
    }
}

function escapeRegExp(value) {
    return String(value).replace(
        /[.*+?^${}()|[\]\\]/g,
        "\\$&"
    );
}

function buildHighlightedText(
    text,
    reasons = [],
    sensitive = []
) {
    const source = text.trim().slice(0, 1200);

    if (!source) {
        return "";
    }

    const words = [
        ...reasons
            .map((reason) => reason.evidence)
            .filter(Boolean),

        ...sensitive
            .map((item) => item.evidence)
            .filter(Boolean)
    ].filter((value) => value.length >= 3);

    let escaped = escapeHtml(source);

    words.slice(0, 16).forEach((word) => {
        const safeWord = escapeHtml(word);

        escaped = escaped.replace(
            new RegExp(escapeRegExp(safeWord), "gi"),
            (match) => `<mark>${match}</mark>`
        );
    });

    return escaped;
}

function buildFormChecklist({
    links = [],
    sensitive = [],
    officialDomain = ""
}) {
    const hasFormLink =
        links.some((link) => link.formSignal);

    const officialRoot =
        normalizeOfficialDomain(officialDomain);

    const hasOfficialMismatch =
        officialRoot &&
        links.some((link) => link.domain !== officialRoot);

    const allLinksMatchOfficial =
        officialRoot &&
        links.length &&
        links.every((link) => link.domain === officialRoot);

    const asksForSecrets =
        sensitive.some((item) =>
            /otp|pin|password|bank|wallet/i.test(item.label)
        );

    const asksForDocuments =
        sensitive.some((item) =>
            /identity|document/i.test(item.label)
        );

    if (
        !hasFormLink &&
        !officialRoot &&
        !sensitive.length
    ) {
        return [];
    }

    const checklist = [];

    if (hasFormLink) {
        checklist.push({
            label: "Form or fill-up link",
            status: "Review",
            detail:
                "Verify who owns the form before answering it."
        });
    }

    if (officialRoot) {
        checklist.push({
            label: "Official domain compare",

            status:
                allLinksMatchOfficial
                    ? "Match"
                    : hasOfficialMismatch
                        ? "Mismatch"
                        : "Check",

            detail:
                allLinksMatchOfficial
                    ? `The link root domain matches ${officialRoot}.`
                    : `The link does not clearly match ${officialRoot}.`
        });
    } else if (hasFormLink) {
        checklist.push({
            label: "Official domain compare",
            status: "Needed",
            detail:
                "Add the official website domain to compare before filling up."
        });
    }

    checklist.push({
        label: "OTP, PIN, or password",
        status: asksForSecrets ? "Danger" : "Clear",

        detail:
            asksForSecrets
                ? "Do not share secret codes or passwords."
                : "No secret-code request was detected."
    });

    checklist.push({
        label: "ID or document upload",
        status: asksForDocuments ? "Verify" : "Clear",

        detail:
            asksForDocuments
                ? "Confirm the organization before uploading files."
                : "No ID or document request was detected."
    });

    return checklist;
}

function buildSafeAction(
    score,
    mode,
    links = [],
    sensitive = []
) {
    const hasFormLink =
        links.some((link) => link.formSignal);

    const hasMismatch =
        links.some((link) => link.officialMatch === false);

    const hasSensitiveRequest =
        sensitive.length > 0;

    if (score >= 75 || hasMismatch) {
        return "Stop here. Do not open the link, fill the form, upload files, or share information. Go to the official website or app manually.";
    }

    if (hasFormLink || hasSensitiveRequest) {
        return "Pause before continuing. Confirm the real organization first, then use only the official website or app for forms and account actions.";
    }

    if (mode === "file") {
        return "Review the sender and extracted links first. Only open or use the file if you expected it and the source is verified.";
    }

    if (score >= 25) {
        return "Do not rush. Verify the sender and domain from an official source before clicking, replying, paying, or signing in.";
    }

    return "This looks low risk in this checker, but still avoid sharing sensitive information unless you are on the official site.";
}

function extractUrls(text) {
    const matches =
        text.match(
            /(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"']*)?/gi
        ) || [];

    const cleaned = matches
        .map(cleanLinkInput)
        .filter((url) => !url.includes("@"))
        .filter((url) => url.includes("."));

    return [...new Set(cleaned)];
}

function normalizeUrl(rawUrl) {
    const cleanUrl = cleanLinkInput(rawUrl);

    const withProtocol =
        /^https?:\/\//i.test(cleanUrl)
            ? cleanUrl
            : `https://${cleanUrl}`;

    try {
        return new URL(withProtocol);
    } catch (error) {
        return null;
    }
}

function getRootDomain(hostname) {
    const parts =
        hostname.replace(/^www\./, "").split(".");

    if (parts.length <= 2) {
        return parts.join(".");
    }

    const lastTwo =
        parts.slice(-2).join(".");

    const lastThree =
        parts.slice(-3).join(".");

    const countryLevel = [
        ".com.ph",
        ".gov.ph",
        ".edu.ph",
        ".net.ph",
        ".org.ph"
    ];

    return countryLevel.some((suffix) =>
        lastThree.endsWith(suffix)
    )
        ? lastThree
        : lastTwo;
}

function hasOfficialBrandDomain(hostname) {
    return Object.values(brandDomains)
        .flat()
        .some(
            (domain) =>
                hostname === domain ||
                hostname.endsWith(`.${domain}`)
        );
}

function analyzeLinks(text, officialDomain = "") {
    const urls = extractUrls(text);

    const officialRoot =
        normalizeOfficialDomain(officialDomain);

    return urls.map((rawUrl) => {
        const parsed = normalizeUrl(rawUrl);
        const warnings = [];

        let linkScore = 0;
        let formSignal = false;
        let officialMatch = null;

        if (!parsed) {
            return {
                rawUrl,
                domain: "Invalid URL",
                score: 20,
                status: "Suspicious",
                formSignal: false,
                warnings: [
                    "This link is not formatted like a normal website address."
                ]
            };
        }

        const hostname =
            parsed.hostname.toLowerCase();

        const rootDomain =
            getRootDomain(hostname);

        const tld =
            hostname.split(".").pop();

        const lowerText =
            text.toLowerCase();

        const domainWords =
            hostname.replace(/[.-]/g, " ");

        const pathWords =
            decodeURIComponent(parsed.pathname.toLowerCase());

        const officialBrandDomain =
            hasOfficialBrandDomain(hostname);

        const knownFormHost =
            knownFormHosts.has(hostname) ||
            knownFormHosts.has(rootDomain);

        if (officialRoot) {
            const matchesOfficial =
                rootDomain === officialRoot ||
                hostname === officialRoot ||
                hostname.endsWith(`.${officialRoot}`);

            officialMatch = matchesOfficial;

            if (matchesOfficial) {
                warnings.push(
                    `Matches the official domain you entered: ${officialRoot}`
                );
            } else {
                warnings.push(
                    `Does not match the official domain you entered: ${officialRoot}`
                );

                linkScore += 24;
            }
        }

        if (parsed.protocol === "http:") {
            warnings.push(
                "Uses HTTP instead of HTTPS."
            );

            linkScore += 8;
        }

        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
            warnings.push(
                "Uses an IP address instead of a clear domain name."
            );

            linkScore += 22;
        }

        if (
            shorteners.includes(rootDomain) &&
            rootDomain !== "forms.gle"
        ) {
            warnings.push(
                "Uses a shortened link that hides the final website."
            );

            linkScore += 22;
        }

        if (suspiciousTlds.has(tld)) {
            warnings.push(
                `Uses a risky-looking domain ending: .${tld}`
            );

            linkScore += 14;
        }

        if (hostname.includes("xn--")) {
            warnings.push(
                "Uses punycode, which can imitate real brand names."
            );

            linkScore += 20;
        }

        if (parsed.href.includes("@")) {
            warnings.push(
                "Contains @ inside the link, which can hide the true destination."
            );

            linkScore += 16;
        }

        if ((hostname.match(/-/g) || []).length >= 2) {
            warnings.push(
                "Domain has many hyphens, often used by fake login pages."
            );

            linkScore += 10;
        }

        if (
            /\b(login|verify|secure|account|update|restore|support|wallet|reward|claim)\b/i.test(
                domainWords
            )
        ) {
            warnings.push(
                "Domain uses sensitive action words like login, verify, or secure."
            );

            linkScore += 12;
        }

        if (
            /\/(login|verify|update|account|password|otp|wallet|claim|signin|security)/i.test(
                pathWords
            )
        ) {
            warnings.push(
                "Link path asks for a sensitive action such as login or verification."
            );

            linkScore += 8;
        }

        if (
            knownFormHost ||
            /\/(forms?|register|signup|sign-up|apply|application|kyc|individual|onboarding|formResponse|viewform)/i.test(
                pathWords
            )
        ) {
            formSignal = true;

            warnings.push(
                "Looks like a form, sign-up, application, or fill-up page. Verify the owner before entering details."
            );

            linkScore += knownFormHost ? 12 : 14;
        }

        if (
            hostname === "docs.google.com" &&
            /formResponse/i.test(pathWords)
        ) {
            formSignal = true;

            warnings.push(
                "This is a Google Forms response endpoint, not the normal public view form link."
            );

            linkScore += 22;
        }

        const trackingParams = [
            "ref",
            "referral",
            "referral_code",
            "pid",
            "source_caller",
            "shortlink",
            "af_xp",
            "fbclid",
            "utm_source",
            "utm_campaign"
        ];

        const hasTracking =
            trackingParams.some((param) =>
                parsed.searchParams.has(param)
            );

        if (hasTracking) {
            warnings.push(
                "Contains referral or tracking parameters. This is not always bad, but verify who sent it."
            );

            linkScore += 8;
        }

        Object.entries(brandDomains).forEach(
            ([brand, officialDomains]) => {
                const mentionsBrand =
                    lowerText.includes(brand) ||
                    hostname.includes(brand);

                const isOfficial =
                    officialDomains.some(
                        (domain) =>
                            hostname === domain ||
                            hostname.endsWith(`.${domain}`)
                    );

                if (
                    mentionsBrand &&
                    !isOfficial &&
                    hostname.includes(brand)
                ) {
                    warnings.push(
                        `Uses ${brand.toUpperCase()} in the domain but is not a known official domain.`
                    );

                    linkScore += 22;
                }
            }
        );

        if (!warnings.length && officialBrandDomain) {
            warnings.push(
                "Matches a known official domain in the local checker list."
            );
        } else if (!warnings.length) {
            warnings.push(
                "No obvious link warning detected. Still verify the site before entering information."
            );
        }

        const score =
            Math.min(linkScore, 74);

        const status =
            score >= 50
                ? "High risk"
                : score >= 25
                    ? "Caution"
                    : formSignal
                        ? "Verify form owner"
                        : "Looks normal";

        return {
            rawUrl,
            domain: rootDomain,
            score,
            status,
            formSignal,
            officialMatch,
            warnings
        };
    });
}

function analyzeSender(sender, mode, messageText) {
    const reasons = [];
    let score = 0;

    const senderValue =
        sender.trim().toLowerCase();

    if (!senderValue) {
        return { score, reasons };
    }

    if (
        mode === "sms" &&
        /\b\d{10,13}\b/.test(senderValue.replace(/\D/g, "")) &&
        /\b(bank|gcash|maya|account|verify|otp)\b/i.test(
            messageText
        )
    ) {
        score += 10;

        reasons.push({
            title:
                "Unknown number with account-related message",

            detail:
                "A normal mobile number is claiming something about an account or verification.",

            evidence: sender
        });
    }

    if (mode === "email") {
        const emailMatch =
            senderValue.match(
                /[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i
            );

        if (!emailMatch) {
            score += 6;

            reasons.push({
                title: "Sender email is unclear",

                detail:
                    "The sender field does not contain a clear email address.",

                evidence: sender
            });
        } else {
            const domain = emailMatch[1];

            const freeDomains = [
                "gmail.com",
                "yahoo.com",
                "outlook.com",
                "hotmail.com",
                "proton.me"
            ];

            const brandWords =
                Object.keys(brandDomains).filter((brand) =>
                    messageText.toLowerCase().includes(brand)
                );

            if (
                brandWords.length &&
                freeDomains.includes(domain)
            ) {
                score += 12;

                reasons.push({
                    title:
                        "Brand message sent from free email",

                    detail:
                        "A company-related message appears to come from a personal email provider.",

                    evidence: sender
                });
            }

            brandWords.forEach((brand) => {
                const isOfficial =
                    brandDomains[brand].some(
                        (official) =>
                            domain === official ||
                            domain.endsWith(`.${official}`)
                    );

                if (
                    !isOfficial &&
                    domain.includes(brand)
                ) {
                    score += 14;

                    reasons.push({
                        title:
                            "Possible fake brand domain",

                        detail:
                            `The sender domain uses ${brand.toUpperCase()} but does not match the known official domain list.`,

                        evidence: domain
                    });
                }
            });
        }
    }

    return { score, reasons };
}

function detectScamType(text) {
    const lowerText = text.toLowerCase();

    const ranked = scamPatterns
        .map((pattern) => {
            const hits =
                pattern.keywords.filter((keyword) =>
                    lowerText.includes(keyword)
                ).length;

            return {
                ...pattern,
                hits
            };
        })
        .sort((a, b) => b.hits - a.hits);

    return ranked[0].hits > 0
        ? ranked[0]
        : {
            name: "General suspicious content",
            advice:
                "Review the warning signs and verify through official channels."
        };
}

function getRiskLevel(score, mode = "message") {
    if (score >= 75) {
        return {
            title:
                mode === "link"
                    ? "Likely fake link"
                    : mode === "file"
                        ? "High-risk file"
                        : "Likely scam",

            className: "is-danger",

            summary:
                mode === "link"
                    ? "This link has strong warning signs. Do not open it or enter personal information."
                    : mode === "file"
                        ? "This file or its extracted text has strong warning signs. Do not open links or share details from it."
                        : "This message has several strong scam warning signs. Do not click links, reply, or share information.",

            color: "var(--danger)"
        };
    }

    if (score >= 50) {
        return {
            title: "High risk",
            className: "is-high",

            summary:
                mode === "link"
                    ? "This link looks risky. Verify the official website manually before opening it."
                    : mode === "file"
                        ? "This file needs careful review. Verify the sender and any extracted links before trusting it."
                        : "This message looks risky. Verify it using an official app, website, or hotline before doing anything.",

            color: "var(--high)"
        };
    }

    if (score >= 25) {
        return {
            title: "Caution",
            className: "is-caution",

            summary:
                mode === "link"
                    ? "Some link warning signs were found. Do not use it for login, payment, or fill-up unless verified."
                    : mode === "file"
                        ? "Some file or text warning signs were found. Verify first before opening links or filling forms."
                        : "Some warning signs were found. Be careful and verify the message before trusting it.",

            color: "var(--caution)"
        };
    }

    return {
        title:
            mode === "link"
                ? "Looks normal"
                : "Low risk",

        className: "is-low",

        summary:
            mode === "link"
                ? "No major link warning signs were found. Still make sure the domain belongs to the real organization."
                : mode === "file"
                    ? "No major file warning signs were found. Still verify unexpected files before trusting them."
                    : "No major scam warning signs were found. Still verify unexpected messages before sharing information.",

        color: "var(--low)"
    };
}

function buildMessageSteps(score, typeResult, links) {
    const hasLinks = links.length > 0;

    const hasFormLink =
        links.some((link) => link.formSignal);

    const steps = [
        "Never share OTP, PIN, password, card number, or recovery codes.",
        "Verify using the official app or website, not the message link."
    ];

    if (hasLinks) {
        steps.unshift(
            "Do not click the link until you verify the sender and destination."
        );
    }

    if (hasFormLink) {
        steps.push(
            "Before filling up, confirm the form owner from an official page or contact."
        );
    }

    if (score >= 50) {
        steps.push(
            "Take a screenshot and report the message through your provider or local cybercrime channel."
        );
    }

    if (typeResult.advice) {
        steps.push(typeResult.advice);
    }

    return [...new Set(steps)];
}

function buildLinkSteps(score, links = []) {
    const hasFormLink =
        links.some((link) => link.formSignal);

    const steps = [
        "Check the spelling of the domain carefully.",
        "Do not enter passwords, OTP, card details, or payment information on this link.",
        "Search for the official website yourself instead of trusting the pasted link."
    ];

    if (hasFormLink) {
        steps.unshift(
            "Before filling up, verify the form owner and where the link came from."
        );

        steps.push(
            "Do not upload IDs, resumes, or documents unless the organization is confirmed."
        );
    }

    if (score >= 50) {
        steps.push(
            "Close the link and report it if it came from an SMS, email, or chat message."
        );
    }

    return [...new Set(steps)];
}

function buildFileSteps(score, extractedText) {
    const steps = [
        "Do not open links from the file until you verify the sender.",
        "Do not upload IDs, bank details, or personal documents unless the form owner is real.",
        "If the extracted text looks wrong, paste the visible text manually and analyze again."
    ];

    if (!extractedText) {
        steps.unshift(
            "The file text could not be fully read. Review the file manually before trusting it."
        );
    }

    if (score >= 50) {
        steps.push(
            "Do not continue with payment, login, or document upload until verified."
        );
    }

    return [...new Set(steps)];
}

function analyzeMessage({
    text,
    sender,
    mode,
    officialDomain = ""
}) {
    const trimmedText = text.trim();
    const reasons = [];
    const breakdown = createBreakdown();

    let score = 0;

    if (!trimmedText) {
        return null;
    }

    ruleSet.forEach((rule) => {
        if (rule.pattern.test(trimmedText)) {
            score += rule.weight;

            addBreakdown(
                breakdown,
                getBreakdownCategory(rule.title),
                rule.weight
            );

            reasons.push({
                title: rule.title,
                detail: rule.detail,
                evidence:
                    getEvidence(trimmedText, rule.pattern)
            });
        }
    });

    const sensitive =
        detectSensitiveInfo(trimmedText);

    const sensitiveBonus =
        Math.min(sensitive.length * 4, 12);

    score += sensitiveBonus;

    addBreakdown(
        breakdown,
        "Sensitive",
        sensitiveBonus
    );

    const senderResult =
        analyzeSender(sender, mode, trimmedText);

    score += senderResult.score;

    addBreakdown(
        breakdown,
        "Sender",
        senderResult.score
    );

    reasons.push(...senderResult.reasons);

    const links =
        analyzeLinks(trimmedText, officialDomain);

    const linkScore =
        links.reduce(
            (total, link) => total + link.score,
            0
        );

    const appliedLinkScore =
        Math.min(linkScore, 48);

    const hasFormLink =
        links.some((link) => link.formSignal);

    score += appliedLinkScore;

    addBreakdown(
        breakdown,
        "Link",
        appliedLinkScore
    );

    if (hasFormLink && sensitive.length) {
        score += 10;

        addBreakdown(
            breakdown,
            "Form",
            10
        );

        reasons.push({
            title:
                "Form asks for sensitive information",

            detail:
                "The content combines a form or fill-up link with personal, login, payment, or document details.",

            evidence:
                sensitive
                    .map((item) => item.evidence)
                    .join(", ")
        });
    } else if (hasFormLink) {
        addBreakdown(
            breakdown,
            "Form",
            8
        );
    }

    if (links.length) {
        reasons.push({
            title: "Link included",

            detail:
                "Unexpected links are risky, especially with urgency, login, payment, form, or account warnings.",

            evidence:
                links
                    .map((link) => link.rawUrl)
                    .join(", ")
        });
    }

    if (
        trimmedText.length < 35 &&
        score > 0
    ) {
        score += 5;

        addBreakdown(
            breakdown,
            "Message",
            5
        );

        reasons.push({
            title:
                "Very short content with action trigger",

            detail:
                "Short scam messages often hide details and push users to click, reply, or fill up.",

            evidence: trimmedText
        });
    }

    score =
        Math.min(Math.round(score), 100);

    const typeResult =
        detectScamType(trimmedText);

    const level =
        getRiskLevel(score, mode);

    const formChecklist =
        buildFormChecklist({
            links,
            sensitive,
            officialDomain
        });

    return {
        mode,
        score,
        level,
        typeResult,
        reasons,
        links,
        sensitive,
        breakdown,
        formChecklist,
        highlightSource: trimmedText,
        safeAction:
            buildSafeAction(
                score,
                mode,
                links,
                sensitive
            ),
        steps:
            buildMessageSteps(
                score,
                typeResult,
                links
            )
    };
}

function analyzeLinkOnly(text, officialDomain = "") {
    const cleanText = cleanLinkInput(text);

    if (!cleanText) {
        return null;
    }

    const links =
        analyzeLinks(cleanText, officialDomain);

    if (!links.length) {
        const level =
            getRiskLevel(35, "link");

        const breakdown =
            createBreakdown();

        addBreakdown(
            breakdown,
            "Link",
            35
        );

        return {
            mode: "link",
            score: 35,
            level,

            typeResult: {
                name: "Invalid or incomplete link"
            },

            reasons: [
                {
                    title: "No valid link found",

                    detail:
                        "The input does not look like a complete website link.",

                    evidence: cleanText
                }
            ],

            links: [],
            sensitive: [],
            breakdown,
            formChecklist: [],
            highlightSource: cleanText,

            safeAction:
                buildSafeAction(35, "link"),

            steps:
                buildLinkSteps(35)
        };
    }

    const linkScore =
        Math.min(
            links.reduce(
                (total, link) => total + link.score,
                0
            ),
            88
        );

    const multipleLinkBonus =
        links.length > 1 ? 8 : 0;

    const hasFormLink =
        links.some((link) => link.formSignal);

    const score =
        Math.min(
            Math.max(
                linkScore + multipleLinkBonus,
                hasFormLink ? 30 : 0
            ),
            100
        );

    const level =
        getRiskLevel(score, "link");

    const breakdown =
        createBreakdown();

    addBreakdown(
        breakdown,
        "Link",
        linkScore + multipleLinkBonus
    );

    if (hasFormLink) {
        addBreakdown(
            breakdown,
            "Form",
            30
        );
    }

    const riskyWarnings =
        links.flatMap((link) =>
            link.warnings.filter(
                (warning) =>
                    !warning.startsWith("Matches a known") &&
                    !warning.startsWith("Matches the official") &&
                    !warning.startsWith("No obvious")
            )
        );

    const reasons =
        riskyWarnings.length
            ? riskyWarnings.map((warning) => ({
                title:
                    hasFormLink &&
                    /form|fill|application|owner/i.test(
                        warning
                    )
                        ? "Form warning"
                        : "Link warning",

                detail: warning,
                evidence: links[0].rawUrl
            }))
            : [
                {
                    title: "No major link warning",

                    detail:
                        "The link format and domain do not show common fake-link signals in this checker.",

                    evidence: links[0].rawUrl
                }
            ];

    const sensitive =
        detectSensitiveInfo(cleanText);

    const formChecklist =
        buildFormChecklist({
            links,
            sensitive,
            officialDomain
        });

    return {
        mode: "link",
        score,
        level,

        typeResult: {
            name:
                hasFormLink
                    ? "Form link - verify owner"
                    : score >= 50
                        ? "Suspicious link"
                        : score >= 25
                            ? "Needs verification"
                            : "No obvious fake-link signal"
        },

        reasons,
        links,
        sensitive,
        breakdown,
        formChecklist,
        highlightSource: cleanText,

        safeAction:
            buildSafeAction(
                score,
                "link",
                links,
                sensitive
            ),

        steps:
            buildLinkSteps(score, links)
    };
}

function getExtension(fileName) {
    const parts =
        fileName.toLowerCase().split(".");

    return parts.length > 1
        ? parts.pop()
        : "";
}

function formatBytes(bytes) {
    if (!bytes) {
        return "0 KB";
    }

    const units = [
        "B",
        "KB",
        "MB",
        "GB"
    ];

    const index =
        Math.min(
            Math.floor(
                Math.log(bytes) / Math.log(1024)
            ),
            units.length - 1
        );

    const value =
        bytes / Math.pow(1024, index);

    return `${value.toFixed(
        value >= 10 || index === 0 ? 0 : 1
    )} ${units[index]}`;
}

function inspectFile(file) {
    const reasons = [];
    let score = 0;

    const extension =
        getExtension(file.name);

    const riskyExtensions = new Set([
        "exe",
        "apk",
        "bat",
        "cmd",
        "scr",
        "js",
        "vbs",
        "msi",
        "jar",
        "iso",
        "dmg",
        "sh"
    ]);

    const commonExtensions = new Set([
        "pdf",
        "png",
        "jpg",
        "jpeg",
        "webp",
        "txt",
        "csv",
        "doc",
        "docx"
    ]);

    const suspiciousName =
        /\b(invoice|payment|receipt|salary|claim|prize|verify|urgent|bank|gcash|login|password|otp|kyc|id)\b/i.test(
            file.name
        );

    if (riskyExtensions.has(extension)) {
        score += 45;

        reasons.push({
            title: "Risky file type",

            detail:
                "The file extension can run code or install something on a device.",

            evidence: `.${extension}`
        });
    } else if (
        extension &&
        !commonExtensions.has(extension)
    ) {
        score += 18;

        reasons.push({
            title: "Uncommon file type",

            detail:
                "This checker cannot safely read this file type. Review it carefully before opening.",

            evidence: `.${extension}`
        });
    }

    if (file.size > 10 * 1024 * 1024) {
        score += 10;

        reasons.push({
            title: "Large file",

            detail:
                "The file is large for a simple screenshot or form proof.",

            evidence:
                formatBytes(file.size)
        });
    }

    if (suspiciousName) {
        score += 12;

        reasons.push({
            title: "Suspicious file name",

            detail:
                "The file name contains words often used in scams.",

            evidence: file.name
        });
    }

    return {
        score,
        reasons
    };
}

async function extractTextFromFile(file) {
    const extension =
        getExtension(file.name);

    const type =
        file.type || "";

    if (
        type.startsWith("text/") ||
        ["txt", "csv"].includes(extension)
    ) {
        return {
            text: await file.text(),
            note: "Text file read successfully."
        };
    }

    if (
        extension === "pdf" ||
        type === "application/pdf"
    ) {
        return extractPdfText(file);
    }

    if (
        type.startsWith("image/") ||
        ["png", "jpg", "jpeg", "webp"].includes(
            extension
        )
    ) {
        const qrText =
            await extractQrText(file).catch(() => "");

        const ocrResult =
            await extractImageText(file);

        return {
            text: [
                ocrResult.text,
                qrText
                    ? `QR link detected: ${qrText}`
                    : ""
            ]
                .filter(Boolean)
                .join("\n"),

            note:
                qrText
                    ? "Screenshot text and QR link extracted."
                    : ocrResult.note
        };
    }

    if (
        ["doc", "docx"].includes(extension)
    ) {
        return {
            text: "",

            note:
                "DOC/DOCX text extraction is not supported in this browser version. Paste the visible text manually."
        };
    }

    return {
        text: "",

        note:
            "This file type cannot be read as text by the browser."
    };
}

async function extractPdfText(file) {
    if (!window.pdfjsLib) {
        throw new Error(
            "PDF reader library did not load. Check your internet connection or paste the PDF text manually."
        );
    }

    window.pdfjsLib.GlobalWorkerOptions.workerSrc =
        "https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/pdf.worker.min.js";

    const buffer =
        await file.arrayBuffer();

    const pdf =
        await window.pdfjsLib
            .getDocument({ data: buffer })
            .promise;

    const pagesToRead =
        Math.min(pdf.numPages, 3);

    const pageTexts = [];

    for (
        let pageNumber = 1;
        pageNumber <= pagesToRead;
        pageNumber += 1
    ) {
        const page =
            await pdf.getPage(pageNumber);

        const content =
            await page.getTextContent();

        pageTexts.push(
            content.items
                .map((item) => item.str)
                .join(" ")
        );
    }

    return {
        text:
            pageTexts.join("\n").trim(),

        note:
            `Read ${pagesToRead} PDF page${
                pagesToRead > 1 ? "s" : ""
            }.`
    };
}

async function extractImageText(file) {
    if (!window.Tesseract) {
        throw new Error(
            "OCR library did not load. Check your internet connection or paste the screenshot text manually."
        );
    }

    const result =
        await window.Tesseract.recognize(
            file,
            "eng",
            {
                logger(progress) {
                    if (
                        progress.status ===
                        "recognizing text"
                    ) {
                        const percent =
                            Math.round(
                                progress.progress * 100
                            );

                        setFileStatus(
                            `Reading screenshot text: ${percent}%`
                        );

                        setFileProgress(percent, false);
                    }
                }
            }
        );

    return {
        text:
            result.data.text.trim(),

        note:
            "Screenshot text extracted with OCR."
    };
}

async function extractQrText(file) {
    if (!window.jsQR) {
        return "";
    }

    const image =
        await new Promise((resolve, reject) => {
            const img = new Image();

            const url =
                URL.createObjectURL(file);

            img.onload = () => {
                URL.revokeObjectURL(url);
                resolve(img);
            };

            img.onerror = () => {
                URL.revokeObjectURL(url);

                reject(
                    new Error(
                        "Could not read image for QR scan."
                    )
                );
            };

            img.src = url;
        });

    const canvas =
        document.createElement("canvas");

    const context =
        canvas.getContext("2d");

    canvas.width =
        image.naturalWidth || image.width;

    canvas.height =
        image.naturalHeight || image.height;

    context.drawImage(
        image,
        0,
        0,
        canvas.width,
        canvas.height
    );

    const imageData =
        context.getImageData(
            0,
            0,
            canvas.width,
            canvas.height
        );

    const qr =
        window.jsQR(
            imageData.data,
            imageData.width,
            imageData.height
        );

    return qr ? qr.data : "";
}

async function analyzeFileUpload() {
    const typedText =
        messageInput.value.trim();

    const officialDomain =
        officialDomainInput.value;

    if (!selectedFile && !typedText) {
        return null;
    }

    const fileInspection =
        selectedFile
            ? inspectFile(selectedFile)
            : {
                score: 0,
                reasons: []
            };

    const extractionReasons = [];
    const breakdown = createBreakdown();

    let extractedText = typedText;

    let extractionNote =
        typedText
            ? "Using pasted text."
            : "";

    addBreakdown(
        breakdown,
        "File",
        fileInspection.score
    );

    if (selectedFile) {
        try {
            setBusy(true, "Reading file");

            setFileStatus(
                "Reading file. Please wait..."
            );

            setFileProgress(20, true);

            const extracted =
                await extractTextFromFile(
                    selectedFile
                );

            extractionNote =
                extracted.note;

            if (extracted.text) {
                extractedText =
                    extracted.text;

                messageInput.value =
                    extractedText;

                updateCharacterCount();

                setFileStatus(
                    extractionNote
                );
            } else {
                setFileStatus(
                    extractionNote
                );

                extractionReasons.push({
                    title:
                        "Text not extracted",

                    detail:
                        extractionNote,

                    evidence:
                        selectedFile.name
                });
            }
        } catch (error) {
            extractionNote =
                error.message;

            setFileStatus(
                error.message
            );

            extractionReasons.push({
                title:
                    "Extraction failed",

                detail:
                    error.message,

                evidence:
                    selectedFile.name
            });
        } finally {
            setBusy(false);
            setFileProgress(null);
        }
    }

    const messageResult =
        extractedText
            ? analyzeMessage({
                text: extractedText,
                sender: "",
                mode: "file",
                officialDomain
            })
            : null;

    const score =
        Math.min(
            (
                messageResult
                    ? messageResult.score
                    : 18
            ) +
                fileInspection.score +
                (
                    extractionReasons.length
                        ? 8
                        : 0
                ),
            100
        );

    const level =
        getRiskLevel(score, "file");

    const reasons = [
        ...fileInspection.reasons,
        ...extractionReasons,
        ...(
            messageResult
                ? messageResult.reasons
                : []
        )
    ];

    const links =
        messageResult
            ? messageResult.links
            : [];

    const sensitive =
        messageResult
            ? messageResult.sensitive
            : detectSensitiveInfo(extractedText);

    const formChecklist =
        messageResult
            ? messageResult.formChecklist
            : buildFormChecklist({
                links,
                sensitive,
                officialDomain
            });

    if (extractionReasons.length) {
        addBreakdown(
            breakdown,
            "File",
            8
        );
    }

    if (messageResult) {
        mergeBreakdown(
            breakdown,
            messageResult.breakdown
        );
    }

    if (!reasons.length) {
        reasons.push({
            title:
                "No major file warning",

            detail:
                "The file type and extracted text do not show major warning signs in this checker.",

            evidence:
                selectedFile
                    ? selectedFile.name
                    : "Pasted text"
        });
    }

    return {
        mode: "file",
        score,
        level,

        typeResult: {
            name:
                messageResult
                    ? messageResult.typeResult.name
                    : "File needs manual review"
        },

        reasons,
        links,
        sensitive,
        breakdown,
        formChecklist,
        highlightSource: extractedText,

        safeAction:
            buildSafeAction(
                score,
                "file",
                links,
                sensitive
            ),

        steps:
            buildFileSteps(
                score,
                extractedText
            ),

        note: extractionNote
    };
}

function renderReasons(reasons) {
    reasonList.innerHTML = "";

    if (!reasons.length) {
        reasonList.innerHTML =
            "<li>No major warning signs were detected.</li>";

        return;
    }

    reasons.forEach((reason) => {
        const item =
            document.createElement("li");

        const evidence =
            reason.evidence
                ? ` Found: "${escapeHtml(
                    reason.evidence
                )}"`
                : "";

        item.innerHTML =
            `<strong>${escapeHtml(
                reason.title
            )}:</strong> ${escapeHtml(
                reason.detail
            )}${evidence}`;

        reasonList.appendChild(item);
    });
}

function renderLinks(links) {
    linkList.innerHTML = "";

    if (!links.length) {
        linkList.innerHTML =
            '<p class="muted">No link detected.</p>';

        return;
    }

    links.forEach((link) => {
        const item =
            document.createElement("div");

        item.className = "link-item";

        item.innerHTML = `
            <strong>
                ${escapeHtml(link.domain)} -
                ${escapeHtml(link.status)}
            </strong>

            <div>${escapeHtml(link.rawUrl)}</div>

            ${link.warnings
                .map(
                    (warning) =>
                        `<span>${escapeHtml(
                            warning
                        )}</span>`
                )
                .join(" ")}
        `;

        linkList.appendChild(item);
    });
}

function renderBreakdown(breakdown) {
    const items =
        Object.entries(breakdown || {})
            .filter(([, value]) => value > 0)
            .sort((a, b) => b[1] - a[1]);

    if (!items.length) {
        scoreBreakdown.innerHTML =
            '<p class="muted">No risk points added.</p>';

        return;
    }

    scoreBreakdown.innerHTML =
        items.map(([category, value]) => {
            const displayValue =
                Math.min(
                    Math.round(value),
                    100
                );

            return `
                <div class="breakdown-item">
                    <div class="breakdown-top">
                        <span>
                            ${escapeHtml(category)}
                        </span>

                        <span>${displayValue}</span>
                    </div>

                    <div class="breakdown-track">
                        <span
                            class="breakdown-fill"
                            style="width: ${displayValue}%"
                        ></span>
                    </div>
                </div>
            `;
        }).join("");
}

function renderSensitiveInfo(sensitive = []) {
    if (!sensitive.length) {
        sensitiveList.innerHTML =
            '<p class="muted">No OTP, password, bank, ID, or document request detected.</p>';

        return;
    }

    sensitiveList.innerHTML =
        sensitive.map((item) => `
            <div class="sensitive-pill">
                <span>
                    ${escapeHtml(item.label)}
                </span>

                <strong>
                    ${escapeHtml(item.evidence)}
                </strong>
            </div>
        `).join("");
}

function renderFormChecklist(items = []) {
    formChecklistBlock.classList.toggle(
        "hidden",
        !items.length
    );

    formChecklist.innerHTML = "";

    if (!items.length) {
        return;
    }

    formChecklist.innerHTML =
        items.map((item) => `
            <li>
                <div>
                    <strong>
                        ${escapeHtml(item.label)}
                    </strong>

                    <div>
                        ${escapeHtml(item.detail)}
                    </div>
                </div>

                <span>
                    ${escapeHtml(item.status)}
                </span>
            </li>
        `).join("");
}

function renderHighlight(result) {
    const html =
        buildHighlightedText(
            result.highlightSource || "",
            result.reasons,
            result.sensitive
        );

    const shouldShow =
        Boolean(html) &&
        (
            (result.reasons || []).length ||
            (result.sensitive || []).length
        );

    highlightBlock.classList.toggle(
        "hidden",
        !shouldShow
    );

    highlightText.innerHTML =
        shouldShow ? html : "";
}

function renderSteps(steps) {
    nextSteps.innerHTML = "";

    steps.forEach((step) => {
        const item =
            document.createElement("li");

        item.textContent = step;

        nextSteps.appendChild(item);
    });
}

function buildReport(result) {
    const reasons =
        result.reasons.length
            ? result.reasons
                .map(
                    (reason) =>
                        `- ${reason.title}: ${reason.detail}`
                )
                .join("\n")
            : "- No major warning signs detected.";

    const links =
        result.links.length
            ? result.links
                .map(
                    (link) =>
                        `- ${link.rawUrl} (${link.status}: ${link.warnings.join("; ")})`
                )
                .join("\n")
            : "- No links detected.";

    const breakdown =
        Object.entries(result.breakdown || {})
            .filter(([, value]) => value > 0)
            .map(
                ([category, value]) =>
                    `- ${category}: ${Math.round(value)}`
            )
            .join("\n") ||
        "- No risk points added.";

    const sensitive =
        (result.sensitive || []).length
            ? result.sensitive
                .map(
                    (item) =>
                        `- ${item.label}: ${item.evidence}`
                )
                .join("\n")
            : "- No OTP, password, bank, ID, or document request detected.";

    const formChecklistText =
        (result.formChecklist || []).length
            ? result.formChecklist
                .map(
                    (item) =>
                        `- ${item.label}: ${item.status} - ${item.detail}`
                )
                .join("\n")
            : "- No form checklist needed.";

    const steps =
        result.steps
            .map(
                (step, index) =>
                    `${index + 1}. ${step}`
            )
            .join("\n");

    return `Vyrify Safety Report
Mode: ${result.mode}
Risk: ${result.level.title}
Score: ${result.score}/100
Result type: ${result.typeResult.name}

Warning signs:
${reasons}

Links:
${links}

Trust score breakdown:
${breakdown}

Sensitive info detected:
${sensitive}

Form safety checklist:
${formChecklistText}

Safest action:
${result.safeAction || "Verify through the official website or app before continuing."}

Recommended steps:
${steps}`;
}

function renderResult(result) {
    emptyState.classList.add("hidden");
    resultContent.classList.remove("hidden");

    typeHeading.textContent =
        result.mode === "link"
            ? "Link judgment"
            : result.mode === "file"
                ? "File judgment"
                : "Possible scam type";

    riskTitle.textContent =
        result.level.title;

    riskTitle.className =
        result.level.className;

    riskBadge.textContent =
        `${result.score}%`;

    scoreFill.style.width =
        `${result.score}%`;

    scoreFill.style.background =
        result.level.color;

    riskSummary.textContent =
        result.level.summary;

    scamType.textContent =
        result.typeResult.name;

    renderReasons(result.reasons);
    renderBreakdown(result.breakdown);
    renderSensitiveInfo(result.sensitive);
    renderLinks(result.links);
    renderFormChecklist(result.formChecklist);
    renderHighlight(result);
    renderSteps(result.steps);

    safeActionText.textContent =
        result.safeAction ||
        "Verify through the official website or app before continuing.";

    safeActionPanel.classList.add("hidden");

    safeActionButton.textContent =
        "Show safe action";

    safeActionButton.dataset.open =
        "false";

    lastReportText =
        buildReport(result);

    saveHistory(result);
}

function saveHistory(result) {
    const history =
        JSON.parse(
            localStorage.getItem("vyrifyHistory") ||
            "[]"
        );

    const newItem = {
        mode: result.mode,
        title: result.level.title,
        score: result.score,
        type: result.typeResult.name,
        date: new Date().toLocaleString()
    };

    history.unshift(newItem);

    localStorage.setItem(
        "vyrifyHistory",
        JSON.stringify(history.slice(0, 5))
    );

    renderHistory();
}

function renderHistory() {
    const history =
        JSON.parse(
            localStorage.getItem("vyrifyHistory") ||
            localStorage.getItem("scamSenseHistory") ||
            "[]"
        );

    if (!history.length) {
        historyList.innerHTML =
            '<p class="muted">No recent checks yet.</p>';

        return;
    }

    historyList.innerHTML =
        history.map((item) => `
            <div class="history-item">
                <div>
                    <strong>
                        ${escapeHtml(item.title)} -
                        ${escapeHtml(item.score)}%
                    </strong>

                    <div>
                        ${escapeHtml(
                            item.mode || "message"
                        )}
                        /
                        ${escapeHtml(item.type)}
                    </div>
                </div>

                <small>
                    ${escapeHtml(item.date)}
                </small>
            </div>
        `).join("");
}

function clearResult() {
    senderInput.value = "";
    officialDomainInput.value = "";
    messageInput.value = "";

    selectedFile = null;
    fileInput.value = "";

    fileMeta.textContent =
        "PNG, JPG, PDF, TXT, CSV, DOC, or DOCX";

    setFileStatus(
        "Your file stays in the browser. QR/OCR/PDF reading may take a moment."
    );

    setFileProgress(null);

    updateCharacterCount();

    emptyState.classList.remove("hidden");
    resultContent.classList.add("hidden");

    scoreBreakdown.innerHTML = "";
    sensitiveList.innerHTML = "";
    formChecklist.innerHTML = "";

    formChecklistBlock.classList.add("hidden");

    highlightText.innerHTML = "";
    highlightBlock.classList.add("hidden");

    safeActionText.textContent = "";
    safeActionPanel.classList.add("hidden");

    safeActionButton.textContent =
        "Show safe action";

    safeActionButton.dataset.open =
        "false";

    lastReportText = "";
}

modeButtons.forEach((button) => {
    button.addEventListener("click", () => {
        setMode(button.dataset.mode);
    });
});

messageInput.addEventListener(
    "input",
    updateCharacterCount
);

fileInput.addEventListener("change", () => {
    selectedFile =
        fileInput.files[0] || null;

    setFileProgress(null);

    if (!selectedFile) {
        fileMeta.textContent =
            "PNG, JPG, PDF, TXT, CSV, DOC, or DOCX";

        setFileStatus(
            "Your file stays in the browser. QR/OCR/PDF reading may take a moment."
        );

        return;
    }

    fileMeta.textContent =
        `${selectedFile.name} / ${formatBytes(
            selectedFile.size
        )}`;

    setFileStatus(
        "File ready. Click Analyze file to read and check it."
    );
});

checkerForm.addEventListener(
    "submit",
    async (event) => {
        event.preventDefault();

        let result = null;

        const officialDomain =
            officialDomainInput.value;

        if (selectedMode === "link") {
            result =
                analyzeLinkOnly(
                    messageInput.value,
                    officialDomain
                );
        } else if (selectedMode === "file") {
            result =
                await analyzeFileUpload();
        } else {
            result =
                analyzeMessage({
                    text: messageInput.value,
                    sender: senderInput.value,
                    mode: selectedMode,
                    officialDomain
                });
        }

        if (!result) {
            messageInput.focus();

            messageInput.placeholder =
                selectedMode === "link"
                    ? "Please paste a link first..."
                    : selectedMode === "file"
                        ? "Upload a file or paste visible text first..."
                        : "Please paste a message first...";

            return;
        }

        renderResult(result);

        resultCard.scrollIntoView({
            behavior: "smooth",
            block: "nearest"
        });

        resultCard.focus({ preventScroll: true });
    }
);

redactButton.addEventListener("click", () => {
    messageInput.value =
        selectedMode === "link"
            ? cleanLinkInput(messageInput.value)
            : redactPersonalInfo(messageInput.value);

    updateCharacterCount();
});

clearButton.addEventListener(
    "click",
    clearResult
);

safeActionButton.addEventListener(
    "click",
    () => {
        const shouldOpen =
            safeActionPanel.classList.contains(
                "hidden"
            );

        safeActionPanel.classList.toggle(
            "hidden",
            !shouldOpen
        );

        safeActionButton.textContent =
            shouldOpen
                ? "Hide safe action"
                : "Show safe action";

        safeActionButton.dataset.open =
            String(shouldOpen);
    }
);

copyReportButton.addEventListener(
    "click",
    async () => {
        if (!lastReportText) {
            return;
        }

        try {
            await navigator.clipboard.writeText(
                lastReportText
            );

            copyReportButton.textContent =
                "Report copied";

            setTimeout(() => {
                copyReportButton.textContent =
                    "Copy safety report";
            }, 1600);
        } catch (error) {
            copyReportButton.textContent =
                "Copy failed";

            setTimeout(() => {
                copyReportButton.textContent =
                    "Copy safety report";
            }, 1600);
        }
    }
);

clearHistoryButton.addEventListener(
    "click",
    () => {
        localStorage.removeItem(
            "vyrifyHistory"
        );

        localStorage.removeItem(
            "scamSenseHistory"
        );

        renderHistory();
    }
);

sampleButtons.forEach((button) => {
    button.addEventListener("click", () => {
        const sample =
            samples[button.dataset.sample];

        setMode(sample.mode);

        senderInput.value =
            sample.sender;

        officialDomainInput.value =
            sample.officialDomain || "";

        messageInput.value =
            sample.message;

        updateCharacterCount();
    });
});

setMode("sms");
updateCharacterCount();
renderHistory();