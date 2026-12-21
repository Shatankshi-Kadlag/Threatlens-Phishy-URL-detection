
// =========================================================
// THREATLENS
// Frontend JavaScript
// Connects the website to the Flask backend
// =========================================================


// =========================================================
// 1. GET HTML ELEMENTS
// =========================================================

// Main form and input
const urlForm = document.getElementById("urlForm");
const urlInput = document.getElementById("urlInput");
const analyzeButton = document.getElementById("analyzeButton");


// Result section
const resultsSection = document.getElementById("results");


// Machine Learning result elements
const mlStatus = document.getElementById("mlStatus");
const mlPrediction = document.getElementById("mlPrediction");
const mlConfidence = document.getElementById("mlConfidence");
const mlRisk = document.getElementById("mlRisk");


// AI Expert System elements
const aiStatus = document.getElementById("aiStatus");
const aiRiskLevel = document.getElementById("aiRiskLevel");
const triggeredRules = document.getElementById("triggeredRules");


// Explanation feature elements
const httpsResult = document.getElementById("httpsResult");
const urlLengthResult = document.getElementById("urlLengthResult");
const subdomainResult = document.getElementById("subdomainResult");
const suspiciousWordResult = document.getElementById("suspiciousWordResult");


// URL structure elements
const analyzedUrl = document.getElementById("analyzedUrl");

const featureUrlLength = document.getElementById("featureUrlLength");
const featureDots = document.getElementById("featureDots");
const featureDigits = document.getElementById("featureDigits");
const featureHyphens = document.getElementById("featureHyphens");
const featureSpecialChars = document.getElementById("featureSpecialChars");
const featureHttps = document.getElementById("featureHttps");
const featureAt = document.getElementById("featureAt");
const featureQuery = document.getElementById("featureQuery");
const featureIp = document.getElementById("featureIp");
const featureSubdomains = document.getElementById("featureSubdomains");
const featureSuspicious = document.getElementById("featureSuspicious");


// AI rule container
const rulesContainer = document.getElementById("rulesContainer");


// Recommendation elements
const recommendationTitle =
    document.getElementById("recommendationTitle");

const recommendationText =
    document.getElementById("recommendationText");


// =========================================================
// 2. BACKEND URL
// =========================================================

// Flask backend runs on port 5000.
const BACKEND_URL = "http://127.0.0.1:5000";


// =========================================================
// 3. FORM SUBMISSION
// =========================================================

urlForm.addEventListener("submit", async function (event) {

    // Prevent the browser from refreshing the page
    event.preventDefault();


    // Get the URL entered by the user
    const url = urlInput.value.trim();


    // -----------------------------------------------------
    // Check whether the user entered a URL
    // -----------------------------------------------------

    if (!url) {
        alert("Please enter a URL.");
        return;
    }


    // =====================================================
    // 4. SHOW LOADING STATE
    // =====================================================

    analyzeButton.disabled = true;
    analyzeButton.classList.add("loading");

    analyzeButton.innerHTML = `
        Analyzing
        <span>...</span>
    `;


    // Update result cards while analysis is running
    mlStatus.textContent = "ANALYZING";
    aiStatus.textContent = "ANALYZING";

    mlPrediction.textContent = "Analyzing...";
    mlConfidence.textContent = "—";
    mlRisk.textContent = "—";

    aiRiskLevel.textContent = "Analyzing...";
    triggeredRules.textContent = "—";


    try {

        // =================================================
        // 5. SEND URL TO FLASK BACKEND
        // =================================================

        const response = await fetch(
            `${BACKEND_URL}/predict`,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url: url
                })
            }
        );


        // Convert Flask response into JavaScript object
        const data = await response.json();


        // -------------------------------------------------
        // Check whether Flask returned an error
        // -------------------------------------------------

        if (!response.ok) {

            throw new Error(
                data.error || "Unable to analyze the URL."
            );
        }


        // =================================================
        // 6. MACHINE LEARNING RESULT
        // =================================================

        mlPrediction.textContent = data.prediction;

        mlConfidence.textContent =
            `${data.confidence}%`;

        mlRisk.textContent =
            `${data.phishing_probability}%`;


        // -------------------------------------------------
        // Change ML status according to prediction
        // -------------------------------------------------

        mlStatus.classList.remove(
            "status-safe",
            "status-danger",
            "status-warning"
        );


        mlPrediction.classList.remove(
            "text-safe",
            "text-danger",
            "text-warning"
        );


        if (data.prediction === "PHISHING") {

            mlStatus.textContent = "PHISHING";
            mlStatus.classList.add("status-danger");

            mlPrediction.classList.add("text-danger");

        } else {

            mlStatus.textContent = "SAFE";
            mlStatus.classList.add("status-safe");

            mlPrediction.classList.add("text-safe");
        }


        // =================================================
        // 7. AI EXPERT SYSTEM RESULT
        // =================================================

        const ai = data.ai_analysis;


        if (ai) {

            // Display AI risk level
            aiRiskLevel.textContent =
                ai.risk_level || "—";


            // Number of triggered rules
            const rules = Array.isArray(ai.rules)
                ? ai.rules
                : [];


            triggeredRules.textContent =
                rules.length;


            // -------------------------------------------------
            // AI status styling
            // -------------------------------------------------

            aiStatus.classList.remove(
                "status-safe",
                "status-danger",
                "status-warning"
            );


            if (ai.risk_level === "HIGH") {

                aiStatus.textContent = "HIGH RISK";
                aiStatus.classList.add("status-danger");

                aiRiskLevel.classList.add("text-danger");

            } else if (ai.risk_level === "MEDIUM") {

                aiStatus.textContent = "MEDIUM RISK";
                aiStatus.classList.add("status-warning");

                aiRiskLevel.classList.add("text-warning");

            } else {

                aiStatus.textContent = "LOW RISK";
                aiStatus.classList.add("status-safe");

                aiRiskLevel.classList.add("text-safe");
            }


            // =================================================
            // 8. DISPLAY AI RULES
            // =================================================

            // Remove previous rules
            rulesContainer.innerHTML = "";


            if (rules.length === 0) {

                const emptyMessage =
                    document.createElement("div");

                emptyMessage.className = "empty-rules";

                emptyMessage.textContent =
                    "No suspicious expert-system rules were triggered.";

                rulesContainer.appendChild(emptyMessage);

            } else {

                rules.forEach(function (rule, index) {

                    const ruleItem =
                        document.createElement("div");

                    ruleItem.className = "rule-item";


                    ruleItem.innerHTML = `
                        <div class="rule-number">
                            ${index + 1}
                        </div>

                        <div>
                            <strong>
                                ${rule.title || "Security Rule"}
                            </strong>

                            <p>
                                ${rule.explanation || ""}
                            </p>
                        </div>
                    `;


                    rulesContainer.appendChild(ruleItem);
                });
            }

        }


        // =================================================
        // 9. DISPLAY URL FEATURES
        // =================================================

        const features = data.features;


        if (features) {

            // -------------------------------------------------
            // Explanation cards
            // -------------------------------------------------

            httpsResult.textContent =
                features.has_https ? "Yes" : "No";

            urlLengthResult.textContent =
                features.url_length;

            subdomainResult.textContent =
                features.num_subdomains;

            suspiciousWordResult.textContent =
                features.has_suspicious_word
                    ? "Detected"
                    : "Not detected";


            // -------------------------------------------------
            // Full feature list
            // -------------------------------------------------

            featureUrlLength.textContent =
                features.url_length;

            featureDots.textContent =
                features.num_dots;

            featureDigits.textContent =
                features.num_digits;

            featureHyphens.textContent =
                features.num_hyphens;

            featureSpecialChars.textContent =
                features.num_special_chars;

            featureHttps.textContent =
                features.has_https ? "Yes" : "No";

            featureAt.textContent =
                features.has_at ? "Yes" : "No";

            featureQuery.textContent =
                features.num_query_chars;

            featureIp.textContent =
                features.has_ip ? "Detected" : "No";

            featureSubdomains.textContent =
                features.num_subdomains;

            featureSuspicious.textContent =
                features.has_suspicious_word
                    ? "Detected"
                    : "Not detected";
        }


        // =================================================
        // 10. DISPLAY ANALYZED URL
        // =================================================

        analyzedUrl.textContent = data.url || url;


        // =================================================
        // 11. SAFETY RECOMMENDATION
        // =================================================

        if (data.prediction === "PHISHING") {

            recommendationTitle.textContent =
                "Do not visit this URL.";

            recommendationText.textContent =
                "ThreatLens has identified this URL as potentially phishing. " +
                "Avoid entering passwords, payment details, or other sensitive information.";

        } else {

            recommendationTitle.textContent =
                "No major phishing indicators detected.";

            recommendationText.textContent =
                "ThreatLens classified this URL as safe based on the trained " +
                "Random Forest model and the available URL indicators.";
        }


        // =================================================
        // 12. SCROLL TO RESULTS
        // =================================================

        resultsSection.scrollIntoView({
            behavior: "smooth"
        });


    } catch (error) {

        // =================================================
        // 13. HANDLE ERRORS
        // =================================================

        console.error("ThreatLens error:", error);


        mlStatus.textContent = "ERROR";
        aiStatus.textContent = "ERROR";

        mlPrediction.textContent =
            "Analysis Failed";

        mlConfidence.textContent = "—";
        mlRisk.textContent = "—";

        aiRiskLevel.textContent = "—";
        triggeredRules.textContent = "—";


        recommendationTitle.textContent =
            "Unable to analyze the URL.";

        recommendationText.textContent =
            "Make sure the ThreatLens Flask backend is running " +
            "on http://127.0.0.1:5000 and try again.";


        alert(
            "Could not connect to the ThreatLens backend.\n\n" +
            "Make sure this is running:\n" +
            "python backend\\app.py"
        );
    }


    // =====================================================
    // 14. RESTORE BUTTON
    // =====================================================

    analyzeButton.disabled = false;
    analyzeButton.classList.remove("loading");

    analyzeButton.innerHTML = `
        Analyze URL
        <span>→</span>
    `;

});