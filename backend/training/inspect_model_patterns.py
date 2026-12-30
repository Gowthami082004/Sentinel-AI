import joblib

# ==========================================
# 1. LOAD TRAINED MODEL
# ==========================================

print("\nLoading trained model...")

model = joblib.load(
    "models/url_phishing_model.joblib"
)

vectorizer = model.named_steps["tfidf"]

classifier = model.named_steps["classifier"]

features = vectorizer.get_feature_names_out()

coefficients = classifier.coef_[0]


# ==========================================
# 2. DISPLAY STRONG PHISHING PATTERNS
# ==========================================

print("\n========== STRONG PHISHING PATTERNS ==========")

phishing_patterns = sorted(
    zip(features, coefficients),
    key=lambda item: item[1]
)[:30]

for pattern, score in phishing_patterns:

    print(f"{pattern!r}: {abs(score):.4f}")


# ==========================================
# 3. DISPLAY STRONG LEGITIMATE PATTERNS
# ==========================================

print("\n========== STRONG LEGITIMATE PATTERNS ==========")

legitimate_patterns = sorted(
    zip(features, coefficients),
    key=lambda item: item[1],
    reverse=True
)[:30]

for pattern, score in legitimate_patterns:

    print(f"{pattern!r}: {score:.4f}")


# ==========================================
# 4. INSPECT EXAMPLE.COM FEATURES
# ==========================================

print("\n========== EXAMPLE.COM URL ANALYSIS ==========")

test_urls = [
    "https://example.com",
    "https://example.com/login",
    "https://www.google.com"
]

for url in test_urls:

    transformed = vectorizer.transform([url])

    contribution = transformed.multiply(
        classifier.coef_
    ).toarray()[0]

    print("\nURL:", url)

    print(
        "Model phishing probability:",
        round(
            model.predict_proba([url])[0][
                list(classifier.classes_).index(0)
            ] * 100,
            2
        ),
        "%"
    )

    strongest = sorted(
        zip(features, contribution),
        key=lambda item: item[1]
    )[:10]

    print("Strongest negative feature contributions:")

    for pattern, score in strongest:

        if score < 0:

            print(f"{pattern!r}: {score:.4f}")


print("\nPattern investigation completed!")