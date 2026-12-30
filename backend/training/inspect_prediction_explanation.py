import joblib

# ==========================================
# 1. LOAD MODEL
# ==========================================

model = joblib.load(
    "models/url_phishing_model.joblib"
)

vectorizer = model.named_steps["tfidf"]

classifier = model.named_steps["classifier"]

features = vectorizer.get_feature_names_out()

classes = list(classifier.classes_)

legitimate_index = classes.index(1)


# ==========================================
# 2. TEST URLS
# ==========================================

test_urls = [

    "https://example.com",

    "https://example.com/login",

    "https://www.google.com",

    "https://secure-account-verification.example.xyz"

]


# ==========================================
# 3. EXPLAIN PREDICTIONS
# ==========================================

for url in test_urls:

    print("\n" + "=" * 60)

    print("URL:", url)

    transformed = vectorizer.transform([url])

    # Logistic Regression class-1 score
    contributions = (
        transformed.multiply(classifier.coef_)
    ).toarray()[0]

    intercept = classifier.intercept_[0]

    legitimate_score = intercept + contributions.sum()

    phishing_probability = (
        model.predict_proba([url])[0][classes.index(0)] * 100
    )

    legitimate_probability = (
        model.predict_proba([url])[0][legitimate_index] * 100
    )

    print("\nIntercept:", round(intercept, 4))

    print(
        "Legitimate score:",
        round(legitimate_score, 4)
    )

    print(
        "Phishing probability:",
        round(phishing_probability, 2),
        "%"
    )

    print(
        "Legitimate probability:",
        round(legitimate_probability, 2),
        "%"
    )

    # Negative class-1 contributions favour phishing
    phishing_contributions = sorted(
        zip(features, -contributions),
        key=lambda item: item[1],
        reverse=True
    )

    # Positive class-1 contributions favour legitimate
    legitimate_contributions = sorted(
        zip(features, contributions),
        key=lambda item: item[1],
        reverse=True
    )

    print("\nTop patterns favouring PHISHING:")

    for pattern, score in phishing_contributions[:10]:

        if score > 0:
            print(f"{pattern!r}: {score:.4f}")

    print("\nTop patterns favouring LEGITIMATE:")

    for pattern, score in legitimate_contributions[:10]:

        if score > 0:
            print(f"{pattern!r}: {score:.4f}")


print("\nPrediction explanation completed!")