
import json
import joblib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = BASE_DIR / "models" / "url_phishing_model_candidate.joblib"

THRESHOLD_PATH = (
    BASE_DIR / "models" /
    "url_phishing_model_candidate_threshold.json"
)

model = joblib.load(MODEL_PATH)

with open(THRESHOLD_PATH, "r", encoding="utf-8") as file:
    threshold_data = json.load(file)

threshold = float(threshold_data["selected_threshold"])

urls = [
    "https://discord.org.ua/",
    "http://discord.org.ua/",
    "https://www.discord.org.ua",
    "http://www.discord.org.ua",
    "https://www.discord.org.ua/",
    "https://discord.org.ua/login",
    "https://discord.org.ua/account/login",

    "https://login.microsoftonline.com/",
    "https://login.microsoftonline.com/common/oauth2/authorize",
    "http://login.microsoftonline.com/common/oauth2/authorize",

    "https://www.microsoft.com/",
    "https://accounts.google.com/",
]

classes = list(model.classes_)
phishing_index = classes.index(1)

print("\n========== CONTROLLED URL VARIATION TEST ==========")
print("Selected threshold:", threshold)

for url in urls:

    probabilities = model.predict_proba([url])[0]

    phishing_probability = float(
        probabilities[phishing_index]
    )

    prediction = (
        "PHISHING"
        if phishing_probability >= threshold
        else "LEGITIMATE"
    )

    print("\nURL:", url)
    print(
        "Phishing probability:",
        f"{phishing_probability * 100:.2f}%"
    )
    print("Prediction:", prediction)

print("\n========== TEST COMPLETED ==========")
