
import pandas as pd
from urllib.parse import urlsplit

DATASET_PATH = "training/url_training_data.csv"

df = pd.read_csv(DATASET_PATH, dtype=str)

url_column = next(
    col for col in df.columns
    if col.strip().lower() in ["url", "website", "domain"]
)

label_column = next(
    col for col in df.columns
    if col.strip().lower() in ["label", "status", "class", "target"]
)


def get_hostname(url):
    try:
        parsed = urlsplit(
            url if "://" in url else "//" + url
        )
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


df["hostname"] = df[url_column].apply(get_hostname)

targets = [
    "accounts.google.com",
    "login.microsoftonline.com",
    "www.microsoft.com",
    "discord.org.ua",
    "email302.com"
]

print("\n========== AUTHENTICATION DOMAIN DATASET INSPECTION ==========")

for domain in targets:

    matching = df[
        (df["hostname"] == domain) |
        (df["hostname"].str.endswith("." + domain))
    ]

    print("\n" + "=" * 60)
    print("Target:", domain)
    print("Total records:", len(matching))

    if matching.empty:
        print("No matching records in dataset.")
        continue

    print("\nOriginal label distribution:")
    print(matching[label_column].value_counts().to_string())

    print("\nSample URLs:")

    for _, row in matching.head(10).iterrows():
        print("Label:", row[label_column])
        print("URL:", row[url_column])


print("\n========== INSPECTION COMPLETED ==========")
