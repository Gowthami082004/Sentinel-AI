import pandas as pd
from urllib.parse import urlsplit

print("\nLoading original dataset...")

df = pd.read_csv(
    "dataset/PhiUSIIL_Phishing_URL_Dataset.csv"
)


# ==========================================
# 1. EXTRACT ACTUAL HOSTNAMES
# ==========================================

def get_hostname(url):

    try:

        parsed = urlsplit(str(url))

        return (parsed.hostname or "").lower()

    except Exception:

        return ""


df["Hostname"] = df["URL"].apply(get_hostname)


# ==========================================
# 2. FIND ACTUAL EXAMPLE.COM DOMAINS
# ==========================================

matches = df[
    df["Hostname"].apply(
        lambda host:
        host == "example.com"
        or host.endswith(".example.com")
    )
]

print("\n========== ACTUAL DOMAIN INVESTIGATION ==========")

print("Matching records:", len(matches))

if len(matches) > 0:

    print("\nLabel distribution:")

    print(matches["label"].value_counts())

    print("\nMatching records:")

    print(
        matches[["URL", "Hostname", "label"]]
        .head(30)
        .to_string(index=False)
    )

else:

    print("No actual example.com domains found.")


# ==========================================
# 3. CHECK THE SINGLE LEGITIMATE RECORD
# ==========================================

legitimate = df[df["label"] == 1]

example_mentions = legitimate[
    legitimate["URL"].astype(str).str.contains(
        "example.com",
        case=False,
        na=False
    )
]

print("\n========== LEGITIMATE RECORD INVESTIGATION ==========")

print("Legitimate URLs containing example.com:",
      len(example_mentions))

if len(example_mentions) > 0:

    print(
        example_mentions[["URL", "Hostname", "label"]]
        .to_string(index=False)
    )


print("\nInvestigation completed!")