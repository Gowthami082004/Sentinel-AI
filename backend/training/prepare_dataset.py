import pandas as pd

# Load dataset
file_path = "dataset/PhiUSIIL_Phishing_URL_Dataset.csv"

df = pd.read_csv(file_path)

print("\n========== ORIGINAL DATASET ==========")
print("Shape:", df.shape)

# Check target distribution
print("\n========== LABEL DISTRIBUTION ==========")
print(df["label"].value_counts())

# Check duplicate URLs
print("\n========== DUPLICATE URLS ==========")
print(df["URL"].duplicated().sum())

# Check duplicate domains
print("\n========== DUPLICATE DOMAINS ==========")
print(df["Domain"].duplicated().sum())

# Select URL-based dataset columns
url_columns = [
    "URL",
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
    "label"
]

url_df = df[url_columns].copy()

print("\n========== URL DATASET ==========")
print("Shape:", url_df.shape)

print("\n========== FIRST FIVE RECORDS ==========")
print(url_df.head())

# Save selected dataset
url_df.to_csv("url_training_data.csv", index=False)

print("\nURL training dataset saved successfully!")
