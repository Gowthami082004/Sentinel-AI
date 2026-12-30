import pandas as pd

# Dataset location
file_path = "dataset/PhiUSIIL_Phishing_URL_Dataset.csv"

# Load dataset
df = pd.read_csv(file_path)

# 1. Dataset dimensions
print("\n========== DATASET SHAPE ==========")
print(df.shape)

# 2. Column names
print("\n========== COLUMN NAMES ==========")
print(df.columns.tolist())

# 3. First five records
print("\n========== FIRST FIVE RECORDS ==========")
print(df.head())

# 4. Dataset information
print("\n========== DATASET INFORMATION ==========")
df.info()

# 5. Missing values
print("\n========== MISSING VALUES ==========")
print(df.isnull().sum())

# 6. Data types
print("\n========== DATA TYPES ==========")
print(df.dtypes)

# 7. Possible target columns
print("\n========== POSSIBLE LABEL COLUMNS ==========")

for column in df.columns:
    if "label" in column.lower() or "class" in column.lower():
        print(f"\nColumn: {column}")
        print(df[column].value_counts(dropna=False))