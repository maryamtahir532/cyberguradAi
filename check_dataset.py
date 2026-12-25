
from pathlib import Path
import pandas as pd

folder = Path("data/cicids2017")
files = list(folder.glob("*.csv"))

if not files:
    print("ERROR: No CSV files found!")
else:
    print("CSV files found:", len(files))

    for file in files:
        print("\n" + "=" * 50)
        print("FILE:", file.name)

        try:
            df = pd.read_csv(file, encoding="latin1", low_memory=False)

            print("Total records:", len(df))
            print("Total columns:", len(df.columns))
            print("\nColumn names:")
            print(df.columns.tolist())

            label_column = next(
                (col for col in df.columns if col.strip().lower() == "label"),
                None
            )

            if label_column:
                print("\nAttack types:")
                print(df[label_column].value_counts().head(15))

            print("\nFirst 5 records:")
            print(df.head())

        except Exception as error:
            print("ERROR:", error)
