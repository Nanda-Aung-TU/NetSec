import requests
import csv
import time

API_KEY = "4a45e5554b901f27cb48d1445d6f295fd295c73891c51aab7d9ea3fdd7f4aeb1"

INPUT_CSV = "cowrieaws.csv"
OUTPUT_CSV = "vt_cowrie_aws.csv"
HASH_COLUMN_NAME = "raw"  # column name of hashes in the csv

BASE_URL = "https://www.virustotal.com/api/v3/files/"

headers = {
    "accept": "application/json",
    "x-apikey": API_KEY
}

results = []

#  Read hashes from CSV file
with open(INPUT_CSV, newline='', encoding='utf-8-sig') as csvinput:
    reader = csv.DictReader(csvinput)
    # print("Detected CSV headers:", reader.fieldnames)
    hashes = [row[HASH_COLUMN_NAME].strip() for row in reader if row.get(HASH_COLUMN_NAME)]
    print(f"Found {len(hashes)} hashes")

# search each hash in virustotal
for file_hash in hashes:
    print(f"\n Checking file hash: {file_hash}")

    url = f"{BASE_URL}{file_hash}"
    response = requests.get(url, headers=headers)

    #get response from virustotal
    #http status code 200
    if response.status_code == 200:
        data = response.json()

        #try catch for data coming from virustotal
        #if there is data
        try:
            classification = data["data"]["attributes"]["popular_threat_classification"]
            popular_threat_category = [item["value"] for item in classification["popular_threat_category"]]
            popular_threat_name = [item["value"] for item in classification["popular_threat_name"]]

            results.append({
                "hash": file_hash,
                "popular_threat_category": ", ".join(popular_threat_category),
                "popular_threat_name": ", ".join(popular_threat_name)
            })

            print("Found:", popular_threat_category, popular_threat_name)

        #if there is no data
        except KeyError:
            print("No threat classification data found.")
            results.append({
                "hash": file_hash,
                "popular_threat_category": "",
                "popular_threat_name": ""
            })
    #other http status codes
    else:
        print(f"Error {response.status_code}: {response.text}")
        results.append({
            "hash": file_hash,
            "popular_threat_category": "",
            "popular_threat_name": ""
        })

    # VirusTotal rate limits
    time.sleep(1)

# Save results to CSV
with open(OUTPUT_CSV, mode='w', newline='', encoding='utf-8-sig') as csvfile:
    fieldnames = ["hash", "popular_threat_category", "popular_threat_name"]
    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(results)

print(f"\n Results saved to '{OUTPUT_CSV}' successfully!")
