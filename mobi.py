import os
import requests

DEFAULT_ENDPOINT = os.getenv("IMEI_TRACKER_ENDPOINT")


def get_imei_location(imei, endpoint=None):
    api_url = endpoint or DEFAULT_ENDPOINT
    if not api_url:
        return None

    url = f"{api_url}?imei={imei}"
    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            return {
                "latitude": data.get("lat"),
                "longitude": data.get("lng"),
                "city": data.get("city"),
                "country": data.get("country"),
            }
    except Exception:
        return None
    return None

if __name__ == "__main__":
    imei = input("Enter IMEI number: ")
    location = get_imei_location(imei)
    
    if location:
        print(f"Device Location:")
        print(f"Latitude: {location['latitude']}")
        print(f"Longitude: {location['longitude']}")
        print(f"City: {location['city']}")
        print(f"Country: {location['country']}")
    else:
        print("Could not retrieve location")