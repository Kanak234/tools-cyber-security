import requests

def get_imei_location(imei):
    url = f"https://api.example.com/track?imei={imei}"
    response = requests.get(url)
    
    if response.status_code == 200:
        data = response.json()
        return {
            "latitude": data["lat"],
            "longitude": data["lng"],
            "city": data["city"],
            "country": data["country"]
        }
    else:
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