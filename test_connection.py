"""test_connection.py - Proves we can authenticate and read data from the tenant."""
import requests
import config
from auth import get_access_token

token = get_access_token()
print("Got access token.")

headers = {"Authorization": f"Bearer {token}"}  # the token goes in every request
params = {"$select": "displayName,userPrincipalName,userType"}  # only ask for the fields we need

response = requests.get(f"{config.GRAPH_URL}/users", headers=headers, params=params)

if response.status_code != 200:
    print(f"Graph call failed: HTTP {response.status_code}")
    print(response.json())
else:
    users = response.json()["value"]  # Graph wraps result lists in a "value" key
    print(f"Found {len(users)} user(s):")
    for user in users:
        print(f"  {user['displayName']} | {user['userPrincipalName']} | {user['userType']}")