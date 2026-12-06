import requests
def submit(url, data):
    return requests.post(url, json=data, verify=False)
