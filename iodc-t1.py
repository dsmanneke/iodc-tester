import json
import urllib.request
import urllib.parse
import base64
import sys


def load_config(file_path):
    """Load configuration from a JSON file."""
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def fetch_openid_config(issuer):
    """Fetch the .well-known OpenID configuration."""
    if not issuer.endswith("/"):
        issuer += "/"
    url = issuer + ".well-known/openid-configuration"
    print(f"\nFetching OIDC discovery document from: {url}")

    with urllib.request.urlopen(url) as response:
        if response.status != 200:
            raise Exception(f"Failed to fetch OIDC configuration (HTTP {response.status})")
        return json.loads(response.read().decode())


def request_token(token_endpoint, client_id, client_secret, token_params):
    """Send a token request to the OIDC Token Endpoint."""
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    # Use HTTP Basic Auth header if client_secret is provided
    if client_secret:
        credentials = f"{client_id}:{client_secret}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("utf-8")
    else:
        # Include client_id in body if no secret
        token_params["client_id"] = client_id

    data = urllib.parse.urlencode(token_params).encode("utf-8")

    print(f"\nRequesting token from: {token_endpoint}")
    req = urllib.request.Request(token_endpoint, data=data, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(req) as response:
            if response.status != 200:
                raise Exception(f"Token request failed (HTTP {response.status})")
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as e:
        print(f"❌ HTTP Error: {e.code} - {e.reason}")
        print(e.read().decode())
        sys.exit(1)


def request_userinfo(userinfo_endpoint, access_token):
    """Retrieve user info from the OIDC UserInfo endpoint."""
    print(f"\nRequesting user info from: {userinfo_endpoint}")
    headers = {"Authorization": f"Bearer {access_token}"}
    req = urllib.request.Request(userinfo_endpoint, headers=headers)

    try:
        with urllib.request.urlopen(req) as response:
            if response.status != 200:
                raise Exception(f"UserInfo request failed (HTTP {response.status})")
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as e:
        print(f"❌ HTTP Error: {e.code} - {e.reason}")
        print(e.read().decode())
        return None


def test_oidc_connection(config):
    """Main logic for OIDC discovery, token retrieval, and user info."""
    # Input OIDC details
    issuer = config.get("issuer") or input("Enter Issuer URL: ").strip()
    client_id = config.get("client_id") or input("Enter Client ID: ").strip()
    client_secret = config.get("client_secret") or input("Enter Client Secret (press Enter if none): ").strip() or None

    # Discover metadata
    metadata = fetch_openid_config(issuer)

    token_endpoint = metadata.get("token_endpoint")
    userinfo_endpoint = metadata.get("userinfo_endpoint")
    auth_endpoint = metadata.get("authorization_endpoint")

    print("\n--- Provider Metadata ---")
    print(f"Issuer: {metadata.get('issuer')}")
    print(f"Authorization Endpoint: {auth_endpoint}")
    print(f"Token Endpoint: {token_endpoint}")
    print(f"UserInfo Endpoint: {userinfo_endpoint or 'Not provided'}\n")

    # Choose flow type
    flow_type = input("Choose flow: (1) Client Credentials  (2) Authorization Code\nEnter 1 or 2: ").strip()

    if flow_type == "1":
        # Client Credentials Flow
        scope = input("Enter scope (e.g., 'openid profile email'): ").strip() or "openid"
        token_params = {"grant_type": "client_credentials", "scope": scope}
        token_response = request_token(token_endpoint, client_id, client_secret, token_params)

    elif flow_type == "2":
        # Authorization Code Flow (manual copy/paste)
        redirect_uri = input("Enter redirect URI registered for this client: ").strip()
        scope = input("Enter scopes (default: 'openid profile email'): ").strip() or "openid profile email"
        authorization_url = (
            f"{auth_endpoint}?response_type=code&client_id={urllib.parse.quote(client_id)}"
            f"&redirect_uri={urllib.parse.quote(redirect_uri)}"
            f"&scope={urllib.parse.quote(scope)}"
        )
        print("\nOpen this URL in your browser and authorize:")
        print(authorization_url)

        code = input("\nAfter approval, paste the 'code' parameter value from the redirect URL: ").strip()
        token_params = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri
        }
        token_response = request_token(token_endpoint, client_id, client_secret, token_params)

    else:
        print("Invalid option. Exiting.")
        return

    print("\n--- Token Response ---")
    print(json.dumps(token_response, indent=2))

    if not token_response.get("access_token"):
        print("\n❌ No access_token found in response.")
        return

    access_token = token_response["access_token"]

    # Optionally fetch user info
    if userinfo_endpoint:
        userinfo = request_userinfo(userinfo_endpoint, access_token)
        if userinfo:
            print("\n--- UserInfo Response ---")
            print(json.dumps(userinfo, indent=2))
            print("\n✅ User info successfully retrieved.")
        else:
            print("\n⚠️ Could not retrieve user info.")
    else:
        print("\n⚠️ UserInfo endpoint not advertised by provider.")


if __name__ == "__main__":
    config_path = input("Enter the path to your JSON config file: ").strip()
    try:
        config = load_config(config_path)
        test_oidc_connection(config)
    except Exception as e:
        print(f"❌ Error: {e}")
