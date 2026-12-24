# Import the standard libraries - Purpose: Sign and send requests without any package
import base64, datetime, hashlib, hmac, json, sys, urllib.request, urllib.error

# Name the public Azurite development account - Purpose: It is published by the emulator and protects nothing
ACCOUNT = "devstoreaccount1"


# Send one request and accept an already existing container - Purpose: Runs may repeat
def send(method, url, body=b"", headers=None):
    # Build the request with a neutral content type - Purpose: The library default is a web form, which the emulators read differently
    request = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": "application/octet-stream", **(headers or {})})
    # Try to send it - Purpose: A conflict means the container is already there
    try:
        # Open and close - Purpose: Only success matters
        urllib.request.urlopen(request, timeout=10).close()
    # Catch a refusal - Purpose: Only a conflict is acceptable
    except urllib.error.HTTPError as error:
        # Conditional block: not a conflict - Purpose: Report real failures
        if error.code != 409:
            # Raise it - Purpose: Stop the test
            raise


# Send one signed Azurite request - Purpose: The emulator checks the shared key signature
def azure(path, query, body, extra, key):
    # Build the date - Purpose: Required header
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    # Build the service headers - Purpose: They are signed
    headers = {"x-ms-date": date, "x-ms-version": "2021-08-06", **extra}
    # Sort and join them - Purpose: Canonical form
    canonical = "".join(f"{name}:{headers[name]}\n" for name in sorted(headers))
    # Join the query - Purpose: Canonical resource
    resource = f"/{ACCOUNT}/{ACCOUNT}{path}" + "".join(f"\n{name}:{value}" for name, value in sorted(query.items()))
    # Build the string to sign - Purpose: The published layout with empty standard headers
    text = "\n".join(["PUT", "", "", str(len(body)) if body else "", "", "application/octet-stream", "", "", "", "", "", ""][:12]) + "\n" + canonical + resource
    # Sign it - Purpose: Keyed hash
    signature = base64.b64encode(hmac.new(base64.b64decode(key), text.encode(), hashlib.sha256).digest()).decode()
    # Add the signature - Purpose: Authorize the request
    headers["Authorization"] = f"SharedKey {ACCOUNT}:{signature}"
    # Set the type - Purpose: The library would otherwise add a different one and break the signature
    headers["Content-Type"] = "application/octet-stream"
    # Build the query text - Purpose: Address
    suffix = "?" + "&".join(f"{name}={value}" for name, value in query.items()) if query else ""
    # Send it - Purpose: Done
    send("PUT", f"http://127.0.0.1:10000/{ACCOUNT}{path}{suffix}", body, headers)


# Read the arguments - Purpose: Platform, container, the emulator key, then name and file pairs
platform, container, key, pairs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
# Create the container - Purpose: It must exist before use
if platform == "s3":
    # Create the bucket in moto - Purpose: Unsigned requests are accepted
    send("PUT", f"http://127.0.0.1:5001/{container}", headers={"x-amz-acl": "public-read-write"})
# Alternative: the Google emulator - Purpose: Its own interface
elif platform == "gs":
    # Create the bucket in fake-gcs-server - Purpose: Its interface needs no credential
    send("POST", "http://127.0.0.1:4443/storage/v1/b?project=test", json.dumps({"name": container}).encode(), {"Content-Type": "application/json"})
# Alternative: Azurite - Purpose: Its own interface
else:
    # Create the container in Azurite - Purpose: Signed with the development key
    azure(f"/{container}", {"restype": "container"}, b"", {}, key)
# Upload each pair - Purpose: Seed the inputs
for index in range(0, len(pairs), 2):
    # Read the file - Purpose: The bytes to store
    data = open(pairs[index + 1], "rb").read()
    # Choose by platform - Purpose: Each interface differs
    if platform == "s3":
        # Store in moto - Purpose: Simple put
        send("PUT", f"http://127.0.0.1:5001/{container}/{pairs[index]}", data, {"Content-Type": "application/octet-stream", "Authorization": "AWS4-HMAC-SHA256 Credential=dummy/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    # Alternative: the Google emulator - Purpose: Its own interface
    elif platform == "gs":
        # Store in fake-gcs-server - Purpose: Media upload
        send("POST", f"http://127.0.0.1:4443/upload/storage/v1/b/{container}/o?uploadType=media&name={pairs[index]}", data, {"Content-Type": "application/octet-stream"})
    # Alternative: Azurite - Purpose: Its own interface
    else:
        # Store in Azurite - Purpose: Block blob
        azure(f"/{container}/{pairs[index]}", {}, data, {"x-ms-blob-type": "BlockBlob"}, key)
