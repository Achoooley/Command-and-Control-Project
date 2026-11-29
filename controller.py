import socket
import json

# req 4 imports
import hashlib
import hmac
import secrets

# req 4 function for signing the challenge with the secret key (defined before use)
def sign_challenge(secret: str, challenge: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        challenge.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

# Load configuration from config.json (for Requirement #3 & Requirement #4)
with open("config.json", "r", encoding="utf-8") as f:
    config = json.load(f)

HOST = config.get("host", "192.164.68.2")
PORT = int(config.get("port", 5050))
SECRET = config["secret"]

# Bind the TCP server and wait for one agent connection.
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print(f"[*] Listening on {HOST}:{PORT}...")

    # accept() waits for the agent, then the controller exchanges commands and
    # responses with that single connection until "quit" is entered.
    conn, addr = server.accept()
    with conn:
        print(f"[+] Connected by {addr}")

        # req 4: HMAC challenge-response handshake before allowing commands
        nonce = secrets.token_hex(16)
        conn.sendall(f"AUTH_CHALLENGE {nonce}\n".encode("utf-8"))

        # Read one newline-terminated response line from the socket
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk

        line = buf.decode("utf-8", errors="replace").strip()
        if not line.startswith("AUTH_RESP "):
            conn.sendall(b"AUTH_FAIL\n")
            print("[-] Authentication failed (bad response format)")
        else:
            received_digest = line.split(" ", 1)[1].strip()
            expected_digest = sign_challenge(SECRET, nonce)

            if not hmac.compare_digest(expected_digest, received_digest):
                conn.sendall(b"AUTH_FAIL\n")
                print("[-] Authentication failed (invalid token)")
            else:
                conn.sendall(b"AUTH_OK\n")

                while True:
                    cmd = input("cmd> ").strip()
                    if not cmd:
                        continue

                    # Send one newline-terminated command; the agent uses the newline
                    # to identify the end of the command.
                    conn.sendall((cmd + "\n").encode("utf-8"))
                    if cmd == "quit":
                        break

                    # Receive and display the agent's text response.
                    data = conn.recv(65536).decode("utf-8", errors="replace")
                    print(data, end="")