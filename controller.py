import socket

# Listen on the local computer only; the agent uses this same address and port.
HOST = "127.0.0.1"
PORT = 5050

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