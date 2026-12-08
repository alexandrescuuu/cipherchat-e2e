import asyncio
from src.protocol import decode_packet, encode_packet

CLIENTS: dict[str, tuple[asyncio.StreamWriter, str]] = {}


async def broadcast(packet: dict, exclude_user: str | None = None):
    raw = encode_packet(packet)
    for user, (writer, _) in list(CLIENTS.items()):
        if user != exclude_user:
            writer.write(raw)
            await writer.drain()


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    username = None
    try:
        while line := await reader.readline():
            msg = decode_packet(line)
            msg_type = msg.get("type")

            if msg_type == "hello":
                username = msg["username"]
                pub_key = msg["public_key"]

                for peer_name, (_, peer_key) in CLIENTS.items():
                    writer.write(encode_packet({
                        "type": "peer_key",
                        "username": peer_name,
                        "public_key": peer_key,
                    }))
                await writer.drain()

                CLIENTS[username] = (writer, pub_key)
                print(f"[+] {username} joined | PubKey: {pub_key[:16]}...")
                await broadcast(
                    {"type": "peer_key", "username": username, "public_key": pub_key},
                    exclude_user=username,
                )

            elif msg_type == "cipher":
                target = msg["to"]
                print(f"[RELAY] {msg['from']} -> {target} | Ciphertext: {msg['ciphertext'][:24]}...")
                if target in CLIENTS:
                    target_writer, _ = CLIENTS[target]
                    target_writer.write(encode_packet(msg))
                    await target_writer.drain()

    except (asyncio.CancelledError, ConnectionResetError):
        pass
    finally:
        if username and username in CLIENTS:
            del CLIENTS[username]
            print(f"[-] {username} disconnected.")
            await broadcast({"type": "peer_left", "username": username})
        writer.close()


async def run_server(host: str = "127.0.0.1", port: int = 8765):
    server = await asyncio.start_server(handle_client, host, port)
    print(f"Zero-Trust E2E Relay Server listening on {host}:{port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(run_server())
    except KeyboardInterrupt:
        print("\nServer stopped.")
