import asyncio
import sys
from rich.console import Console
from src.protocol import E2ESession, decode_packet, encode_packet

console = Console()


async def run_client(username: str, host: str = "127.0.0.1", port: int = 8765):
    reader, writer = await asyncio.open_connection(host, port)
    base_session = E2ESession()
    peer_sessions: dict[str, E2ESession] = {}

    writer.write(encode_packet({
        "type": "hello",
        "username": username,
        "public_key": base_session.public_key_b64,
    }))
    await writer.drain()
    console.print(f"[bold cyan]Connected as {username}.[/bold cyan] Type messages and press Enter (Ctrl+C to quit).")

    async def read_network():
        while line := await reader.readline():
            msg = decode_packet(line)
            mtype = msg.get("type")

            if mtype == "peer_key":
                peer = msg["username"]
                session = E2ESession(private_key=base_session._private_key)
                session.derive_shared_key(msg["public_key"])
                peer_sessions[peer] = session
                console.print(f"[dim][ECDH] Secure X25519 tunnel established with {peer}[/dim]")

            elif mtype == "cipher":
                sender = msg["from"]
                if sender in peer_sessions:
                    try:
                        pt = peer_sessions[sender].decrypt_message(msg["nonce"], msg["ciphertext"])
                        console.print(f"[bold green]{sender}:[/bold green] {pt}")
                    except Exception:
                        console.print(f"[red]Integrity check failed for packet from {sender}[/red]")

            elif mtype == "peer_left":
                peer = msg["username"]
                peer_sessions.pop(peer, None)
                console.print(f"[yellow][-] {peer} left the chat.[/yellow]")

    asyncio.create_task(read_network())
    loop = asyncio.get_running_loop()

    while True:
        text = await loop.run_in_executor(None, sys.stdin.readline)
        text = text.strip()
        if not text:
            continue
        if not peer_sessions:
            console.print("[yellow]Waiting for another peer to connect...[/yellow]")
            continue

        for peer_name, session in peer_sessions.items():
            enc = session.encrypt_message(text)
            writer.write(encode_packet({
                "type": "cipher",
                "from": username,
                "to": peer_name,
                **enc,
            }))
        await writer.drain()


if __name__ == "__main__":
    name = input("Enter your username: ").strip() or "Alice"
    try:
        asyncio.run(run_client(name))
    except KeyboardInterrupt:
        print("\nDisconnected.")
