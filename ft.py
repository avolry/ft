#!/usr/bin/env python3
"""
ft - File Transfer Tool
A command-line utility for reliable file transfer between two machines over TCP/IP.

Usage:
  Receiver (server): python ft.py receive --port 9000 --output ./received_file
  Sender (client):   python ft.py send --host 192.168.1.10 --port 9000 ./myfile.zip
"""

import argparse
import sys
from sender import Sender
from receiver import Receiver


def parse_args():
    parser = argparse.ArgumentParser(
        prog="ft",
        description="File Transfer Tool — reliable TCP file transfer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Start receiver on port 9000, save to 'output.bin'
  python ft.py receive --port 9000 --output output.bin

  # Send a file to a remote host
  python ft.py send --host 192.168.1.10 --port 9000 myfile.zip

  # Send with a custom 1MB buffer
  python ft.py send --host 127.0.0.1 --port 9000 --buffer 1048576 bigfile.tar.gz
        """,
    )

    subparsers = parser.add_subparsers(dest="mode", required=True, metavar="MODE")

    # --- Receiver (Server) ---
    recv_parser = subparsers.add_parser(
        "receive",
        help="Listen for an incoming file transfer (server mode)",
        aliases=["recv", "r"],
    )
    recv_parser.add_argument(
        "--port", "-p", type=int, default=9000, help="Port to listen on (default: 9000)"
    )
    recv_parser.add_argument(
        "--output", "-o", default=None,
        help="Output file path (default: uses filename from sender)"
    )
    recv_parser.add_argument(
        "--buffer", "-b", type=int, default=32768,
        help="Receive buffer size in bytes (default: 32768 = 32KB)"
    )
    recv_parser.add_argument(
        "--timeout", "-t", type=float, default=30.0,
        help="Connection timeout in seconds (default: 30)"
    )
    recv_parser.add_argument(
        "--window", "-w", type=int, default=16,
        help="Sliding window size (max unacknowledged chunks, default: 16)"
    )

    # --- Sender (Client) ---
    send_parser = subparsers.add_parser(
        "send",
        help="Connect to a receiver and send a file (client mode)",
        aliases=["s"],
    )
    send_parser.add_argument("file", help="Path to the file to send")
    send_parser.add_argument(
        "--host", "-H", default="127.0.0.1", help="Receiver host/IP (default: 127.0.0.1)"
    )
    send_parser.add_argument(
        "--port", "-p", type=int, default=9000, help="Receiver port (default: 9000)"
    )
    send_parser.add_argument(
        "--buffer", "-b", type=int, default=32768,
        help="Send buffer size in bytes (default: 32768 = 32KB)"
    )
    send_parser.add_argument(
        "--timeout", "-t", type=float, default=30.0,
        help="Connection timeout in seconds (default: 30)"
    )
    send_parser.add_argument(
        "--window", "-w", type=int, default=16,
        help="Sliding window size (max unacknowledged chunks, default: 16)"
    )

    return parser.parse_args()


def main():
    args = parse_args()

    try:
        if args.mode in ("receive", "recv", "r"):
            r = Receiver(
                port=args.port,
                output_path=args.output,
                buffer_size=args.buffer,
                timeout=args.timeout,
                window_size=args.window,
            )
            r.run()

        elif args.mode in ("send", "s"):
            s = Sender(
                filepath=args.file,
                host=args.host,
                port=args.port,
                buffer_size=args.buffer,
                timeout=args.timeout,
                window_size=args.window,
            )
            s.run()

    except KeyboardInterrupt:
        print("\n[ft] Interrupted by user. Exiting.")
        sys.exit(1)
    except Exception as e:
        print(f"\n[ft] Fatal error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
