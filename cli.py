#!/usr/bin/env python3
"""
cli.py
======
Command-line interface for Firefox challenge generator.
"""

import argparse
from pathlib import Path

from config import DEFAULT_OUT, DEFAULT_PROFILE_NAME, DEFAULT_ZIP
from profile_builder import ProfileBuilder


def print_summary(url, username, password, profile_name, zip_path):
    """Print formatted challenge summary."""
    line = "─" * 60
    print(f"┌{line}┐")
    print(f"│{'CTF CHALLENGE READY':^60}│")
    print(f"├{line}┤")
    print(f"│  Archive  : {str(zip_path):<46}│")
    print(f"│  URL      : {url:<46}│")
    print(f"│  Username : {username:<46}│")
    print(f"│  Flag     : {password:<46}│")
    print(f"├{line}┤")
    print(f"│  Solve:                                                    │")
    print(f"│  $ python3 firefox_decrypt.py \\                           │")
    print(f"│      AppData/Roaming/Mozilla/Firefox/Profiles/            │")
    print(f"│      {profile_name:<54}│")
    print(f"│  Primary Password: [press Enter]                          │")
    print(f"└{line}┘")


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Generate a CTF Firefox saved-password challenge",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic usage
  python3 make_firefox_chall.py \\
      --url  https://vault.cyventura.site \\
      --user administrator \\
      --flag "CTF{D0ES_TH!S_ST4LL3D_y0U}"

  # Custom output paths
  python3 make_firefox_chall.py \\
      --url  https://internal.corp \\
      --user admin \\
      --flag "FLAG{hunter2}" \\
      --out  ./dist \\
      --zip  ./my_challenge.zip
"""
    )
    
    parser.add_argument(
        "--url",
        required=True,
        help="Target website URL"
    )
    
    parser.add_argument(
        "--user",
        required=True,
        help="Saved username"
    )
    
    parser.add_argument(
        "--flag",
        required=True,
        help="Saved password / flag value"
    )
    
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help=f"Output directory (default: {DEFAULT_OUT})"
    )
    
    parser.add_argument(
        "--zip",
        default=DEFAULT_ZIP,
        help=f"Output zip path (default: {DEFAULT_ZIP})"
    )
    
    parser.add_argument(
        "--profile-name",
        default=DEFAULT_PROFILE_NAME,
        help=f"Profile folder name (default: {DEFAULT_PROFILE_NAME})"
    )
    
    return parser.parse_args()


def main():
    """Main entry point."""
    args = parse_args()
    
    # Build profile
    builder = ProfileBuilder(args.out, args.profile_name)
    builder.build(args.url, args.user, args.flag)
    builder.package(args.zip)
    
    # Print summary
    print_summary(
        url=args.url,
        username=args.user,
        password=args.flag,
        profile_name=args.profile_name,
        zip_path=Path(args.zip)
    )


if __name__ == "__main__":
    main()
