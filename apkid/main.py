"""
 Copyright (C) 2023  RedNaga. https://rednaga.io
 All rights reserved. Contact: rednaga@protonmail.com


 This file is part of APKiD


 Commercial License Usage
 ------------------------
 Licensees holding valid commercial APKiD licenses may use this file
 in accordance with the commercial license agreement provided with the
 Software or, alternatively, in accordance with the terms contained in
 a written agreement between you and RedNaga.


 GNU General Public License Usage
 --------------------------------
 Alternatively, this file may be used under the terms of the GNU General
 Public License version 3.0 as published by the Free Software Foundation
 and appearing in the file LICENSE.GPL included in the packaging of this
 file. Please visit http://www.gnu.org/copyleft/gpl.html and review the
 information to ensure the GNU General Public License version 3.0
 requirements will be met.
"""

import argparse

from typing import Optional
from apkid.apkid import Scanner, Options, DEFAULT_ENTRY_MAX_SCAN_SIZE
from apkid.output import PrintFilter
from . import __version__


def get_parser():
    formatter = lambda prog: argparse.ArgumentDefaultsHelpFormatter(prog, max_help_position=50, width=100)

    parser = argparse.ArgumentParser(
        description=f"APKiD - Android Application Identifier v{__version__}",
        formatter_class=formatter
    )
    parser.add_argument('input', metavar='FILE', type=str, nargs='*',
                        help="apk, dex, or directory")
    parser.add_argument('-v', '--verbose', action='store_true',
                        help="log debug messages")

    scanning = parser.add_argument_group('scanning')
    scanning.add_argument('-t', '--timeout', type=int, default=30,
                          help="Yara scan timeout (in seconds)")
    scanning.add_argument('-r', '--recursive', action='store_true', default=False,
                          help="recurse into subdirectories")
    scanning.add_argument('--scan-depth', type=int, default=2,
                          help="how deep to go when scanning nested zips")
    scanning.add_argument('--entry-max-scan-size', type=int, default=DEFAULT_ENTRY_MAX_SCAN_SIZE,
                          help="max zip entry size to scan in bytes, 0 = no limit")
    scanning.add_argument('--typing', choices=('magic', 'filename', 'none'), default='magic',
                          help="method to decide which files to scan")
    scanning.add_argument('--threads', type=int, default=1,
                          help="scan files and zip entries in parallel; 0 = auto (one per CPU, at most 8); "
                               "with more than one thread, --print-matches output may interleave")
    scanning.add_argument('-st', '--scan-trackers', action='store_true', default=False,
                          help="scans for embedded trackers")

    output = parser.add_argument_group('output')
    output.add_argument('-j', '--json', action='store_true',
                        help="output scan results in JSON format", )
    output.add_argument('-o', '--output-dir', metavar='DIR', default=None,
                        help="write individual results here (implies --json)")
    output.add_argument('-m', '--print-matches', action='store_true', default=False,
                        help="print matched rules and strings to stdout")
    output.add_argument('--print-filter', metavar='RULES', default='',
                        help="filter printed matches: comma-separated rule names to include ('+' or no prefix) "
                             "or exclude ('-' prefix). Implies --print-matches. "
                             "Use '=' when the value starts with '-', e.g. --print-filter=-is_apk,-is_signed_apk")
    output.add_argument('--include-types', action='store_true', default=False,
                        help="include file type info for matched files")

    return parser

def parse_print_filter(value: Optional[str]) -> PrintFilter:
    if value is None:
        return None
    include, exclude = set(), set()
    for tok in (t.strip() for t in value.split(',')):
        if not tok:
            continue
        if tok[0] == '-':
            exclude.add(tok[1:])
        else:
            include.add(tok[1:] if tok[0] == '+' else tok)
    return include, exclude

def build_options(args) -> Options:
    return Options(
        timeout=args.timeout,
        verbose=args.verbose,
        json=args.json,
        output_dir=args.output_dir,
        typing=args.typing,
        entry_max_scan_size=args.entry_max_scan_size,
        scan_depth=args.scan_depth,
        threads=args.threads,
        include_trackers=args.scan_trackers,
        recursive=args.recursive,
        include_types=args.include_types,
        print_filter=parse_print_filter(args.print_filter) if (args.print_matches or args.print_filter) else None
    )


def main():
    parser = get_parser()
    args = parser.parse_args()
    options = build_options(args)

    if not options.output.json:
        print(f"[+] APKiD {__version__} :: from RedNaga :: rednaga.io")

    rules = options.rules_manager.load()
    scanner = Scanner(rules, options)

    for input in args.input:
        scanner.scan(input)


if __name__ == '__main__':
    main()
