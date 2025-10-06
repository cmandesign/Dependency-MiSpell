#!/usr/bin/env python3
"""
NPM Package Similarity Finder
A CLI tool to find npm packages similar to a given name using Levenshtein distance.
"""

import argparse
import sys
from typing import List, Dict, Tuple
from collections import defaultdict

def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate the Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
   
    if len(s2) == 0:
        return len(s1)
   
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
   
    return previous_row[-1]

def load_npm_packages_by_length(file_path: str, verbose: bool = True) -> Dict[int, List[str]]:
    """
    Load npm packages grouped by length for efficient filtering.
    
    Args:
        file_path: Path to npm packages file
        verbose: Whether to print loading progress
        
    Returns:
        Dictionary mapping length -> list of package names
    """
    if verbose:
        print("Loading npm packages...", file=sys.stderr)
    
    packages_by_length = defaultdict(list)
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                package = line.strip()
                if package:
                    packages_by_length[len(package)].append(package)
    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found!", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error reading file: {e}", file=sys.stderr)
        sys.exit(1)
    
    total_packages = sum(len(pkgs) for pkgs in packages_by_length.values())
    
    if verbose:
        print(f"✓ Loaded {total_packages:,} packages\n", file=sys.stderr)
    
    return dict(packages_by_length)

def find_similar_packages(
    package_name: str,
    packages_by_length: Dict[int, List[str]],
    max_distance: int,
    exclude_exact: bool = True
) -> List[Tuple[str, int]]:
    """
    Find packages similar to the given package name.
    
    Args:
        package_name: Package name to search for
        packages_by_length: Dictionary of packages grouped by length
        max_distance: Maximum Levenshtein distance
        exclude_exact: Whether to exclude exact matches
        
    Returns:
        List of (package_name, distance) tuples, sorted by distance
    """
    findings = []
    pkg_length = len(package_name)
    
    # Only check packages with length within max_distance
    min_length = max(1, pkg_length - max_distance + 1)
    max_length = pkg_length + max_distance - 1
    
    for length in range(min_length, max_length + 1):
        if length not in packages_by_length:
            continue
        
        for npm_package in packages_by_length[length]:
            # Skip exact matches if requested
            if exclude_exact and package_name == npm_package:
                continue
            
            distance = levenshtein_distance(package_name, npm_package)
            
            if distance < max_distance:
                findings.append((npm_package, distance))
    
    # Sort by distance first, then alphabetically
    findings.sort(key=lambda x: (x[1], x[0]))
    
    return findings

def format_output(
    package_name: str,
    findings: List[Tuple[str, int]],
    max_distance: int,
    show_stats: bool = True
) -> str:
    """
    Format the findings into a readable output.
    
    Args:
        package_name: Original package name searched
        findings: List of (package_name, distance) tuples
        max_distance: Maximum distance used
        show_stats: Whether to show statistics
        
    Returns:
        Formatted string output
    """
    output = []
    
    if show_stats:
        output.append("=" * 70)
        output.append(f"Similar packages to: {package_name}")
        output.append(f"Maximum distance: {max_distance}")
        output.append(f"Found: {len(findings)} package(s)")
        output.append("=" * 70)
        output.append("")
    
    if findings:
        # Group by distance for better readability
        by_distance = defaultdict(list)
        for pkg, dist in findings:
            by_distance[dist].append(pkg)
        
        for distance in sorted(by_distance.keys()):
            packages = by_distance[distance]
            output.append(f"Distance {distance} ({len(packages)} package(s)):")
            for pkg in packages:
                output.append(f"  - {pkg}")
            output.append("")
    else:
        output.append("No similar packages found.")
    
    return "\n".join(output)

def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Find npm packages similar to a given name using Levenshtein distance.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s react --distance 2
  %(prog)s express --distance 1 --npm-file packages.txt
  %(prog)s lodash --distance 3 --output similar.txt
  %(prog)s react --distance 2 --limit 10
  %(prog)s axios --distance 1 --format simple
        """
    )
    
    parser.add_argument(
        'package_name',
        help='Package name to search for'
    )
    
    parser.add_argument(
        '-d', '--distance',
        type=int,
        default=2,
        help='Maximum Levenshtein distance (default: 2)'
    )
    
    parser.add_argument(
        '-f', '--npm-file',
        default='npm_packages.txt',
        help='Path to npm packages file (default: npm_packages.txt)'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Output file path (default: print to stdout)'
    )
    
    parser.add_argument(
        '-l', '--limit',
        type=int,
        help='Limit number of results'
    )
    
    parser.add_argument(
        '--include-exact',
        action='store_true',
        help='Include exact matches in results'
    )
    
    parser.add_argument(
        '--format',
        choices=['standard', 'simple', 'json'],
        default='standard',
        help='Output format (default: standard)'
    )
    
    parser.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='Suppress loading messages'
    )
    
    args = parser.parse_args()
    
    # Validate distance
    if args.distance < 1:
        print("Error: Distance must be at least 1", file=sys.stderr)
        sys.exit(1)
    
    # Load npm packages
    packages_by_length = load_npm_packages_by_length(args.npm_file, verbose=not args.quiet)
    
    # Find similar packages
    if not args.quiet:
        print(f"Searching for packages similar to '{args.package_name}'...\n", file=sys.stderr)
    
    findings = find_similar_packages(
        args.package_name,
        packages_by_length,
        args.distance,
        exclude_exact=not args.include_exact
    )
    
    # Apply limit if specified
    if args.limit and args.limit > 0:
        findings = findings[:args.limit]
    
    # Format output based on format type
    if args.format == 'simple':
        output = '\n'.join(pkg for pkg, _ in findings)
    elif args.format == 'json':
        import json
        output = json.dumps({
            'query': args.package_name,
            'max_distance': args.distance,
            'count': len(findings),
            'results': [{'package': pkg, 'distance': dist} for pkg, dist in findings]
        }, indent=2)
    else:  # standard
        output = format_output(args.package_name, findings, args.distance)
    
    # Write output
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output)
                if output and not output.endswith('\n'):
                    f.write('\n')
            if not args.quiet:
                print(f"✓ Results written to {args.output}", file=sys.stderr)
        except Exception as e:
            print(f"Error writing to file: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(output)

if __name__ == "__main__":
    main()