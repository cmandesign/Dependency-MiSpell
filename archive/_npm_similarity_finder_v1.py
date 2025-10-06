#!/usr/bin/env python3
"""
NPM Package Name Similarity Finder
Finds npm packages with names similar to provided input names using Levenshtein distance.
Split into download and search phases for better modularity.
"""

import requests
import json
import sys
import os
from typing import List, Set, Tuple
import time
import argparse
from pathlib import Path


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
            # Cost of insertions, deletions, or substitutions
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    
    return previous_row[-1]


class NPMPackageDownloader:
    """Handles downloading and caching npm package names."""
    
    def __init__(self, cache_file: str = "npm_packages.json"):
        self.cache_file = Path(cache_file)
    
    def download_all_packages(self, force_refresh: bool = False) -> Set[str]:
        """
        Download all npm package names and cache them locally.
        
        Args:
            force_refresh: If True, ignore cache and download fresh data
            
        Returns:
            Set of all npm package names
        """
        if not force_refresh and self.cache_file.exists():
            print(f"Loading cached package list from {self.cache_file}")
            return self.load_cached_packages()
        
        print("Downloading npm package list...")
        package_names = self._fetch_from_npm_registry()
        
        if package_names:
            self._save_to_cache(package_names)
            print(f"Downloaded and cached {len(package_names)} package names")
        else:
            print("Failed to download package names")
        
        return package_names
    
    def _fetch_from_npm_registry(self) -> Set[str]:
        """Fetch package names from npm registry bulk endpoint."""
        try:
            url = "https://replicate.npmjs.com/_all_docs"
            params = {
                'include_docs': 'false',
                'startkey': '""',
                'endkey': '"{}"'
            }
            
            response = requests.get(url, params=params, timeout=120)
            response.raise_for_status()
            
            data = response.json()
            package_names = set()
            
            for row in data.get('rows', []):
                package_name = row.get('id', '')
                # Filter out design documents and other non-package entries
                if package_name and not package_name.startswith('_'):
                    package_names.add(package_name)
            
            return package_names
            
        except requests.RequestException as e:
            print(f"Error fetching from npm registry: {e}")
            return set()
    
    def load_cached_packages(self) -> Set[str]:
        """Load package names from cache file."""
        try:
            with open(self.cache_file, 'r') as f:
                data = json.load(f)
                return set(data.get('packages', []))
        except (json.JSONDecodeError, FileNotFoundError, KeyError) as e:
            print(f"Error loading cache: {e}")
            return set()
    
    def _save_to_cache(self, package_names: Set[str]):
        """Save package names to cache file."""
        try:
            cache_data = {
                'timestamp': time.time(),
                'count': len(package_names),
                'packages': sorted(list(package_names))
            }
            with open(self.cache_file, 'w') as f:
                json.dump(cache_data, f, indent=2)
        except Exception as e:
            print(f"Error saving cache: {e}")
    
    def get_cache_info(self) -> dict:
        """Get information about the cached data."""
        if not self.cache_file.exists():
            return {'exists': False}
        
        try:
            with open(self.cache_file, 'r') as f:
                data = json.load(f)
                return {
                    'exists': True,
                    'timestamp': data.get('timestamp', 0),
                    'count': data.get('count', 0),
                    'age_hours': (time.time() - data.get('timestamp', 0)) / 3600
                }
        except:
            return {'exists': False}


class NPMSimilaritySearcher:
    """Handles searching for similar package names."""
    
    def __init__(self, package_names: Set[str]):
        self.package_names = package_names
    
    def find_similar_packages(self, target_names: List[str], max_distance: int = 2) -> List[Tuple[str, str, int]]:
        """
        Find npm packages with names similar to the target names.
        
        Args:
            target_names: List of names to find similar packages for
            max_distance: Maximum Levenshtein distance to consider
        
        Returns:
            List of tuples: (target_name, similar_package_name, distance)
        """
        if not self.package_names:
            print("No npm packages available for searching.")
            return []
        
        similar_packages = []
        
        print(f"\nSearching for packages similar to: {', '.join(target_names)}")
        print(f"Maximum distance: {max_distance}")
        print(f"Searching through {len(self.package_names)} packages")
        print("-" * 50)
        
        for target_name in target_names:
            target_lower = target_name.lower()
            print(f"\nProcessing '{target_name}'...")
            
            found_count = 0
            for package_name in self.package_names:
                package_lower = package_name.lower()
                distance = levenshtein_distance(target_lower, package_lower)
                
                if 1 <= distance <= max_distance:
                    similar_packages.append((target_name, package_name, distance))
                    found_count += 1
            
            print(f"Found {found_count} similar packages for '{target_name}'")
        
        return similar_packages


def cmd_download(args):
    """Command handler for downloading npm packages."""
    downloader = NPMPackageDownloader(args.cache_file)
    
    if args.info:
        cache_info = downloader.get_cache_info()
        if cache_info['exists']:
            print(f"Cache file: {args.cache_file}")
            print(f"Package count: {cache_info['count']:,}")
            print(f"Cache age: {cache_info['age_hours']:.1f} hours")
            print(f"Last updated: {time.ctime(cache_info['timestamp'])}")
        else:
            print("No cache file found")
        return
    
    package_names = downloader.download_all_packages(args.force_refresh)
    
    if package_names:
        print(f"\nSuccessfully downloaded {len(package_names):,} npm packages")
        print(f"Cache saved to: {args.cache_file}")
    else:
        print("Failed to download npm packages")


def cmd_search(args):
    """Command handler for searching similar packages."""
    downloader = NPMPackageDownloader(args.cache_file)
    
    # Load packages from cache
    package_names = downloader.load_cached_packages()
    
    if not package_names:
        print(f"No cached packages found in {args.cache_file}")
        print("Please run the download command first:")
        print(f"  python {sys.argv[0]} download")
        return
    
    # Perform search
    searcher = NPMSimilaritySearcher(package_names)
    similar_packages = searcher.find_similar_packages(args.names, args.max_distance)
    
    if not similar_packages:
        print("No similar packages found.")
        return
    
    # Sort and display results
    similar_packages.sort(key=lambda x: (x[0], x[2], x[1]))
    
    print(f"\nFound {len(similar_packages)} similar packages:")
    print("=" * 50)
    
    current_target = None
    for target_name, package_name, distance in similar_packages:
        if target_name != current_target:
            if current_target is not None:
                print()  # Add spacing between different targets
            print(f"Similar to '{target_name}':")
            current_target = target_name
        
        print(f"  {package_name} (distance: {distance})")
    
    # Save to file if requested
    if args.output:
        with open(args.output, 'w') as f:
            json.dump([
                {'target': target, 'package': package, 'distance': dist}
                for target, package, dist in similar_packages
            ], f, indent=2)
        print(f"\nResults saved to {args.output}")


def main():
    parser = argparse.ArgumentParser(description='Find npm packages with similar names')
    parser.add_argument('--cache-file', default='npm_packages.json', 
                       help='Cache file for npm packages (default: npm_packages.json)')
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Download command
    download_parser = subparsers.add_parser('download', help='Download npm package list')
    download_parser.add_argument('--force-refresh', action='store_true',
                               help='Force refresh even if cache exists')
    download_parser.add_argument('--info', action='store_true',
                               help='Show cache information')
    
    # Search command
    search_parser = subparsers.add_parser('search', help='Search for similar packages')
    search_parser.add_argument('names', nargs='+', help='Names to search for similar npm packages')
    search_parser.add_argument('--max-distance', type=int, default=2,
                             help='Maximum Levenshtein distance (default: 2)')
    search_parser.add_argument('--output', type=str, help='Output file to save results')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    print("NPM Package Similarity Finder")
    print("=" * 40)
    
    if args.command == 'download':
        cmd_download(args)
    elif args.command == 'search':
        cmd_search(args)


if __name__ == "__main__":
    main()