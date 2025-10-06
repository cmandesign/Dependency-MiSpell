import json
from typing import List, Dict, Iterator, Tuple
from multiprocessing import Pool, cpu_count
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

def load_npm_packages_by_length(file_path: str) -> Dict[int, List[str]]:
    """
    Load npm packages grouped by length for efficient filtering.
    
    Returns:
        Dictionary mapping length -> list of package names
    """
    print("Loading npm packages into memory (grouped by length)...")
    packages_by_length = defaultdict(list)
    
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            package = line.strip()
            if package:
                packages_by_length[len(package)].append(package)
    
    total_packages = sum(len(pkgs) for pkgs in packages_by_length.values())
    print(f"✓ Loaded {total_packages:,} packages")
    print(f"✓ Length range: {min(packages_by_length.keys())} to {max(packages_by_length.keys())} characters")
    print()
    
    return dict(packages_by_length)

def load_sbom(file_path: str) -> Dict:
    """Load CycloneDX SBOM JSON file."""
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)

def get_direct_dependencies(sbom: Dict) -> List[Dict]:
    """Extract direct dependencies from SBOM."""
    components = sbom.get('components', [])
    dependencies = sbom.get('dependencies', [])
    
    if dependencies:
        all_dep_refs = set()
        for dep in dependencies:
            all_dep_refs.update(dep.get('dependsOn', []))
        
        root_deps = []
        for dep in dependencies:
            ref = dep.get('ref', '')
            if not ref or 'dependsOn' in dep:
                root_deps.extend(dep.get('dependsOn', []))
                break
        
        direct_components = []
        for component in components:
            comp_ref = f"{component.get('type', 'library')}:{component.get('group', '')}:{component.get('name', '')}@{component.get('version', '')}"
            if comp_ref in root_deps or any(root_dep in comp_ref for root_dep in root_deps):
                direct_components.append(component)
        
        if direct_components:
            return direct_components
    
    return components

def check_package_worker_optimized(args: Tuple[str, Dict[int, List[str]], int]) -> Tuple[str, List[Tuple[str, int]]]:
    """
    Optimized worker function using length-based filtering.
    
    Args:
        args: Tuple of (package_name, packages_by_length_dict, max_distance)
        
    Returns:
        Tuple of (package_name, list of (npm_package, distance) tuples)
    """
    package_name, packages_by_length, max_distance = args
    findings = []
    pkg_length = len(package_name)
    
    # Only check packages with length within max_distance
    # This is the key optimization!
    min_length = max(1, pkg_length - max_distance + 1)
    max_length = pkg_length + max_distance - 1
    
    checked_count = 0
    for length in range(min_length, max_length + 1):
        if length not in packages_by_length:
            continue
        
        for npm_package in packages_by_length[length]:
            checked_count += 1
            
            # Skip exact matches
            if package_name == npm_package:
                continue
            
            distance = levenshtein_distance(package_name, npm_package)
            
            if distance < max_distance:
                findings.append((npm_package, distance))
    
    return (package_name, findings, checked_count)

def check_typosquatting_optimized(
    sbom_path: str, 
    npm_packages_path: str, 
    output_path: str, 
    max_distance: int = 2,
    num_processes: int = None
):
    """
    Optimized version using length-based filtering and in-memory indexing.
    
    Args:
        sbom_path: Path to CycloneDX SBOM JSON file
        npm_packages_path: Path to text file with npm package names (one per line)
        output_path: Path to output report file
        max_distance: Maximum Levenshtein distance to report (default: 2)
        num_processes: Number of parallel processes (default: CPU count)
    """
    print("=" * 80)
    print("OPTIMIZED TYPOSQUATTING CHECKER")
    print("=" * 80)
    print()
    
    # Load npm packages into memory, grouped by length
    packages_by_length = load_npm_packages_by_length(npm_packages_path)
    
    # Load SBOM
    print("Loading SBOM file...")
    sbom = load_sbom(sbom_path)
    direct_deps = get_direct_dependencies(sbom)
    package_names = [comp.get('name', '') for comp in direct_deps if comp.get('name', '')]
    
    print(f"✓ Found {len(package_names)} direct dependencies")
    print()
    
    if num_processes is None:
        num_processes = cpu_count()
    
    # Calculate expected search space reduction
    total_npm = sum(len(pkgs) for pkgs in packages_by_length.values())
    expected_checks = 0
    for pkg_name in package_names:
        pkg_len = len(pkg_name)
        min_len = max(1, pkg_len - max_distance + 1)
        max_len = pkg_len + max_distance - 1
        for length in range(min_len, max_len + 1):
            expected_checks += len(packages_by_length.get(length, []))
    
    reduction_percent = 100 * (1 - expected_checks / (len(package_names) * total_npm))
    
    print(f"Configuration:")
    print(f"  - Parallel processes: {num_processes}")
    print(f"  - Max distance threshold: {max_distance}")
    print(f"  - Total npm packages: {total_npm:,}")
    print(f"  - Length-based filtering enabled: YES")
    print(f"  - Expected search space reduction: ~{reduction_percent:.1f}%")
    print()
    
    print(f"Processing {len(package_names)} packages...")
    print()
    
    # Prepare arguments for worker processes
    worker_args = [(pkg_name, packages_by_length, max_distance) for pkg_name in package_names]
    
    # Open output file and write header immediately
    with open(output_path, 'w', encoding='utf-8') as f:
        # Write header
        f.write("Potential Typosquatting Report (Optimized)\n")
        f.write("=" * 80 + "\n\n")
        f.write(f"SBOM File: {sbom_path}\n")
        f.write(f"NPM Packages Reference: {npm_packages_path}\n")
        f.write(f"Total NPM Packages: {total_npm:,}\n")
        f.write(f"Maximum Distance Threshold: {max_distance}\n")
        f.write(f"Total Direct Dependencies Checked: {len(package_names)}\n")
        f.write(f"Parallel Processes Used: {num_processes}\n")
        f.write(f"Optimization: Length-based filtering enabled\n\n")
        f.write("=" * 80 + "\n\n")
        f.write("Findings:\n\n")
        f.flush()
        
        # Track statistics
        total_findings = 0
        total_checked = 0
        
        # Use multiprocessing Pool to process packages in parallel
        with Pool(processes=num_processes) as pool:
            for idx, (package_name, findings, checked_count) in enumerate(
                pool.imap_unordered(check_package_worker_optimized, worker_args), 1
            ):
                total_checked += checked_count
                reduction = 100 * (1 - checked_count / total_npm) if total_npm > 0 else 0
                
                print(f"[{idx}/{len(package_names)}] {package_name}: "
                      f"Checked {checked_count:,}/{total_npm:,} packages ({reduction:.1f}% reduction) - "
                      f"Found {len(findings)} match(es)")
                
                # Write findings immediately if any found
                if findings:
                    findings.sort(key=lambda x: (x[1], x[0]))
                    
                    f.write(f"SBOM Package: {package_name}\n")
                    f.write(f"Found {len(findings)} similar package(s):\n")
                    
                    for npm_pkg, dist in findings:
                        f.write(f"  - {npm_pkg} (distance: {dist})\n")
                    
                    f.write("-" * 80 + "\n")
                    f.flush()
                    
                    total_findings += len(findings)
        
        # Write summary
        avg_reduction = 100 * (1 - total_checked / (len(package_names) * total_npm)) if len(package_names) > 0 else 0
        
        f.write("\n" + "=" * 80 + "\n")
        f.write(f"\nTotal potential issues found: {total_findings}\n")
        f.write(f"Total packages checked: {total_checked:,} out of {len(package_names) * total_npm:,}\n")
        f.write(f"Search space reduction: {avg_reduction:.1f}%\n")
        
        if total_findings == 0:
            f.write("\nNo potential typosquatting issues found.\n")
        
        f.flush()
    
    print()
    print("=" * 80)
    print(f"Report generated: {output_path}")
    print(f"Total findings: {total_findings}")
    print(f"Average search space reduction: {avg_reduction:.1f}%")
    print("=" * 80)

# Usage example
if __name__ == "__main__":
    sbom_file = "sbom.json"
    npm_packages_file = "npm_packages.txt"
    output_report = "typosquatting_reportv2.txt"
    
    check_typosquatting_optimized(
        sbom_file, 
        npm_packages_file, 
        output_report, 
        max_distance=2,
        num_processes=None
    )