import json
from typing import List, Dict, Iterator, Tuple
from multiprocessing import Pool, cpu_count
from functools import partial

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

def load_npm_packages(file_path: str) -> Iterator[str]:
    """
    Generator to load npm package names from a text file (one per line).
    Uses yield to handle millions of records efficiently.
    """
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                yield line

def load_sbom(file_path: str) -> Dict:
    """Load CycloneDX SBOM JSON file."""
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)

def get_direct_dependencies(sbom: Dict) -> List[Dict]:
    """Extract direct dependencies from SBOM."""
    components = sbom.get('components', [])
    dependencies = sbom.get('dependencies', [])
    
    # If dependencies section exists, use it to identify direct deps
    if dependencies:
        # Find the root/main component
        all_dep_refs = set()
        for dep in dependencies:
            all_dep_refs.update(dep.get('dependsOn', []))
        
        # Direct dependencies are those referenced by the root but not by others
        # or we can look for the main component's dependencies
        root_deps = []
        for dep in dependencies:
            ref = dep.get('ref', '')
            # Usually the first entry or one without being depended upon is root
            if not ref or 'dependsOn' in dep:
                root_deps.extend(dep.get('dependsOn', []))
                break
        
        # Get full component info for direct deps
        direct_components = []
        for component in components:
            comp_ref = f"{component.get('type', 'library')}:{component.get('group', '')}:{component.get('name', '')}@{component.get('version', '')}"
            if comp_ref in root_deps or any(root_dep in comp_ref for root_dep in root_deps):
                direct_components.append(component)
        
        if direct_components:
            return direct_components
    
    # Fallback: return all components (if we can't determine direct deps)
    return components

def check_package_worker(args: Tuple[str, str, int]) -> Tuple[str, List[Tuple[str, int]]]:
    """
    Worker function to check a single package against all npm packages.
    This runs in a separate process.
    
    Args:
        args: Tuple of (package_name, npm_packages_path, max_distance)
        
    Returns:
        Tuple of (package_name, list of (npm_package, distance) tuples)
    """
    package_name, npm_packages_path, max_distance = args
    findings = []
    
    for npm_package in load_npm_packages(npm_packages_path):
        # Skip exact matches
        if package_name == npm_package:
            continue
        
        distance = levenshtein_distance(package_name, npm_package)
        
        if distance < max_distance:
            findings.append((npm_package, distance))
    
    return (package_name, findings)

def check_typosquatting(
    sbom_path: str, 
    npm_packages_path: str, 
    output_path: str, 
    max_distance: int = 2,
    num_processes: int = None
):
    """
    Check SBOM packages against npm package list for potential typosquatting.
    Uses parallel processing to speed up the checking process.
    Writes findings immediately as they're discovered.
    
    Args:
        sbom_path: Path to CycloneDX SBOM JSON file
        npm_packages_path: Path to text file with npm package names (one per line)
        output_path: Path to output report file
        max_distance: Maximum Levenshtein distance to report (default: 2, means distance < 2, so 0 or 1)
        num_processes: Number of parallel processes (default: CPU count)
    """
    # Load SBOM
    sbom = load_sbom(sbom_path)
    direct_deps = get_direct_dependencies(sbom)
    
    # Extract package names
    package_names = [comp.get('name', '') for comp in direct_deps if comp.get('name', '')]
    
    if num_processes is None:
        num_processes = cpu_count()
    
    print(f"Checking {len(package_names)} direct dependencies...")
    print(f"Using {num_processes} parallel processes")
    print("This may take a while for millions of npm packages...\n")
    
    # Prepare arguments for worker processes
    worker_args = [(pkg_name, npm_packages_path, max_distance) for pkg_name in package_names]
    
    # Open output file and write header immediately
    with open(output_path, 'w', encoding='utf-8') as f:
        # Write header
        f.write("Potential Typosquatting Report\n")
        f.write("=" * 80 + "\n\n")
        f.write(f"SBOM File: {sbom_path}\n")
        f.write(f"NPM Packages Reference: {npm_packages_path}\n")
        f.write(f"Maximum Distance Threshold: {max_distance}\n")
        f.write(f"Total Direct Dependencies Checked: {len(package_names)}\n")
        f.write(f"Parallel Processes Used: {num_processes}\n\n")
        f.write("=" * 80 + "\n\n")
        f.write("Findings:\n\n")
        f.flush()  # Ensure header is written immediately
        
        # Track total findings
        total_findings = 0
        
        # Use multiprocessing Pool to process packages in parallel
        with Pool(processes=num_processes) as pool:
            # Use imap_unordered for better progress tracking
            for idx, (package_name, findings) in enumerate(
                pool.imap_unordered(check_package_worker, worker_args), 1
            ):
                print(f"Completed {idx}/{len(package_names)}: {package_name} - Found {len(findings)} similar package(s)")
                
                # Write findings immediately if any found
                if findings:
                    # Sort by distance, then alphabetically
                    findings.sort(key=lambda x: (x[1], x[0]))
                    
                    f.write(f"SBOM Package: {package_name}\n")
                    f.write(f"Found {len(findings)} similar package(s):\n")
                    
                    for npm_pkg, dist in findings:
                        f.write(f"  - {npm_pkg} (distance: {dist})\n")
                    
                    f.write("-" * 80 + "\n")
                    f.flush()  # Flush after each package to ensure data is written
                    
                    total_findings += len(findings)
        
        # Write summary at the end
        f.write("\n" + "=" * 80 + "\n")
        f.write(f"\nTotal potential issues found: {total_findings}\n")
        
        if total_findings == 0:
            f.write("\nNo potential typosquatting issues found.\n")
        
        f.flush()  # Final flush
    
    print(f"\n{'=' * 80}")
    print(f"Report generated: {output_path}")
    print(f"Total findings: {total_findings}")

# Usage example
if __name__ == "__main__":
    # Update these paths to your actual file locations
    sbom_file = "sbom.json"  # Your CycloneDX SBOM file
    npm_packages_file = "npm_packages.txt"  # Your npm package list file (millions of lines)
    output_report = "typosquatting_reportv2.txt"  # Output report
    
    # Use all available CPU cores, or specify a number
    check_typosquatting(
        sbom_file, 
        npm_packages_file, 
        output_report, 
        max_distance=2,
        num_processes=None  # None = use all CPU cores, or specify like num_processes=4
    )