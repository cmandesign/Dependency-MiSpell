import requests

def download_npm_package_list(output_file='npm_packages.txt'):
    """
    Download the complete list from npm's public data.
    """
    # Try the all-package-names module data
    url = "https://raw.githubusercontent.com/nice-registry/all-the-package-names/master/names.json"
    
    print("Downloading complete package list from GitHub...")
    
    try:
        response = requests.get(url, timeout=300)
        
        if response.status_code == 200:
            import json
            packages = json.loads(response.text)
            
            print(f"Downloaded {len(packages):,} packages")
            
            with open(output_file, 'w') as f:
                for pkg in packages:
                    f.write(pkg + '\n')
            
            print(f"Saved to {output_file}")
            return len(packages)
        else:
            print(f"Error: HTTP {response.status_code}")
            return 0
            
    except Exception as e:
        print(f"Error: {e}")
        return 0

if __name__ == "__main__":
    total = download_npm_package_list()