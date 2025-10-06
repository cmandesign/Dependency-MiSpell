# SBOM TypoSquat Finder

A lightning-fast CLI tool that searches millions of npm packages to find names similar to yours. Uses Levenshtein distance to detect typosquatting, identify package name variations, and help secure your dependencies.

## Basic Usage

Place your CycloneDX JSON SBOM file in the same directory, name it `sbom.json`, and run:

```bash
python typosquad_checker_v3.py
```


# NPM Similarity Finder Usage

Give a package name and a distance, it will find how many packages on npm have name close to the provided name and distance. 

### Basic Usage

```bash
python npm_similarity_finder.py <package_name> --distance <max_distance>
```

### Examples

**Find packages similar to "react" with distance 2:**
```bash
python npm_similarity_finder.py react -d 2
```

**Find packages similar to "express" with distance 1:**
```bash
python npm_similarity_finder.py express --distance 1
```

**Specify a custom npm packages file:**
```bash
python npm_similarity_finder.py lodash -d 2 -f /path/to/npm_packages.txt
```

**Limit results to top 10:**
```bash
python npm_similarity_finder.py webpack -d 2 --limit 10
```

**Save results to a file:**
```bash
python npm_similarity_finder.py axios -d 2 -o results.txt
```

**Get simple output (just package names):**
```bash
python npm_similarity_finder.py vue -d 1 --format simple
```

**Get JSON output:**
```bash
python npm_similarity_finder.py babel -d 2 --format json
```

**Include exact matches:**
```bash
python npm_similarity_finder.py react -d 1 --include-exact
```

**Quiet mode (suppress loading messages):**
```bash
python npm_similarity_finder.py next -d 2 --quiet
```

## Command-Line Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `package_name` | - | Package name to search for (required) | - |
| `--distance` | `-d` | Maximum Levenshtein distance | 2 |
| `--npm-file` | `-f` | Path to npm packages file | `npm_packages.txt` |
| `--output` | `-o` | Output file path | stdout |
| `--limit` | `-l` | Limit number of results | No limit |
| `--include-exact` | - | Include exact matches in results | False |
| `--format` | - | Output format: `standard`, `simple`, or `json` | `standard` |
| `--quiet` | `-q` | Suppress loading messages | False |

