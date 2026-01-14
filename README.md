# Strictly

A fast, concurrent HSTS (HTTP Strict Transport Security) checker for bulk URL validation.

## Installation

```bash
cargo build --release
```

*Compiler support: requires rustc 1.88+*

The binary will be at `target/release/strictly`.

## Usage

```
strictly [OPTIONS] <FILE>

Arguments:
  <FILE>  Path to file containing URLs (one per line)

Options:
  -f, --format <FORMAT>      Output format: text, json, csv [default: text]
  -c, --concurrency <NUM>    Maximum concurrent requests [default: 10]
  -t, --timeout <SECS>       Request timeout in seconds [default: 10]
  -o, --output <FILE>        Write output to file instead of stdout
  -h, --help                 Print help
  -V, --version              Print version
```

## Examples

Create a file with URLs to check (one per line):

```
google.com
github.com
example.com
# comments are ignored
https://mozilla.org
```

Run checks with different output formats:

```bash
# Text table (default)
strictly urls.txt

# JSON output
strictly urls.txt -f json

# CSV output
strictly urls.txt -f csv

# Increase concurrency and reduce timeout
strictly urls.txt -c 50 -t 5

# Save results to file
strictly urls.txt -f json -o results.json
```

## Output

### Text (default)

```
URL                   HSTS  MAX-AGE     SUBDOMAINS  PRELOAD  ERROR
----------------------------------------------------------------------
https://google.com     YES  31536000           YES      YES  -
https://github.com     YES  31536000           YES      YES  -
https://example.com     NO         -             -        -  -
```

### JSON

```json
[
  {
    "url": "https://google.com",
    "has_hsts": true,
    "max_age": 31536000,
    "include_subdomains": true,
    "preload": true,
    "raw_header": "max-age=31536000; includeSubDomains; preload",
    "error": null
  }
]
```

### CSV

```csv
url,has_hsts,max_age,include_subdomains,preload,raw_header,error
https://google.com,true,31536000,true,true,"max-age=31536000; includeSubDomains; preload",
```

## HSTS Header Fields

| Field | Description |
|-------|-------------|
| `max-age` | Time in seconds the browser should remember to only use HTTPS |
| `includeSubDomains` | Policy applies to all subdomains |
| `preload` | Site consents to being included in browser HSTS preload lists |

## Library Usage

```rust
use strictly::{HstsChecker, HstsPolicy};

#[tokio::main]
async fn main() {
    let checker = HstsChecker::new(10).unwrap();
    let result = checker.check_url("https://google.com").await;

    println!("Has HSTS: {}", result.has_hsts);
    println!("Max-Age: {:?}", result.policy.max_age);
}
```

## License

MIT
