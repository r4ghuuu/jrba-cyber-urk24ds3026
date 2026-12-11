# Task 4 – Security Helper Bug Analysis

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---|---|---|---|---|---|
| 1 | parse_syslog_ts | One-digit syslog days such as `Nov  8 02:10:03` fail to parse. | `split(" ")` creates an empty field when multiple spaces occur. | Changed to `split()` to handle repeated whitespace. | Added a pytest case for a one-digit day and observed a ValueError. |
| 2 | is_private_ip | `100.64.0.1` is incorrectly classified as private. | `ip.startswith("10")` matches addresses beginning with those characters, not just the 10/8 range. | Changed the condition to `a == 10`, retaining the other RFC1918 checks. | Added a test expecting `100.64.0.1` to return False. |
| 3 | defang | Only the first dot in a domain or URL is replaced. | `replace(".", "[.]", 1)` limits replacement to one occurrence. | Removed the replacement count so every dot is replaced. | Tested a URL containing multiple dots. |
| 4 | shannon_entropy | Entropy is calculated using the wrong logarithm base. | The code uses `math.log10()` instead of `math.log2()`. | Changed to `math.log2()` to calculate entropy in bits. | Tested four equally likely characters; expected entropy was 2.0 bits. |
| 5 | roundup | CVSS scores may be rounded down instead of up. | Python `round()` uses nearest-value rounding rather than the CVSS Roundup rule. | Used `math.ceil(x * 10 - 1e-7) / 10` to round upward to one decimal place while accounting for floating-point precision. | Tested values 4.02, 7.51 and 4.0 against expected results. |
| 6 | cvss_severity | A CVSS score of exactly 9.0 is classified as High. | The High condition used `score <= 9.0`. | Changed the boundary to `score < 9.0`; scores from 9.0 are Critical. | Added a test asserting that 9.0 returns Critical. |

## Test Verification

- Added individual regression tests for all six bugs.
- Used `pytest.raises` to verify invalid IP input raises ValueError.
- Existing tests use pytest `tmp_path` for temporary CSV files.
- Verified the complete test suite locally: all 28 tests passed.


