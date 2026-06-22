# Sensitive Data Exposure Detector

I built this project to practice Python and learn how sensitive data can be found inside text files.

The script scans a file line by line, looks for things like emails, phone numbers, API keys, passwords, tokens, and credit-card-like numbers, and then creates a report. I wanted to make something useful for cybersecurity and data privacy, not just a random coding exercise.

## What it does

- Reads text from a file.
- Detects common sensitive data patterns.
- Gives each finding a simple risk score.
- Saves results in `findings.csv`.
- Creates a readable summary in `report.txt`.

## Why I made it

Data leaks usually happen because sensitive information gets shared by mistake. This project helped me understand how simple pattern matching can catch risky data before it causes a problem.

## Files

- `sensitive_data_detector.py` - main Python script.
- `sample_data.txt` - sample input file used for testing.
- `findings.csv` - structured scan output.
- `report.txt` - human-readable report.
- `README.md` - project documentation.

## How to run it

1. Put all files in the same folder.
2. Open the folder in VS Code.
3. Open the terminal.
4. Run:

```bash
python sensitive_data_detector.py
```

## What I learned

This project helped me learn:
- Regular expressions.
- File handling in Python.
- Basic risk scoring.
- How to think about privacy and data exposure.
- How security tools turn raw text into useful findings.

## Important note

This is a learning project, not a production security scanner. Real tools are more advanced and usually use better detection logic, better false-positive handling, and more secure secret management.

## Possible improvements

- Add folder scanning.
- Add CSV/JSON input support.
- Add redaction.
- Build a simple GUI.
- Add a threshold for high-risk alerts.