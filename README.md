# Microsoft XDR User-Reported Email SOC Playbook

A Python SOC triage tool that queries Microsoft XDR user-reported email alerts, enriches them with multiple threat-intelligence sources, computes a severity score, and generates one Excel workbook with 3 operational sheets.

## What It Does

- Pulls user-reported email signals from Microsoft XDR advanced hunting.
- Enriches each reported email with:
  - DMARC and SPF (MXToolbox)
  - Sender domain age (RDAP, no key)
  - Sender domain reputation (VirusTotal)
  - Sender IP reputation (VirusTotal)
  - Sender IP geolocation/ASN/ISP (ip-api.com, no key)
  - Attachment hash reputation and malware family (VirusTotal)
  - URL reputation (VirusTotal)
  - Campaign correlation (Microsoft XDR `CampaignInfo` over last 30 days)
- Applies weighted SOC severity scoring (`Critical`, `High`, `Medium`, `Low`).
- Adds triage guidance (`Recommended_Action`, `Triage_Status`).
- Detects patterns (repeat sender/IP, subject clusters, reporter spread).
- Exports one Excel file with 3 sheets:
  - `Summary`
  - `Reported Emails`
  - `SOC Action View`

## Repository Structure

- `Retreive-User-Reported-Emails-from-XDR.py`: Main tool.
- `requirements.txt`: Python dependencies.

## Script Workflow Diagram

End-to-end flow of how a reported email is processed, enriched, scored, and exported.

![Script Workflow](docs/script-workflow.svg)

## Requirements

- Python 3.10+
- Microsoft XDR app registration with client credentials
- API keys:
  - VirusTotal API key
  - MXToolbox API key

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Required Microsoft Permissions

For the XDR hunting query:

- `AdvancedHunting.Read.All` (Application permission)

Grant admin consent in Entra ID for your tenant.

## Usage

From this folder:

```powershell
python .\Retreive-User-Reported-Emails-from-XDR.py \
  --tenant-id "<TENANT_ID>" \
  --client-id "<CLIENT_ID>" \
  --client-secret "<CLIENT_SECRET>" \
  --virustotal-key "<VIRUSTOTAL_API_KEY>" \
  --mxtoolbox-key "<MXTOOLBOX_API_KEY>" \
  --hours 24 \
  --output-dir ".\\output"
```

Notes:

- `--hours` controls the report lookback window for alerts, attachments, and URLs.
- `--output-dir` lets you choose where the Excel workbook is written. If omitted, output is saved in the script folder.
- Campaign correlation is always checked over the last 30 days.

## Output

Each run creates one file in the selected output folder:

- `user_reported_emails_YYYYMMDD_HHMMSS.xlsx`

Sheets:

1. `Summary`
- SOC summary KPIs and top entities.

2. `Reported Emails`
- Full enriched dataset with conditional formatting and clickable VirusTotal links.

3. `SOC Action View`
- Full-row severity coloring:
  - Red: `Critical` and `High`
  - Orange: `Medium`
  - Yellow: `Low`

## Severity Scoring (Current Weights)

- DMARC fail: +20
- SPF fail: +15
- Malicious/risky IP: +40
- Malicious hash: +50
- Malicious URL: +40
- Malicious domain: +35
- Campaign match: +30
- New domain (<30 days): +25
- Risky attachment file type: +20
- Reporters: +10 per user

Thresholds:

- `Critical`: 90+
- `High`: 60-89
- `Medium`: 30-59
- `Low`: 0-29

## Security Best Practices

- Do not hardcode secrets in the script.
- Prefer environment variables or a secret manager.
- Rotate `client_secret`, VirusTotal key, and MXToolbox key if exposed.

## Troubleshooting

- `403 Forbidden` from hunting API:
  - Verify `AdvancedHunting.Read.All` is granted and consented.
- Very slow execution:
  - VirusTotal free tier is rate-limited; larger lookback windows may take longer.
- Empty output:
  - Increase `--hours` and ensure user-reported alerts exist in XDR.

## Disclaimer

This tool provides triage support, not guaranteed final verdicts. Analyst review is required before response actions.
