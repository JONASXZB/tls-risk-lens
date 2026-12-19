"""Single-origin TLS and header triage. Usage: python src/lens.py example.com"""

import argparse
import http.client
import ssl
import sys
import time

def assess(days, headers):
  findings = []
  hsts = bool(headers.get("Strict-Transport-Security"))
  if days <= 30 and not hsts:
    findings.append(("HIGH", "Renew the certificate and plan HTTPS enforcement together."))
  elif days <= 30:
    findings.append(("HIGH", "Renew the certificate soon."))
  if not hsts:
    findings.append(("HIGH", "HSTS is absent; consider enabling it after HTTPS is ready."))
  if not headers.get("Content-Security-Policy"):
    findings.append(("MEDIUM", "CSP is absent; design a policy for the application."))
  if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
    findings.append(("MEDIUM", "Set X-Content-Type-Options to nosniff."))
  return findings

def main():
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("host", help="One hostname, without scheme or port")
  args = parser.parse_args()
  host = args.host
  if not host or any(c in host for c in "/:@?#") or any(c.isspace() for c in host):
    parser.error("Provide a hostname only.")
  conn = http.client.HTTPSConnection(host, timeout=8, context=ssl.create_default_context())
  try:
    conn.connect()
    expiry = ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"])
    days = (expiry - time.time()) / 86400
    conn.request("HEAD", "/", headers={"User-Agent": "tls-risk-lens/1.0"})
    response = conn.getresponse()
    print(f"HTTPS {host}: HTTP {response.status}; certificate expires in {days:.1f} days")
    findings = assess(days, response.headers)
    if findings:
      for priority, advice in findings:
        print(f"[{priority}] {advice}")
    else:
      print("No findings from these limited checks.")
    print("Headers are checked for presence, not policy strength; HEAD may differ from GET.")
  except (OSError, http.client.HTTPException, KeyError, ValueError) as exc:
    print(f"Check failed: {exc}", file=sys.stderr)
    return 1
  finally:
    conn.close()
  return 0

if __name__ == "__main__":
  sys.exit(main())
  
