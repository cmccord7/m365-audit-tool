"""report.py - Turns findings.json into a client-ready HTML report using a Jinja2 template."""
import argparse
import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

# Look for templates next to this file, so the script works no matter which folder you run it from
TEMPLATE_DIR = Path(__file__).parent / "templates"


def executive_summary(summary, findings):
    """A few plain-English sentences for a business owner who won't read the technical details."""
    if not findings:
        return ["No significant security issues were found in this audit."]

    counts = ", ".join(f"{n} {sev.lower()}" for sev, n in summary.items() if n)
    paragraphs = [f"This audit found {len(findings)} issue(s) that need attention: {counts}."]

    top = findings[0]  # findings are already sorted worst-first
    paragraphs.append(f"The most urgent: {top['title']}. {top['detail']}")

    if summary.get("Critical"):
        paragraphs.append("Critical issues should be fixed immediately. They can lead directly "
                          "to account takeover or data loss.")
    if summary.get("High"):
        paragraphs.append("High-priority issues should be addressed within 30 days.")
    if summary.get("Medium"):
        paragraphs.append("Medium-priority issues should be reviewed as part of routine maintenance.")
    return paragraphs


def build_report(input_path, output_path, client_name):
    with open(input_path, encoding="utf-8") as fh:
        data = json.load(fh)

    # autoescape=True turns characters like < > into safe text. Tenant data (e.g. a guest's
    # display name) is attacker-controllable, and without this, a name like
    # "<script>...</script>" would run as code in the report when someone opens it.
    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=select_autoescape(["html"]))
    template = env.get_template("report.html")

    generated = datetime.fromisoformat(data["generated"])
    html = template.render(
        client=client_name,
        generated=generated.strftime("%B %d, %Y"),
        tenant_id=data["tenant_id"],
        exec_summary=executive_summary(data["summary"], data["findings"]),
        summary=data["summary"],
        findings=data["findings"],
        passes=data.get("passes", {}),  # .get() so older findings.json files still work
        check_status=data["check_status"],
        secure_score=data["details"].get("Secure Score", {}),
    )

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(f"Report written to {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate an HTML audit report from findings.json")
    parser.add_argument("--input", default="findings.json")
    parser.add_argument("--output", default="audit_report.html")
    parser.add_argument("--client", default="Test Tenant", help="Client name shown on the report")
    args = parser.parse_args()
    build_report(args.input, args.output, args.client)