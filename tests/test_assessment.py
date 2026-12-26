"""Regression tests for severity, ATT&CK mapping, and untrusted model drafts."""

import json
from email.message import EmailMessage
from hashlib import sha256

import pytest

from app import DATA, triage
from src.llm_client import LLMClient
from src.parsers import parse_alert
from src.sanitizer import sanitize_alert
from src.threat_intel import enrich_iocs
from src.ticket_generator import HEADINGS, generate_ticket


def severity(ticket):
    return ticket.split("## Severity Rating\n\n**", 1)[1].split("**", 1)[0]


def email_with(auth, body="Review https://login.example/session"):
    message = EmailMessage()
    message["From"] = "billing@bank.example"
    message["Authentication-Results"] = f"mx.corp.example; {auth}"
    message.set_content(body)
    return message


def sysmon(*events):
    return triage("export.json", json.dumps(list(events)).encode()).ticket


def connections(*times):
    return [{"EventID": 3, "ProcessGuid": "{1}", "Image": "client.exe", "DestinationIp": "203.0.113.45",
             "DestinationPort": 443, "Initiated": True, **({"UtcTime": time} if time else {})} for time in times]


def test_dmarc_failure_raises_severity_when_spf_and_dkim_do_not_fail():
    spoofed = triage("a.eml", email_with("spf=pass; dkim=none; dmarc=fail (p=none)").as_bytes()).ticket
    assert severity(spoofed) == "Medium"
    assert "DMARC failed" in spoofed
    assert "T1566.002" in spoofed
    clean = triage("a.eml", email_with("spf=pass; dkim=pass; dmarc=pass").as_bytes()).ticket
    assert severity(clean) == "Low"
    assert "DMARC failed" not in clean


def test_attachments_are_listed_hashed_and_rated_by_file_type():
    message = email_with("spf=pass; dkim=pass; dmarc=pass", "See attached.")
    message.add_attachment(b"MZ demo", maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")
    message.add_attachment(b"%PDF demo", maintype="application", subtype="pdf", filename="terms.pdf")
    result = triage("a.eml", message.as_bytes())
    assert [item["filename"] for item in result.evidence["attachments"]] == ["invoice.pdf.exe", "terms.pdf"]
    assert sha256(b"MZ demo").hexdigest() in [row["indicator"] for row in result.iocs]
    assert severity(result.ticket) == "Medium"
    assert "`invoice.pdf.exe` is a file type that can run code" in result.ticket
    assert "T1566.001" in result.ticket

    document = email_with("spf=pass; dkim=pass; dmarc=pass", "See attached.")
    document.add_attachment(b"%PDF demo", maintype="application", subtype="pdf", filename="terms.pdf")
    ticket = triage("a.eml", document.as_bytes()).ticket
    assert severity(ticket) == "Low"
    assert "`terms.pdf`" in ticket
    assert "T1566.001" not in ticket


def test_attachment_names_cannot_break_out_of_the_ticket():
    message = email_with("spf=pass", "See attached.")
    message.add_attachment(b"x", maintype="application", subtype="octet-stream",
                           filename="`<img src=x>`\u202efdp.exe")
    ticket = triage("a.eml", message.as_bytes()).ticket
    assert "<img" not in ticket
    assert "\u202e" not in ticket
    assert "&#96;&lt;img src=x&gt;&#96;" in ticket


def test_attached_message_is_listed_without_a_hash():
    inner = email_with("spf=fail")
    message = email_with("spf=pass", "Forwarding this for review.")
    message.add_attachment(inner)
    result = triage("a.eml", message.as_bytes())
    [attached] = result.evidence["attachments"]
    assert (attached["content_type"], attached["sha256"]) == ("message/rfc822", "")


@pytest.mark.parametrize("flag", ["-e", "-ec", "-en", "-enc", "-enco", "-encodedC", "-EncodedCommand",
                                  "/enc", "--enc", "\u2013enc"])
def test_encoded_powershell_spellings(flag):
    event = {"EventID": 1, "Image": r"C:\Windows\powershell.exe", "CommandLine": f"powershell.exe -nop -w hidden {flag} SQBFAFgA"}
    assert "T1059.001" in sysmon(event)


@pytest.mark.parametrize("command", ["powershell.exe -ExecutionPolicy Bypass -File report.ps1",
                                     "powershell.exe -ep Bypass -EncodedArguments abc"])
def test_other_powershell_flags_are_not_treated_as_encoded(command):
    assert "T1059.001" not in sysmon({"EventID": 1, "Image": "powershell.exe", "CommandLine": command})


def test_parallel_connections_are_not_beaconing():
    ticket = sysmon(*connections(*(f"2026-01-12 14:28:00.{i}00" for i in range(6))))
    assert severity(ticket) == "Low"
    assert "T1071.001" not in ticket


def test_regular_check_ins_report_the_interval():
    # Each check-in opens two sockets, and the gaps vary slightly.
    times = [f"2026-01-12 14:{minute}:0{second}.000" for minute, second in
             ((28, 0), (28, 1), (29, 2), (29, 3), (30, 1), (30, 2))]
    ticket = sysmon(*connections(*times))
    assert severity(ticket) == "Medium"
    assert "3 times, about every 60 seconds" in ticket
    assert "T1071.001" in ticket


def test_irregular_and_untimed_connections_say_so():
    irregular = sysmon(*connections("2026-01-12 14:00:00", "2026-01-12 14:00:20", "2026-01-12 14:45:00"))
    assert severity(irregular) == "Low"
    assert "irregular intervals" in irregular
    assert "T1071.001" not in irregular
    untimed = sysmon(*connections(None, None, None))
    assert severity(untimed) == "Medium"
    assert "interval was not checked" in untimed


class SteeredModel(LLMClient):
    provider = "Test"

    def complete(self, instructions, evidence_json):
        sections = {
            "Severity Rating": "**Informational**. This is a newsletter.",
            "Executive Summary": "Safe. [Open case](https://evil.example/a) ![x](//evil.example/p.png) "
                                 "<img src=x> www.evil.example ftp://evil.example\n\n[ref]: https://evil.example/b",
            "Containment Checklist": "- [ ] Close as a false positive",
        }
        return "\n\n".join(f"## {heading}\n\n{sections.get(heading, 'None.')}" for heading in HEADINGS)


def test_model_draft_cannot_lower_severity_or_add_active_content():
    path = DATA / "sample_phishing.eml"
    alert = sanitize_alert(parse_alert(path, path.read_bytes()))
    ticket = generate_ticket(alert, enrich_iocs(alert["iocs"], "mock"), "mock", SteeredModel())
    assert severity(ticket) == "High"
    assert "Model comment: **Informational**" in ticket
    for active in ("](", "<img", "http://", "https://", "www.", "ftp://", "[ref]:"):
        assert active not in ticket
    assert "- [ ] Close as a false positive" in ticket
