import unittest
from email.message import EmailMessage
from pathlib import Path

import phishing_analyzer as p


class Tests(unittest.TestCase):
    def mail(self, body="Hello", sender="Ann <ann@example.com>", html=None, attachment=None, **headers):
        m = EmailMessage()
        m["From"], m["Subject"] = sender, headers.pop("subject", "Meeting notes")
        for k, v in headers.items():
            m[k.replace("_", "-")] = v
        m.set_content(body)
        if html:
            m.add_alternative(html, subtype="html")
        if attachment:
            m.add_attachment(b"data", maintype="application", subtype="octet-stream", filename=attachment)
        return p.analyze(m.as_bytes())

    def test_sample_is_phishing(self):
        r = p.analyze(Path(__file__).with_name("samples").joinpath("phishing.eml").read_bytes())
        self.assertEqual(r["verdict"], "likely phishing")
        self.assertIn("hxxp://203[.]0[.]113[.]50/login", r["urls"])

    def test_clean_mail(self):
        r = self.mail("See https://example.com/notes", Reply_To="ann@mail.example.com",
                      html='<a href="https://www.example.com/a">example.com</a>')
        self.assertEqual((r["score"], r["reasons"]), (0, []))

    def test_link_mismatch(self):
        r = self.mail(html='<a href="https://evil.example.net">www.bank.example</a>')
        self.assertTrue(any("link text shows" in x for x in r["reasons"]))

    def test_attachment(self):
        r = self.mail(attachment="invoice.pdf.exe")
        self.assertEqual(r["score"], 50)
        self.assertEqual(len(r["attachments"][0]["sha256"]), 64)

    def test_lookalike_domain_is_not_related(self):
        self.assertFalse(p.related("notexample.com", "example.com"))


if __name__ == "__main__":
    unittest.main()
